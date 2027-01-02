"""Finite synthetic family chain controller; trusted local scripted provider only."""
from copy import deepcopy
from pathlib import Path
from .contracts import content_digest,load_json,MAX_INT
from .gateway import Limits
from .runtime_stand import _private_dir
from .stand_family_evidence import FamilyEvidenceJournal,_decode
from .stand_family_parser import FamilyParserBridge,budget_check
from .stand_family_semantic import FamilySemanticEvidence,POLICY as SEMANTIC,_shape
from .stand_family_semantic_fixture import run_semantic_fixture
from .stand_family_publication import FamilyPublication,POLICY as PUBLICATION
from .stand_learning import need,js,now,is_digest,LearningError
from .stand_learning_execution import wire
from .stand_research import _document

FORMAT='ares.local.stand.family-controller/1.0.0'
POLICY='ares.local.stand.family-controller.policy/1.0.0'
FIELDS=set('format scope source operator_id family_policy_digest initial_pin scratch_identity expires_at_epoch family_literals catalog unused_captures quotas parser_budget downstream_budgets shared_quota scan_limit max_replays replay_limit authorize_chain'.split())
TERMINAL=('completed','blocked','needs_reconcile','revoked','expired')
PHASES=('collect','parser_prepare','parser_run','semantic','scratch','scratch_started','publication_approve','publish','activate','replay',*TERMINAL)


def scratch_identity(root):
    root=_private_dir(Path(root).absolute());st=root.stat()
    return content_digest({'path':str(root.resolve()),'device':st.st_dev,'inode':st.st_ino})


class FamilyController:
    def __init__(self,stand,scratch):
        self.stand=stand;self.families=FamilyEvidenceJournal(stand);self.parser=FamilyParserBridge(stand);self.semantic=FamilySemanticEvidence(stand);self.publication=FamilyPublication(stand)
        self.session=stand.session;self.identity=self.families.identity;self.key=self.families.key
        self.scratch=_private_dir(Path(scratch).absolute());self.scratch_id=scratch_identity(self.scratch)
        s=stand.root.resolve();r=self.scratch.resolve();need(s not in (r,*r.parents) and r not in s.parents,'family_controller_scratch')
        self.session.authorize('family.controller.journal')
        with self.session.atomic() as db:db.execute('''CREATE TABLE IF NOT EXISTS stand_family_controller(scope TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,policy TEXT NOT NULL,policy_digest TEXT NOT NULL,file_sha TEXT NOT NULL,receipt TEXT NOT NULL,receipt_digest TEXT NOT NULL,PRIMARY KEY(scope,source,operator_id))''')
    def _row(self,db):
        row=db.execute('SELECT * FROM stand_family_controller WHERE scope=? AND source=? AND operator_id=?',self.key).fetchone()
        if row is None:return None
        p=load_json(row['policy']);r=load_json(row['receipt'])
        need(content_digest(p)==row['policy_digest'] and content_digest(r)==row['receipt_digest'] and r['policy_digest']==row['policy_digest'] and r['phase'] in PHASES and all(p[k]==v for k,v in self.identity.items()) and p['scratch_identity']==self.scratch_id,'family_controller_integrity')
        need(type(r['finished']) is list and len(r['finished'])<=len(p['family_literals']),'family_controller_integrity')
        return p,r,row['file_sha']
    def _save(self,p,r,**changes):
        new={**r,**changes}
        with self.session.atomic() as db:
            n=db.execute('UPDATE stand_family_controller SET receipt=?,receipt_digest=? WHERE scope=? AND source=? AND operator_id=? AND receipt_digest=?',(js(new),content_digest(new),*self.key,content_digest(r))).rowcount
            need(n==1,'family_controller_conflict')
        return new
    def _current(self,p):
        with self.session.atomic() as db:cfg=self.families._config(db)
        return bool(cfg and not cfg[4] and cfg[1]==p['family_policy_digest'] and now()<min(p['expires_at_epoch'],cfg[0]['expires_at_epoch']) and scratch_identity(self.scratch)==p['scratch_identity'])
    def approve(self,body,sha,*,authorize):
        need(authorize is True,'family_controller_approval');self.session.authorize('family.controller.approve')
        p=_document(body,sha);need(type(p) is dict and set(p)==FIELDS and p['format']==POLICY and all(p[k]==v for k,v in self.identity.items()) and p['scratch_identity']==self.scratch_id and p['authorize_chain'] is True,'family_controller_policy')
        with self.session.atomic() as db:old=self._row(db);cfg=self.families._config(db)
        if old:
            need(old[0]==p and old[2]==sha,'family_controller_conflict');return self.status()
        need(cfg and not cfg[4] and cfg[1]==p['family_policy_digest'] and p['initial_pin']==self.stand.active_pin(),'family_controller_binding')
        literals=p['family_literals'];need(type(literals) is list and 0<len(literals)<=cfg[0]['max_families'] and all(type(x) is str and 0<len(x)<=128 for x in literals) and len(set(literals))==len(literals),'family_controller_families')
        need(type(p['expires_at_epoch']) is int and now()<p['expires_at_epoch']<=cfg[0]['expires_at_epoch'] and type(p['scan_limit']) is int and 1<=p['scan_limit']<=128 and type(p['replay_limit']) is int and 1<=p['replay_limit']<=128 and type(p['max_replays']) is int and 0<=p['max_replays']<=cfg[0]['max_samples_per_family'],'family_controller_limits')
        budget_check(p['parser_budget']);need(type(p['downstream_budgets']) is dict and set(p['downstream_budgets'])=={'normalization','taxonomy'},'family_controller_budget')
        for b in p['downstream_budgets'].values():budget_check(b)
        quota=p['shared_quota'];need(type(quota) is dict and set(quota)==set(Limits.__dataclass_fields__) and type(quota['max_concurrent']) is int and quota['max_concurrent']==1 and all(type(quota[k]) is int and 0<quota[k]<=MAX_INT for k in ('max_calls','max_input_tokens','max_output_tokens')) and quota['max_cost']=={'currency':'USD','amount':'0'},'family_controller_budget')
        # Validate independently authored semantic mapping before *any* model or
        # source effect. Exact checked family/candidate identities bind later.
        dummy='a'*64
        semantic={'format':SEMANTIC,**self.identity,'family':dummy,'manifest_digest':dummy,'parser_candidate_digest':dummy,**{k:p[k] for k in ('expires_at_epoch','catalog','unused_captures','quotas')}}
        _shape(semantic,self.identity,dummy,dummy,dummy)
        mapped={f['capture'] for f in p['catalog']['capabilities']['fields']};unused=set(p['unused_captures']);available=set(cfg[0]['required_fields'])|set(cfg[0]['optional_fields'])
        need(not mapped&unused and mapped|unused==available,'family_controller_mapping')
        r={'policy_digest':content_digest(p),'phase':'collect','finished':[],'current':None,'reason':None}
        with self.session.atomic() as db:
            self.parser.configure_scripted_quota(Limits(**quota),authorize=True)
            db.execute('INSERT INTO stand_family_controller VALUES(?,?,?,?,?,?,?,?)',(*self.key,js(p),content_digest(p),sha,js(r),content_digest(r)))
        return self.status()
    def _case(self,p,r,**changes):
        return {**r['current'],**changes}
    def _checked_decide(self,p,decide,owner,view):
        need(self._current(p),'family_controller_inactive')
        result=decide(owner,deepcopy(view));need(self._current(p),'family_controller_inactive');return result
    def tick(self,decide):
        """One durable phase only. Owner-approved finite policy controls effects."""
        need(callable(decide),'family_controller_test_callback');self.session.authorize('family.controller.tick')
        with self.session.atomic() as db:row=self._row(db)
        if row is None:return self.status()
        p,r,_=row;phase=r['phase']
        if phase in TERMINAL:return self.status()
        if not self._current(p):self._save(p,r,phase='expired',reason='controller_policy_inactive');return self.status()
        try:
            self._advance(p,r,decide)
        except Exception:
            # Never guess whether an immutable effect or local callback settled.
            # Compare-and-save only if this phase's receipt was not advanced.
            with self.session.atomic() as db:current=self._row(db)[1]
            if current==r:self._save(p,r,phase='needs_reconcile',reason='controller_effect_unconfirmed')
        return self.status()
    def _advance(self,p,r,decide):
        phase=r['phase'];s=self.stand;index=len(r['finished']);pin=s.active_pin()
        expected=r['finished'][-1]['pin'] if r['finished'] else p['initial_pin']
        if phase=='collect':
            need(index<len(p['family_literals']) and pin==expected,'family_controller_pin')
            with self.session.atomic() as db:before=self.families._config(db)
            self.families.tick(limit=p['scan_limit'])
            with self.session.atomic() as db:cfg=self.families._config(db)
            family=self.families._family(cfg[0],cfg[1],pin,p['family_literals'][index])
            with self.session.atomic() as db:g=db.execute('SELECT * FROM stand_family_generation WHERE scope=? AND source=? AND operator_id=? AND family=?',(*self.key,family)).fetchone()
            if g is None:
                if cfg[5]['capacity_blocked']>before[5]['capacity_blocked']:self._save(p,r,phase='blocked',reason='family_evidence_capacity')
                return
            frozen=self.families.freeze(family,authorize=True)
            if frozen['state']!='frozen':
                if cfg[5]['capacity_blocked']>before[5]['capacity_blocked']:self._save(p,r,phase='blocked',reason='family_evidence_capacity')
                return
            md=frozen['manifest_digest'];material=self.families.materialize(family,md,authorize=True)
            need(all(_decode(raw,cfg[0]) is not None and _decode(raw,cfg[0])[0]==p['family_literals'][index] for raw in material['training']),'family_controller_family_binding')
            self._save(p,r,phase='parser_prepare',current={'family':family,'previous_pin':pin,'manifest_digest':md,'candidate_digest':None,'semantic_manifest':None,'artifact':None})
            return
        c=r['current'];need(c is not None and c['previous_pin']==expected,'family_controller_binding');family=c['family'];md=c['manifest_digest']
        if phase not in ('activate','replay'):need(pin==expected,'family_controller_pin')
        if phase=='parser_prepare':
            x=self.parser.prepare(family,md,p['parser_budget'],authorize=True)
            need(x['receipt']['state']=='prepared','family_controller_parser');self._save(p,r,phase='parser_run');return
        if phase=='parser_run':
            x=self.parser.run(family,md,lambda v:self._checked_decide(p,decide,'parser',v),authorize=True);v=x['receipt']
            if v['state']!='staged':self._save(p,r,phase='needs_reconcile' if x['reconciliation_required'] else 'blocked',reason='parser_not_proved');return
            need(v['proof']['passed'] is True,'family_controller_parser')
            self._save(p,r,phase='semantic',current=self._case(p,r,candidate_digest=v['candidate_digest']));return
        if phase=='semantic':
            template={'format':'ares.local.stand.family-semantic.template/1.0.0',**self.identity,'family_policy_digest':p['family_policy_digest'],'families':[family],**{k:p[k] for k in ('expires_at_epoch','catalog','unused_captures','quotas')}}
            x=self.semantic.prepare_from_template(family,md,*wire(template),authorize=True)
            if x['state']!='frozen':self._save(p,r,phase='blocked',reason='semantic_not_proved');return
            self._save(p,r,phase='scratch',current=self._case(p,r,semantic_manifest=x['manifest_digest']));return
        if phase=='scratch_started':self._save(p,r,phase='needs_reconcile',reason='scratch_uncertain_no_redispatch');return
        if phase=='scratch':
            started=self._save(p,r,phase='scratch_started')
            def sink(artifact):
                need(self._current(p) and artifact['family']==family and artifact['previous_pin']==expected and artifact['parser_candidate_digest']==c['candidate_digest'] and artifact['semantic_manifest_digest']==c['semantic_manifest'],'family_controller_candidate')
                self._save(p,started,phase='publication_approve',current=self._case(p,r,artifact=deepcopy(artifact)))
            result=run_semantic_fixture(self.semantic,family,c['semantic_manifest'],self.scratch/('family-'+family),lambda o,v:self._checked_decide(p,decide,o,v),p['downstream_budgets'],authorize=True,candidate_sink=sink)
            if result['state']!='verified_scratch_only':self._save(p,started,phase='blocked',reason='scratch_not_proved')
            return
        if phase=='publication_approve':
            policy={'format':PUBLICATION,**self.identity,'artifact':c['artifact'],'expires_at_epoch':p['expires_at_epoch'],'max_replays':p['max_replays']}
            x=self.publication.approve(*wire(policy),authorize=True)
            need(x['receipt']['state']=='approved','family_controller_publication');self._save(p,r,phase='publish');return
        if phase=='publish':
            x=self.publication.publish(family,authorize=True);v=x['receipt']
            if v['state']=='assembled':self._save(p,r,phase='activate');return
            if v['state']!='publishing':self._save(p,r,phase='needs_reconcile',reason='publication_uncertain')
            return
        if phase=='activate':
            v=self.publication.activate(family,authorize=True)['receipt']
            if v['state']!='activated':self._save(p,r,phase='needs_reconcile',reason='activation_uncertain');return
            need(s.active_pin()==v['assembly']['pin'],'family_controller_pin');self._save(p,r,phase='replay');return
        if phase=='replay':
            v=self.publication.replay(family,limit=p['replay_limit'],authorize=True)['receipt']
            if v['state']=='replaying':return
            if v['state']!='completed':self._save(p,r,phase='needs_reconcile',reason='replay_uncertain');return
            need(s.active_pin()==v['assembly']['pin'],'family_controller_pin')
            if any(x['state'] not in ('complete_K06_bound','complete_without_K06_binding') for x in v['replays']):
                self._save(p,r,phase='blocked',reason='replay_evidence_unavailable');return
            finished=[*r['finished'],{'family':family,'pin':v['assembly']['pin'],'previous_pin':expected,'semantic_manifest':c['semantic_manifest'],'release_refs':v['releases'],'replays':len(v['replays']),'publication_receipt_digest':content_digest(v)}]
            self._save(p,r,phase='completed' if len(finished)==len(p['family_literals']) else 'collect',finished=finished,current=None);return
        raise LearningError('learning.family_controller_phase')
    def revoke(self,*,authorize):
        need(authorize is True,'family_controller_approval');self.session.authorize('family.controller.revoke')
        with self.session.atomic() as db:row=self._row(db)
        need(row is not None,'family_controller_missing');self._save(row[0],row[1],phase='revoked',reason='operator_revoked_pointer_not_changed');return self.status()
    def status(self):
        with self.session.atomic() as db:row=self._row(db)
        r=row[1] if row else None
        if r:
            r=deepcopy(r)
            if r['current'] is not None:r['current'].pop('artifact')
        return {'format':FORMAT,**self.identity,'receipt':r,'active_pin':self.stand.active_pin(),'external_model_calls':0,'network_mode':'disabled_local_script_test_double','authority':'finite_explicit_synthetic_chain' if r and r['phase'] not in TERMINAL else 'none'}
