"""Durable owner-bound three-domain chain over actual independent K06/K01 evidence.
Separate authority for semantic plans, model effects, publication, activation and
replay. A provisional parser or missing independent semantic control never grants
promotion. No grouping, automatic retries or new model framework.
"""
from copy import deepcopy
from uuid import UUID
from .contracts import canonical_json,content_digest,digest_bytes,load_json,validate_id
from .domains.rules import ref
from .runtime_flow import _validate_result
from .stand_learning import need,js,now,is_digest
from .stand_research import StandResearch,_document
from .stand_live_normalization import run_live_normalization,read_normalization_handoff,_binding
from .stand_live_taxonomy import StandTaxonomy

POLICY='ares.stand.live-full-chain.policy/1'
FORMAT='ares.stand.live-full-chain/1'
FIELDS=set('format scope source operator_id case_id normalization_case_id normalization_plan_sha256 taxonomy_case_id parser_task_id parser_release_ref feedback_ref observation_id failed_attempt input_sha256 previous_pin expected expires_at_epoch'.split())
STATES=('normalization_ready','normalization_running','awaiting_taxonomy_evidence','taxonomy_ready','taxonomy_running','taxonomy_staged','taxonomy_publishing','taxonomy_published','assembled','activating','replaying','completed','blocked','needs_reconcile','revoked')
SCHEMA='''CREATE TABLE IF NOT EXISTS stand_live_full_chain(scope TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,case_id TEXT NOT NULL,policy TEXT NOT NULL,policy_digest TEXT NOT NULL,file_sha TEXT NOT NULL,receipt TEXT NOT NULL,receipt_digest TEXT NOT NULL,PRIMARY KEY(scope,source,operator_id,case_id))'''

def op(purpose,policy_digest):return str(UUID(hex=content_digest([FORMAT,purpose,policy_digest])[:32],version=4))
class LiveFullChain:
    def __init__(self,stand):
        self.stand=stand;self.session=stand.session;self.identity={k:getattr(stand,k) for k in ('scope','source','operator_id')};self.key=(self.session.scope_key,stand.source,stand.operator_id)
        self.session.require_role('owner');self.session.authorize('live.chain.journal')
        with self.session.atomic() as db:db.execute(SCHEMA)
    def _row(self,db,cid):
        r=db.execute('SELECT * FROM stand_live_full_chain WHERE scope=? AND source=? AND operator_id=? AND case_id=?',(*self.key,validate_id(cid))).fetchone()
        if r is None:return None
        p=load_json(r['policy']);v=load_json(r['receipt']);need(content_digest(p)==r['policy_digest'] and content_digest(v)==r['receipt_digest'] and v['policy_digest']==r['policy_digest'] and v['state'] in STATES and p['case_id']==cid and all(p[k]==x for k,x in self.identity.items()),'live_chain_integrity');return p,v,r['file_sha']
    def _get(self,cid):
        with self.session.atomic() as db:r=self._row(db,cid)
        need(r is not None,'live_chain_missing');return r
    def _save(self,p,v,**kw):
        new={**v,**kw};need(new['state'] in STATES,'live_chain_state')
        with self.session.atomic() as db:
            n=db.execute('UPDATE stand_live_full_chain SET receipt=?,receipt_digest=? WHERE scope=? AND source=? AND operator_id=? AND case_id=? AND receipt_digest=?',(js(new),content_digest(new),*self.key,p['case_id'],content_digest(v))).rowcount
            need(n==1,'live_chain_conflict')
        return new
    def _live(self,p,*,prior=True):
        s=self.stand;need(now()<p['expires_at_epoch'],'live_chain_expired')
        if prior:
            need(s.active_pin()==p['previous_pin'],'live_chain_prior_pin')
            ob=s.observation(p['observation_id'])
            need(ob['availability']=='retained' and ob['attempt']==p['failed_attempt'] and ob['pin']==p['previous_pin'] and now()<p['expires_at_epoch']<=ob['expires'],'live_chain_retained')
        f=s.feedback(p['observation_id'],p['failed_attempt']);need(f['feedback_ref']==p['feedback_ref'] and f['owner_domain']=='parser' and f['outcome']=='unknown_format','live_chain_feedback')
        origin=s.flow.ingress_origin(s.scope,p['observation_id']);need(origin['input_digest']==p['input_sha256'] and origin['source']==s.source,'live_chain_input')
        return f
    def _overlay_fence(self):
        # A full native CAS must never invalidate a still-active preview that
        # contains other provisional or independently reviewed parsers. Rebase
        # is a separate owner operation, not a deletion of unrelated evidence.
        s=self.stand
        with self.session.atomic() as db:
            exists=lambda n:db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",(n,)).fetchone() is not None
            if exists('stand_parser_overlay_active'):need(db.execute('SELECT 1 FROM stand_parser_overlay_active WHERE scope=? AND source=? AND operator_id=?',self.key).fetchone() is None,'live_chain_overlay_rebase_required')
            if exists('stand_live_raw_candidate'):need(db.execute("SELECT count(*) FROM stand_live_raw_candidate WHERE scope=? AND source=? AND operator_id=? AND json_extract(receipt,'$.state') IN ('intent','prepared','started')",self.key).fetchone()[0]==0,'live_chain_workers_not_quiescent')
        with s.flow._tx():
            from .runtime_parser_overlay import active
            need(active(s.flow.db,canonical_json(s.scope),s.source) is None,'live_chain_overlay_rebase_required')
    def approve(self,body,sha,*,authorize):
        need(authorize is True,'live_chain_approval');self.session.authorize('live.chain.approve');p=_document(body,sha)
        need(type(p) is dict and set(p)==FIELDS and p['format']==POLICY and all(p[k]==v for k,v in self.identity.items()),'live_chain_policy')
        for k in ('case_id','normalization_case_id','taxonomy_case_id','parser_task_id','observation_id'):validate_id(p[k])
        need(len({p['case_id'],p['normalization_case_id'],p['taxonomy_case_id']})==3 and type(p['failed_attempt']) is int and p['failed_attempt']>=1 and type(p['expires_at_epoch']) is int and all(is_digest(p[k]) for k in ('input_sha256','normalization_plan_sha256')),'live_chain_policy')
        e=p['expected'];need(type(e) is dict and set(e)=={'outcome','diagnostics','core','modules'} and e['outcome']=='complete' and type(e['diagnostics']) is list and type(e['core']) is dict and type(e['modules']) is list,'live_chain_owner_expected')
        with self.session.atomic() as db:old=self._row(db,p['case_id'])
        if old:need(old[0]==p and old[2]==sha,'live_chain_conflict');return self.status(p['case_id'])
        f=self._live(p);need(f['resolution'] is None,'live_chain_feedback_resolved')
        with StandResearch(self.stand,existing_knowledge=True) as svc:_binding(self.stand,svc.reader,p['parser_task_id'],p['parser_release_ref'],'parser',p['feedback_ref'])
        # No model call, publication or activation occurs at approval.
        v={'policy_digest':content_digest(p),'state':'normalization_ready','normalization_handoff_digest':None,'taxonomy_plan_sha256':None,'taxonomy_release_ref':None,'taxonomy_proof_digest':None,'assembly':None,'native':None,'shadow_digest':None,'activation_op':op('activate',content_digest(p)),'replay_op':op('replay',content_digest(p)),'replay_proof':None,'reason':None}
        with self.session.atomic() as db:db.execute('INSERT INTO stand_live_full_chain VALUES(?,?,?,?,?,?,?,?,?)',(*self.key,p['case_id'],js(p),content_digest(p),sha,js(v),content_digest(v)))
        return self.status(p['case_id'])
    def _handoff(self,p,reader):
        h=read_normalization_handoff(self.stand,p['normalization_case_id'],reader)
        need(h['feedback_ref']==p['feedback_ref'] and h['parser_task_id']==p['parser_task_id'] and h['parser_release_ref']==p['parser_release_ref'] and h['native_parity'] is True and h['semantic_controls_verified'] is True,'live_chain_normalization_handoff');return h
    def normalize(self,cid,body,sha,*,authorize,approval_digest=None,secret_directory=None,synthetic_decide=None):
        need(authorize is True,'live_chain_approval');self.session.authorize('live.chain.normalize');p,v,_=self._get(cid)
        if v['state'] not in ('normalization_ready','normalization_running'):return self.status(cid)
        self._live(p);n=_document(body,sha)
        need(sha==p['normalization_plan_sha256'] and n['case_id']==p['normalization_case_id'] and n['feedback_ref']==p['feedback_ref'] and n['parser_task_id']==p['parser_task_id'] and n['parser_release_ref']==p['parser_release_ref'] and n['expires_at_epoch']<=p['expires_at_epoch'],'live_chain_normalization_plan')
        with StandResearch(self.stand,existing_knowledge=True) as svc:
            if v['state']=='normalization_running':
                try:h=self._handoff(p,svc.reader)
                except Exception:self._save(p,v,state='needs_reconcile',reason='normalization_effect_unconfirmed');return self.status(cid)
            else:
                v=self._save(p,v,state='normalization_running')
                def current(doc,d):
                    cp,cv,_=self._get(cid);self._live(cp);return cp==p and cv['state']=='normalization_running' and doc==n and d==sha
                result=run_live_normalization(self.stand,svc,plan_body=body,plan_sha256=sha,authorize=True,current_plan=current,approval_digest=approval_digest,secret_directory=secret_directory,synthetic_decide=synthetic_decide)
                if result['state']!='published':self._save(p,v,state='blocked' if result['state']=='blocked' else 'needs_reconcile',reason='normalization_not_proved');return self.status(cid)
                h=self._handoff(p,svc.reader)
            self._save(p,v,state='awaiting_taxonomy_evidence',normalization_handoff_digest=content_digest(h))
        return self.status(cid)
    def approve_taxonomy(self,cid,body,sha,*,authorize):
        need(authorize is True,'live_chain_approval');p,v,_=self._get(cid);need(v['state'] in ('awaiting_taxonomy_evidence','taxonomy_ready'),'live_chain_taxonomy_phase');self._live(p)
        t=_document(body,sha)
        with StandResearch(self.stand,existing_knowledge=True) as svc:
            h=self._handoff(p,svc.reader)
            need(content_digest(h)==v['normalization_handoff_digest'] and t['case_id']==p['taxonomy_case_id'] and t['normalization_case_id']==p['normalization_case_id'] and t['normalization_proof_digest']==h['normalization_proof_digest'] and t['feedback_ref']==p['feedback_ref'] and t['parser_release_ref']==p['parser_release_ref'] and t['normalization_release_ref']==h['normalization_release_ref'] and t['base_pin']==p['previous_pin'] and t['expires_at_ms']<=p['expires_at_epoch']*1000,'live_chain_taxonomy_evidence_binding')
        if v['state']=='taxonomy_ready':need(v['taxonomy_plan_sha256']==sha,'live_chain_taxonomy_conflict');return self.status(cid)
        result=StandTaxonomy(self.stand).approve(body,sha,authorize=True);need(result['state']=='approved','live_chain_taxonomy_approval')
        self._save(p,v,state='taxonomy_ready',taxonomy_plan_sha256=sha);return self.status(cid)
    def _taxonomy(self,p,v):
        tax=StandTaxonomy(self.stand);doc,r,sha=tax._get(p['taxonomy_case_id']);need(sha==v['taxonomy_plan_sha256'] and doc['feedback_ref']==p['feedback_ref'] and doc['base_pin']==p['previous_pin'],'live_chain_taxonomy_binding');return tax,r
    def taxonomy(self,cid,secret_directory,*,authorize):
        need(authorize is True,'live_chain_approval');p,v,_=self._get(cid)
        if v['state'] not in ('taxonomy_ready','taxonomy_running'):return self.status(cid)
        self._live(p);tax,r=self._taxonomy(p,v)
        if v['state']=='taxonomy_ready':
            v=self._save(p,v,state='taxonomy_running');r=tax.run(p['taxonomy_case_id'],secret_directory,authorize=True)
        if r['state']=='staged':self._save(p,v,state='taxonomy_staged')
        else:self._save(p,v,state='blocked' if r['state']=='blocked' else 'needs_reconcile',reason='taxonomy_not_proved_or_unconfirmed')
        return self.status(cid)
    def publish(self,cid,*,authorize):
        need(authorize is True,'live_chain_approval');p,v,_=self._get(cid)
        if v['state'] not in ('taxonomy_staged','taxonomy_publishing'):return self.status(cid)
        self._live(p);tax,r=self._taxonomy(p,v)
        if v['state']=='taxonomy_staged':v=self._save(p,v,state='taxonomy_publishing')
        result=tax.publish(p['taxonomy_case_id'],authorize=True);need(result['state']=='published','live_chain_taxonomy_publication')
        self._save(p,v,state='taxonomy_published',taxonomy_release_ref=result['release_ref'],taxonomy_proof_digest=content_digest(result['proof']));return self.status(cid)
    def _releases(self,p,v,svc):
        h=self._handoff(p,svc.reader);need(content_digest(h)==v['normalization_handoff_digest'],'live_chain_handoff_changed')
        tax,r=self._taxonomy(p,v);need(r['state']=='published' and r['release_ref']==v['taxonomy_release_ref'] and content_digest(r['proof'])==v['taxonomy_proof_digest'] and r['proof']['native']['passed'] and r['proof']['blind'] and r['proof']['validation'],'live_chain_taxonomy_proof')
        refs=[p['parser_release_ref'],h['normalization_release_ref'],r['release_ref']];tasks=[p['parser_task_id'],h['task_id'],r['task_id']];native={}
        for owner,pin,tid in zip(('parser','normalization','taxonomy'),refs,tasks):native[owner]=ref(_binding(self.stand,svc.reader,tid,pin,owner,p['feedback_ref'])['content'])
        with self.session.atomic() as db:
            rows=db.execute('SELECT task FROM k06_work WHERE scope=? AND feedback=?',(self.key[0],p['feedback_ref']['entity']['id'])).fetchall();need({r[0] for r in rows}==set(tasks),'live_chain_task_closure')
        prior=self.stand.reconciler.assembly(self.stand.source,p['previous_pin']['bundle_id'])
        if prior is not None:
            need(prior['pin']==p['previous_pin'],'live_chain_prior_assembly')
            refs=[*prior['rule_refs'],*refs]
        else:need(self.stand._native_pin(p['previous_pin']['bundle_id'])==p['previous_pin'],'live_chain_prior_native')
        return refs,native,tax
    def assemble(self,cid,*,authorize):
        need(authorize is True,'live_chain_approval');p,v,_=self._get(cid)
        if v['state']!='taxonomy_published':return self.status(cid)
        self._live(p);self._overlay_fence()
        with StandResearch(self.stand,existing_knowledge=True) as svc:
            refs,native,tax=self._releases(p,v,svc);e=tax.native_evidence(p['taxonomy_case_id'],authorize=True);need(e['base_pin']==p['previous_pin'] and e['proof']['passed'],'live_chain_native_gate')
            assembly=self.stand.admit_knowledge(svc.reader,refs,e['examples'],previous_pin=p['previous_pin']);proof=self.stand.bundles.evidence(assembly['pin'])
            need(assembly['pin']['bundle_id']==e['proof']['bundle_id'] and proof['manifest']['examples_digest']==e['proof']['examples_digest'] and content_digest(proof['gate'])==e['proof']['report_digest'] and self.stand.bundles.rules(assembly['pin'])==e['rules'] and self.stand.active_pin()==p['previous_pin'],'live_chain_native_gate_mismatch')
            self._save(p,v,state='assembled',assembly=assembly,native=native)
        return self.status(cid)
    def _matches(self,p,v,h):
        e=h.get('event');return h['outcome']=='complete' and e is not None and {'outcome':h['outcome'],'diagnostics':h['diagnostics'],'core':e['core'],'modules':e['modules']}==p['expected'] and all(e[n]==r for n,r in v['native'].items())
    def _shadow(self,p,v):
        s=self.stand;oid=p['observation_id'];obs=s.observation(oid);need(obs['availability']=='retained' and obs['attempt']==p['failed_attempt'] and obs['pin']==p['previous_pin'],'live_chain_retained')
        raw=s.read_failed_input(oid,p['failed_attempt'],authorize_material=lambda x:x['feedback_ref']==p['feedback_ref']);need(digest_bytes(raw.encode())==p['input_sha256'],'live_chain_input')
        target=v['assembly']['pin'];result=s._evaluate(target,raw,s.scope,s.source,oid);_,_,_,event=_validate_result(result,target,s.scope,s.source,oid,s.policy.max_event_bytes);need(self._matches(p,v,{**result,'event':event}),'live_chain_shadow_mismatch')
        return content_digest({'pin':target,'input_digest':p['input_sha256'],'expected':p['expected'],'native':v['native']})
    def _assembly(self,p,v,svc):
        s=self.stand;assembly=v['assembly'];target=assembly['pin'];need(s.reconciler.assembly(s.source,target['bundle_id'])==assembly and assembly['previous_pin']==p['previous_pin'],'live_chain_assembly')
        for r in assembly['closure']:need(svc.reader.head(r['kind'],r['id'],domain=r['domain'])==r,'live_chain_stale_release')
        proof=s.bundles.evidence(target);need(proof['gate']['passed'] is True,'live_chain_gate');return target
    def activate(self,cid,*,authorize):
        need(authorize is True,'live_chain_activation_approval');p,v,_=self._get(cid)
        if v['state'] not in ('assembled','activating'):return self.status(cid)
        self._live(p,prior=False);self._overlay_fence();s=self.stand
        with StandResearch(s,existing_knowledge=True) as svc:
            target=self._assembly(p,v,svc);r=s.bundles.activation_receipt(s.scope,s.source,v['activation_op']);expected={'kind':'activate','expected_bundle_id':p['previous_pin']['bundle_id'],'pin':target}
            if v['state']=='assembled':
                need(r is None and s.active_pin()==p['previous_pin'],'live_chain_activation_prior');v=self._save(p,v,state='activating',shadow_digest=self._shadow(p,v))
            if r is None:
                need(s.active_pin()==p['previous_pin'] and self._shadow(p,v)==v['shadow_digest'],'live_chain_activation_shadow');s.activate_knowledge(svc.reader,target,expected_bundle_id=p['previous_pin']['bundle_id'],operation_id=v['activation_op']);r=s.bundles.activation_receipt(s.scope,s.source,v['activation_op'])
            need(r==expected and s.active_pin()==target,'live_chain_activation_receipt');self._save(p,v,state='replaying')
        return self.status(cid)
    def replay(self,cid,*,authorize):
        need(authorize is True,'live_chain_replay_approval');p,v,_=self._get(cid)
        if v['state']!='replaying':return self.status(cid)
        self._live(p,prior=False);s=self.stand
        with StandResearch(s,existing_knowledge=True) as svc:
            target=self._assembly(p,v,svc);need(s.active_pin()==target and s.bundles.activation_receipt(s.scope,s.source,v['activation_op'])=={'kind':'activate','expected_bundle_id':p['previous_pin']['bundle_id'],'pin':target},'live_chain_replay_pointer')
            out=s.replay(p['observation_id'],p['failed_attempt'],pin=target,operation_id=v['replay_op'],validate_complete=lambda h:self._matches(p,v,h));rows=[h for h in s.flow.history(s.scope,p['observation_id']) if h['operation_id']==v['replay_op']]
            f=s.feedback(p['observation_id'],p['failed_attempt']);expected={'operation_id':v['replay_op'],'attempt':p['failed_attempt']+1,'pin':target}
            if len(rows)!=1 or out['attempt']!=expected['attempt'] or not self._matches(p,v,rows[0]) or f['resolution']!=expected:self._save(p,v,state='needs_reconcile',reason='live_chain_replay_not_proved');return self.status(cid)
            self._save(p,v,state='completed',replay_proof={'operation_id':v['replay_op'],'attempt':out['attempt'],'pin':target,'outcome':'complete','feedback_resolved':True,'projection_digest':content_digest(p['expected'])})
        return self.status(cid)
    def revoke(self,cid,*,authorize):
        need(authorize is True,'live_chain_approval');p,v,_=self._get(cid)
        need(v['state'] not in ('normalization_running','taxonomy_running','taxonomy_publishing','activating','replaying','completed','needs_reconcile'),'live_chain_reconcile_required')
        if v['state']!='revoked':self._save(p,v,state='revoked',reason='operator_revoked_pointer_not_changed')
        return self.status(cid)
    def status(self,cid):
        _,v,_=self._get(cid);return {'format':FORMAT,**self.identity,'case_id':cid,'receipt':v,'active_pin':self.stand.active_pin(),'automatic_activation':False,'automatic_replay':False,'external_model_calls':None}


def main(argv=None):
    import argparse
    from pathlib import Path
    from .runtime_stand import RuntimeStand
    from .stand_research import _read_private
    from .stand_learning import LearningError
    cli=argparse.ArgumentParser(description=__doc__,allow_abbrev=False);cli.add_argument('--root',required=True,type=Path);cli.add_argument('--runtime',type=Path);sub=cli.add_subparsers(dest='command',required=True)
    a=sub.add_parser('approve');a.add_argument('--policy',type=Path,required=True);a.add_argument('--sha256',required=True);a.add_argument('--approve-independent-chain',action='store_true',required=True)
    for name in ('normalize','approve-taxonomy'):
        a=sub.add_parser(name);a.add_argument('case_id');a.add_argument('--plan',type=Path,required=True);a.add_argument('--sha256',required=True);a.add_argument('--approve',action='store_true',required=True)
        if name=='normalize':a.add_argument('--derived-approval-digest',required=True);a.add_argument('--secret-directory',required=True,type=Path)
    a=sub.add_parser('taxonomy');a.add_argument('case_id');a.add_argument('--secret-directory',required=True,type=Path);a.add_argument('--approve',action='store_true',required=True)
    for name in ('publish','assemble','activate','replay','revoke'):
        a=sub.add_parser(name);a.add_argument('case_id');a.add_argument('--approve',action='store_true',required=True)
    a=sub.add_parser('status');a.add_argument('case_id');args=cli.parse_args(argv)
    try:
        with RuntimeStand.open(args.root,runtime_binary=args.runtime) as stand:
            chain=LiveFullChain(stand)
            if args.command=='approve':result=chain.approve(_read_private(args.policy),args.sha256,authorize=True)
            elif args.command=='normalize':result=chain.normalize(args.case_id,_read_private(args.plan),args.sha256,authorize=True,approval_digest=args.derived_approval_digest,secret_directory=args.secret_directory)
            elif args.command=='approve-taxonomy':result=chain.approve_taxonomy(args.case_id,_read_private(args.plan),args.sha256,authorize=True)
            elif args.command=='taxonomy':result=chain.taxonomy(args.case_id,args.secret_directory,authorize=True)
            elif args.command=='status':result=chain.status(args.case_id)
            else:result=getattr(chain,args.command)(args.case_id,authorize=True)
        print(js(result),flush=True);return 0
    except LearningError as e:print(js({'error':str(e)}),flush=True);return 1
    except Exception:print(js({'error':'live_chain.failed_closed'}),flush=True);return 1
if __name__=='__main__':raise SystemExit(main())
