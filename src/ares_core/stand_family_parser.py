"""One frozen synthetic family -> actual F03 Parser candidate and independent Rust/blind proof.
Trusted local scripted callback only; never network, K01 publication, F07 activation or replay.
"""
from __future__ import annotations
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import asdict
from datetime import datetime,timezone
from uuid import uuid4
from .contracts import content_digest,canonical_json,load_json
from ._f04 import timestamp
from .domains.rules import ref
from .compiler import compile_parser_preview
from .control_capacity import MAX_TASK_MODEL_CALLS,MAX_TASK_TOOL_CALLS
from .engine_types import Limits as EngineLimits
from .engine import AgentEngine
from .f07_pilot import RustRuntime
from .gateway import Limits,ModelGateway,RoutePolicy
from .knowledge_pilot import _Policy
from .orchestration import LocalWorkflow
from .parser_controls import check_rule,evaluate_parser
from .parser_research import ParserResearchDomain
from .parser_study import _witness
from .research_gateway import ResearchBridge,ResearchScriptProvider,RESEARCH_OUTPUT_LIMIT
from .research_material import ResearchMaterial
from .scheduler import Scheduler
from .stand_family_evidence import FamilyEvidenceJournal
from .stand_learning import need,js,now,is_digest,LearningError
FORMAT='ares.local.stand.family-parser/1.0.0'
STATES=('intent','prepared','started','staged','blocked','needs_reconcile')
SCRIPT_RESOURCE='family-scripted-local'
SCRIPT_PAYER='ares'
BUDGET=set('model_calls tool_calls max_steps max_input_tokens max_output_tokens context_results context_evidence max_corrections lease_seconds'.split())

def uid():return str(uuid4())
def budget_check(b,*,scripted=True):
    need(type(b) is dict and set(b)==BUDGET,'family_parser_budget')
    # The existing local scripted provider has a narrower 8192 output
    # representation than the general K05 HTTP adapter.
    ranges={'model_calls':(1,MAX_TASK_MODEL_CALLS),'tool_calls':(1,MAX_TASK_TOOL_CALLS),'max_steps':(1,64 if scripted else MAX_TASK_MODEL_CALLS+MAX_TASK_TOOL_CALLS),'max_input_tokens':(1,1<<20),'max_output_tokens':(1,min(8192,RESEARCH_OUTPUT_LIMIT) if scripted else RESEARCH_OUTPUT_LIMIT),'context_results':(1,32),'context_evidence':(0,64),'max_corrections':(0,4),'lease_seconds':(1,86400)}
    need(all(type(b[k]) is int and lo<=b[k]<=hi for k,(lo,hi) in ranges.items()),'family_parser_budget')
    return deepcopy(b)

class FamilyParserBridge:
    def __init__(self,stand):
        self.stand=stand;self.families=FamilyEvidenceJournal(stand);self.session=stand.session;self.key=self.families.key;self.identity=self.families.identity
        self.session.authorize('family.parser.journal')
        with self.session.atomic() as db:
            db.execute('''CREATE TABLE IF NOT EXISTS stand_family_parser(scope TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,family TEXT NOT NULL,document TEXT NOT NULL,document_digest TEXT NOT NULL,receipt TEXT NOT NULL,receipt_digest TEXT NOT NULL,PRIMARY KEY(scope,source,operator_id,family))''')
    def _shared_buckets(self,gateway):
        return [('provider',SCRIPT_RESOURCE),('tenant',self.stand.scope['tenant_id']),('payer',SCRIPT_PAYER)]
    def _shared_rows(self,db,gateway):
        return [db.execute('SELECT revision,body FROM f04_limit WHERE installation=? AND dimension=? AND bucket=?',
                           (gateway.installation,n,gateway._bucket(n,k))).fetchone() for n,k in self._shared_buckets(gateway)]
    def configure_scripted_quota(self,limits,*,authorize):
        """Explicit immutable total account quota; never resets or enlarges an existing bucket."""
        need(authorize is True and type(limits) is Limits and limits.max_cost=={'currency':'USD','amount':'0'},'family_parser_shared_quota_approval')
        self.session.authorize('family.parser.shared_quota')
        gateway=ModelGateway(self.session,Scheduler(self.session,{'research':1}),platform_admin=True)
        body=asdict(limits)
        with self.session.atomic() as db:
            rows=self._shared_rows(db,gateway)
            if all(r is None for r in rows):
                for n,k in self._shared_buckets(gateway):gateway.set_limits(n,k,limits,expected_revision=0)
            else:
                need(all(r is not None and r['revision']==1 and load_json(r['body'])==body for r in rows),'family_parser_shared_quota_conflict')
            # This marker distinguishes deliberately approved family-account caps
            # from an unrelated pre-existing tenant or payer bucket.
            db.execute('CREATE TABLE IF NOT EXISTS stand_family_parser_quota(scope TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,body TEXT NOT NULL,digest TEXT NOT NULL,PRIMARY KEY(scope,source,operator_id))')
            old=db.execute('SELECT body,digest FROM stand_family_parser_quota WHERE scope=? AND source=? AND operator_id=?',self.key).fetchone()
            if old:need(load_json(old['body'])==body and old['digest']==content_digest(body),'family_parser_shared_quota_conflict')
            else:db.execute('INSERT INTO stand_family_parser_quota VALUES(?,?,?,?,?)',(*self.key,js(body),content_digest(body)))
        return {'quota_digest':content_digest(body),'limits':body}
    def _account(self,gateway,default):
        with self.session.atomic() as db:
            exists=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='stand_family_parser_quota'").fetchone()
            row=db.execute('SELECT body,digest FROM stand_family_parser_quota WHERE scope=? AND source=? AND operator_id=?',self.key).fetchone() if exists else None
        if row is None:
            # Historical single-case approval may initialize a fresh account
            # once; pre-existing unrelated caps require explicit owner action.
            with self.session.atomic() as db:need(all(r is None for r in self._shared_rows(db,gateway)),'family_parser_shared_quota_conflict')
            self.configure_scripted_quota(default,authorize=True)
            return
        body=load_json(row['body']);need(row['digest']==content_digest(body),'family_parser_shared_quota_conflict')
        with self.session.atomic() as db:
            need(all(r is not None and r['revision']==1 and load_json(r['body'])==body for r in self._shared_rows(db,gateway)),'family_parser_shared_quota_conflict')
    def _row(self,db,family):
        r=db.execute('SELECT * FROM stand_family_parser WHERE scope=? AND source=? AND operator_id=? AND family=?',(*self.key,family)).fetchone()
        if r is None:return None
        p=load_json(r['document']);v=load_json(r['receipt'])
        need(content_digest(p)==r['document_digest'] and content_digest(v)==r['receipt_digest'] and v['document_digest']==r['document_digest'] and v['state'] in STATES and p['family']==family and all(p[k]==x for k,x in self.identity.items()),'family_parser_integrity')
        return p,v
    def _save(self,p,old,**changes):
        v={**old,**changes}
        with self.session.atomic() as db:
            n=db.execute('UPDATE stand_family_parser SET receipt=?,receipt_digest=? WHERE scope=? AND source=? AND operator_id=? AND family=? AND receipt_digest=?',(js(v),content_digest(v),*self.key,p['family'],content_digest(old))).rowcount
            need(n==1,'family_parser_conflict')
        return v
    def _frozen(self,family,manifest_digest):
        data=self.families.materialize(family,manifest_digest,authorize=True)
        with self.session.atomic() as db:
            cfg=self.families._config(db);g=db.execute('SELECT * FROM stand_family_generation WHERE scope=? AND source=? AND operator_id=? AND family=?',(*self.key,family)).fetchone()
            need(cfg is not None and not cfg[4] and now()<cfg[0]['expires_at_epoch'] and g is not None and g['manifest_digest']==manifest_digest,'family_parser_manifest')
            p,digest=cfg[:2];pin=load_json(g['pin']);m=self.families._manifest(g,p,digest,family,pin)
        training=next(x['sample'] for x in m['rows'] if x['role']=='training')
        need(pin==self.stand.active_pin() and data['manifest_digest']==manifest_digest,'family_parser_pin')
        peers=[check_rule(x) for x in self.stand.bundles.rules(pin)['parsers'] if x['source']==self.stand.source]
        # Legacy ParserResearchDomain cannot evaluate graph peers. Fail closed, no implicit conversion.
        contract={'protocol':'flat-json-object','discriminator_key':p['discriminator_key'],'required_fields':p['required_fields'],'optional_fields':p['optional_fields'],'capture_name_equals_key':True,'family_literal_from_teaching':True}
        bind={'format':FORMAT,**self.identity,'family':family,'manifest_digest':manifest_digest,'policy_digest':digest,'pin':pin,'rule_id':'family.'+family,'representative':training,'peer_digest':content_digest(peers),'contract_digest':content_digest(contract),'evidence_expires':min(x['sample']['expires'] for x in m['rows']),'policy_expires':p['expires_at_epoch']}
        need(all(x['id']!=bind['rule_id'] for x in peers),'family_parser_identity')
        return bind,data,peers,contract
    @contextmanager
    def _domain(self,bind,data,peers,contract):
        # No blind controls, blind values, or raw owner manifest enters domain/agent input.
        d=ParserResearchDomain(self.stand.scope,source=self.stand.source,rule_id=bind['rule_id'],training=data['training'],controls=data['controls'],competing_rules=peers,store_path=self.stand.root/'family-parser-private.db',synthetic_authorized=True,owner_contract=contract)
        try:yield d
        finally:d.close()
    def _budget_check(self,bind,budget):return budget_check(budget)
    def _bind_task(self,bind,domain,f):
        r=bind['representative'];return self.stand.bind_parser(r['observation_id'],r['attempt'],domain,authorize_material=lambda x:content_digest(x['feedback_ref'])==r['feedback_digest'])
    def prepare(self,family,manifest_digest,budget,*,authorize):
        need(authorize is True and is_digest(family) and is_digest(manifest_digest),'family_parser_approval');self.session.authorize('family.parser.prepare')
        bind,data,peers,contract=self._frozen(family,manifest_digest);p={**bind,'budget':self._budget_check(bind,budget)};digest=content_digest(p)
        with self.session.atomic() as db:
            old=self._row(db,family)
            if old:
                need(old[0]==p,'family_parser_conflict');v=old[1]
                if v['state']!='intent':return self.status(family)
            else:
                v={'document_digest':digest,'state':'intent','task_id':None,'candidate_ref':None,'candidate_digest':None,'proof':None,'trace':None,'reason':None}
                db.execute('INSERT INTO stand_family_parser VALUES(?,?,?,?,?,?,?,?)',(*self.key,family,js(p),digest,js(v),content_digest(v)))
        with self._domain(bind,data,peers,contract) as domain:
            r=bind['representative'];f=self.stand.feedback(r['observation_id'],r['attempt'])
            need(content_digest(f['feedback_ref'])==r['feedback_digest'],'family_parser_feedback')
            task=self._bind_task(bind,domain,f)
            need(task['state']=='REQUESTED' and task['input_refs']==domain.task_inputs and task['goal_criteria']==domain.goal_criteria and task['trigger_ref']==f['feedback_ref'],'family_parser_task')
            self._save(p,v,state='prepared',task_id=task['task_id'])
        return self.status(family)
    def _live(self,p):
        need(now()<p['policy_expires'] and self.stand.flow._now()<p['evidence_expires'] and self.stand.active_pin()==p['pin'],'family_parser_evidence_expired')
        with self.session.atomic() as db:cfg=self.families._config(db)
        need(cfg and not cfg[4] and cfg[1]==p['policy_digest'],'family_parser_policy_inactive')
    def _native_proof(self,p,rule,peers,data):
        """Independent actual Rust preview, no model exposure of validation/blind/old peer controls."""
        native=RustRuntime(self.stand.runtime.binary,isolated_environment=True);target=ref(rule)
        artifact=compile_parser_preview([*peers,rule]);own_artifact=compile_parser_preview([rule]);old_artifact=compile_parser_preview(peers) if peers else None
        def eval_rows(doc,artifact):
            inputs=[{'raw':x['raw'],'source':self.stand.source,'scope':self.stand.scope,'observation_id':uid()} for x in doc]
            got=native._call('parse-preview',artifact,inputs)
            need(type(got) is list and len(got)==len(inputs),'family_parser_native_result')
            return got
        flags={};proof_rows=[]
        for lane,controls in (('validation',data['controls']),('blind',data['blind_controls'])):
            python=evaluate_parser(rule,controls,competing_rules=peers)
            rows=eval_rows(controls,artifact);own=eval_rows(controls,own_artifact);passed=[]
            for ctrl,got,alone in zip(controls,rows,own):
                exp=ctrl['expected']
                if exp['outcome']=='candidate_rejected':
                    ok=alone['outcome']=='unknown_format' and alone['captures'] is None and got['outcome'] in ('unknown_format','unique_match') and target not in got['matched_parsers']
                    if got['outcome']=='unique_match':ok=ok and got.get('parser') in [ref(x) for x in peers]
                else:ok=got['outcome']=='unique_match' and got.get('parser')==target and got.get('capture_schema')==rule['capture_schema'] and got['captures']==exp['captures'] and got['matched_parsers']==[target]
                passed.append(ok);proof_rows.append({'lane':lane,'id':ctrl['id'],'passed':ok,'observed_digest':content_digest(got),'candidate_alone_digest':content_digest(alone),'expected_digest':content_digest(exp)})
            flags[lane]={'owner_passed':python['passed'],'native_passed':all(passed),'rows':len(rows),'checks':python['checks']}
        # Preserve exact active parser behavior on old frozen F07 examples; no candidate changes existing peers.
        baseline=[x for x in self.stand.bundles.evidence(p['pin'])['examples'] if x['source']==self.stand.source]
        if old_artifact is None or not baseline:regression=False
        else:
            inputs=[{'raw':x['raw'],'source':self.stand.source,'scope':self.stand.scope,'observation_id':x['observation_id']} for x in baseline]
            left=native._call('parse-preview',old_artifact,inputs);right=native._call('parse-preview',artifact,inputs)
            regression=type(left) is list and type(right) is list and len(left)==len(right)==len(inputs) and left==right
        return {'passed':regression and all(x['owner_passed'] and x['native_passed'] for x in flags.values()),'validation':flags['validation'],'blind':flags['blind'],'peer_regression_passed':regression,'peer_regression_rows':len(baseline),'proof_digest':content_digest(proof_rows)}
    def run(self,family,manifest_digest,decide,*,authorize):
        need(authorize is True and callable(decide) and is_digest(family) and is_digest(manifest_digest),'family_parser_run_approval');self.session.authorize('family.parser.run')
        with self.session.atomic() as db:r=self._row(db,family)
        need(r is not None and r[0]['manifest_digest']==manifest_digest,'family_parser_not_prepared');p,v=r
        if v['state']!='prepared':return self.status(family)
        bind,data,peers,contract=self._frozen(family,manifest_digest);need({**bind,'budget':p['budget']}==p,'family_parser_binding')
        self._live(p);b=p['budget'];stand=self.stand
        deadline=min(p['policy_expires'],p['evidence_expires'],now()+b['lease_seconds'])
        need(deadline>now(),'family_parser_evidence_expired')
        v=self._save(p,v,state='started',reason=None)
        try:
            with self._domain(bind,data,peers,contract) as domain,ResearchMaterial(stand.root/'family-parser-material.db',stand.scope) as material:
                task=stand.ready_parser(v['task_id'],domain);tid=task['task_id'];task_ref={'kind':'task','id':tid,'scope':stand.scope}
                def checked(view):
                    self._live(p);need(now()<deadline,'family_parser_evidence_expired')
                    # Defense-in-depth: exact blind raw strings must not appear in canonical callback view.
                    serialized=canonical_json(view)
                    need(all(canonical_json(row['raw']) not in serialized for row in data['blind_controls']),'family_parser_blind_exposure')
                    decision=decide(deepcopy(view))
                    self._live(p);need(now()<deadline,'family_parser_evidence_expired')
                    return decision
                provider=ResearchScriptProvider(material,checked);scheduler=Scheduler(self.session,{'research':1})
                resource=SCRIPT_RESOURCE;gateway=ModelGateway(self.session,scheduler,providers={resource:provider},context_access=provider.access,platform_admin=True)
                lim=Limits(1,b['model_calls'],b['model_calls']*b['max_input_tokens'],b['model_calls']*b['max_output_tokens'],{'currency':'USD','amount':'0'})
                need(provider.config.payer==SCRIPT_PAYER,'family_parser_shared_quota_conflict')
                self._account(gateway,lim)
                route=gateway.install_route(RoutePolicy(uid(),'parser',resource,provider.config.model,provider.config.route_kind,provider.config.payer,('synthetic',),lim))
                workflow=LocalWorkflow(self.session,scheduler,gateway)
                material.authorize_task(task_ref,route,'parser',synthetic_authorized=True,available_until=timestamp(datetime.fromtimestamp(deadline,timezone.utc)))
                try:
                    worker=stand.store.session(stand.scope,uid(),roles=('worker','domain'),domain='parser')
                    policy=_Policy(task_ref,worker.principal_id,self.session.principal_id,route,domain)
                    lease=deadline-now();need(lease>0,'family_parser_evidence_expired')
                    admission=scheduler.start(tid,uid(),expected_revision=task['revision'],operation_id=uid(),ttl_seconds=lease,executor_id=worker.principal_id)
                    bridge=ResearchBridge(workflow,material,domain,admission,route,provider,policy=policy,max_input_tokens=b['max_input_tokens'],max_output_tokens=b['max_output_tokens'])
                    limits=EngineLimits(max_model_calls=b['model_calls'],max_tool_calls=b['tool_calls'],max_parallel_reads=1,context_results=b['context_results'],context_evidence=b['context_evidence'],max_corrections=b['max_corrections'])
                    workflow.run_engine(AgentEngine(worker,domain,bridge,policy=policy,limits=limits),tid,admission,max_steps=b['max_steps'])
                    task=self.session.get_task(tid);cp=(self.session.get_checkpoint(tid) or {}).get('checkpoint',{'outcomes':[],'model_calls':0,'tool_calls':0});projection=workflow.reconcile(tid)
                    witness=_witness(self.session,domain,material,route,task_ref,cp,history_limit=b['model_calls'])
                    trace={'scripted_calls':len(projection['calls']),'model_calls_recorded':cp['model_calls'],'tool_calls':cp['tool_calls'],'tools':witness['tools'],'deferred':witness['deferred'],'trace_digest':content_digest(witness)}
                    if task['state']!='SUCCEEDED':
                        changes={'state':'blocked' if task['state'] in ('WAIT_INPUT','BLOCKED','FAILED') and all(x['state']=='settled' for x in projection['calls']) else 'needs_reconcile','reason':'family_parser_not_terminal','trace':trace}
                    else:
                        need(all(x['state']=='settled' for x in projection['calls']) and not self.session.list_pending_effects(tid) and len(task['result_refs'])==1,'family_parser_unsettled')
                        candidate=task['result_refs'][0];rule=domain.rule_for_candidate(tid,candidate)
                        self._live(p)
                        current_bind,current_data,current_peers,current_contract=self._frozen(family,manifest_digest)
                        need(current_bind==bind and content_digest(current_data)==content_digest(data) and current_peers==peers and current_contract==contract,'family_parser_binding')
                        proof=self._native_proof(p,rule,peers,current_data);self._live(p)
                        changes={'state':'staged' if proof['passed'] else 'blocked','reason':'independent_parser_proof' if proof['passed'] else 'independent_parser_failed','candidate_ref':candidate,'candidate_digest':content_digest(rule),'proof':proof,'trace':trace}
                finally:
                    material.revoke_task(tid)
            self._save(p,v,**changes)
        except Exception:
            self._save(p,v,state='needs_reconcile',reason='family_parser_unconfirmed')
        return self.status(family)
    def status(self,family):
        need(is_digest(family),'family_parser_identity')
        with self.session.atomic() as db:r=self._row(db,family)
        v=r[1] if r else None
        task=self.session.get_task(v['task_id']) if v and v['task_id'] else None
        return {'format':FORMAT,**self.identity,'family':family,'receipt':v,'task_state':task['state'] if task else None,'network_mode':'disabled_local_script_test_double','external_model_calls':0,'reconciliation_required':bool(v and v['state'] in ('started','needs_reconcile')),'publication_authority':False,'activation_authority':False,'replay_authority':False,'semantic_authority':False}
