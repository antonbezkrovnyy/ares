"""One separately authorized, truly independent live parser reviewer.
Existing F03 parser tools + F04 shared account; no proposer material or history
in the reviewer context. Compare actual native lexical results locally only
after independent task terminal success. Model agreement is not ground truth.
"""
from copy import deepcopy
from dataclasses import replace
from datetime import datetime,timezone
from pathlib import Path
import time
from .contracts import canonical_json,content_digest,digest_bytes,load_json,validate_id
from .postgres_occurrence_queue import require,js,_KEYS,pos,digest
from .postgres_occurrence_control import op
from .postgres_independent_evidence import (_identity,_review_request,REVIEW_KIND,REVIEW_GOAL,OBSERVED)
from .postgres_live_https import current_route,_gate,_account,SECRET,uid,RawCandidateProvider
from .postgres_control_binding import local_read,verify_binding
from .postgres_f07_bridge import page
from .postgres_lexical_candidate import PostgreSQLLexicalCandidates
from .postgres_overlay_registry import _overlay
from .runtime_stand import CONFIG,_read_json,_decode_config,_binary_digest
from .sqlite_file_identity import private_sqlite_stat
from .bundle_registry import BundleRegistry
from .f07_pilot import RustRuntime,runtime_binary
from .stand_live_lexical import LiveLexicalResearchDomain,_rows,check_rule
from .parser_research import _ref
from .research_feedback import FeedbackJournal
from .provider_egress_gate import BINDING,EgressError,resource
from .live_raw_contract import CATEGORY,check_source
from .stand_family_parser import budget_check
from .stand_learning import now
from .research_material import ResearchMaterial
from .research_gateway import ResearchBridge
from .knowledge_pilot import _Policy
from .gateway import Limits,ModelGateway,RoutePolicy
from .orchestration import LocalWorkflow
from .scheduler import Scheduler
from .engine import AgentEngine
from .engine_types import Limits as EngineLimits,EngineWait,EngineError
from ._f04 import timestamp
from .parser_study import _witness

POLICY='ares.pg.independent-review-route/1';FORMAT='ares.pg.independent-review-execution/1'
CONTRACT={'purpose':'independent_lexical_review','instruction':'Independently infer lexical capture structure from this one separate observed occurrence. You have no proposer rule, prior proposer history, or expected labels. Use parser.probe and your own parser draft/run. Do not claim semantic ground truth or release authority.'}
FIELDS=set('format scope stream source operator_id parent_policy_digest parent_https_digest expires_at_epoch independent_raw_review_authorized'.split())

def _route(q,db):
    row=db.execute('SELECT body,digest,file_sha,revoked FROM p4_review_route WHERE '+_KEYS,q.key).fetchone()
    if row is None:return None
    p=load_json(row['body']);require(type(p) is dict and set(p)==FIELDS and p['format']==POLICY and all(p[k]==v for k,v in _identity(q).items()) and p['independent_raw_review_authorized'] is True and content_digest(p)==row['digest'] and digest(row['file_sha']),'review_route_integrity')
    return p,row['digest'],row['file_sha'],row['revoked']

def approve_route(root,store,body,sha,*,authorize):
    require(authorize is True and type(body) is bytes and digest_bytes(body)==sha,'review_route_approval');d,q,_,ep,ha,approval=current_route(root,store);q._authorized('independent_review_route')
    p=load_json(body);require(type(p) is dict and set(p)==FIELDS and p['format']==POLICY and all(p[k]==v for k,v in _identity(q).items()) and p['independent_raw_review_authorized'] is True and p['parent_policy_digest']==content_digest(ep) and p['parent_https_digest']==approval and pos(p['expires_at_epoch']) and now()<p['expires_at_epoch']<=min(ep['expires_at_ms']//1000,ha['expires_at_ms']//1000,d['expires_at_epoch']),'review_route_binding')
    with q.session._native_occurrence_atomic() as db:
        old=_route(q,db)
        if old:require(old==(p,content_digest(p),sha,False),'review_route_conflict')
        else:db.execute('INSERT INTO p4_review_route VALUES (%s,%s,%s,%s,%s,%s,%s,FALSE)',(*q.key,js(p),content_digest(p),sha))
    return {'configured':True,'review_policy_digest':content_digest(p),'provider_calls_added_by_command':0}

def revoke_route(root,store,*,authorize):
    require(authorize is True,'review_route_approval');_,_,q=verify_binding(root,store);q._authorized('independent_review_route')
    with q.session._native_occurrence_atomic() as db:
        require(_route(q,db) is not None,'review_route_missing');db.execute('UPDATE p4_review_route SET revoked=TRUE WHERE '+_KEYS,q.key)
    return {'revoked':True,'provider_calls_added_by_command':0}

def _execution(db,q,proposer):
    r=db.execute('SELECT body,digest,state,reviewer_task FROM p4_review_execution WHERE '+_KEYS+' AND proposer_task=%s',(*q.key,validate_id(proposer))).fetchone()
    if r is None:return None
    x=load_json(r['body']);require(content_digest(x)==r['digest'] and x['format']==FORMAT and x['state']==r['state'] and x['proposer_task_id']==proposer and x['reviewer_task_id']==r['reviewer_task'] and all(x[k]==v for k,v in _identity(q).items()),'review_execution_integrity')
    return x

def _save(q,old,**changes):
    x={**old,**changes}
    with q.session._native_occurrence_atomic() as db:
        n=db.execute('UPDATE p4_review_execution SET state=%s,body=%s,digest=%s WHERE '+_KEYS+' AND proposer_task=%s AND digest=%s',(x['state'],js(x),content_digest(x),*q.key,x['proposer_task_id'],content_digest(old))).rowcount
        require(n==1,'review_execution_conflict')
        if x['state']=='reviewed' and x['verdict']=='agree':
            from .postgres_provisional_normalization import request_after_review
            request_after_review(db,q,x)
    return x

def _material(root,store,proposer,review_policy,runtime):
    d,q,_,ep,ha,approval=current_route(root,store);_,source,_=verify_binding(root,store)
    with q.session._native_occurrence_atomic() as db:
        cfg=_route(q,db);require(cfg is not None and not cfg[3] and cfg[1]==review_policy and cfg[0]['parent_policy_digest']==content_digest(ep) and cfg[0]['parent_https_digest']==approval and now()<cfg[0]['expires_at_epoch'],'review_route_changed')
        rr=_review_request(db,q,proposer);require(rr is not None,'review_request_missing');request,task=rr;oid=request['observation']
        o=db.execute('SELECT body,digest FROM p4_observed_evidence WHERE '+_KEYS+' AND observation=%s AND attempt=1',(*q.key,oid)).fetchone();require(o is not None,'review_evidence_missing');observed=load_json(o['body']);require(content_digest(observed)==o['digest']==request['observation_evidence_digest'] and observed['format']==OBSERVED and observed['distinct_from_teaching_content'] is True and observed['proposer_task_id']==proposer and observed['observation']==oid and now()<request['expires_at_epoch'],'review_evidence_binding')
        disp=db.execute('SELECT sequence,source_digest,outcome FROM p2_ingress_disposition WHERE '+_KEYS+' AND observation=%s AND attempt=1',(*q.key,oid)).fetchall();require(len(disp)==1 and disp[0]['outcome']=='parser_preview_known','review_source_disposition');seq=disp[0]['sequence'];source_digest=disp[0]['source_digest']
        old=db.execute('SELECT observation,attempt FROM p3_candidate WHERE scope=%s AND task=%s',(q.key[0],proposer)).fetchone();require(old is not None,'review_proposer');b,rule=PostgreSQLLexicalCandidates(q)._row(db,old['observation'],old['attempt'])
        require(b['manifest']['input_digest']!=observed['input_digest'] and b['candidate_digest']==observed['parser_ref']['digest'],'review_proposer')
    rows,_=page(root,d,source,seq-1,1);require(len(rows)==1 and rows[0]['sequence']==seq and content_digest(rows[0])==source_digest,'review_source_changed');row=rows[0];f=row['feedback'];preview=row['preview']
    require(row['retained'] and row['current'] and f['observation_id']==oid and f['attempt']==1 and f['outcome']=='unknown_format' and f['input_digest']==observed['input_digest'] and row['origin_digest']==observed['origin_digest'] and content_digest(f)==request['feedback_ref']['content_digest'] and content_digest(preview)==observed['preview_digest'] and preview['matched_parser']==observed['parser_ref'],'review_source_changed')
    with local_read(root,'runtime.db') as db:
        rr=db.execute('SELECT raw,digest,expires,availability,active_attempt,outcome FROM obs WHERE scope=? AND source=? AND id=?',(canonical_json(q.scope),q.source,oid)).fetchone()
        require(rr is not None and rr['availability']=='retained' and rr['raw'] is not None and rr['active_attempt']==1 and rr['outcome']=='unknown_format' and now()<min(rr['expires'],observed['expires_at_epoch']) and digest_bytes(rr['raw'])==rr['digest']==observed['input_digest'],'review_source_changed');raw=rr['raw'].decode('utf-8','strict')
    config=_read_json(Path(root)/CONFIG,32*1024,private=True);_,_,_,_,sha=_decode_config(config);binary=runtime_binary(runtime);require(binary is not None and _binary_digest(binary)==sha,'review_runtime')
    bp=Path(root)/'bundles.db';private_sqlite_stat(bp);native=RustRuntime(binary,isolated_environment=True);bundles=BundleRegistry(bp,native.gate,mode='read_export');pin=bundles.pin(q.scope,q.source);require(pin==row['manifest_pin']==preview['baseline_pin'],'review_native_pin');rules=bundles.rules(pin);require(not rules.get('parser_components'),'review_component_proof');prior=[x['raw'] for x in bundles.evidence(pin)['examples'] if x['scope']==q.scope and x['source']==q.source];require(bool(prior),'review_baseline')
    require(_rows(native,rules['parsers'],q.scope,q.source,[raw])[0]['outcome']=='unknown_format','review_already_baseline')
    # Source material contains only the observed occurrence and base peers; the
    # proposer is kept strictly owner-local for comparison after F03 terminal.
    source_ref=check_source({**ep['raw_source'],'material_manifest_digest':request['observation_evidence_digest'],'material_expires_at_epoch':observed['expires_at_epoch']},material=True)
    return d,q,ep,ha,approval,cfg[0],request,task,observed,source_ref,raw,rules['parsers'],prior,binary,rule

class IndependentDomain(LiveLexicalResearchDomain):
    """The F02 review request is bound to the exact observed feedback reference.

    This is not a generic alternative task binding: only this separate memory-
    only reviewer can use it, rechecking exact source raw outside the domain.
    """
    def __init__(self,q,request,source,raw,peers,prior,binary):
        super().__init__(q.scope,source=q.source,rule_id='review.'+content_digest(request),training=[raw],competing_rules=peers,live_raw_source=source,runtime=binary,prior_rows=prior)
        self._contract=deepcopy(CONTRACT);self._inputs=[deepcopy(request['feedback_ref'])];self._ns=content_digest(self._inputs)
        self._feedback=FeedbackJournal(self._db,self.scope,'parser',self._ns,self.task_inputs,read_result=self.model_summary)
        self.descriptor=replace(self.descriptor,definition_ref=_ref(self.scope,'descriptor',{'profile':FORMAT,'tools':[x.definition_ref for x in self.descriptor.tools]}),instruction_ref=_ref(self.scope,'instruction',CONTRACT),validator_ref=_ref(self.scope,'validator',{'id':'parser.independent-review.v1','format':FORMAT}),task_types=(REVIEW_KIND,))
    @property
    def goal_criteria(self):return deepcopy(REVIEW_GOAL)
    def _bound(self,task):return task.get('scope')==self.scope and task.get('kind')==REVIEW_KIND and task.get('owner_domain')=='parser' and task.get('input_refs')==self._inputs and task.get('trigger_ref')==self._inputs[0] and not task.get('baseline_refs') and task.get('goal_criteria')==self.goal_criteria

class IndependentProvider(RawCandidateProvider):
    def _payload(self,context,max_output):
        p=super()._payload(context,max_output);p['messages'][0]['content']+='\nINDEPENDENT REVIEW: infer your own lexical captures from the distinct held-out source occurrence. No proposer output/history is available. Model agreement is not semantic ground truth. No publication or activation.';return p

def pending_reviews(root,store,*,limit):
    require(type(limit) is int and 1<=limit<=12,'review_limit');d,q,_,ep,ha,approval=current_route(root,store);q._authorized('independent_review_queue')
    with q.session._native_occurrence_atomic() as db:
        cfg=_route(q,db)
        if cfg is None or cfg[3] or now()>=cfg[0]['expires_at_epoch']:return None,[]
        require(cfg[0]['parent_policy_digest']==content_digest(ep) and cfg[0]['parent_https_digest']==approval,'review_route_changed')
        keys=' AND '.join('r.'+x for x in _KEYS.split(' AND '));rows=db.execute('SELECT r.proposer_task FROM p4_review_request r WHERE '+keys+' AND r.expires>%s AND NOT EXISTS(SELECT 1 FROM p4_review_execution e WHERE (e.scope,e.stream,e.source,e.operator_id,e.proposer_task)=(r.scope,r.stream,r.source,r.operator_id,r.proposer_task)) ORDER BY r.expires,r.proposer_task LIMIT %s',(*q.key,now()+ha['timeout_seconds']+25,limit)).fetchall()
        return cfg[1],[r[0] for r in rows]

def run_review(root,store,proposer,budget,*,review_policy_digest,runtime=None,authorize):
    require(authorize is True and digest(review_policy_digest),'review_run_approval');b=budget_check(budget,scripted=False);_,_,q=verify_binding(root,store);q._authorized('independent_review_run')
    with q.session._native_occurrence_atomic() as db:
        old=_execution(db,q,proposer)
        if old:return old # never redispatch interrupted ephemeral attempt
    d,q,ep,ha,approval,policy,request,task,observed,source,raw,peers,prior,binary,proposer_rule=_material(root,store,proposer,review_policy_digest,runtime)
    end=min(request['expires_at_epoch'],policy['expires_at_epoch'],ep['expires_at_ms']//1000,ha['expires_at_ms']//1000,now()+b['lease_seconds']);require(task['state']=='REQUESTED' and now()+ha['timeout_seconds']+25<end,'review_deadline_or_task')
    need_budget=b['max_input_tokens']+b['max_output_tokens']<=ep['plan']['context_tokens'] and b['max_output_tokens']<=ep['plan']['max_completion_tokens'];require(need_budget,'review_budget')
    v={'format':FORMAT,**_identity(q),'proposer_task_id':proposer,'reviewer_task_id':task['task_id'],'request_digest':content_digest(request),'policy_digest':review_policy_digest,'budget_digest':content_digest(b),'state':'started','verdict':None,'evidence':None,'trace':None,'capture_semantics_verified':False,'independent_controls_verified':False,'normalization_authority':False,'taxonomy_authority':False,'publication_authority':False,'raw_persisted_here':False}
    with q.session._native_occurrence_atomic() as db:
        require(_execution(db,q,proposer) is None,'review_execution_conflict')
        db.execute('INSERT INTO p4_review_execution VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)',(*q.key,proposer,task['task_id'],'started',js(v),content_digest(v)))
    tid=task['task_id'];tr={'kind':'task','id':tid,'scope':q.scope};session=q.session;domain=None
    try:
        domain=IndependentDomain(q,request,source,raw,peers,prior,binary);require(domain._bound(task),'review_task_binding');scheduler=Scheduler(session,{'research':d['max_parallel']});gate=_gate(q);binding=None;admission=None
        with ResearchMaterial(':memory:',q.scope,live_source=source) as material:
            def current():
                values=_material(root,store,proposer,review_policy_digest,binary)
                require(values[6]==request and values[8]==observed and values[9]==source and values[10]==raw and values[11]==peers and values[12]==prior and now()<end,'review_material_changed')
                with session._native_occurrence_atomic() as db:require(_execution(db,q,proposer)==v,'review_execution_changed')
                if admission is not None:scheduler.assert_live(admission["admission_id"],tid,admission["attempt_id"],admission["epoch"])
            def origin_reader(actual):
                current();require(binding is not None and actual==binding,'review_provider_binding');return {k:actual[k] for k in ('scope','source','operator_id','case_id','classification','origin_manifest_digest','plan_sha256','suite_sha256','raw_source','raw_manifest_digest','raw_material_expires_at_epoch')}
            def grant(actual):return material.grant(actual['task_ref'],actual['route_ref'],'parser')
            def context(req,actual):
                current();env=material.context(req);view=env['view'];encoded=canonical_json(view);require(all(canonical_json(x) not in encoded for x in prior if x!=raw),'review_withheld')
                for h in view['history']:
                    if h.get('tool_id')=='parser.probe' and h.get('observation',{}).get('material') is not None:require(h['observation']['material']['sample']==raw,'review_teaching')
                return {'task_ref':req.task_ref,'route_ref':req.route_policy_ref,'context_ref_digest':content_digest(req.context_ref),'category':CATEGORY}
            gate.origin_reader=origin_reader;gate.grant_reader=grant;gate.context_reader=context;provider=IndependentProvider(gate,material,approval_digest=approval,secret_directory=Path(root)/SECRET,authorize_https=True);key=resource(ep['account_id']);gateway=ModelGateway(session,scheduler,providers={key:provider},context_access=provider.access,platform_admin=True,lease_seconds=ha['timeout_seconds']+20);cap=_account(session,gateway,ep);lim=Limits(1,min(b['model_calls'],cap['max_calls']),min(b['model_calls']*b['max_input_tokens'],cap['max_input_tokens']),min(b['model_calls']*b['max_output_tokens'],cap['max_output_tokens']),cap['max_cost']);route=gateway.install_route(RoutePolicy(uid(),'parser',key,ep['model'],ep['route_kind'],ep['payer'],(CATEGORY,),lim,require_redaction=False,customer_authorized=True));workflow=LocalWorkflow(session,scheduler,gateway);until=timestamp(datetime.fromtimestamp(end,timezone.utc));material.authorize_live_task(tr,route,'parser',live_source=source,authorize=True,available_until=until)
            try:
                binding={'format':BINDING,**gate.identity,'policy_digest':content_digest(ep),'case_id':op([FORMAT,tid]),'task_ref':tr,'route_ref':route,'domain':'parser','classification':CATEGORY,'origin_manifest_digest':content_digest(observed),'plan_sha256':content_digest(b),'suite_sha256':content_digest(REVIEW_GOAL),'expires_at_ms':end*1000,'raw_source':ep['raw_source'],'raw_manifest_digest':source['material_manifest_digest'],'raw_material_expires_at_epoch':source['material_expires_at_epoch']};gate.bind(binding,authorize=True)
                task=session.transition_task(tid,'READY',expected_revision=task['revision'],operation_id=op([FORMAT,tid,'ready']));worker=store.session(q.scope,uid(),roles=('worker','domain'),domain='parser');pol=_Policy(tr,worker.principal_id,session.principal_id,route,domain);admission=scheduler.start(tid,uid(),expected_revision=task['revision'],operation_id=op([FORMAT,tid,'admit']),ttl_seconds=end-now(),executor_id=worker.principal_id)
                class Bridge(ResearchBridge):
                    def _prepare(self,ctx):
                        req,aid=super()._prepare(ctx)
                        if req.deadline>until:raise EngineWait('input.expired')
                        while True:
                            try:allowed=self.provider.before_intent(req)
                            except EgressError:raise EngineError('policy.denied') from None
                            if allowed['allowed']:return req,aid
                            current();delay=allowed['retry_after_ms'];time.sleep(min(1.0,delay/1000) if delay is not None else .25)
                    def _owner_progress(self):return {'candidate_only':True,'independent_controls_available':False,'capture_semantics_verified':False,'semantic_search_available':False}
                bridge=Bridge(workflow,material,domain,admission,route,provider,policy=pol,max_input_tokens=b['max_input_tokens'],max_output_tokens=b['max_output_tokens']);engine=AgentEngine(worker,domain,bridge,policy=pol,limits=EngineLimits(max_model_calls=b['model_calls'],max_tool_calls=b['tool_calls'],max_parallel_reads=1,context_results=b['context_results'],context_evidence=b['context_evidence'],max_corrections=b['max_corrections']))
                remaining=b['max_steps']
                while remaining>0:
                    current();steps=min(64,remaining);workflow.run_engine(engine,tid,admission,max_steps=steps);remaining-=steps
                    if session.get_task(tid)['state'] not in ('RUNNING','VALIDATING','VALIDATED'):break
                terminal=session.get_task(tid);cp=session.get_checkpoint(tid)['checkpoint'];report=workflow.reconcile(tid);calls=report['calls'];require(not report['pending_effects'] and not session.list_pending_effects(tid) and all(x['state']=='settled' for x in calls) and len(calls)==cp['model_calls'],'review_unsettled')
                require(terminal['state'] in ('SUCCEEDED','WAIT_INPUT','BLOCKED','FAILED','CANCELLED'),'review_not_terminal')
                values=_material(root,store,proposer,review_policy_digest,binary)
                require(values[6]==request and values[8]==observed and values[9]==source and values[10]==raw and values[11]==peers and values[12]==prior and content_digest(values[14])==content_digest(proposer_rule),'review_material_changed')
                witness=_witness(session,domain,material,route,tr,cp,history_limit=cp['model_calls'])
                with session._native_occurrence_atomic() as db:
                    bound=db.execute('SELECT body,digest FROM provider_egress_binding WHERE scope=%s AND task_id=%s',(q.key[0],tid)).fetchone();require(bound is not None and load_json(bound['body'])==binding and content_digest(binding)==bound['digest'],'review_provider_receipt')
                    rows=db.execute('''SELECT c.call_id,c.operation_id,c.state,h.body,h.digest FROM f04_call c LEFT JOIN provider_egress_handoff h ON h.scope=c.scope AND h.call_id=c.call_id WHERE c.scope=%s AND c.task_id=%s ORDER BY c.call_id''',(q.key[0],tid)).fetchall()
                    require(len(rows)==len(calls) and [r['call_id'] for r in rows]==[x['call_id'] for x in calls],'review_provider_receipt');handoffs=[]
                    for row in rows:
                        h=load_json(row['body']);require(row['state']=='settled' and content_digest(h)==row['digest'] and h['task_id']==tid and h['scope']==q.scope and h['source']==q.source and h['call_id']==row['call_id'] and h['operation_id']==row['operation_id'] and h['binding_digest']==bound['digest'] and h['policy_digest']==binding['policy_digest'],'review_provider_receipt');handoffs.append({'call_id':row['call_id'],'digest':row['digest']})
                tools=[{'tool':row['tool'],'status':row['status'],**({'reason':row['reason']} if row['status']=='rejected' else {})} for row in witness['tools']]
                trace={'witness_digest':content_digest(witness),'model_calls':cp['model_calls'],'tool_calls':cp['tool_calls'],'settled_calls':len(calls),'possible_handoffs':len(handoffs),'handoff_refs':handoffs,'tools':tools,'raw_trace_persisted':False};verdict='insufficient';evidence=None
                if terminal['state']=='SUCCEEDED' and len(terminal['result_refs'])==1:
                    reviewer_rule=check_rule(domain.rule_for_candidate(tid,terminal['result_refs'][0]));native=RustRuntime(binary,isolated_environment=True);left=_rows(native,[proposer_rule],q.scope,q.source,[raw])[0];right=_rows(native,[reviewer_rule],q.scope,q.source,[raw])[0]
                    if left['outcome']==right['outcome']=='unique_match':verdict='agree' if left['captures']==right['captures'] else 'disagree'
                    evidence={'proposer_native_digest':content_digest(left),'reviewer_native_digest':content_digest(right),'reviewer_candidate_digest':content_digest(reviewer_rule),'comparison':'actual_local_lexical_capture_map_only'}
                return _save(q,v,state='reviewed',verdict=verdict,evidence=evidence,trace=trace)
            finally:material.revoke_task(tid)
    except Exception:
        with session._native_occurrence_atomic() as db:
            counts={r[0]:r[1] for r in db.execute('SELECT state,count(*) FROM f04_call WHERE scope=%s AND task_id=%s GROUP BY state',(q.key[0],tid)).fetchall()};handoffs=db.execute('SELECT count(*) FROM provider_egress_handoff h JOIN f04_call c ON c.scope=h.scope AND c.call_id=h.call_id WHERE c.scope=%s AND c.task_id=%s',(q.key[0],tid)).fetchone()[0]
        return _save(q,v,state='needs_reconcile',trace={'call_states':counts,'possible_handoffs':handoffs,'accounting_complete':False,'raw_trace_persisted':False})
    finally:
        if domain is not None:domain.close()
