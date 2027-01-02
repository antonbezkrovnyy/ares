"""Explicit PostgreSQL live parser provider path. No SQLite business authority.
F07 raw/bundle material is read locally only through the existing read-only P2
port. Provider policy, task binding, rate permit, dispatch and receipts use the
same PostgreSQL store. The disabled metadata-policy digest is never relabelled
or used as egress authority.
"""
from dataclasses import asdict
from datetime import datetime,timezone
from pathlib import Path
import time
from uuid import uuid4
from .contracts import canonical_json,content_digest,digest_bytes,MAX_INT,MAX_WIRE_BYTES,load_json
from .postgres_control_binding import verify_binding
from .postgres_occurrence_queue import require
from .postgres_occurrence_control import op
from .postgres_live_material import prepare_live_lexical
from .postgres_lexical_candidate import PostgreSQLLexicalCandidates
from .postgres_agent_trace import capture as capture_trace
from .provider_egress_gate import ProviderEgressGate,FORMAT as EGRESS,BINDING,EgressError,resource
from .provider_https_transport import FORMAT as HTTPS,approve_https,_load_approval,_key
from .stand_live_raw_runner import RawCandidateProvider
from .stand_parser_round_https import _provider_quota,_limit_row
from .stand_live_service import campaign_limits,write_once
from .runtime_stand import _private_dir
from .live_raw_contract import CATEGORY
from .experiment_admission import CONFIRMED_CHAT_PLAN
from .stand_family_parser import budget_check
from .stand_learning import now
from .research_material import ResearchMaterial
from .research_gateway import ResearchBridge
from .knowledge_pilot import _Policy
from .gateway import Limits,ModelGateway,RoutePolicy
from .orchestration import LocalWorkflow
from .engine import AgentEngine
from .engine_types import Limits as EngineLimits,EngineWait,EngineError
from ._f04 import timestamp

SECRET='pg-provider-keys'

def uid():return str(uuid4())
def wire(doc):
    body=canonical_json(doc);return body,digest_bytes(body)
def denied(*_):raise EgressError('egress.material_denied')
def _gate(q):return ProviderEgressGate(q.session,source=q.source,operator_id=q.operator,origin_reader=denied,grant_reader=denied,context_reader=denied)
def raw_source(d,origin):
    return {**{k:origin[k] for k in ('scope','source','operator_id','runtime_stream_id','generation_id','classification','collector_config_sha256','expires_at_epoch','max_raw_ttl_seconds')},'origin_policy_digest':d['origin_policy_digest']}

def current_route(root,store):
    d,origin,q=verify_binding(root,store);gate=_gate(q)
    with q.session.atomic() as db:
        p,_,digest,_,_=gate._current(db)
        row=db.execute('SELECT digest FROM provider_https_approval WHERE scope=? AND source=? AND operator_id=?',gate.key).fetchone()
    require(row is not None and p['classification']==CATEGORY and p['raw_source']==raw_source(d,origin) and p['expires_at_ms']//1000<=d['expires_at_epoch'],'provider_binding')
    e,h=_load_approval(gate,row['digest']);require(e==p and h['classification']==CATEGORY,'provider_binding')
    return d,q,gate,p,h,row['digest']

def provision(root,store,key,*,timeout,expires_at_epoch,max_provider_handoffs,authorize):
    """Owner explicit NeuralDeep route, no model call. Exact retry only."""
    import re
    require(authorize is True and type(key) is bytes and 0<len(key)<=4096 and re.fullmatch(rb'[!-~]+\n?',key) is not None,'provider_approval')
    d,origin,q=verify_binding(root,store);source=raw_source(d,origin)
    require(type(timeout) is int and 0<timeout+25<source['max_raw_ttl_seconds'] and type(expires_at_epoch) is int and now()<expires_at_epoch<=d['expires_at_epoch'] and expires_at_epoch*1000<=MAX_INT,'provider_expiry')
    gate=_gate(q);cost={'currency':'USD','amount':'0'}
    with q.session.atomic() as db:old=gate._row(db)
    version=old[0]['secret_version'] if old else uid();account=old[0]['account_id'] if old else uid()
    p={'format':EGRESS,**gate.identity,'account_id':account,'endpoint':'https://api.neuraldeep.ru/v1/chat/completions','model':'qwen4-unlim-xl','payer':'customer','route_kind':'customer_provider','classification':CATEGORY,'raw_source':source,'raw_teaching_authorized':True,'secret_version':version,'expires_at_ms':expires_at_epoch*1000,'plan':asdict(CONFIRMED_CHAT_PLAN),**campaign_limits(max_provider_handoffs),'max_cost':cost,'max_call_cost':cost,'input_rate':'0','output_rate':'0','included_plan_authorized':True}
    h={**{k:p[k] for k in ('scope','source','operator_id','account_id','endpoint','model','payer','route_kind','classification','secret_version','expires_at_ms')},'format':HTTPS,'policy_digest':content_digest(p),'streaming':True,'temperature':0,'completion_token_field':'max_tokens','timeout_seconds':timeout,'max_response_wire_bytes':MAX_WIRE_BYTES,'max_key_bytes':4096,'supported_rule_formats':['ares.parser/1.0.0'],'domain':'parser'}
    directory=Path(root)/SECRET;directory.mkdir(mode=0o700,exist_ok=True);_private_dir(directory)
    write_once(directory/(version+'.key'),key.rstrip(b'\n')+b'\n');_key(directory,version,4096)
    # Route first appears only after both immutable approvals commit. A failed
    # partial provisioning can be retried with exact same owner inputs.
    with q.session.atomic():
        gate.install(*wire(p),authorize=True);approve_https(gate,*wire(h),authorize=True)
    return {'configured':True,'provider':p['model'],'policy_digest':content_digest(p),'max_provider_handoffs':p['max_handoffs'],'provider_calls_added_by_command':0}

def _account(session,gateway,p):
    cap=_provider_quota(p);buckets=(('provider',resource(p['account_id'])),('tenant',session.scope['tenant_id']),('payer',p['payer']))
    with session.atomic() as db:
        rows=[_limit_row(db,gateway,n,k) for n,k in buckets]
        if all(r is None for r in rows):
            for n,k in buckets:gateway.set_limits(n,k,Limits(**cap),expected_revision=0)
        else:require(all(r is not None and r['revision']==1 and load_json(r['body'])==cap for r in rows),'provider_account_conflict')
    return cap

def run_claim(root,store,claim,budget,*,runtime=None,authorize,semantic_factory=None,search_factory=None):
    """One actual F03/F04 lexical candidate, not promotion. No effect retry."""
    require(authorize is True,'provider_approval');b=budget_check(budget,scripted=False)
    d,q,_,ep,ha,approval=current_route(root,store)
    require(b['max_input_tokens']+b['max_output_tokens']<=ep['plan']['context_tokens'] and b['max_output_tokens']<=ep['plan']['max_completion_tokens'],'provider_budget')
    end=min(claim['expires'],claim['lease_until'],ep['expires_at_ms']//1000,ha['expires_at_ms']//1000,now()+b['lease_seconds'])
    require(now()+ha['timeout_seconds']+25<end,'provider_deadline')
    with prepare_live_lexical(root,store,claim,runtime=runtime,scheduler_capacity=d['max_parallel'],authorize_local_material=True,semantic_factory=semantic_factory,search_factory=search_factory) as prepared:
        control=prepared.control;session=control.session;domain=prepared.domain;m=prepared.manifest;source=prepared.live_source;task=prepared.task;tid=task['task_id'];tr={'kind':'task','id':tid,'scope':q.scope}
        require(ep['raw_source']==m['raw_source'] and now()<end<=m['expires_at_epoch'],'provider_material')
        # The P2 manifest digest identifies material only. Its deliberately
        # disabled policy digest must never be treated as egress approval.
        gate=_gate(control.queue)
        binding=None;admission=None
        with ResearchMaterial(':memory:',q.scope,live_source=source) as material:
            def current():
                prepared.current();require(now()<end,'provider_deadline')
                if admission is not None:control.assert_current(claim,admission)
            def origin_reader(actual):
                current();require(binding is not None and actual==binding,'provider_origin')
                return {k:actual[k] for k in ('scope','source','operator_id','case_id','classification','origin_manifest_digest','plan_sha256','suite_sha256','raw_source','raw_manifest_digest','raw_material_expires_at_epoch')}
            def grant(actual):return material.grant(actual['task_ref'],actual['route_ref'],'parser')
            def context(req,actual):
                current();env=material.context(req);view=env['view'];require(all(canonical_json(x) not in canonical_json(view) for x in domain._prior_rows if x not in domain._training),'provider_withheld')
                for h in view['history']:
                    if h.get('tool_id')=='parser.probe' and h.get('observation',{}).get('material') is not None:require(h['observation']['material']['sample'] in domain._training,'provider_teaching')
                return {'task_ref':req.task_ref,'route_ref':req.route_policy_ref,'context_ref_digest':content_digest(req.context_ref),'category':CATEGORY}
            gate.origin_reader=origin_reader;gate.grant_reader=grant;gate.context_reader=context
            provider=RawCandidateProvider(gate,material,approval_digest=approval,secret_directory=Path(root)/SECRET,authorize_https=True)
            scheduler=control.scheduler;key=resource(ep['account_id']);gateway=ModelGateway(session,scheduler,providers={key:provider},context_access=provider.access,platform_admin=True,lease_seconds=ha['timeout_seconds']+20);cap=_account(session,gateway,ep)
            lim=Limits(1,min(b['model_calls'],cap['max_calls']),min(b['model_calls']*b['max_input_tokens'],cap['max_input_tokens']),min(b['model_calls']*b['max_output_tokens'],cap['max_output_tokens']),cap['max_cost'])
            route=gateway.install_route(RoutePolicy(uid(),'parser',key,ep['model'],ep['route_kind'],ep['payer'],(CATEGORY,),lim,require_redaction=False,customer_authorized=True));workflow=LocalWorkflow(session,scheduler,gateway)
            until=timestamp(datetime.fromtimestamp(end,timezone.utc));material.authorize_live_task(tr,route,'parser',live_source=source,authorize=True,available_until=until)
            try:
                binding={'format':BINDING,**gate.identity,'policy_digest':content_digest(ep),'case_id':op(['pg-live',claim['manifest_digest'],claim['claim_id']]),'task_ref':tr,'route_ref':route,'domain':'parser','classification':CATEGORY,'origin_manifest_digest':content_digest(m),'plan_sha256':content_digest(b),'suite_sha256':content_digest({'criterion':'lexical_candidate_only','prior_rows_digest':prepared._prior_digest}),'expires_at_ms':end*1000,'raw_source':m['raw_source'],'raw_manifest_digest':claim['manifest_digest'],'raw_material_expires_at_epoch':m['expires_at_epoch']}
                gate.bind(binding,authorize=True)
                worker=store.session(q.scope,uid(),roles=('worker','domain'),domain='parser');pol=_Policy(tr,worker.principal_id,session.principal_id,route,domain)
                admitted=prepared.admit(op([claim['claim_id'],'pg-admit']),deadline_epoch=end,executor_id=worker.principal_id,authorize=True)
                require(admitted['state']=='admitted','provider_admission');admission=admitted['admission'];until=min(until,admission['expires_at'])
                if prepared.semantic is not None:
                    def semantic_current():current();return True
                    try:prepared.semantic.dispatch(tid,current=semantic_current,until=until)
                    except Exception:pass  # Optional query uncertainty stays durable; no retry or fallback.
                class Bridge(ResearchBridge):
                    def _prepare(self,ctx):
                        req,aid=super()._prepare(ctx)
                        if req.deadline>until:raise EngineWait('input.expired')
                        while True:
                            try:allowed=self.provider.before_intent(req)
                            except EgressError:raise EngineError('policy.denied') from None
                            if allowed['allowed']:return req,aid
                            current();delay=allowed['retry_after_ms'];time.sleep(min(1.0,delay/1000) if delay is not None else .25)
                    def _owner_progress(self):
                        progress={'candidate_only':True,'independent_controls_available':False,'capture_semantics_verified':False,'semantic_search_available':prepared.semantic is not None and prepared.semantic.vec is not None}
                        if domain._web_search is not None:progress['public_search_topics']=domain._web_search.pin['topics']
                        return progress
                bridge=Bridge(workflow,material,domain,admission,route,provider,policy=pol,max_input_tokens=b['max_input_tokens'],max_output_tokens=b['max_output_tokens'])
                engine=AgentEngine(worker,domain,bridge,policy=pol,limits=EngineLimits(max_model_calls=b['model_calls'],max_tool_calls=b['tool_calls'],max_parallel_reads=1,context_results=b['context_results'],context_evidence=b['context_evidence'],max_corrections=b['max_corrections']))
                remaining=b['max_steps']
                while remaining>0:
                    current()
                    # Persist safe traced decisions/receipts before any next model call.
                    workflow.run_engine(engine,tid,admission,max_steps=1);remaining-=1
                    capture_trace(control.queue,tid,domain=domain,material=material,route=route)
                    if session.get_task(tid)['state'] not in ('RUNNING','VALIDATING','VALIDATED'):break
                candidate=PostgreSQLLexicalCandidates(control.queue)
                if session.get_task(tid)['state']!='SUCCEEDED':
                    return candidate.finish_non_success(prepared,op([claim['claim_id'],'pg-finish']),workflow=workflow,authorize=True)
                return candidate.stage(prepared,op([claim['claim_id'],'pg-stage']),material=material,route=route,workflow=workflow,authorize=True)
            finally:
                try:capture_trace(control.queue,tid,domain=domain,material=material,route=route)
                finally:material.revoke_task(tid)
