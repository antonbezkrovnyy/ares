"""One claimed live occurrence -> actual F03/F04 lexical candidate, not promotion.

Private, explicit owner composition. K03/K05 are memory-only; F02 accounting,
closed trace receipts, candidate rule and source binding remain durable. A lost
worker is not redispatched automatically. No default service or external action.
"""
from copy import deepcopy
import time
from datetime import datetime,timezone
from pathlib import Path
from uuid import uuid4
from .contracts import canonical_json,content_digest,load_json,digest_bytes
from ._f04 import timestamp
from .domains.rules import RuleSet
from .stand_learning import now,js,need
from .stand_family_parser import budget_check
from .stand_live_parser_queue import OccurrenceQueue
from .stand_live_lexical import LiveLexicalResearchDomain,lexical_proof
from .stand_live_semantic import for_task as semantic_for_task,configured_digest as semantic_digest
from .stand_live_search import for_task as public_search_for_task
from .stand_parser_round import ParserRound,op
from .stand_parser_round_https import _gate,_denied,_provider_quota,ReviewedHTTPSRound,_limit_row
from .stand_live_detached import DetachedRawStand,DetachedOccurrenceQueue,SnapshotRoundPort
from .live_raw_contract import CATEGORY
from .provider_egress_gate import BINDING,EgressError,resource
from .provider_https_transport import ApprovedHTTPSProvider,_load_approval
from .research_reconcile import TaskPlan
from .research_material import ResearchMaterial
from .research_gateway import ResearchBridge
from .knowledge_pilot import _Policy
from .gateway import Limits,ModelGateway,RoutePolicy
from .scheduler import Scheduler
from .orchestration import LocalWorkflow
from .engine import AgentEngine
from .engine_types import Limits as EngineLimits,EngineWait,EngineError
from .parser_study import _witness

FORMAT='ares.local.live-raw-candidate/1'
STATES=('intent','prepared','started','staged','blocked','needs_reconcile')
SCHEMA='''CREATE TABLE IF NOT EXISTS stand_live_raw_candidate(scope TEXT NOT NULL,stream TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,observation TEXT NOT NULL,attempt INTEGER NOT NULL,receipt TEXT NOT NULL,digest TEXT NOT NULL,rule TEXT,PRIMARY KEY(scope,stream,source,operator_id,observation,attempt))'''

def uid():return str(uuid4())

class RawCandidateProvider(ApprovedHTTPSProvider):
    def _payload(self,context,max_output):
        p=super()._payload(context,max_output)
        p['messages'][0]['content']+='\nLIVE LEXICAL CANDIDATE ONLY: authorized observed training is one source occurrence. Use parser.probe, draft/repair, parser.run and feedback. If actual run uniquely consumes the complete observed record with captures, finish the lexical candidate. parser.evaluate has no independently authored controls yet, so it may correctly be false. Do not invent expected captures or claim release/semantic validation. Never copy a complete raw record into a rule.'
        return p

class LiveRawCandidateRunner:
    def __init__(self,stand):
        self.stand=stand;self.detached=type(stand) is DetachedRawStand;self.queue=DetachedOccurrenceQueue(stand) if self.detached else OccurrenceQueue(stand);self.session=stand.session;self.rounds=SnapshotRoundPort(stand) if self.detached else ParserRound(stand);self.key=self.queue.key
        self.session.authorize('live.parser.raw_candidate')
        with self.session.atomic() as db:
            if self.detached:need(db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='stand_live_raw_candidate'").fetchone() is not None,'detached_raw_candidate_journal')
            else:db.execute(SCHEMA)
    def _row(self,db,oid,attempt):
        r=db.execute('SELECT * FROM stand_live_raw_candidate WHERE scope=? AND stream=? AND source=? AND operator_id=? AND observation=? AND attempt=?',(*self.key,oid,attempt)).fetchone()
        if r is None:return None
        v=load_json(r['receipt']);rule=load_json(r['rule']) if r['rule'] is not None else None
        need(content_digest(v)==r['digest'] and v['format']==FORMAT and v['state'] in STATES and v['observation_id']==oid and v['attempt']==attempt and all(v[k]==x for k,x in self.queue.identity.items()) and (rule is None)==(v['candidate_digest'] is None),'live_raw_candidate_integrity')
        if rule is not None:need(content_digest(rule)==v['candidate_digest'] and v['state']=='staged','live_raw_candidate_integrity')
        return v,rule
    def _save(self,db,v,rule=None,**changes):
        n={**v,**changes};need(n['state'] in STATES,'live_raw_candidate_state')
        changed=db.execute('UPDATE stand_live_raw_candidate SET receipt=?,digest=?,rule=? WHERE scope=? AND stream=? AND source=? AND operator_id=? AND observation=? AND attempt=? AND digest=?',(js(n),content_digest(n),js(rule) if rule is not None else None,*self.key,v['observation_id'],v['attempt'],content_digest(v))).rowcount
        need(changed==1,'live_raw_candidate_conflict');return n
    def status(self,oid,attempt=1):
        with self.session.atomic() as db:r=self._row(db,oid,attempt)
        return {'receipt':r[0] if r else None,'publication_authority':False,'activation_authority':False,'raw_persisted_here':False}
    def mark_detached_lost(self,claim,task_id,*,worker_terminated,authorize):
        """Owner/supervisor records a verified stopped worker; never retries.

        A caller must first observe worker termination. F04 accounting remains
        unresolved/retained; no queue slot is implicitly released.
        """
        need(not self.detached and worker_terminated is True and authorize is True,'detached_raw_lost_approval')
        oid=claim['observation_id'];attempt=claim['attempt']
        with self.session.atomic() as db:
            old=self._row(db,oid,attempt);j=self.queue._job(db,oid,attempt)
            need(old is not None and old[0]['execution_mode']=='detached' and old[0]['task_id']==task_id and old[0]['claim_id']==claim['claim_id'],'detached_raw_lost_binding')
            v=old[0]
            if v['state']=='needs_reconcile':return self.status(oid,attempt)
            need(v['state']=='started' and j==claim,'detached_raw_lost_binding')
            self._save(db,v,state='needs_reconcile',reason='lost_ephemeral_attempt',trace=self._accounting(task_id));self.queue._save(db,j,state='needs_reconcile',reason='claim_requires_review')
        return self.status(oid,attempt)
    def artifact(self,oid,attempt=1,*,authorize):
        """Owner-local rule proposal only, not K01 or active native authority."""
        need(authorize is True,'live_raw_candidate_approval')
        with self.session.atomic() as db:r=self._row(db,oid,attempt)
        need(r is not None and r[0]['state']=='staged' and r[1] is not None,'live_raw_candidate_missing');return {'receipt':r[0],'rule':r[1]}
    def _route(self,manifest):
        gate=_gate(self.rounds,_denied,_denied,_denied)
        with self.session.atomic() as db:
            p,_,d,_,_=gate._current(db);row=db.execute('SELECT digest FROM provider_https_approval WHERE scope=? AND source=? AND operator_id=?',self.rounds.key).fetchone()
        need(row is not None and p['classification']==CATEGORY and d==manifest['provider_policy_digest'] and p['raw_source']==manifest['raw_source'],'live_raw_candidate_route')
        e,h=_load_approval(gate,row['digest']);need(e==p and h['classification']==CATEGORY,'live_raw_candidate_route');return gate,e,h,row['digest']
    def _accounting(self,tid):
        """Durable closed observed accounting, also after a lost ephemeral engine."""
        with self.session.atomic() as db:
            exists=lambda n:db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",(n,)).fetchone() is not None
            rows=db.execute('SELECT call_id,state FROM f04_call WHERE scope=? AND task_id=? ORDER BY call_id',(self.session.scope_key,tid)).fetchall() if tid and exists('f04_call') else []
            handoffs=db.execute('SELECT count(*) FROM provider_egress_handoff h JOIN f04_call c ON c.scope=h.scope AND c.call_id=h.call_id WHERE c.scope=? AND c.task_id=?',(self.session.scope_key,tid)).fetchone()[0] if rows and exists('provider_egress_handoff') else 0
        return {'provider_calls_recorded':len(rows),'settled_calls':sum(r['state']=='settled' for r in rows),'unsettled_calls':sum(r['state'] not in ('settled','released') for r in rows),'possible_handoffs':handoffs,'call_states':[{'call_id':r['call_id'],'state':r['state']} for r in rows],'witness_verified':False,'raw_trace_persisted':False}
    def _trace(self,domain,material,route,tr,workflow,budget):
        task=self.session.get_task(tr['id']);cp=(self.session.get_checkpoint(tr['id']) or {}).get('checkpoint',{'outcomes':[],'model_calls':0,'tool_calls':0});calls=workflow.reconcile(tr['id'])['calls']
        account=self._accounting(tr['id'])
        try:witness=_witness(self.session,domain,material,route,tr,cp,history_limit=budget['model_calls'])
        except Exception:return task,calls,{**account,'model_calls_recorded':cp['model_calls'],'tool_calls_recorded':cp['tool_calls'],'tools':None,'feedback_count':None,'trace_digest':None}
        tools=[]
        for item in witness['tools']:
            x={'tool':item['tool'],'status':item['status']}
            if item['status']!='success':x['reason']=item['reason']
            if item['tool']=='parser.report_feedback' and item['status']=='success':x['feedback']={k:item['args'][k] for k in ('category','problem','remedy','blocking','evidence')}
            tools.append(x)
        trace={**account,'model_calls_recorded':cp['model_calls'],'tool_calls_recorded':cp['tool_calls'],'tools':tools,'feedback_count':sum('feedback' in x for x in tools),'trace_digest':content_digest(witness),'witness_verified':True}
        return task,calls,trace
    def prepare(self,claim,budget,*,authorize):
        need(not self.detached,'detached_raw_prepare_owner');return self.run(claim,budget,None,authorize=authorize,prepare_only=True)
    def _account(self,gateway,q,ep):
        if not self.detached:return ReviewedHTTPSRound(self.rounds,self.stand.root)._account(gateway,{'shared_quota':q},ep)
        # Same actual F04 installation/account caps; atomic first provisioning
        # or exact readback. A mixed prior account is not silently reset.
        buckets=(('provider',resource(ep['account_id'])),('tenant',self.stand.scope['tenant_id']),('payer',ep['payer']))
        with self.session.atomic() as db:
            rows=[_limit_row(db,gateway,n,k) for n,k in buckets]
            if all(x is None for x in rows):
                for n,k in buckets:gateway.set_limits(n,k,Limits(**q),expected_revision=0)
            else:need(all(x is not None and x['revision']==1 and load_json(x['body'])==q for x in rows),'detached_raw_account_conflict')
    def run(self,claim,budget,secret_directory,*,authorize,prepare_only=False):
        """Exactly one claim. Detached workers execute only a durable prepared task."""
        need(authorize is True and not(self.detached and prepare_only),'live_raw_candidate_approval');b=budget_check(budget,scripted=False);s=self.stand;oid=claim['observation_id'];attempt=claim['attempt']
        prepared=None
        with self.session.atomic() as db:
            old=self._row(db,oid,attempt)
            if old:
                if self.detached and old[0]['state']=='prepared':prepared=old[0]
                else:
                    # Do not mark an active detached worker lost just because
                    # another caller inspected/attempted the same receipt.
                    if not self.detached and old[0].get('execution_mode','serial')=='serial' and old[0]['state'] in ('intent','started'):
                        v=old[0];j=self.queue._job(db,oid,attempt)
                        self._save(db,v,state='needs_reconcile',reason='lost_ephemeral_attempt',trace=self._accounting(v['task_id']))
                        if j and j['state']=='claimed':self.queue._save(db,j,state='needs_reconcile',reason='claim_requires_review')
                    return self.status(oid,attempt)
            need(not self.detached or prepared is not None,'detached_raw_prepared_required')
            job=self.queue._job(db,oid,attempt);cfg=self.queue._policy(db)
            need(job==claim and job['state']=='claimed' and self.queue._active(cfg),'live_raw_candidate_claim')
        raw_binding=self.queue.raw.binding(claim['manifest_digest']);m=raw_binding['manifest'];source=raw_binding['live_source'];rep=raw_binding['representative'];need(m['observation_id']==oid and m['attempt']==attempt and rep['input_digest']==m['input_digest'] and rep['feedback_digest']==m['feedback_digest'],'live_raw_candidate_material')
        gate,ep,ha,approval=self._route(m);raws=self.queue.raw.training(claim['manifest_digest'],provider_policy_digest=content_digest(ep),authorize=True);need(len(raws)==1 and digest_bytes(raws[0].encode())==m['input_digest'],'live_raw_candidate_material')
        pin=self.rounds.active_parser_pin();rules=self.rounds.active_parser_rules();prior=[x['raw'] for x in s.bundles.evidence(pin['baseline_pin'])['examples'] if x['source']==s.source];need(prior,'live_raw_candidate_prior')
        preview=self.rounds.parse_active([{'scope':s.scope,'source':s.source,'observation_id':oid,'raw':raws[0]}])['rows'][0];need(preview['outcome']=='unknown_format','live_raw_candidate_already_recognized')
        q=_provider_quota(ep);need(b['max_input_tokens']+b['max_output_tokens']<=ep['plan']['context_tokens'] and b['max_output_tokens']<=ep['plan']['max_completion_tokens'],'live_raw_candidate_budget')
        end=min(m['expires_at_epoch'],claim['expires_at_epoch'],ep['expires_at_ms']//1000,ha['expires_at_ms']//1000,now()+b['lease_seconds']);need(now()+ha['timeout_seconds']+5<end,'live_raw_candidate_deadline')
        # Old prepared tasks retain their original tool surfaces, even when
        # an owner enables new optional search/embedding providers later.
        web_search=public_search_for_task(s) if prepared is None else None
        search_sha=web_search.pin['policy_sha256'] if web_search is not None else (prepared.get('public_search_policy_sha256') if prepared is not None else None)
        v={'format':FORMAT,**self.queue.identity,'observation_id':oid,'attempt':attempt,'claim_id':claim['claim_id'],'claim_revision':claim['revision'],'manifest_digest':claim['manifest_digest'],'source_policy_digest':m['source_policy_digest'],'provider_policy_digest':m['provider_policy_digest'],'previous_pin':pin,'budget':b,'public_search_policy_sha256':search_sha,'execution_mode':'detached' if prepare_only or self.detached else 'serial','state':'intent','task_id':None,'candidate_ref':None,'candidate_digest':None,'proof':None,'trace':None,'reason':None}
        v['semantic_policy_digest']=prepared.get('semantic_policy_digest') if prepared is not None else semantic_digest(s)
        from .stand_live_semantic_auto import plan as auto_catalog_plan
        v['semantic_catalog_plan']=prepared.get('semantic_catalog_plan') if prepared is not None else auto_catalog_plan(s)
        if prepared is not None:
            need(prepared['execution_mode']=='detached' and all(prepared[k]==v[k] for k in ('claim_id','claim_revision','manifest_digest','source_policy_digest','provider_policy_digest','previous_pin','budget')),'detached_raw_prepared_binding')
            # Atomic claim of ephemeral execution. The losing worker only reads
            # the winner's receipt; it never dispatches or marks that task lost.
            with self.session.atomic() as db:
                old=self._row(db,oid,attempt)
                if old[0]!=prepared:return self.status(oid,attempt)
                v=self._save(db,prepared,state='started')
        else:
            with self.session.atomic() as db:db.execute('INSERT INTO stand_live_raw_candidate VALUES(?,?,?,?,?,?,?,?,NULL)',(*self.key,oid,attempt,js(v),content_digest(v)))
        semantic=None
        try:
            if prepared is not None:
                expected_search=prepared.get('public_search_policy_sha256')
                web_search=public_search_for_task(s) if expected_search is not None else None
                need((web_search.pin['policy_sha256'] if web_search is not None else None)==expected_search,'live_raw_candidate_search_pin')
            if v.get('semantic_policy_digest') is not None:
                need(semantic_digest(s)==v['semantic_policy_digest'],'live_semantic_prepared_policy')
                semantic=semantic_for_task(s,raws[0],claim,v.get('semantic_catalog_plan'))
            domain=LiveLexicalResearchDomain(s.scope,source=s.source,rule_id='live.raw.'+content_digest({'observation':oid,'attempt':attempt,'manifest':claim['manifest_digest']}),training=raws,competing_rules=rules['parsers'],live_raw_source=source,runtime=s.runtime.binary,prior_rows=prior,web_search=web_search,**({'catalog':semantic.catalog,'semantic_query':semantic.semantic} if semantic is not None else {}))
            try:
                with ResearchMaterial(':memory:',s.scope,live_source=source) as material:
                    f=s.feedback(oid,attempt);need(content_digest(f['feedback_ref'])==rep['feedback_digest'],'live_raw_candidate_feedback');task=s.reconciler.related_task(f['feedback_ref']['entity']['id'],'parser',TaskPlan.for_domain(domain));need(task['state']=='REQUESTED' and task['trigger_ref']==f['feedback_ref'] and task['input_refs']==domain.task_inputs,'live_raw_candidate_task')
                    if prepare_only:
                        with self.session.atomic() as db:self._save(db,v,state='prepared',task_id=task['task_id'])
                        return self.status(oid,attempt)
                    if self.detached:need(task['task_id']==v['task_id'],'detached_raw_task_binding')
                    task=s.ready_parser(task['task_id'],domain);tid=task['task_id'];tr={'kind':'task','id':tid,'scope':s.scope}
                    if not self.detached:
                        with self.session.atomic() as db:v=self._save(db,v,state='started',task_id=tid)
                    def current():
                        with self.session.atomic() as db:job=self.queue._job(db,oid,attempt);cfg=self.queue._policy(db)
                        need(job==claim and self.queue._active(cfg) and self.rounds.active_parser_pin()==pin and now()<end,'live_raw_candidate_stale')
                        x=self.queue.raw.binding(claim['manifest_digest']);need(x==raw_binding and self.queue.raw.training(claim['manifest_digest'],provider_policy_digest=content_digest(ep),authorize=True)==raws,'live_raw_candidate_material')
                    def origin_reader(binding):
                        current();need(binding['task_ref']==tr and binding['case_id']==op(['live-raw',claim['manifest_digest'],claim['claim_id']]) and binding['raw_manifest_digest']==claim['manifest_digest'] and binding['raw_material_expires_at_epoch']==m['expires_at_epoch'] and binding['raw_source']==m['raw_source'] and binding['origin_manifest_digest']==content_digest(m) and binding['plan_sha256']==content_digest(v['budget']) and binding['suite_sha256']==content_digest({'criterion':'lexical_candidate_only','prior_rows_digest':content_digest(prior)}),'live_raw_candidate_origin')
                        return {k:binding[k] for k in ('scope','source','operator_id','case_id','classification','origin_manifest_digest','plan_sha256','suite_sha256','raw_source','raw_manifest_digest','raw_material_expires_at_epoch')}
                    def grant(binding):return material.grant(binding['task_ref'],binding['route_ref'],'parser')
                    def context(req,binding):
                        current();env=material.context(req);view=env['view'];need(all(canonical_json(x) not in canonical_json(view) for x in prior if x not in raws),'live_raw_candidate_withheld')
                        for hist in view['history']:
                            if hist.get('tool_id')=='parser.probe' and hist.get('observation',{}).get('material') is not None:need(hist['observation']['material']['sample'] in raws,'live_raw_candidate_teaching')
                        return {'task_ref':req.task_ref,'route_ref':req.route_policy_ref,'context_ref_digest':content_digest(req.context_ref),'category':CATEGORY}
                    gate.origin_reader=origin_reader;gate.grant_reader=grant;gate.context_reader=context
                    provider=RawCandidateProvider(gate,material,approval_digest=approval,secret_directory=Path(secret_directory),authorize_https=True)
                    scheduler=Scheduler(self.session,{'research':q['max_concurrent']});key=resource(ep['account_id']);gateway=ModelGateway(self.session,scheduler,providers={key:provider},context_access=provider.access,platform_admin=True,lease_seconds=ha['timeout_seconds']+20)
                    self._account(gateway,q,ep)
                    lim=Limits(1,min(b['model_calls'],q['max_calls']),min(b['model_calls']*b['max_input_tokens'],q['max_input_tokens']),min(b['model_calls']*b['max_output_tokens'],q['max_output_tokens']),q['max_cost'])
                    route=gateway.install_route(RoutePolicy(uid(),'parser',key,ep['model'],ep['route_kind'],ep['payer'],(CATEGORY,),lim,require_redaction=False,customer_authorized=True));workflow=LocalWorkflow(self.session,scheduler,gateway)
                    until=timestamp(datetime.fromtimestamp(end,timezone.utc));material.authorize_live_task(tr,route,'parser',live_source=source,authorize=True,available_until=until)
                    try:
                        bind={'format':BINDING,**self.rounds.identity,'policy_digest':content_digest(ep),'case_id':op(['live-raw',claim['manifest_digest'],claim['claim_id']]),'task_ref':tr,'route_ref':route,'domain':'parser','classification':CATEGORY,'origin_manifest_digest':content_digest(m),'plan_sha256':content_digest(b),'suite_sha256':content_digest({'criterion':'lexical_candidate_only','prior_rows_digest':content_digest(prior)}),'expires_at_ms':end*1000,'raw_source':m['raw_source'],'raw_manifest_digest':claim['manifest_digest'],'raw_material_expires_at_epoch':m['expires_at_epoch']};gate.bind(bind,authorize=True)
                        worker=s.store.session(s.scope,uid(),roles=('worker','domain'),domain='parser');pol=_Policy(tr,worker.principal_id,self.session.principal_id,route,domain);adm=scheduler.start(tid,uid(),expected_revision=task['revision'],operation_id=uid(),ttl_seconds=end-now(),executor_id=worker.principal_id)
                        if semantic is not None:
                            try:semantic.dispatch(tid,current=current,until=until);sem_state="settled"
                            except Exception:sem_state="unavailable_or_unconfirmed"  # no retry
                            with self.session.atomic() as db:v=self._save(db,v,semantic_query_state=sem_state,semantic_query_task_id=semantic.query_task_id)
                        class Bridge(ResearchBridge):
                            def _prepare(self,ctx):
                                request,aid=super()._prepare(ctx)
                                if request.deadline>until:raise EngineWait('input.expired')
                                while True:
                                    try:allowed=self.provider.before_intent(request)
                                    except EgressError:raise EngineError('policy.denied') from None
                                    if allowed['allowed']:break
                                    # Wait outside the ledger transaction; check exact grant/source/revocation on every wake.
                                    delay=allowed['retry_after_ms']
                                    time.sleep(min(1.0,delay/1000) if delay is not None else .25)
                                return request,aid
                            def _owner_progress(self):
                                progress={'candidate_only':True,'independent_controls_available':False,'capture_semantics_verified':False,'semantic_search_available':semantic is not None and semantic.vec is not None}
                                if domain._web_search is not None:progress['public_search_topics']=domain._web_search.pin['topics']
                                return progress
                        bridge=Bridge(workflow,material,domain,adm,route,provider,policy=pol,max_input_tokens=b['max_input_tokens'],max_output_tokens=b['max_output_tokens']);engine=AgentEngine(worker,domain,bridge,policy=pol,limits=EngineLimits(max_model_calls=b['model_calls'],max_tool_calls=b['tool_calls'],max_parallel_reads=1,context_results=b['context_results'],context_evidence=b['context_evidence'],max_corrections=b['max_corrections']))
                        remaining=b['max_steps']
                        while remaining>0:
                            steps=min(64,remaining);workflow.run_engine(engine,tid,adm,max_steps=steps);remaining-=steps
                            if self.session.get_task(tid)['state'] not in ('RUNNING','VALIDATING','VALIDATED'):break
                        task,calls,trace=self._trace(domain,material,route,tr,workflow,b)
                        if task['state']=='SUCCEEDED':
                            need(trace['witness_verified'] and all(x['state']=='settled' for x in calls) and not self.session.list_pending_effects(tid) and len(task['result_refs'])==1,'live_raw_candidate_unsettled');candidate=task['result_refs'][0];rule=domain.rule_for_candidate(tid,candidate);current();proof=lexical_proof(s.runtime.binary,s.scope,s.source,rule,rules['parsers'],raws,prior);current();need(proof['passed'],'live_raw_candidate_proof')
                            with self.session.atomic() as db:
                                self._save(db,v,rule,state='staged',candidate_ref=candidate,candidate_digest=content_digest(rule),proof=proof,trace=trace);j=self.queue._job(db,oid,attempt);need(j==claim,'live_raw_candidate_claim');self.queue._save(db,j,state='staged',reason='lexical_candidate_only')
                        else:
                            clean=all(x['state']=='settled' for x in calls) and task['state'] in ('WAIT_INPUT','BLOCKED','FAILED') and not self.session.list_pending_effects(tid);state='blocked' if clean else 'needs_reconcile'
                            with self.session.atomic() as db:
                                self._save(db,v,state=state,reason='lexical_candidate_not_proved',trace=trace);j=self.queue._job(db,oid,attempt);self.queue._save(db,j,state=state,reason='claim_blocked' if clean else 'claim_requires_review')
                    finally:material.revoke_task(tid)
            finally:domain.close()
        except Exception:
            with self.session.atomic() as db:
                old=self._row(db,oid,attempt);j=self.queue._job(db,oid,attempt)
                if old[0]['state'] in ('intent','started'):
                    self._save(db,old[0],state='needs_reconcile',reason='candidate_unconfirmed',trace=self._accounting(old[0]['task_id']))
                    if j['state']=='claimed':self.queue._save(db,j,state='needs_reconcile',reason='claim_requires_review')
        finally:
            if semantic is not None:semantic.close()
        return self.status(oid,attempt)


def execute_prepared(root,runtime,claim,budget,secret_directory,previous_pin,*,authorize):
    """One independently connected worker, no RuntimeStand owner lock."""
    need(authorize is True,'live_raw_candidate_approval')
    with DetachedRawStand(root,runtime_binary=runtime,previous_pin=previous_pin) as stand:
        return LiveRawCandidateRunner(stand).run(claim,budget,secret_directory,authorize=True)
