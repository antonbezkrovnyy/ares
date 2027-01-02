"""One provisional normalization draft, never a semantic K01 release.

Actual independently agreed lexical capture maps are re-materialized locally.
Only typed captures/owner catalog enter the separate derived DRAFT grant. No
raw source, proposer history, fake expected control, K01 staging or activation.
"""
from copy import deepcopy
from dataclasses import replace
from datetime import datetime,timezone
from pathlib import Path
from types import SimpleNamespace
from .contracts import canonical_json,content_digest,digest_bytes,load_json,validate_id
from .postgres_occurrence_queue import require,js,_KEYS,pos,digest
from .postgres_occurrence_control import op
from .postgres_independent_evidence import _identity,_review_request
from .postgres_independent_review import _execution as review_execution,_material as review_material
from .postgres_live_https import current_route,_gate,_account,SECRET,uid
from .postgres_control_binding import verify_binding
from .stand_downstream_https import DerivedHTTPSHost,DerivedHTTPSProvider,DerivedBridge,_load_domain
from .live_derived_contract import PROVISIONAL_CATEGORY as CATEGORY,PROVISIONAL_FORMAT as MATERIAL_FORMAT
from .domains.rules import normalization_field_shape,normalization_shape,token,ref
from .downstream_checks import native_candidate,check_envelope
from .downstream_research import DownstreamResearchDomain,_descriptors,_fref,_Vault
from .research_feedback import FeedbackJournal,FEEDBACK_TOOLS,FeedbackError
from .engine_types import Validation,NoEffect,Limits as EngineLimits
from .normalization_native_preview import native_normalization_stage
from .stand_live_lexical import _rows
from .f07_pilot import RustRuntime
from .stand_family_parser import budget_check
from .stand_learning import now
from .knowledge_pilot import _Policy
from .gateway import Limits,ModelGateway
from .orchestration import LocalWorkflow
from .scheduler import Scheduler
from .engine import AgentEngine
from ._f04 import timestamp
from .parser_study import _witness
from .provider_egress_gate import resource

REQUEST='ares.pg.provisional-normalization-request/1';POLICY='ares.pg.provisional-normalization-route/1';FORMAT='ares.pg.provisional-normalization-execution/1'
KIND='normalization.provisional-draft'
GOAL={'criterion':'provisional_normalization_draft_only','owner':'normalization','reviewer_model_agreement_is_ground_truth':False,'independent_controls_verified':False,'semantic_ground_truth_verified':False,'publication_authority':False,'activation_authority':False}
FIELDS=set('format scope stream source operator_id parent_policy_digest parent_derived_approval_digest expires_at_epoch catalog provisional_derived_draft_authorized'.split())

def _request(db,q,proposer):
    row=db.execute('SELECT body,digest,draft_task,expires FROM p5_norm_draft_request WHERE '+_KEYS+' AND proposer_task=%s',(*q.key,validate_id(proposer))).fetchone()
    if row is None:return None
    d=load_json(row['body']);require(content_digest(d)==row['digest'] and d['format']==REQUEST and d['proposer_task_id']==proposer and d['draft_task_id']==row['draft_task'] and d['expires_at_epoch']==row['expires'] and all(d[k]==v for k,v in _identity(q).items()),'norm_draft_request_integrity')
    task=q.session.get_task(d['draft_task_id']);require(task['kind']==KIND and task['owner_domain']=='normalization' and task['input_refs']==d['input_refs'] and task['trigger_ref']==d['input_refs'][0] and task['goal_criteria']==GOAL,'norm_draft_task_integrity');return d,task

def request_after_review(db,q,review):
    if review['state']!='reviewed' or review['verdict']!='agree':return None
    require(review['capture_semantics_verified'] is False and review['normalization_authority'] is False and review['evidence']['comparison']=='actual_local_lexical_capture_map_only' and digest(review['evidence']['proposer_native_digest']),'norm_draft_review')
    proposer=review['proposer_task_id'];old=_request(db,q,proposer)
    if old:return old[0]
    rr=_review_request(db,q,proposer);require(rr is not None,'norm_draft_review');request,reviewer=rr;require(reviewer['state']=='SUCCEEDED' and reviewer['task_id']==review['reviewer_task_id'] and content_digest(request)==review['request_digest'],'norm_draft_review')
    tid=op([REQUEST,list(q.key),proposer]);refs=[request['feedback_ref'],_fref(q.scope,'review_receipt',review)]
    task=q.session.create_task(tid,owner_domain='normalization',kind=KIND,operation_id=op([REQUEST,tid]),trigger_ref=refs[0],input_refs=refs,goal_criteria=GOAL);require(task['state']=='REQUESTED' and task['task_id']==tid,'norm_draft_task')
    d={'format':REQUEST,**_identity(q),'proposer_task_id':proposer,'reviewer_task_id':reviewer['task_id'],'draft_task_id':tid,'input_refs':refs,'review_receipt_digest':content_digest(review),'observed_capture_map_digest':review['evidence']['proposer_native_digest'],'expires_at_epoch':request['expires_at_epoch'],'state':'requested','semantic_ground_truth_verified':False,'publication_authority':False,'activation_authority':False,'raw_persisted_here':False}
    db.execute('INSERT INTO p5_norm_draft_request VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)',(*q.key,proposer,tid,d['expires_at_epoch'],js(d),content_digest(d)));return d

def _catalog(cat):
    require(type(cat) is dict and set(cat) in ({'fields'},{'fields','allow_observed_action_enum_proposal'}) and ('allow_observed_action_enum_proposal' not in cat or cat['allow_observed_action_enum_proposal'] is True) and type(cat['fields']) is list and 0<len(cat['fields'])<=32,'norm_draft_catalog')
    names=[]
    for spec in cat['fields']:
        require(type(spec) is dict and set(spec)=={'name','required','allowed'} and token(spec['name']) and type(spec['required']) is bool and type(spec['allowed']) is list and 0<len(spec['allowed'])<=7,'norm_draft_catalog');names.append(spec['name'])
        for f in spec['allowed']:
            require(type(f) is dict and set(f)=={'operation','unit','mapping'},'norm_draft_catalog');normalization_field_shape({**f,'name':spec['name'],'capture':'catalog_placeholder','required':spec['required']})
        require(len({content_digest(x) for x in spec['allowed']})==len(spec['allowed']),'norm_draft_catalog')
    require(len(names)==len(set(names)),'norm_draft_catalog')
    if cat.get('allow_observed_action_enum_proposal'):
        actions=[x for x in cat['fields'] if x['name']=='action'];require(len(actions)==1 and {'operation':'nonempty-string','unit':None,'mapping':{}} in actions[0]['allowed'] and all(x['operation']!='enum' for x in actions[0]['allowed']),'norm_draft_action_policy')
    return deepcopy(cat)

def _route(db,q):
    row=db.execute('SELECT body,digest,file_sha,revoked FROM p5_norm_draft_route WHERE '+_KEYS,q.key).fetchone()
    if row is None:return None
    p=load_json(row['body']);require(type(p) is dict and set(p)==FIELDS and p['format']==POLICY and all(p[k]==v for k,v in _identity(q).items()) and p['provisional_derived_draft_authorized'] is True and content_digest(p)==row['digest'] and digest(row['file_sha']),'norm_draft_route_integrity');_catalog(p['catalog']);return p,row['digest'],row['file_sha'],row['revoked']

def approve_route(root,store,body,sha,*,authorize):
    require(authorize is True and type(body) is bytes and digest_bytes(body)==sha,'norm_draft_approval');d,q,gate,ep,ha,_=current_route(root,store);q._authorized('norm_draft_route');p=load_json(body)
    require(type(p) is dict and set(p)==FIELDS and p['format']==POLICY and all(p[k]==v for k,v in _identity(q).items()) and p['provisional_derived_draft_authorized'] is True and p['parent_policy_digest']==content_digest(ep) and digest(p['parent_derived_approval_digest']) and pos(p['expires_at_epoch']),'norm_draft_route');_catalog(p['catalog']);a,_,_=_load_domain(gate,'normalization',p['parent_derived_approval_digest']);require('ares.normalization/1.0.0' in a['supported_rule_formats'] and now()<p['expires_at_epoch']<=min(ep['expires_at_ms']//1000,ha['expires_at_ms']//1000,a['expires_at_ms']//1000,d['expires_at_epoch']),'norm_draft_expiry')
    with q.session._native_occurrence_atomic() as db:
        old=_route(db,q)
        if old:require(old==(p,content_digest(p),sha,False),'norm_draft_route_conflict')
        else:db.execute('INSERT INTO p5_norm_draft_route VALUES (%s,%s,%s,%s,%s,%s,%s,FALSE)',(*q.key,js(p),content_digest(p),sha))
    return {'configured':True,'draft_policy_digest':content_digest(p),'provider_calls_added_by_command':0,'semantic_ground_truth_verified':False}

def revoke_route(root,store,*,authorize):
    require(authorize is True,'norm_draft_approval');_,_,q=verify_binding(root,store);q._authorized('norm_draft_route')
    with q.session._native_occurrence_atomic() as db:
        require(_route(db,q) is not None,'norm_draft_route_missing');db.execute('UPDATE p5_norm_draft_route SET revoked=TRUE WHERE '+_KEYS,q.key)
    return {'revoked':True,'provider_calls_added_by_command':0}

def pending_drafts(root,store,*,limit):
    require(type(limit) is int and 1<=limit<=12,'norm_draft_limit');_,q,gate,ep,ha,_=current_route(root,store);q._authorized('norm_draft_queue')
    with q.session._native_occurrence_atomic() as db:
        cfg=_route(db,q)
        if cfg is None or cfg[3] or now()>=cfg[0]['expires_at_epoch']:return None,[]
        require(cfg[0]['parent_policy_digest']==content_digest(ep),'norm_draft_route_changed');_,_,settings=_load_domain(gate,'normalization',cfg[0]['parent_derived_approval_digest']);keys=' AND '.join('r.'+x for x in _KEYS.split(' AND '));rows=db.execute('SELECT r.proposer_task FROM p5_norm_draft_request r WHERE '+keys+' AND r.expires>%s AND NOT EXISTS(SELECT 1 FROM p5_norm_draft_execution e WHERE (e.scope,e.stream,e.source,e.operator_id,e.proposer_task)=(r.scope,r.stream,r.source,r.operator_id,r.proposer_task)) ORDER BY r.expires,r.proposer_task LIMIT %s',(*q.key,now()+settings['timeout_seconds']+25,limit)).fetchall()
        return cfg[1],[r[0] for r in rows]

def _candidate(rule,parser,cat,stage=None):
    normalization_shape(rule);native_candidate('normalization',rule,rule['id'],rule['version'],parser,parser)
    specs={x['name']:x for x in cat['fields']};names={x['name'] for x in rule['fields']};available={x['name'] for x in parser['captures']}
    require(bool(names) and names<=set(specs) and {x['name'] for x in specs.values() if x['required']}<=names,'norm_draft_catalog_fields')
    for f in rule['fields']:
        spec=specs[f['name']];require(f['capture'] in available and f['required']==spec['required'],'norm_draft_catalog_binding')
        allowed={k:f[k] for k in ('operation','unit','mapping')} in spec['allowed']
        if not allowed and cat.get('allow_observed_action_enum_proposal') is True and f['name']=='action' and f['operation']=='enum' and f['unit'] is None:
            # This exception is deliberately draft-only and source-bound: the
            # entire enum domain is one exact present string from this task's
            # observed capture, never guessed keys or future action values.
            cap=(stage or {}).get('captures',{}).get(f['capture'],{});value=cap.get('value')
            allowed=cap.get('state')=='present' and type(value) is str and len(f['mapping'])==1 and value in f['mapping'] and token(f['mapping'][value])
        require(allowed,'norm_draft_catalog_binding')
    return rule

class ProvisionalDomain(DownstreamResearchDomain):
    task_type=KIND
    candidate_kind="normalization_draft"
    def __init__(self,q,request,parser,stage,cat,binary,upref,observation):
        self.owner='normalization';self.scope=q.scope;self.rule_id='norm.draft.'+content_digest(request);self.version='1.0.0';self._parser=deepcopy(parser);self._cat=_catalog(cat);self._training=[{'scope':self.scope,'upstream_ref':deepcopy(upref),'observation_id':observation,'stage':deepcopy(stage)}];check_envelope(self.owner,self._training[0],upref,parser,parser)
        self._upref=deepcopy(upref);self._runtime=RustRuntime(binary,isolated_environment=True);self._inputs=deepcopy(request['input_refs']);self._multi=False;self._material=True;self._latest_task=None;self._typed_requirements=False;self._gap_sink=None;self._parser_components=None
        base=_descriptors(self.owner,self.scope);tools=tuple(x for x in base.tools if x.tool_id.split('.')[-1] in ('inspect','catalog','draft','repair','preview',*FEEDBACK_TOOLS));self.descriptor=replace(base,tools=tools,task_types=(KIND,),definition_ref=_fref(self.scope,'descriptor',{'profile':FORMAT,'tools':[x.definition_ref for x in tools]}),instruction_ref=_fref(self.scope,'instruction',GOAL),validator_ref=_fref(self.scope,'validator',{'profile':FORMAT,'native_parity_only':True}));self._tool={x.tool_id:x for x in tools}
        self._vault=_Vault(':memory:',content_digest(request));self._vault.conn.execute('PRAGMA temp_store=MEMORY');self._feedback=FeedbackJournal(self._vault.conn,self.scope,self.owner,self._vault.key,self.task_inputs,read_result=self.model_summary)
    @property
    def task_inputs(self):return deepcopy(self._inputs)
    @property
    def goal_criteria(self):return deepcopy(GOAL)
    def _authorized(self):return deepcopy(self._parser),deepcopy(self._parser),deepcopy(self._cat)
    def find_existing(self,task):
        require(self._bound(task),'norm_draft_task');tid=validate_id(task['task_id']);self._latest_task=tid
        with self._vault.txn():self._vault.put(tid,'bound',True)
        return None # never search/stage a K01 release
    def _preview(self,rule):
        _candidate(rule,self._parser,self._cat,self._training[0]['stage']);rows,artifact=native_normalization_stage(self._runtime,self.scope,self._parser,rule,self._upref,self._training);out=rows[0];proof={'native_parity':True,'native_output_digest':content_digest(out),'artifact_digest':artifact,'input_capture_map_digest':content_digest(self._training[0]['stage']),'observed_outcome':out['outcome'],'draft_applicable':out['outcome']=='normalized','semantic_ground_truth_verified':False,'independent_controls_verified':False,'publication_authority':False,'activation_authority':False};return proof,out
    def execute(self,call):
        d=self._valid_call(call);tid=call.task_id;a=call.typed_args['data'];tool=call.tool_id.split('.')[-1]
        with self._vault.txn():
            call.reauthorize();old=self._prior(call)
            if old is not None:return old
            if tool=='inspect':return self._receipt(call,d,{'observations':1,'fields':len(self._parser['captures'])},material={'source_interface':[{'name':x['name'],'required':x['required']} for x in self._parser['captures']],'training':[self._training[0]['stage']],'draft_only':True})
            if tool=='catalog':return self._receipt(call,d,{'entries':len(self._cat['fields']),'deficits':0},material={'contracts':self._cat,'draft_only':True,'semantic_ground_truth_verified':False})
            if tool in FEEDBACK_TOOLS:
                try:
                    effect=material=None
                    if tool=='report_feedback':data,refs,effect=self._feedback.report(call,authorized=True,prefix=self.task_inputs)
                    elif tool=='list_open_feedback':data,refs=self._feedback.list_open(tid,a)
                    else:data,material,refs=self._feedback.get(tid,a['feedback_slot'])
                    return self._receipt(call,d,data,refs=refs,effect=effect,material=material)
                except FeedbackError:raise NoEffect('research.feedback_rejected') from None
            slot=a['slot']
            if tool in ('draft','repair'):
                bound=self._vault.get(tid,f'proposal.{slot}')
                if bound is None or bound['step']!=call.step_id or self._vault.get(tid,f'draft.{slot}') is not None:raise NoEffect('research.proposal_unbound')
                if tool=='repair':self._draft(tid,a['base'])
                draft={'rule':bound['rule'],'proposal_step':bound['step'],'slot':slot,'inputs':self.task_inputs,'task':tid};self._vault.put(tid,f'draft.{slot}',draft);effect=_fref(self.scope,'draft',draft);return self._receipt(call,d,{'slot':slot,'drafted':True},refs=(effect,),effect=effect)
            require(tool=='preview','norm_draft_tool');rule=self._draft(tid,slot)
            try:proof,out=self._preview(rule)
            except (ValueError,TypeError,KeyError):return self._receipt(call,d,{'compatible':False,'accepted':0,'rejected':1,'training_fit':False,'blockers':[]},material={'draft_only':True,'candidate_incompatible':True})
            self._vault.put(tid,f'preview.{slot}',proof);ok=proof['draft_applicable'];return self._receipt(call,d,{'compatible':True,'accepted':int(ok),'rejected':int(not ok),'training_fit':ok,'blockers':[]},material={'draft_only':True,'native_parity':True,'observed_outcome':out['outcome'],'diagnostics':out['diagnostics'],'semantic_ground_truth_verified':False})
    def candidate_for_slot(self,task_id,slot):
        self._task(task_id);record=self._vault.get(task_id,f'preview.{slot}')
        if record is None or record['draft_applicable'] is not True:return None
        rule=self._draft(task_id,slot);r=_fref(self.scope,self.candidate_kind,{'rule_digest':content_digest(rule),'proof_digest':content_digest(record),'inputs':self.task_inputs});self._vault.put(task_id,'candidate.'+r['content_digest'],{'ref':r,'rule':rule,'proof':record});return r
    def draft_for(self,task_id,candidate):
        x=self._vault.get(task_id,'candidate.'+candidate['content_digest']);require(x is not None and x['ref']==candidate,'norm_draft_candidate');return x
    def validate(self,task,candidate):
        if self._bound(task):
            try:
                x=self.draft_for(task['task_id'],candidate);proof,_=self._preview(x['rule']);require(proof==x['proof'] and proof['draft_applicable'],'norm_draft_proof');r=_fref(self.scope,'validation_report',proof);return Validation(True,deepcopy(candidate),deepcopy(self.descriptor.validator_ref),(r,))
            except Exception:pass
        return Validation(False,deepcopy(candidate),deepcopy(self.descriptor.validator_ref),())

class DraftProvider(DerivedHTTPSProvider):
    category=CATEGORY
    def _payload(self,context,max_output):
        p=super()._payload(context,max_output);p['messages'][0]['content']+='\nPROVISIONAL NORMALIZATION DRAFT ONLY. Input capture map is observed and independently model-agreed, not semantic ground truth. Propose a mapping under the approved catalog, preview actual typed execution, finish only a structurally applicable draft. No test/stage/publication/activation tool exists; never invent expected labels. Only when catalog explicitly has allow_observed_action_enum_proposal=true, you may propose an action enum with exactly one dictionary key equal to the exact present string value from the selected observed action capture, mapped to one proposed canonical token. Do not invent additional keys, timezone, or semantic truth. Otherwise obey exact allowed mappings.';return p
class DraftHost(DerivedHTTPSHost):
    category=CATEGORY;provider_class=DraftProvider


def _execution(db,q,proposer):
    row=db.execute('SELECT body,digest,state,rule FROM p5_norm_draft_execution WHERE '+_KEYS+' AND proposer_task=%s',(*q.key,proposer)).fetchone()
    if row is None:return None
    v=load_json(row['body']);r=load_json(row['rule']) if row['rule'] is not None else None;require(content_digest(v)==row['digest'] and v['state']==row['state'] and v['format']==FORMAT and v['proposer_task_id']==proposer and (r is None)==(v['candidate_digest'] is None) and (r is None or content_digest(r)==v['candidate_digest']),'norm_draft_execution_integrity');return v,r

def _save(q,v,rule=None,**changes):
    x={**v,**changes}
    with q.session._native_occurrence_atomic() as db:
        n=db.execute('UPDATE p5_norm_draft_execution SET state=%s,body=%s,digest=%s,rule=%s WHERE '+_KEYS+' AND proposer_task=%s AND digest=%s',(x['state'],js(x),content_digest(x),js(rule) if rule else None,*q.key,v['proposer_task_id'],content_digest(v))).rowcount;require(n==1,'norm_draft_execution_conflict')
        if x['state']=='drafted':
            from .postgres_provisional_taxonomy import request_after_normalization
            request_after_normalization(db,q,x)
    return x

def _material(root,store,proposer,policy_digest,runtime):
    d,q,gate,ep,ha,_=current_route(root,store)
    with q.session._native_occurrence_atomic() as db:
        route=_route(db,q);require(route is not None and not route[3] and route[1]==policy_digest and route[0]['parent_policy_digest']==content_digest(ep) and now()<route[0]['expires_at_epoch'],'norm_draft_route_changed');rr=_request(db,q,proposer);require(rr is not None,'norm_draft_missing');request,task=rr;review=review_execution(db,q,proposer);require(review is not None and review['state']=='reviewed' and review['verdict']=='agree' and content_digest(review)==request['review_receipt_digest'],'norm_draft_review_changed')
    values=review_material(root,store,proposer,review['policy_digest'],runtime);observed=values[8];raw=values[10];binary=values[13];parser=values[14];stage=_rows(RustRuntime(binary,isolated_environment=True),[parser],q.scope,q.source,[raw])[0];require(stage['outcome']=='unique_match' and content_digest(stage)==review['evidence']['proposer_native_digest']==request['observed_capture_map_digest'],'norm_draft_observed_changed')
    _,_,settings=_load_domain(gate,'normalization',route[0]['parent_derived_approval_digest']);require(now()<request['expires_at_epoch'],'norm_draft_expired');return q,d,ep,settings,route[0],request,task,review,observed,raw,binary,parser,stage

def run_draft(root,store,proposer,budget,*,draft_policy_digest,runtime=None,authorize):
    require(authorize is True and digest(draft_policy_digest),'norm_draft_approval');b=budget_check(budget,scripted=False);_,_,q=verify_binding(root,store);q._authorized('norm_draft_run')
    with q.session._native_occurrence_atomic() as db:
        old=_execution(db,q,proposer)
        if old:return old[0]
    q,d,ep,ha,policy,request,task,review,observed,raw,binary,parser,stage=_material(root,store,proposer,draft_policy_digest,runtime)
    end=min(request['expires_at_epoch'],policy['expires_at_epoch'],ha['expires_at_ms']//1000,now()+b['lease_seconds']);require(task['state']=='REQUESTED' and now()+ha['timeout_seconds']+25<end,'norm_draft_deadline');require(b['max_input_tokens']+b['max_output_tokens']<=ep['plan']['context_tokens'] and b['max_output_tokens']<=ep['plan']['max_completion_tokens'],'norm_draft_budget')
    tid=task['task_id'];upref={'scope':q.scope,'domain':'parser','kind':'provisional_rule',**ref(parser)};source={'format':MATERIAL_FORMAT,'scope':q.scope,'source':q.source,'operator_id':q.operator,'domain':'normalization','parent_policy_digest':content_digest(ep),'case_id':tid,'upstream_ref':upref,'material_digest':content_digest(stage),'expires_at_ms':end*1000,'review_receipt_digest':content_digest(review),'draft_only':True};v={'format':FORMAT,**_identity(q),'proposer_task_id':proposer,'draft_task_id':tid,'request_digest':content_digest(request),'policy_digest':draft_policy_digest,'budget_digest':content_digest(b),'state':'started','candidate_digest':None,'proof':None,'trace':None,'semantic_ground_truth_verified':False,'independent_controls_verified':False,'publication_authority':False,'activation_authority':False,'raw_persisted_here':False}
    with q.session._native_occurrence_atomic() as db:
        require(_execution(db,q,proposer) is None,'norm_draft_conflict');db.execute('INSERT INTO p5_norm_draft_execution VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,NULL)',(*q.key,proposer,tid,'started',js(v),content_digest(v)))
    session=q.session;domain=None;tr={'kind':'task','id':tid,'scope':q.scope};stand=SimpleNamespace(session=session,scope=q.scope,source=q.source,operator_id=q.operator)
    try:
        domain=ProvisionalDomain(q,request,parser,stage,policy['catalog'],binary,upref,observed['observation']);scheduler=Scheduler(session,{'research':d['max_parallel']});admission=None
        def current():
            values=_material(root,store,proposer,draft_policy_digest,binary)
            require(values[5]==request and values[7]==review and values[8]==observed and values[9]==raw and values[11]==parser and values[12]==stage and now()<end,'norm_draft_input_changed')
            with session._native_occurrence_atomic() as db:require(_execution(db,q,proposer)==(v,None),'norm_draft_execution_changed')
            if admission is not None:scheduler.assert_live(admission['admission_id'],tid,admission['attempt_id'],admission['epoch'])
            return True
        def guard(env):
            view=env['view'];encoded=canonical_json(view)
            # Exact whole source record and proposer rule are not derived data.
            require(canonical_json(raw) not in encoded and canonical_json(parser) not in encoded,'norm_draft_raw_denied')
            return view['domain']=='normalization'
        with DraftHost(stand,domain='normalization',approval_digest=policy['parent_derived_approval_digest'],secret_directory=Path(root)/SECRET,source=source,current=current,plan_sha256=content_digest(b),suite_sha256=content_digest(GOAL),authorize=True,context_guard=guard) as host:
            key=resource(ep['account_id']);gateway=ModelGateway(session,scheduler,providers={key:host.provider},context_access=host.provider.access,platform_admin=True,lease_seconds=ha['timeout_seconds']+20);cap=_account(session,gateway,ep);lim=Limits(1,min(b['model_calls'],cap['max_calls']),min(b['model_calls']*b['max_input_tokens'],cap['max_input_tokens']),min(b['model_calls']*b['max_output_tokens'],cap['max_output_tokens']),cap['max_cost']);route=gateway.install_route(host.route_policy(uid(),lim));workflow=LocalWorkflow(session,scheduler,gateway);host.bind(tr,route,available_until=timestamp(datetime.fromtimestamp(end,timezone.utc)))
            task=session.transition_task(tid,'READY',expected_revision=task['revision'],operation_id=op([FORMAT,tid,'ready']));worker=store.session(q.scope,uid(),roles=('worker','domain'),domain='normalization');pol=_Policy(tr,worker.principal_id,session.principal_id,route,domain);admission=scheduler.start(tid,uid(),expected_revision=task['revision'],operation_id=op([FORMAT,tid,'admit']),ttl_seconds=end-now(),executor_id=worker.principal_id);bridge=DerivedBridge(workflow,host.material,domain,admission,route,host.provider,policy=pol,max_input_tokens=b['max_input_tokens'],max_output_tokens=b['max_output_tokens']);engine=AgentEngine(worker,domain,bridge,policy=pol,limits=EngineLimits(max_model_calls=b['model_calls'],max_tool_calls=b['tool_calls'],max_parallel_reads=1,context_results=b['context_results'],context_evidence=b['context_evidence'],max_corrections=b['max_corrections']))
            remaining=b['max_steps']
            while remaining>0:
                current();steps=min(64,remaining);workflow.run_engine(engine,tid,admission,max_steps=steps);remaining-=steps
                if session.get_task(tid)['state'] not in ('RUNNING','VALIDATING','VALIDATED'):break
            terminal=session.get_task(tid);cp=session.get_checkpoint(tid)['checkpoint'];report=workflow.reconcile(tid);calls=report['calls'];require(terminal['state'] in ('SUCCEEDED','WAIT_INPUT','BLOCKED','FAILED','CANCELLED') and not report['pending_effects'] and not session.list_pending_effects(tid) and all(x['state']=='settled' for x in calls) and len(calls)==cp['model_calls'],'norm_draft_unsettled');witness=_witness(session,domain,host.material,route,tr,cp,history_limit=cp['model_calls'])
            with session._native_occurrence_atomic() as db:
                bound=db.execute('SELECT body,digest FROM provider_egress_binding WHERE scope=%s AND task_id=%s',(q.key[0],tid)).fetchone();require(bound is not None,'norm_draft_provider_binding');binding=load_json(bound['body']);require(content_digest(binding)==bound['digest'] and binding['classification']==CATEGORY and binding['derived_source']==source and binding['task_ref']==tr and binding['route_ref']==route,'norm_draft_provider_binding')
                rows=db.execute('''SELECT c.call_id,c.operation_id,c.state,h.body,h.digest FROM f04_call c LEFT JOIN provider_egress_handoff h ON h.scope=c.scope AND h.call_id=c.call_id WHERE c.scope=%s AND c.task_id=%s ORDER BY c.call_id''',(q.key[0],tid)).fetchall();require(len(rows)==len(calls) and [r['call_id'] for r in rows]==[x['call_id'] for x in calls],'norm_draft_provider_receipt');handoffs=[]
                for row in rows:
                    h=load_json(row['body']);require(row['state']=='settled' and content_digest(h)==row['digest'] and h['task_id']==tid and h['scope']==q.scope and h['source']==q.source and h['call_id']==row['call_id'] and h['operation_id']==row['operation_id'] and h['binding_digest']==bound['digest'] and h['policy_digest']==binding['policy_digest'],'norm_draft_provider_receipt');handoffs.append({'call_id':row['call_id'],'digest':row['digest']})
            trace={'model_calls':cp['model_calls'],'tool_calls':cp['tool_calls'],'settled_calls':len(calls),'possible_handoffs':len(handoffs),'handoff_refs':handoffs,'witness_digest':content_digest(witness),'tools':[{'tool':row['tool'],'status':row['status'],**({'reason':row['reason']} if row['status']=='rejected' else {})} for row in witness['tools']],'raw_trace_persisted':False}
            if terminal['state']!='SUCCEEDED':return _save(q,v,state='insufficient',trace=trace)
            require(len(terminal['result_refs'])==1,'norm_draft_candidate');candidate=domain.draft_for(tid,terminal['result_refs'][0]);proof,_=domain._preview(candidate['rule']);require(proof==candidate['proof'] and proof['draft_applicable'],'norm_draft_proof');values=_material(root,store,proposer,draft_policy_digest,binary);require(values[12]==stage,'norm_draft_source_changed')
            return _save(q,v,candidate['rule'],state='drafted',candidate_digest=content_digest(candidate['rule']),proof=proof,trace=trace)
    except Exception:
        with session._native_occurrence_atomic() as db:
            counts={r[0]:r[1] for r in db.execute('SELECT state,count(*) FROM f04_call WHERE scope=%s AND task_id=%s GROUP BY state',(q.key[0],tid)).fetchall()};handoffs=db.execute('SELECT count(*) FROM provider_egress_handoff h JOIN f04_call c ON c.scope=h.scope AND c.call_id=h.call_id WHERE c.scope=%s AND c.task_id=%s',(q.key[0],tid)).fetchone()[0]
        return _save(q,v,state='needs_reconcile',trace={'call_states':counts,'possible_handoffs':handoffs,'accounting_complete':False,'raw_trace_persisted':False})
    finally:
        if domain is not None:domain.close()
