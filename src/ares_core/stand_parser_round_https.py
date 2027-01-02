"""Explicit reviewed projection -> existing K05/F04 HTTPS route composition.

No CLI/default registration. An exact owner material approval is separate from
projection generation, local parser approval, provider policy and HTTPS route.
"""
from copy import deepcopy
from datetime import datetime,timezone
from pathlib import Path
import re,time
from .contracts import canonical_json,content_digest,digest_bytes,load_json
from .cisco_teaching_projection import FORMAT as PROJECTION,shape,DOC_NETS,_private_read
from .corpus_benchmark import CORPUS,CORPUS_COMMIT,CISCO
from .runtime_stand import _private_dir
from .gateway import Limits,ModelGateway,RoutePolicy
from .provider_egress_gate import ProviderEgressGate,BINDING,resource,EgressError
from .provider_https_transport import ApprovedHTTPSProvider,_load_approval
from .research_material import ResearchMaterial
from .research_gateway import ResearchBridge
from .stand_learning import need,js,now,is_digest,LearningError
from .stand_research import _document
from .stand_parser_round import ParserRound,op,uid,LIVE_CLASS,LIVE_TRANSPORT
from .scheduler import Scheduler
from .knowledge_pilot import _Policy
from .orchestration import LocalWorkflow
from .engine import AgentEngine
from .engine_types import Limits as EngineLimits,EngineWait,EngineError
from .parser_study import _witness
from ._f04 import timestamp

FORMAT='ares.local.parser-round.https-material/1.0.0'
FIELDS=set('format scope source operator_id round_id task_id projection_manifest_sha256 family projection_file_sha256 teaching_digests owner_contract_digest local_controls_digest egress_policy_digest https_approval_digest expires_at_ms classification original_or_holdout_egress'.split())
INDEPENDENT_FORMAT='ares.local.parser-round.https-independent-material/1.0.0'
INDEPENDENT_FIELDS=(FIELDS-{'projection_manifest_sha256','projection_file_sha256'})|{'independent_manifest_sha256','independent_file_digests'}
LIVE_FORMAT='ares.local.parser-round.https-live-projection-material/1.0.0'
LIVE_FIELDS=(FIELDS-{'projection_manifest_sha256','projection_file_sha256'})|{'live_manifest_digest','origin_receipt_digest'}

def _gate(rounds,origin,grant,context):
    s=rounds.stand
    return ProviderEgressGate(s.session,source=s.source,operator_id=s.operator_id,origin_reader=origin,grant_reader=grant,context_reader=context)

def _denied(*_):raise LearningError('learning.parser_round_https_not_bound')
def _local_digest(p):return content_digest({'controls':p['controls'],'blind_controls':p['blind_controls']})

TENANT_TRANSITION='ares.local.parser-round.https-tenant-quota-transition/1.0.0'

def _limit_row(db,gateway,dimension,key):
    return db.execute('SELECT body,revision FROM f04_limit WHERE installation=? AND dimension=? AND bucket=?',(gateway.installation,dimension,gateway._bucket(dimension,key))).fetchone()

def _provider_quota(e):
    return {'max_concurrent':e['plan']['max_concurrent'],'max_calls':e['max_handoffs'],'max_input_tokens':e['max_input_total'],'max_output_tokens':e['max_output_total'],'max_cost':e['max_cost']}

def _tenant_ledger(db,gateway):
    rows=db.execute('SELECT * FROM f04_call WHERE installation=? AND tenant=? ORDER BY scope,call_id',(gateway.installation,gateway.scope['tenant_id'])).fetchall()
    slots=calls=tin=tout=0;states={}
    for r in rows:
        states[r['state']]=states.get(r['state'],0)+1
        if r['state']=='released':continue
        ss,cc,ii,oo,(currency,cost)=gateway._usage(r)
        need(currency=='USD' and cost==0,'parser_round_tenant_transition_cost')
        slots+=ss;calls+=cc;tin+=ii;tout+=oo
    return {'ledger_digest':content_digest([dict(r) for r in rows]),'states':states,'reserved_slots':slots,'accounted_calls':calls,'input_tokens':tin,'output_tokens':tout}

def _transition_table(db):
    db.execute('''CREATE TABLE IF NOT EXISTS stand_parser_round_tenant_transition(scope TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,account_id TEXT NOT NULL,body TEXT NOT NULL,digest TEXT NOT NULL,file_sha TEXT NOT NULL,receipt TEXT NOT NULL,receipt_digest TEXT NOT NULL,PRIMARY KEY(scope,source,operator_id,account_id))''')

def _transition_row(db,rounds,e):
    _transition_table(db)
    r=db.execute('SELECT body,digest,file_sha,receipt,receipt_digest FROM stand_parser_round_tenant_transition WHERE scope=? AND source=? AND operator_id=? AND account_id=?',(*rounds.key,e['account_id'])).fetchone()
    if r is None:return None
    a=load_json(r['body']);receipt=load_json(r['receipt'])
    need(content_digest(a)==r['digest'] and content_digest(receipt)==r['receipt_digest'] and receipt['approval_digest']==r['digest'] and a['egress_policy_digest']==content_digest(e),'parser_round_tenant_transition_integrity')
    return a,receipt,r['file_sha']

def draft_tenant_transition(rounds,e):
    """Owner-reviewable addition of exact approved provider capacity, no reset."""
    s=rounds.stand;gateway=ModelGateway(s.session,Scheduler(s.session,{'research':1}),platform_admin=True)
    q=_provider_quota(e);need(e['included_plan_authorized'] is True and q['max_cost']=={'currency':'USD','amount':'0'},'parser_round_tenant_transition_cost')
    with s.session.atomic() as db:
        existing=_transition_row(db,rounds,e)
        if existing:return existing[0]
        old=_limit_row(db,gateway,'tenant',s.scope['tenant_id']);need(old is not None,'parser_round_tenant_transition_missing')
        before=load_json(old['body']);need(before['max_cost']==q['max_cost'],'parser_round_tenant_transition_cost')
        usage=_tenant_ledger(db,gateway)
        new={k:before[k]+q[k] for k in ('max_concurrent','max_calls','max_input_tokens','max_output_tokens')};new['max_cost']=q['max_cost']
        need(usage['reserved_slots']<=before['max_concurrent'] and usage['accounted_calls']<=before['max_calls'] and usage['input_tokens']<=before['max_input_tokens'] and usage['output_tokens']<=before['max_output_tokens'],'parser_round_tenant_transition_existing_overrun')
        return {'format':TENANT_TRANSITION,**rounds.identity,'account_id':e['account_id'],'egress_policy_digest':content_digest(e),'previous_revision':old['revision'],'previous_limit_digest':content_digest(before),'previous_limits':before,'provider_quota':q,'new_tenant_limits':new,'existing_accounting':usage}

def approve_tenant_transition(rounds,e,body,sha,*,authorize):
    """Explicit CAS only tenant cap, preserve all original accounting rows."""
    need(authorize is True,'parser_round_tenant_transition_approval');s=rounds.stand;s.session.authorize('parser.round.https.tenant.transition')
    a=_document(body,sha);gateway=ModelGateway(s.session,Scheduler(s.session,{'research':1}),platform_admin=True)
    with s.session.atomic() as db:
        old=_transition_row(db,rounds,e)
        if old:
            need(old[0]==a and old[2]==sha,'parser_round_tenant_transition_conflict');return old[1]
        need(a==draft_tenant_transition(rounds,e),'parser_round_tenant_transition_conflict')
        q=a['provider_quota'];before=a['existing_accounting'];revision=gateway.set_limits('tenant',s.scope['tenant_id'],Limits(**a['new_tenant_limits']),expected_revision=a['previous_revision'])
        for n,k in (('provider',resource(e['account_id'])),('payer',e['payer'])):
            row=_limit_row(db,gateway,n,k)
            if row is None:gateway.set_limits(n,k,Limits(**q),expected_revision=0)
            else:need(row['revision']==1 and load_json(row['body'])==q,'parser_round_tenant_transition_conflict')
        need(_tenant_ledger(db,gateway)==before and revision==a['previous_revision']+1,'parser_round_tenant_transition_ledger')
        receipt={'approval_digest':content_digest(a),'previous_revision':a['previous_revision'],'new_revision':revision,'previous_limit_digest':a['previous_limit_digest'],'new_limit_digest':content_digest(a['new_tenant_limits']),'provider_quota_digest':content_digest(q),'ledger_digest':before['ledger_digest'],'preserved_states':before['states'],'preserved_accounted_calls':before['accounted_calls'],'preserved_reserved_slots':before['reserved_slots']}
        db.execute('INSERT INTO stand_parser_round_tenant_transition VALUES(?,?,?,?,?,?,?,?,?)',(*rounds.key,e['account_id'],js(a),content_digest(a),sha,js(receipt),content_digest(receipt)))
        return receipt

class ReviewedHTTPSRound:
    def __init__(self,rounds,projection_root):
        need(type(rounds) is ParserRound,'parser_round_https_binding');self.rounds=rounds;self.stand=rounds.stand;self.session=rounds.session;self.key=rounds.key
        self.root=_private_dir(Path(projection_root).absolute());self.session.authorize('parser.round.https.journal')
        with self.session.atomic() as db:db.execute('''CREATE TABLE IF NOT EXISTS stand_parser_round_https(scope TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,round_id TEXT NOT NULL,body TEXT NOT NULL,digest TEXT NOT NULL,file_sha TEXT NOT NULL,PRIMARY KEY(scope,source,operator_id,round_id))''')
    def _projection(self,p,a):
        raw=_private_read(self.root/'manifest.json',2*1024*1024);need(digest_bytes(raw)==a['projection_manifest_sha256'],'parser_round_projection_manifest')
        m=load_json(raw);need(type(m) is dict and set(m)==set('format corpus_commit source source_blob source_sha256 split classification owner_egress_approval original_values_or_row_mapping_emitted report files'.split()) and m['format']==PROJECTION and m['classification']=='generated_synthetic_fixture_candidates' and m['owner_egress_approval'] is False and m['original_values_or_row_mapping_emitted'] is False and type(m['report']) is dict and type(m['report'].get('control_or_holdout_projected')) is int and m['report']['control_or_holdout_projected']==0,'parser_round_projection_classification')
        corpus=next(x for x in CORPUS if x[0]==CISCO)
        need((m['corpus_commit'],m['source'],m['source_blob'],m['source_sha256'])==(CORPUS_COMMIT,*corpus),'parser_round_projection_source')
        family=a['family'];need(type(family) is str and re.fullmatch(r'[a-z0-9-]+',family) is not None and type(m['files']) is dict and family in m['files'],'parser_round_projection_family')
        entry=m['files'][family];need(type(entry) is dict and set(entry)=={'file','records','sha256'} and entry['file']==family+'.log' and entry['sha256']==a['projection_file_sha256'] and type(entry['records']) is int and entry['records']>0,'parser_round_projection_file')
        data=_private_read(self.root/entry['file'],16*1024*1024);need(digest_bytes(data)==entry['sha256'] and data.endswith(b'\n') and b'\r' not in data,'parser_round_projection_file')
        rows=data[:-1].split(b'\n');need(len(rows)==entry['records']==len(set(rows)),'parser_round_projection_file')
        selected=[x.encode('utf-8','strict') for x in p['training']];need(len(set(selected))==len(selected) and all(x in rows for x in selected) and a['teaching_digests']==[digest_bytes(x) for x in selected],'parser_round_projection_selected')
        for row in selected:
            name,_,_,header,body=shape(row);need(name==family,'parser_round_projection_family')
            ips=[body['src_ip'],body['dst_ip']]
            if header['host'] and re.fullmatch(r'[0-9.]+',header['host']):ips.append(header['host'])
            need(all(any(x.startswith(net+'.') for net in DOC_NETS) for x in ips),'parser_round_projection_address')
        return content_digest(m)
    def _independent(self,p,a):
        from .cisco_independent_teaching import FORMAT as INDEPENDENT,FAMILIES,DOCS
        raw=_private_read(self.root/'manifest.json',2*1024*1024)
        need(digest_bytes(raw)==a['independent_manifest_sha256'],'parser_round_independent_manifest')
        m=load_json(raw);need(type(m) is dict and set(m)==set('format classification owner_egress_approval provenance seed_fingerprint references files blocked_formats blind_claim'.split()) and m['format']==INDEPENDENT and m['classification']=='independently_authored_synthetic_fixture_candidates' and m['owner_egress_approval'] is False and is_digest(m['seed_fingerprint']) and m['references']==[DOCS] and m['provenance']=='reviewed lexical grammar and independently authored fixture facts, no corpus material','parser_round_independent_classification')
        family=a['family'];need(family in FAMILIES and type(m['files']) is dict and family in m['files'],'parser_round_independent_family')
        entries=m['files'][family];digests=a['independent_file_digests'];suffixes={'training':'.training.log','validation':'.validation.json','blind':'.blind.json','contract':'.contract.json'}
        need(type(entries) is dict and type(digests) is dict and set(entries)==set(digests)==set(suffixes),'parser_round_independent_files')
        loaded={}
        for kind,suffix in suffixes.items():
            entry=entries[kind];need(type(entry) is dict and set(entry)=={'file','records','sha256'} and entry['file']==family+suffix and is_digest(entry['sha256']) and entry['sha256']==digests[kind] and type(entry['records']) is int and entry['records']>0,'parser_round_independent_files')
            data=_private_read(self.root/entry['file'],2*1024*1024);need(digest_bytes(data)==entry['sha256'],'parser_round_independent_files')
            if kind=='training':
                need(data.endswith(b'\n') and b'\r' not in data,'parser_round_independent_training')
                rows=data[:-1].split(b'\n');need(len(rows)==entry['records']==len(set(rows)),'parser_round_independent_training');loaded[kind]=rows
            else:
                rows=load_json(data);need(entry['records']==(1 if kind=='contract' else len(rows)),'parser_round_independent_files');loaded[kind]=rows
        selected=[x.encode('utf-8','strict') for x in p['training']]
        need(len(set(selected))==len(selected) and all(x in loaded['training'] for x in selected) and a['teaching_digests']==[digest_bytes(x) for x in selected] and loaded['validation']==p['controls'] and loaded['blind']==p['blind_controls'] and loaded['contract']==p['owner_contract'],'parser_round_independent_binding')
        for row in selected:
            name,_,_,header,body=shape(row);need(name==family,'parser_round_independent_family')
            ips=[body['src_ip'],body['dst_ip']]
            if header['host'] and re.fullmatch(r'[0-9.]+',header['host']):ips.append(header['host'])
            need(all(any(x.startswith(net+'.') for net in DOC_NETS) for x in ips),'parser_round_independent_address')
        return content_digest(m)
    def _live_projection(self,p,a):
        x=self.rounds._live_projection(p);m=x['manifest']
        need(a['live_manifest_digest']==p['live_projection']['manifest_digest']==content_digest(m) and a['family']==m['family'] and a['origin_receipt_digest']==content_digest(x['origin_receipt']) and a['teaching_digests']==[digest_bytes(t.encode('utf-8','strict')) for t in p['training']] and a['expires_at_ms']<=x['representative']['expires']*1000,'parser_round_https_live_binding')
        return content_digest(m)
    def _validate(self,p,v,a,gate):
        need(type(a) is dict and ((set(a)==FIELDS and a['format']==FORMAT and a['classification']=='synthetic_projected_teaching' and p.get('transport')=='approved_https_projection') or (set(a)==INDEPENDENT_FIELDS and a['format']==INDEPENDENT_FORMAT and a['classification']=='independently_authored_synthetic_teaching' and p.get('transport')=='approved_https_independent') or (set(a)==LIVE_FIELDS and a['format']==LIVE_FORMAT and a['classification']==LIVE_CLASS and p.get('transport')==LIVE_TRANSPORT)) and all(a[k]==x for k,x in self.rounds.identity.items()) and a['round_id']==v['round_id'] and a['task_id']==v['task_id'] and a['original_or_holdout_egress'] is False,'parser_round_https_material_binding')
        need(all(is_digest(a[k]) for k in ('owner_contract_digest','local_controls_digest','egress_policy_digest','https_approval_digest')) and a['owner_contract_digest']==content_digest(p['owner_contract']) and a['local_controls_digest']==_local_digest(p),'parser_round_https_material_binding')
        e,h=_load_approval(gate,a['https_approval_digest']);classification=LIVE_CLASS if p.get('transport')==LIVE_TRANSPORT else 'synthetic_fixture';need(h['policy_digest']==a['egress_policy_digest'] and e['classification']==h['classification']==classification,'parser_round_https_policy')
        need(type(a['expires_at_ms']) is int and gate._now()<a['expires_at_ms']<=min(e['expires_at_ms'],h['expires_at_ms'],p['expires_at_epoch']*1000),'parser_round_https_deadline')
        if a['format']==INDEPENDENT_FORMAT:self._independent(p,a)
        elif a['format']==LIVE_FORMAT:self._live_projection(p,a)
        else:self._projection(p,a)
        self.rounds._binding(v['round_id'],v['round_id'])
        return e,h
    def approve_material(self,rid,body,sha,*,authorize):
        need(authorize is True,'parser_round_https_approval');self.session.authorize('parser.round.https.approve')
        p,v,_=self.rounds._get(rid);need(v['state']=='prepared','parser_round_https_task')
        a=_document(body,sha);gate=_gate(self.rounds,_denied,_denied,_denied);self._validate(p,v,a,gate)
        digest=content_digest(a)
        with self.session.atomic() as db:
            old=db.execute('SELECT body,digest,file_sha FROM stand_parser_round_https WHERE scope=? AND source=? AND operator_id=? AND round_id=?',(*self.key,rid)).fetchone()
            if old:need(load_json(old['body'])==a and old['digest']==digest and old['file_sha']==sha,'parser_round_https_conflict')
            else:db.execute('INSERT INTO stand_parser_round_https VALUES(?,?,?,?,?,?,?)',(*self.key,rid,js(a),digest,sha))
        return {'approval_digest':digest,'round_id':rid,'external_egress':a['classification'],'local_controls_exported':False}
    def _approval(self,rid):
        with self.session.atomic() as db:r=db.execute('SELECT body,digest,file_sha FROM stand_parser_round_https WHERE scope=? AND source=? AND operator_id=? AND round_id=?',(*self.key,rid)).fetchone()
        need(r is not None,'parser_round_https_approval_missing');a=load_json(r['body']);need(content_digest(a)==r['digest'] and is_digest(r['file_sha']),'parser_round_https_integrity');return a,r['digest']
    def _account(self,gateway,p,e):
        q=p['shared_quota'];plan=e['plan'];need(all(type(q[k]) is int and q[k]>0 for k in ('max_concurrent','max_calls','max_input_tokens','max_output_tokens')) and q['max_concurrent']<=plan['max_concurrent'] and q['max_calls']<=e['max_handoffs'] and q['max_input_tokens']<=e['max_input_total'] and q['max_output_tokens']<=e['max_output_total'] and q['max_cost']==e['max_cost'],'parser_round_https_account')
        buckets=(('provider',resource(e['account_id'])),('tenant',self.stand.scope['tenant_id']),('payer',e['payer']))
        with self.session.atomic() as db:
            rows=[_limit_row(db,gateway,n,k) for n,k in buckets];transition=_transition_row(db,self.rounds,e)
            if transition:
                a,receipt,_=transition
                need(q==a['provider_quota'] and all(rows[i] is not None and rows[i]['revision']==1 and load_json(rows[i]['body'])==q for i in (0,2)) and rows[1] is not None and rows[1]['revision']==receipt['new_revision'] and load_json(rows[1]['body'])==a['new_tenant_limits'],'parser_round_https_account_conflict')
            elif all(x is None for x in rows):
                for n,k in buckets:gateway.set_limits(n,k,Limits(**q),expected_revision=0)
            else:need(all(x is not None and x['revision']==1 and load_json(x['body'])==q for x in rows),'parser_round_https_account_conflict')
    def run(self,rid,secret_directory,*,authorize_https,trace_capture=None):
        """Explicit approved provider composition; never called by normal worker."""
        need(authorize_https is True and (trace_capture is None or callable(trace_capture)),'parser_round_https_approval');self.session.authorize('parser.round.https.run')
        p,v,plan_sha=self.rounds._get(rid)
        if v['state']!='prepared':return self.rounds.status(rid)
        a,adigest=self._approval(rid);bridge=self.rounds.bridge
        bind,data,peers,contract=self.rounds._binding(rid,rid)
        with self.session.atomic() as db:r=bridge._row(db,rid)
        need(r and r[0]=={**bind,'budget':p['budget']},'parser_round_https_task')
        br=r[1]
        if br['state']!='prepared':
            self.rounds._save(p,v,state='staged' if br['state']=='staged' else 'needs_reconcile',candidate_digest=br['candidate_digest'],proof=br['proof'],transport_trace=br['trace'],reason=None if br['state']=='staged' else 'parser_round_https_unconfirmed');return self.rounds.status(rid)
        gate=_gate(self.rounds,_denied,_denied,_denied);ep,ha=self._validate(p,v,a,gate)
        b=p['budget'];plan=ep['plan'];need(b['max_output_tokens']<=plan['max_completion_tokens'] and b['max_input_tokens']+b['max_output_tokens']<=plan['context_tokens'],'parser_round_https_context')
        end=min(a['expires_at_ms']//1000,bind['evidence_expires'],now()+b['lease_seconds']);need(now()+ha['timeout_seconds']+5<end,'parser_round_https_deadline')
        br=bridge._save(r[0],br,state='started',reason=None)
        try:
            with bridge._domain(bind,data,peers,contract) as domain,ResearchMaterial(self.stand.root/'parser-round-https-material.db',self.stand.scope) as material:
                task=self.stand.ready_parser(br['task_id'],domain);tid=task['task_id'];tr={'kind':'task','id':tid,'scope':self.stand.scope}
                def current():
                    approved,digest=self._approval(rid);need(approved==a and digest==adigest,'parser_round_https_integrity');self._validate(p,v,a,gate)
                def origin(binding):
                    current();return {k:binding[k] for k in ('scope','source','operator_id','case_id','classification','origin_manifest_digest','plan_sha256','suite_sha256')} if binding['case_id']==op(['parser-round',rid]) and binding['origin_manifest_digest']==adigest and binding['plan_sha256']==plan_sha and binding['suite_sha256']==a['local_controls_digest'] and binding['task_ref']==tr else None
                def grant(binding):return material.grant(binding['task_ref'],binding['route_ref'],'parser')
                def context(request,binding):
                    current();env=material.context(request);view=env['view'];encoded=canonical_json(view)
                    need(all(canonical_json(x['raw']) not in encoded for x in p['controls']+p['blind_controls']),'parser_round_https_withheld')
                    if p.get('transport')==LIVE_TRANSPORT:
                        x=self.rounds._live_projection(p);r=x['representative'];raw=self.stand.read_failed_input(r['observation_id'],r['attempt'],authorize_material=lambda q:content_digest(q['feedback_ref'])==r['feedback_digest']);need(canonical_json(raw) not in encoded,'parser_round_https_live_original')
                    for h in view['history']:
                        if h.get('tool_id')=='parser.probe' and h.get('observation',{}).get('material') is not None:
                            mat=h['observation']['material'];need(mat['sample'] in p['training'] and mat['owner_contract']==p['owner_contract'],'parser_round_https_teaching')
                    return {'task_ref':request.task_ref,'route_ref':request.route_policy_ref,'context_ref_digest':content_digest(request.context_ref),'category':'synthetic'}
                gate.origin_reader=origin;gate.grant_reader=grant;gate.context_reader=context
                class TracedProvider(ApprovedHTTPSProvider):
                    def __call__(self,request):
                        began=time.monotonic_ns()
                        try:return super().__call__(request)
                        finally:
                            if trace_capture is not None and callable(getattr(trace_capture,'record_latency',None)):trace_capture.record_latency(request.call_id,(time.monotonic_ns()-began)//1000000)
                provider=TracedProvider(gate,material,approval_digest=a['https_approval_digest'],secret_directory=secret_directory,authorize_https=True)
                scheduler=Scheduler(self.session,{'research':1});key=resource(ep['account_id']);gateway=ModelGateway(self.session,scheduler,providers={key:provider},context_access=provider.access,platform_admin=True,lease_seconds=ha['timeout_seconds']+20)
                self._account(gateway,p,ep)
                q=p['shared_quota'];route_limits=Limits(1,min(b['model_calls'],q['max_calls']),min(b['model_calls']*b['max_input_tokens'],q['max_input_tokens']),min(b['model_calls']*b['max_output_tokens'],q['max_output_tokens']),q['max_cost'])
                route=gateway.install_route(RoutePolicy(uid(),'parser',key,ep['model'],ep['route_kind'],ep['payer'],('synthetic',),route_limits,customer_authorized=True))
                workflow=LocalWorkflow(self.session,scheduler,gateway)
                material.authorize_task(tr,route,'parser',synthetic_authorized=True,available_until=timestamp(datetime.fromtimestamp(end,timezone.utc)))
                try:
                    gate.bind({'format':BINDING,**self.rounds.identity,'policy_digest':a['egress_policy_digest'],'case_id':op(['parser-round',rid]),'task_ref':tr,'route_ref':route,'domain':'parser','classification':ep['classification'],'origin_manifest_digest':adigest,'plan_sha256':plan_sha,'suite_sha256':a['local_controls_digest'],'expires_at_ms':end*1000},authorize=True)
                    worker=self.stand.store.session(self.stand.scope,uid(),roles=('worker','domain'),domain='parser');pol=_Policy(tr,worker.principal_id,self.session.principal_id,route,domain)
                    admission=scheduler.start(tid,uid(),expected_revision=task['revision'],operation_id=uid(),ttl_seconds=end-now(),executor_id=worker.principal_id)
                    class EgressBridge(ResearchBridge):
                        def _prepare(self,ctx):
                            request,aid=super()._prepare(ctx)
                            # Never promise a provider timeout beyond the current
                            # retained evidence/approval lease. The F04 request is
                            # fenced before reserve; do not extend it mid-case.
                            until=timestamp(datetime.fromtimestamp(end,timezone.utc))
                            if request.deadline>until:raise EngineWait('input.expired')
                            try:allowed=self.provider.before_intent(request)
                            except EgressError:raise EngineError('policy.denied') from None
                            if not allowed['allowed']:raise EngineWait('resource.quota_exhausted')
                            return request,aid
                    rb=EgressBridge(workflow,material,domain,admission,route,provider,policy=pol,max_input_tokens=b['max_input_tokens'],max_output_tokens=b['max_output_tokens'])
                    lim=EngineLimits(max_model_calls=b['model_calls'],max_tool_calls=b['tool_calls'],max_parallel_reads=1,context_results=b['context_results'],context_evidence=b['context_evidence'],max_corrections=b['max_corrections'])
                    engine=AgentEngine(worker,domain,rb,policy=pol,limits=lim)
                    remaining=b['max_steps']
                    while remaining>0:
                        steps=min(64,remaining) if trace_capture is None else 1
                        try:workflow.run_engine(engine,tid,admission,max_steps=steps)
                        except BaseException:
                            if trace_capture is not None:
                                try:trace_capture(self.session,material,domain,tr,route,workflow,gateway,p,ep,ha)
                                except Exception:pass
                            raise
                        if trace_capture is not None:trace_capture(self.session,material,domain,tr,route,workflow,gateway,p,ep,ha)
                        remaining-=steps
                        if self.session.get_task(tid)['state'] not in ('RUNNING','VALIDATING','VALIDATED'):break
                    task=self.session.get_task(tid);cp=(self.session.get_checkpoint(tid) or {}).get('checkpoint',{'outcomes':[],'model_calls':0,'tool_calls':0});projection=workflow.reconcile(tid)
                    witness=_witness(self.session,domain,material,route,tr,cp,history_limit=b['model_calls'])
                    trace={'provider_calls_recorded':len(projection['calls']),'model_calls_recorded':cp['model_calls'],'tool_calls':cp['tool_calls'],'tools':witness['tools'],'feedback':[x for x in witness['tools'] if x['tool']=='parser.report_feedback' and x['status']=='success'],'trace_digest':content_digest(witness),'account_possible_handoffs':gate.status()['possible_handoffs']}
                    if task['state']!='SUCCEEDED':changes={'state':'blocked' if task['state'] in ('WAIT_INPUT','BLOCKED','FAILED') and all(x['state']=='settled' for x in projection['calls']) else 'needs_reconcile','reason':'parser_round_https_not_terminal','trace':trace}
                    else:
                        need(all(x['state']=='settled' for x in projection['calls']) and not self.session.list_pending_effects(tid) and len(task['result_refs'])==1,'parser_round_https_unsettled')
                        candidate=task['result_refs'][0];rule=domain.rule_for_candidate(tid,candidate);current();proof=bridge._native_proof(bind,rule,peers,data);current()
                        changes={'state':'staged' if proof['passed'] else 'blocked','reason':'independent_parser_proof' if proof['passed'] else 'independent_parser_failed','candidate_ref':candidate,'candidate_digest':content_digest(rule),'proof':proof,'trace':trace}
                finally:material.revoke_task(tid)
            br=bridge._save(r[0],br,**changes)
        except Exception:br=bridge._save(r[0],br,state='needs_reconcile',reason='parser_round_https_unconfirmed')
        self.rounds._save(p,v,state=br['state'],candidate_digest=br['candidate_digest'],proof=br['proof'],reason=br['reason'],transport_trace=br['trace']);return self.rounds.status(rid)
