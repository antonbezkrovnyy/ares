#!/usr/bin/env python3
"""Owner-only hosted real NeuralDeep E2E; authored synthetic input, closed metrics only."""
import argparse,hashlib,http.client,importlib.util,json,os,re,socket,stat,subprocess,sys,time
from pathlib import Path
from uuid import uuid4
REPO=Path(__file__).resolve().parents[1]
ACCOUNT={'max_concurrent':12,'requests_per_minute':120,'context_tokens':138000,'max_completion_tokens':16384}
TASK={'model_calls':120,'tool_calls':240,'deadline_seconds':3600,'timeout_seconds':900}
INPUT_RATE=10;COPIES=6;SOURCE='synthetic.audit';OWNER='antonbezkrovnyy';BRANCH='refs/heads/integration/next-acceptance';REPO_NAME='antonbezkrovnyy/ares'
INITIAL=(b'{"kind":"ares-e2e-json","sensor":"PRIVATE_E2E_ALPHA","reading":17,"state":"ready"}',b'ARES-E2E-TEXT::sensor=PRIVATE_E2E_BETA::reading=17::state=ready')
REPEAT=(b'{"kind":"ares-e2e-json","sensor":"PRIVATE_E2E_ALPHA_REPEAT","reading":29,"state":"ready"}',b'ARES-E2E-TEXT::sensor=PRIVATE_E2E_BETA_REPEAT::reading=29::state=ready')
KNOWN=(b'2026-03-10T13:15:00+03:00 user=PRIVATE_E2E_KNOWN op=read object=doc-12 bytes=2048',b'2026-03-10T13:15:00+03:00 user=PRIVATE_E2E_KNOWN_REPEAT op=read object=doc-12 bytes=4096')
SERVICES={'vector','ingress','dashboard','snapshot-anchor','live-parser','stand-control','nats','k01-db','temporal-db','temporal'}
EXTRA={'operator','k01-setup','k01-research','temporal-bootstrap','temporal-schema','temporal-namespace','vector-buffer-metrics','vector-buffer-check','vector-buffer-init'}
# The test runner's stream is not the whole process stdout: service tests emit
# operational heartbeat/ready JSON during successful tests. Suppress those
# closed (but irrelevant) records too, so the sole wire reply is the aggregate.
FAKE_NATIVE_PREFLIGHT="""import contextlib,io,json,unittest
names=['test_stand_live_service','test_stand_live_detached','test_live_raw_category','test_provider_egress_gate','test_provider_https_transport','test_runtime_parser_overlay']
with contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
    r=unittest.TextTestRunner(stream=io.StringIO()).run(unittest.defaultTestLoader.loadTestsFromNames(names))
assert r.wasSuccessful() and not r.skipped and r.testsRun>0
print(json.dumps({'fake_native_tests_passed':r.testsRun}))
"""
PREPARE_STEPS=frozenset(('workspace','listeners','stand_init','project_identity','k01_init','control_init','pilot_config','image_install','fake_native_preflight','stand_start','operator_init','k01_provision','control_provision','sample_prepare','baseline_admit','baseline_activate','horizon_activate','origin_info','origin_approve','namespace_receipt','prepared_receipt'))
class CIError(ValueError):pass
def need(ok,code):
    if not ok:raise CIError(code)
def wire(x):return json.dumps(x,sort_keys=True,separators=(',',':')).encode('ascii')
def sha(x):return hashlib.sha256(x).hexdigest()
def private(path):
    s=path.lstat();need(stat.S_ISDIR(s.st_mode) and s.st_uid==os.getuid() and not s.st_mode&0o077,'private_workspace')
def save(path,doc):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:f.write(wire(doc));f.flush();os.fsync(f.fileno())
def read(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(f.fileno());need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==os.getuid() and not s.st_mode&0o077 and s.st_size<=65536,'private_receipt');return json.load(f)
def public_plan():
    return {'mode':'actual_manual_synthetic_parser_e2e','initial_unknowns':2*COPIES,'formats':2,'repeat_parser_only':2*COPIES,'known_full_examples':2,'rate_events_per_second':INPUT_RATE,'account':ACCOUNT,'per_task':TASK,'max_initial_tasks':2*COPIES,'max_model_calls':2*COPIES*TASK['model_calls'],'max_possible_handoffs':2*COPIES*TASK['model_calls'],'normalization_taxonomy_learning_gate':False,'real_provider_calls_in_dry_run':0}
def owner_context(commit):
    need(re.fullmatch(r'[a-f0-9]{40}',commit) is not None and os.getenv('GITHUB_SHA')==commit and os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('RUNNER_ENVIRONMENT')=='github-hosted' and os.getenv('GITHUB_REPOSITORY')==REPO_NAME and os.getenv('GITHUB_REF')==BRANCH and os.getenv('GITHUB_EVENT_NAME')=='workflow_dispatch' and os.getenv('GITHUB_RUN_ATTEMPT')=='1' and os.getenv('GITHUB_ACTOR')==OWNER and os.getenv('GITHUB_TRIGGERING_ACTOR')==OWNER,'manual_owner_context')
def burst(port,rows,*,clock=time.monotonic,sleep=time.sleep,connect=socket.create_connection):
    # One TCP stream, exact inter-frame pacing; repeated bytes intentionally separate deliveries.
    with connect(('127.0.0.1',port),timeout=10) as conn:
        next_at=clock()
        for row in rows:
            sleep(max(0,next_at-clock()));conn.sendall(row+b'\n');next_at=clock()+1/INPUT_RATE
    return len(rows)
def interleave(pair):return [pair[i%2] for i in range(2*COPIES)]
def digests():return {'initial':[sha(x) for x in INITIAL],'repeat':[sha(x) for x in REPEAT],'known':[sha(x) for x in KNOWN]}

# Read-only aggregate in the actual no-network snapshot-anchor container. No
# raw, model response, candidate, unredacted trace, key or ID is returned.
READBACK=r'''
import json,sqlite3,sys
from bisect import bisect_right
from pathlib import Path
from ares_core.contracts import canonical_json
from ares_core.transport_provenance import checked_provenance
root=Path('/var/lib/ares');c=json.loads((root/'stand.json').read_bytes());scope=canonical_json(c['scope']);key=scope.decode();source=c['source'];wanted=json.load(sys.stdin)
def connect(name):
 d=sqlite3.connect((root/name).as_uri()+'?mode=ro',uri=True,timeout=5);d.execute('PRAGMA query_only=ON');d.execute('BEGIN');return d
def table(db,name):return db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",(name,)).fetchone() is not None
def count(db,sql,args=()):return db.execute(sql,args).fetchone()[0]
def grouped(db,sql,args=()):return dict(db.execute(sql,args).fetchall())
rt=connect('runtime.db');st=connect('state.db')
def rows(d):return rt.execute('SELECT id,outcome,active_attempt FROM obs WHERE scope=? AND source=? AND digest=?',(scope,source,d)).fetchall()
initial=[rows(d) for d in wanted['initial']];rep=[rows(d) for d in wanted['repeat']];known=[rows(d) for d in wanted['known']];ids=[v[0] for group in initial for v in group];all_obs=count(rt,'SELECT count(*) FROM obs WHERE scope=? AND source=?',(scope,source))
preview=table(rt,'parser_preview_attempt');ready_rep=[]
for grp in rep:
 ready_rep.append(sum(1 for oid,out,attempt in grp if preview and attempt==1 and out=='unknown_format' and count(rt,"SELECT count(*) FROM parser_preview_attempt WHERE observation=? AND state='unique_match' AND json_extract(body,'$.present_captures')>0",(oid,))==1))
exists=table(st,'stand_live_raw_candidate');states={};staged=0;feedback=set();tasks=set();published=[0,0];published_parsers=set();tool_calls=trace_verified=feedback_tools=0
for index,grp in enumerate(initial):
 for oid,out,attempt in grp:
  f=st.execute('SELECT feedback FROM k06_occurrences WHERE scope=? AND observation=? AND revision=1',(key,oid)).fetchone()
  if f:
   feedback.add(f[0]);t=st.execute("SELECT task FROM k06_work WHERE scope=? AND feedback=? AND domain='parser'",(key,f[0])).fetchone()
   if t:tasks.add(t[0])
  if exists:
   row=st.execute('SELECT receipt FROM stand_live_raw_candidate WHERE scope=? AND source=? AND observation=? AND attempt=1',(key,source,oid)).fetchone()
   if row:
    r=json.loads(row[0]);state=r['state'];assert state in ('intent','prepared','started','staged','blocked','needs_reconcile');states[state]=states.get(state,0)+1
    if state=='staged':
     assert r['proof']['capture_semantics_verified'] is False;staged+=1
    trace=r.get('trace') or {};trace_verified+=int(trace.get('witness_verified') is True);tool_calls+=trace.get('tool_calls_recorded') or 0;feedback_tools+=trace.get('feedback_count') or 0
  if table(st,'stand_live_provisional'):
   row=st.execute('SELECT body FROM stand_live_provisional WHERE scope=? AND source=? AND observation=? AND attempt=1',(key,source,oid)).fetchone()
   if row:
    p=json.loads(row[0]);assert p['capture_semantics_verified'] is False and p['independent_controls_passed'] is False
    if p['state']=='provisional_published':published[index]+=1;published_parsers.add(json.dumps(p['parser'],sort_keys=True))
calls=st.execute('SELECT call_id,task_id,state,request,result FROM f04_call WHERE scope=?',(key,)).fetchall() if table(st,'f04_call') else []
settled_ids=set();call_tasks=set();per_task={};input_tokens=output_tokens=0;states_calls={};budget_ok=True;usage_complete=True
for call,task,state,request,result in calls:
 states_calls[state]=states_calls.get(state,0)+1;call_tasks.add(task);per_task[task]=per_task.get(task,0)+1;req=json.loads(request)
 budget_ok &= req['data_categories']==['live_raw_teaching'] and req['estimated_input_tokens']+req['estimated_output_tokens']<=138000 and 0<req['estimated_output_tokens']<=16384 and req['requested_model']=='qwen4-unlim-xl'
 if state=='settled':
  settled_ids.add(call);r=json.loads(result);a=r.get('actual_input_tokens');b=r.get('actual_output_tokens')
  if type(a) is int and type(b) is int and a>=0 and b>=0:input_tokens+=a;output_tokens+=b
  else:usage_complete=False
# Exact latest F02 UNKNOWN effect only, joined to its F04 operation.
# Group by closed provenance stage/category/status class, never IDs or body.
transport={};unknown_without_provenance=0
if table(st,'f04_call') and table(st,'f02_history'):
 for cid,operation,tid in st.execute("SELECT call_id,operation_id,task_id FROM f04_call WHERE scope=? AND state='unknown'",(key,)):
  r=st.execute("SELECT value FROM f02_history WHERE scope=? AND kind='effect' AND id=? ORDER BY revision DESC LIMIT 1",(key,operation)).fetchone()
  effect=json.loads(r[0]) if r else {};ev=effect.get('evidence') or {};req=effect.get('request') or {}
  p=checked_provenance(ev.get('transport_provenance')) if effect.get('state')=='UNKNOWN' and effect.get('task_id')==tid and effect.get('effect_id')==operation and req.get('call_id')==cid and ev.get('reason_code')=='effect.unknown' else None
  if p is None:unknown_without_provenance+=1;continue
  tag=':'.join((p['stage'],p['category'],p.get('status_class','none')));transport[tag]=transport.get(tag,0)+1
else:unknown_without_provenance=states_calls.get('unknown',0)
hands=st.execute('SELECT call_id,recorded_at_ms FROM provider_egress_handoff WHERE scope=? ORDER BY recorded_at_ms',(key,)).fetchall() if table(st,'provider_egress_handoff') else []
stamps=[r[1] for r in hands];rolling=max((i+1-bisect_right(stamps,t-60000) for i,t in enumerate(stamps)),default=0)
plan=None;slot_cap=None;campaign_cap=None;campaign_tokens=None;ledger_call_cap=None
if table(st,'provider_egress_policy'):
 p=st.execute('SELECT body FROM provider_egress_policy WHERE scope=? AND source=?',(key,source)).fetchone()
 if p:
  p=json.loads(p[0]);plan=p['plan'];campaign_cap=p['max_handoffs'];campaign_tokens=[p['max_input_total'],p['max_output_total']]
  if table(st,'f04_limit'):
   cap=st.execute("SELECT body FROM f04_limit WHERE installation=? AND dimension='provider' AND bucket=?",(c['scope']['installation_id'],'egress.'+p['account_id'])).fetchone()
   if cap:
    cap=json.loads(cap[0]);slot_cap=cap['max_concurrent'];ledger_call_cap=cap['max_calls']
claimed_jobs=count(st,"SELECT count(*) FROM stand_live_parser_job WHERE scope=? AND source=? AND state='claimed'",(key,source)) if table(st,'stand_live_parser_job') else 0
active_count=count(rt,'SELECT count(*) FROM parser_preview_active WHERE scope=? AND source=?',(scope,source)) if table(rt,'parser_preview_active') else 0
exports=count(rt,'SELECT count(*) FROM parser_preview_operation WHERE scope=? AND source=?',(scope,source)) if table(rt,'parser_preview_operation') else 0
out={'observations':all_obs,'initial_rows':[len(g) for g in initial],'initial_unknown':[sum(out=='unknown_format' and att==1 for _,out,att in g) for g in initial],'repeat_rows':[len(g) for g in rep],'repeat_hot_unique':ready_rep,'known_complete':[sum(out=='complete' and att==1 for _,out,att in g) for g in known],'distinct_feedback':len(feedback),'distinct_parser_tasks':len(tasks),'candidate_states':states,'claimed_jobs':claimed_jobs,'staged':staged,'published_per_format':published,'distinct_published_parsers':len(published_parsers),'active_overlay_count':active_count,'runtime_export_operations':exports,'trace_verified_tasks':trace_verified,'tool_calls':tool_calls,'feedback_tools':feedback_tools,'call_states':states_calls,'unknown_transport_categories':transport,'unknown_without_provenance':unknown_without_provenance,'model_calls':len(calls),'tasks_with_calls':len(call_tasks),'all_calls_initial_tasks':call_tasks<=tasks,'max_calls_per_task':max(per_task.values(),default=0),'possible_handoffs':len(hands),'handoffs_exact_settled':{x[0] for x in hands}==settled_ids,'rolling_possible_handoffs_60s':rolling,'provider_plan':plan,'provider_slot_cap':slot_cap,'campaign_handoff_cap':campaign_cap,'campaign_token_caps':campaign_tokens,'ledger_call_cap':ledger_call_cap,'request_budgets_valid':bool(budget_ok),'settled_usage_complete':usage_complete,'settled_input_tokens':input_tokens,'settled_output_tokens':output_tokens,'semantic_claim':False}
print(json.dumps(out,sort_keys=True,separators=(',',':')));st.close();rt.close()
'''

def initial_ready(v):return v['initial_rows']==[COPIES,COPIES] and v['initial_unknown']==[COPIES,COPIES] and v['known_complete']==[1,0] and v['observations']==2*COPIES+1 and v['model_calls']==0
def terminal_ready(v):
    need(v.get('semantic_claim') is False,'semantic_claim_forbidden')
    if v['candidate_states'].get('needs_reconcile',0) or v['call_states'].get('unknown',0):raise CIError('uncertain_provider_effect_no_retry')
    states=v['candidate_states'];terminal=states.get('staged',0)+states.get('blocked',0)
    if terminal<2*COPIES:return False
    need(terminal==2*COPIES and v['distinct_feedback']==2*COPIES and v['distinct_parser_tasks']==2*COPIES and v['tasks_with_calls']==2*COPIES,'distinct_occurrence_execution')
    need(v['all_calls_initial_tasks'] and 0<v['model_calls']<=2*COPIES*TASK['model_calls'] and v['max_calls_per_task']<=TASK['model_calls'] and v['call_states'].get('settled',0)>0 and sum(v['call_states'].get(k,0) for k in ('settled','released'))==v['model_calls'] and v['handoffs_exact_settled'] and v['possible_handoffs']>0 and v['settled_usage_complete'] and v['settled_input_tokens']>0,'actual_provider_accounting')
    need(v['provider_plan']==ACCOUNT and v['provider_slot_cap']==ACCOUNT['max_concurrent'] and v['campaign_handoff_cap']==2*COPIES*TASK['model_calls']==v['ledger_call_cap'] and v['campaign_token_caps']==[2*COPIES*TASK['model_calls']*(ACCOUNT['context_tokens']-ACCOUNT['max_completion_tokens']),2*COPIES*TASK['model_calls']*ACCOUNT['max_completion_tokens']] and v['possible_handoffs']<=v['campaign_handoff_cap'] and v['rolling_possible_handoffs_60s']<=ACCOUNT['requests_per_minute'] and v['request_budgets_valid'],'provider_limits')
    need(v['staged']>=2 and v['trace_verified_tasks']>=2 and v['tool_calls']>0,'actual_candidate_trace')
    return all(x>=1 for x in v['published_per_format']) and v['distinct_published_parsers']>=2 and v['active_overlay_count']==1 and v['runtime_export_operations']>=2

def repeat_ready(v,before):
    need(v.get('semantic_claim') is False,'semantic_claim_forbidden')
    need(v['model_calls']==before['model_calls'] and v['possible_handoffs']==before['possible_handoffs'],'repeat_dispatched_model')
    return v['repeat_rows']==[COPIES,COPIES] and v['repeat_hot_unique']==[COPIES,COPIES] and v['known_complete']==[1,1] and v['observations']==4*COPIES+2

class Harness:
    def __init__(self,workspace,commit):
        self.workspace=workspace;self.root=workspace/'stand';self.commit=commit;self.env={k:v for k,v in os.environ.items() if k in {'PATH','HOME','USER','LOGNAME','LANG','LC_ALL','DOCKER_CONFIG','XDG_RUNTIME_DIR'}}
        self.step=None;self.project=None;self.port=None;self.token=None;self.last=None;self.peak_sampled_dispatched=0;self.peak_claimed=0
    def call(self,*args,data=None,timeout=1800,check=True):
        try:p=subprocess.run(args,cwd=REPO,env=self.env,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=timeout,check=False,**({'input':data} if data is not None else {'stdin':subprocess.DEVNULL}))
        except (OSError,subprocess.TimeoutExpired):raise CIError('command_unavailable') from None
        if check:need(p.returncode==0,'command_failed')
        return p.stdout if check else p.returncode
    def stand(self,action,*args,**kw):return self.call('sh','scripts/stand.sh',action,str(self.root),*args,**kw)
    def pg(self,action,*args,**kw):return self.call(sys.executable,'scripts/stand-k01.py',action,str(self.root),*args,**kw)
    def ctl(self,action,*args,**kw):return self.call(sys.executable,'scripts/stand-control.py',action,str(self.root),*args,**kw)
    def pilot(self,action,*args,**kw):return self.call(sys.executable,'scripts/stand-pilot.py',action,str(self.root),'--delivery-v2','--disk-buffer',*(() if action in ('configure','activate-horizon') else ('--control-profile',)),*args,**kw)
    def docker(self,*args,**kw):return self.call('docker',*args,**kw)
    def identities(self,*,running=True):
        rows=self.docker('ps',*(() if running else ('-a',)),'--no-trunc','--filter','label=com.docker.compose.project='+self.project,'--format','{{.Label "com.docker.compose.service"}} {{.ID}}').decode().splitlines();pairs=[x.split() for x in rows]
        need(all(len(a)==2 and re.fullmatch(r'[0-9a-f]{64}',a[1]) for a in pairs),'container_identity');d=dict(pairs);need(len(d)==len(pairs) and set(d)<=SERVICES|EXTRA,'project_services');return d
    def readback(self):
        ids=self.identities();need('snapshot-anchor' in ids,'snapshot_anchor_missing');raw=self.docker('exec','-i',ids['snapshot-anchor'],'python','-c',READBACK,data=wire(digests()),timeout=20);v=json.loads(raw);need(v.get('semantic_claim') is False,'readback_shape');self.last=v;self.peak_sampled_dispatched=max(self.peak_sampled_dispatched,v['call_states'].get('dispatched',0));self.peak_claimed=max(self.peak_claimed,v['claimed_jobs']);return v
    def wait(self,predicate,seconds):
        end=time.monotonic()+seconds
        while time.monotonic()<end:
            try:v=self.readback()
            except (CIError,ValueError,TypeError,KeyError):time.sleep(2);continue
            if predicate(v):return v
            time.sleep(2)
        raise CIError('acceptance_deadline')
    def dashboard(self,expected,*,refresh_token=False):
        if refresh_token or self.token is None:self.token=self.pilot('url').decode().strip().split('#',1)[1]
        deadline=time.monotonic()+90
        while time.monotonic()<deadline:
            try:
                c=http.client.HTTPConnection('127.0.0.1',8765,timeout=5)
                try:c.request('GET','/api/snapshot',headers={'Authorization':'Bearer '+self.token});r=c.getresponse();body=r.read(8*1024*1024)
                finally:c.close()
                if r.status!=200:time.sleep(1);continue
                need(b'PRIVATE_E2E_' not in body,'dashboard_raw_exposed');s=json.loads(body)['snapshot'];d=s['dashboard_details'];p=d['parser_preview'];m=s['model_accounting']
                need(p['parser_only'] is True and p['normalization_authority'] is False and p['provisional'] is True,'dashboard_semantic_claim')
                if s['runtime']['retirement']['accepted_lifetime']==expected['observations'] and p['hot_attempts_by_state'].get('unique_match',0)>=sum(expected['repeat_hot_unique']) and m['call_states'].get('settled',0)==expected['call_states'].get('settled',0) and s['runtime']['export']['confirmed_current_interpretations']>=sum(expected['known_complete']):return True
            except (OSError,ValueError,KeyError,TypeError):pass
            time.sleep(1)
        raise CIError('dashboard_readback_unconfirmed')
    def knowledge_status(self):
        end=time.monotonic()+90
        while time.monotonic()<end:
            try:
                v=json.loads(self.pg('research','verify'));need(v.get('backend')=='postgres' and v.get('binding')=='verified','knowledge_binding_unconfirmed');return True
            except (CIError,ValueError,TypeError,KeyError):time.sleep(1)
        raise CIError('knowledge_binding_unconfirmed')
    def control_status(self,namespace):
        end=time.monotonic()+90
        while time.monotonic()<end:
            try:
                v=json.loads(self.ctl('status').decode().strip().splitlines()[-1]);p=v['control']['latest_recorded'] or {}
                if v['temporal']==namespace and p.get('recorded_polls',0)>=1 and p.get('stopped') is False:return True
            except (CIError,ValueError,KeyError,TypeError):pass
            time.sleep(1)
        raise CIError('control_readback_unconfirmed')

def prepare(h):
    h.step='workspace'
    h.workspace.mkdir(mode=0o700);private(h.workspace)
    need(not os.environ.get('PARSER_AI_API_KEY') and not os.environ.get('ARES_MODEL_API_KEY'),'prepare_secret_present')
    # Local loopback sockets only, refuse any existing dashboard/collector listener.
    h.step='listeners'
    with socket.socket() as s:s.bind(('127.0.0.1',8765))
    with socket.socket() as s:
        s.bind(('127.0.0.1',0));h.port=s.getsockname()[1]
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as u:u.bind(('127.0.0.1',h.port))
    h.step='stand_init';h.stand('init');h.step='project_identity';spec=importlib.util.spec_from_file_location('ci_pilot',REPO/'scripts/stand-pilot.py');P=importlib.util.module_from_spec(spec);spec.loader.exec_module(P);h.project,_=P.installation(h.root);P.engine(h.env)
    for what in ('ps','volume','network'):
        command=('ps','-a') if what=='ps' else (what,'ls')
        need(not h.docker(*command,'--filter','label=com.docker.compose.project='+h.project,'-q').strip(),'project_collision')
    save(h.workspace/'owned.json',{'project':h.project,'commit':h.commit,'port':h.port})
    h.step='k01_init';h.pg('init')
    broker={'max_messages':100000,'max_bytes':134217728,'max_message_bytes':524288,'max_age':604800,'duplicate_window':120,'replicas':1,'max_deliver':5,'max_ack_pending':32,'max_consumers':32,'max_waiting':32,'ack_wait':30,'retry_delay':1,'max_retry_delay':60,'io_timeout':5,'fetch_timeout':1};bp=h.root/'broker-policy.json';save(bp,broker)
    h.step='control_init';h.ctl('init','--collect-poll-seconds','1','--collect-limit','32','--temporal-poll-seconds','3','--max-ticks','64','--activity-timeout-seconds','780','--docker-stop-seconds','900','--retention-seconds','86400','--publish-limit','8','--broker-policy',str(bp),'--broker-policy-sha256',sha(bp.read_bytes()))
    h.step='pilot_config';h.pilot('configure','--source',SOURCE,'--listen','127.0.0.1','--port',str(h.port),'--batch-rows','1','--frame-bytes','4096','--idle-seconds','1','--http-timeout-seconds','60','--retry-attempts','20','--approve-local-processing','--approve-persistent-raw-buffer','--vector-disk-bytes','268435488','--disk-headroom-bytes','268435456','--vector-shutdown-seconds','10','--docker-stop-seconds','15')
    h.step='image_install';h.pilot('install',timeout=3600)
    h.step='fake_native_preflight'
    verified=json.loads(h.docker('run','--rm','--pull','never','--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges:true','--user','65532:65532','--tmpfs','/tmp:rw,noexec,nosuid,nodev,size=128m,mode=1777','--env','PYTHONPATH=/opt/ares/tests','--entrypoint','python',h.project+'-operator','-c',FAKE_NATIVE_PREFLIGHT,timeout=900));need(type(verified['fake_native_tests_passed']) is int and verified['fake_native_tests_passed']>0,'fake_native_preflight')
    h.step='stand_start';h.stand('start');h.step='operator_init';h.stand('operator','init','--demo-policy','--source',SOURCE,'--ttl-seconds',str(TASK['deadline_seconds']))
    h.step='k01_provision';h.pg('provision','--approve-fresh-k01');h.step='control_provision';h.ctl('provision','--approve-fresh-temporal')
    h.step='sample_prepare';h.stand('sample-prepare');h.step='baseline_admit';sample='/var/lib/ares/synthetic-sample';bundle=json.loads(h.stand('operator','admit-native','--rules',sample+'/rules-kv.json','--examples',sample+'/controls-kv.json'))['bundle_id'];h.step='baseline_activate';h.stand('operator','activate-native','--bundle-id',bundle,'--expected-bundle-id','none','--operation-id',str(uuid4()))
    h.step='horizon_activate';h.pilot('activate-horizon','--delivery-horizon-seconds','7200','--clock-skew-seconds','5','--min-completed-age-seconds','7200','--max-tombstones','128','--approve-v2-expiring-delivery-horizon','--approve-discard-unexported-complete')
    h.step='origin_info';info=json.loads(h.pilot('live-origin-info'));expiry=int(time.time())+TASK['deadline_seconds']+1800
    origin={'format':'ares.runtime.live-origin.policy/1.0.0',**{k:info[k] for k in ('scope','source','operator_id','runtime_stream_id','collector_config_sha256')},'generation_id':str(uuid4()),'classification':'synthetic_live_test','expires_at_epoch':expiry,'max_raw_ttl_seconds':TASK['deadline_seconds'],'local_capture_authorized':True};path=h.workspace/'origin.json';save(path,origin)
    h.step='origin_approve';approved=json.loads(h.pilot('approve-live-origin','--policy',str(path),'--policy-sha256',sha(path.read_bytes()),'--approve-local-live-origin','--approve-per-occurrence-research'));need(approved['active'] is True and approved['research_identity_mode']=='per_occurrence_v1','origin_approval')
    h.step='namespace_receipt';ns=read(h.root/'control-provisioned.json')['namespace'];need(ns['grpc_health']=='verified','namespace_unverified')
    h.step='prepared_receipt';save(h.workspace/'prepared.json',{'project':h.project,'commit':h.commit,'port':h.port,'expiry':expiry,'origin_policy_digest':approved['policy_digest'],'namespace':ns,'plan_digest':sha(wire(public_plan()))});print('{"prepared":true,"provider_calls":0}',flush=True)

def load_owned(h):
    private(h.workspace);d=read(h.workspace/'owned.json');need(d['commit']==h.commit and re.fullmatch(r'ares-stand-[a-f0-9]{16}',d['project']) and type(d['port']) is int and 0<d['port']<65536,'owned_project')
    h.project=d['project'];h.port=d['port'];env=(h.root/'stand.env').read_text().splitlines();need(len(env)==2 and env[0]=='ARES_STAND_PROJECT='+h.project,'project_marker')

def execute(h,key):
    load_owned(h);p=read(h.workspace/'prepared.json');need(p['project']==h.project and p['commit']==h.commit and p['port']==h.port and p['plan_digest']==sha(wire(public_plan())) and int(time.time())+TASK['deadline_seconds']<p['expiry'],'prepared_binding')
    # O_EXCL one-shot durable intent before any key, no retry on failed/unknown effect.
    save(h.workspace/'started.json',{'prepared_digest':sha((h.workspace/'prepared.json').read_bytes())})
    receipt=json.loads(h.pilot('provision-live-learning','--approve-live-neuraldeep','--deadline',str(TASK['deadline_seconds']),'--timeout',str(TASK['timeout_seconds']),'--model-calls',str(TASK['model_calls']),'--tool-calls',str(TASK['tool_calls']),'--poll-seconds','1','--parallel',str(ACCOUNT['max_concurrent']),'--expires-at-epoch',str(p['expiry']),'--max-jobs',str(2*COPIES),'--max-provider-handoffs',str(2*COPIES*TASK['model_calls']),data=key+b'\n'));del key
    need(receipt['configured'] is True and receipt['max_parallel_jobs']==12 and receipt['requests_per_minute']==120 and receipt['max_provider_handoffs']==2*COPIES*TASK['model_calls'] and receipt['provider_calls_added_by_command']==0,'provider_provision')
    h.pilot('start');before=h.identities();need(set(before)==SERVICES-{'live-parser'},'initial_services');h.control_status(p['namespace']);h.knowledge_status()
    # All initial unknowns traverse actual Vector before enabling the model,
    # preventing a fast first candidate from hiding distinct occurrences.
    burst(h.port,[KNOWN[0],*interleave(INITIAL)]);h.wait(initial_ready,180)
    response=json.loads(h.pilot('start-live-learning','--approve-live-neuraldeep'));need(response['service_running'] is True,'live_service_not_running')
    # Once every task is terminal, do not waste a remaining model-case hour
    # waiting on a missing local publication. Allow a short bounded readback.
    publication_end=[None]
    def learned_ready(v):
        ok=terminal_ready(v)
        states=v['candidate_states']
        if states.get('staged',0)+states.get('blocked',0)==2*COPIES and not ok:
            if publication_end[0] is None:publication_end[0]=time.monotonic()+120
            elif time.monotonic()>=publication_end[0]:raise CIError('two_format_publication_unconfirmed')
        return ok
    learned=h.wait(learned_ready,TASK['deadline_seconds']);need(2<=h.peak_sampled_dispatched<=12 and h.peak_claimed==12,'actual_parallel_dispatch_not_observed')
    initial_ids=h.identities();need(set(initial_ids)==SERVICES and all(initial_ids[k]==before[k] for k in before),'service_replaced_during_learning')
    live=json.loads(h.pilot('live-learning-status'));need(live['service_running'] is True and live['service_state']['restart_count']==0,'live_service_unstable')
    h.dashboard(learned)
    # At this point all initial tasks are terminal and accounting settled. Stop
    # only the model worker for the hot Rust repeat; no new model can rescue it.
    h.pilot('stop-live-learning','--approve',timeout=3700)
    burst(h.port,[KNOWN[1],*interleave(REPEAT)]);repeated=h.wait(lambda x:repeat_ready(x,learned),180);h.dashboard(repeated)
    need(h.identities()=={k:v for k,v in initial_ids.items() if k!='live-parser'},'unexpected_service_replacement')
    h.pilot('drain','--approve-sources-quiesced','--wait-seconds','60');h.pilot('stop');h.ctl('stop-services');h.pg('stop');h.stand('stop')
    # Restart actual services/DBs with existing volumes, WITHOUT replaying or resending input.
    h.pilot('start');h.pilot('start-live-learning','--approve-live-neuraldeep');restored=h.wait(lambda x:repeat_ready(x,learned),90)
    h.dashboard(restored,refresh_token=True);h.control_status(p['namespace']);h.knowledge_status();need(h.identities()==initial_ids,'restart_container_identity_changed')
    for _ in range(3):
        time.sleep(10);current=h.readback();need(repeat_ready(current,learned) and terminal_ready(current),'restart_duplicate_or_lost_state')
    live=json.loads(h.pilot('live-learning-status'));need(live['service_running'] is True and live['service_state']['restart_count']==0,'restart_service_unstable')
    out={'accepted_observations':restored['observations'],'offered_rate_target_eps':INPUT_RATE,'distinct_unknown_occurrences':restored['distinct_feedback'],'distinct_parser_tasks':restored['distinct_parser_tasks'],'actual_settled_provider_calls':restored['call_states']['settled'],'possible_handoffs':restored['possible_handoffs'],'hard_campaign_handoff_cap':restored['campaign_handoff_cap'],'rolling_possible_handoffs_60s':restored['rolling_possible_handoffs_60s'],'peak_sampled_dispatched':h.peak_sampled_dispatched,'peak_claimed_jobs':h.peak_claimed,'settled_input_tokens':restored['settled_input_tokens'],'settled_output_tokens':restored['settled_output_tokens'],'verified_tool_trace_tasks':restored['trace_verified_tasks'],'recorded_tool_calls':restored['tool_calls'],'explicit_feedback_tools':restored['feedback_tools'],'provisional_publications':sum(restored['published_per_format']),'distinct_published_parsers':restored['distinct_published_parsers'],'hot_parser_only_repeats':sum(restored['repeat_hot_unique']),'baseline_full_complete':sum(restored['known_complete']),'dashboard_ops_readback':True,'baseline_broker_export_verified':True,'k01_postgres_binding_verified':True,'same_containers_and_namespace_after_restart':True,'no_new_provider_handoffs_on_repeat_or_restart':True,'normalization_taxonomy_learning_accepted':False,'independent_K01_learned_rule_publication_claim':False,'result':'parser_only_real_provider_e2e_passed'}
    save(h.workspace/'aggregate.json',out);print(json.dumps(out,sort_keys=True),flush=True)

def cleanup(h):
    if not (h.workspace/'owned.json').exists():return
    load_owned(h);ids=h.identities(running=False)
    # Runner-owned project only; no volume deletion or host-wide prune. An
    # interrupted possible handoff must not be retried on cleanup/re-run.
    for service in ('live-parser','vector','stand-control','dashboard','ingress','snapshot-anchor','temporal','temporal-db','k01-db','nats'):
        if service in ids:h.docker('stop','--time','15',ids[service],timeout=40,check=False)
    for service,cid in h.identities().items():h.docker('stop','--time','15',cid,timeout=40,check=False)
    need(not h.identities(),'cleanup_running_owned_services');print('{"owned_services_stopped":true}',flush=True)

def main(argv=None):
    p=argparse.ArgumentParser(allow_abbrev=False);sub=p.add_subparsers(dest='action',required=True);sub.add_parser('dry-run')
    for action in ('prepare','execute','cleanup'):
        q=sub.add_parser(action);q.add_argument('--workspace',required=True,type=Path);q.add_argument('--expected-sha',required=True)
        if action=='execute':q.add_argument('--approve-real-synthetic-neuraldeep',action='store_true',required=True)
    a=p.parse_args(argv)
    if a.action=='dry-run':print(json.dumps(public_plan(),sort_keys=True));return 0
    h=None
    try:
        owner_context(a.expected_sha);os.umask(0o077);runner=Path(os.environ['RUNNER_TEMP']).resolve(strict=True);need(a.workspace.is_absolute() and a.workspace.parent.resolve()==runner and re.fullmatch(r'ares-live-e2e-[0-9]+-1',a.workspace.name) and a.workspace.name=='ares-live-e2e-'+os.environ['GITHUB_RUN_ID']+'-1','workspace_identity')
        key=None
        if a.action=='execute':
            value=os.environ.pop('PARSER_AI_API_KEY','');base=os.environ.pop('PARSER_AI_BASE_URL','');model=os.environ.pop('PARSER_AI_MODEL','');need(base.rstrip('/')=='https://api.neuraldeep.ru/v1' and model=='qwen4-unlim-xl' and re.fullmatch(r'[!-~]{1,4095}',value),'provider_secret_binding');key=value.encode('ascii');del value,base,model
        h=Harness(a.workspace,a.expected_sha);need(h.call('git','rev-parse','HEAD').decode().strip()==a.expected_sha,'checkout_commit')
        if a.action=='prepare':prepare(h)
        elif a.action=='execute':execute(h,key)
        else:cleanup(h)
        return 0
    except Exception as exc:
        # Never echo exception, command, credential or model content. Only
        # closed reason and numeric counters from our exact readback projection.
        code=str(exc) if isinstance(exc,CIError) and re.fullmatch(r'[a-z_]+',str(exc)) else 'failed_closed'
        report={'result':'failed_closed','phase':a.action,'reason':code,'retry_authorized':False}
        if a.action=='prepare' and h is not None and h.step in PREPARE_STEPS:report['prepare_step']=h.step
        if h is not None and h.last is not None:
            report.update({n:h.last[n] for n in ('observations','distinct_parser_tasks','model_calls','possible_handoffs','staged','distinct_published_parsers') if type(h.last.get(n)) is int})
            # Both maps are closed projections from the no-network readback. Do
            # not print exceptions, request/result refs, IDs or provider bodies.
            report['call_states']=h.last.get('call_states',{})
            report['unknown_transport_categories']=h.last.get('unknown_transport_categories',{})
            report['unknown_without_provenance']=h.last.get('unknown_without_provenance',0)
        print(json.dumps(report,sort_keys=True),flush=True);return 1
if __name__=='__main__':raise SystemExit(main())
