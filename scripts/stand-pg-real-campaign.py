#!/usr/bin/env python3
"""Manual exact-owner hosted synthetic campaign through installed PG launcher.
No external call from prepare. Real execution uses native PG owner worker once;
no retry/restart of uncertain effects and no raw/model output in CI artifacts.
"""
import argparse,hashlib,importlib.util,json,os,re,signal,socket,stat,subprocess,sys,time
from pathlib import Path
from datetime import datetime
from uuid import uuid4
REPO=Path(__file__).resolve().parents[1]
SECRETS=('PARSER_AI_API_KEY','PARSER_AI_BASE_URL','PARSER_AI_MODEL')
ENV_KEYS={'PATH','HOME','USER','LOGNAME','LANG','LC_ALL','DOCKER_CONFIG','XDG_RUNTIME_DIR','GITHUB_ACTIONS'}
MAX_FRAMES=6;PARALLEL=2;MODEL_CALLS=8;TOOL_CALLS=16;MAX_HANDOFFS=MAX_FRAMES*MODEL_CALLS
DEADLINE=120;TIMEOUT=45;RAW_TTL=360
JOB_LIMIT=600;PROVIDER_END=500;CLEANUP_END=560
ACTIVE_END=None;JOB_START=None;JOB_MONOTONIC_START=None
MARKER='PRIVATE_SYNTHETIC_PG_CAMPAIGN_'

def load(name,file):
    s=importlib.util.spec_from_file_location(name,REPO/'scripts'/file);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
P=load('pg_real_pilot','stand-pilot.py');F=load('pg_real_private_dashboard','stand-pilot-ci.py')

def need(ok,reason):
    if not ok:raise RuntimeError('pg_real_campaign.'+reason)

def closed_env():return {k:v for k,v in os.environ.items() if k in ENV_KEYS}
class BudgetExhausted(RuntimeError):pass

def set_clock(action):
    global ACTIVE_END,JOB_START,JOB_MONOTONIC_START
    raw=os.environ.get('PG_REAL_JOB_START_EPOCH','');need(raw.isdigit(),'job_start')
    start=int(raw);elapsed=time.time()-start
    need(0<=elapsed<=JOB_LIMIT,'job_wall_clock')
    if JOB_MONOTONIC_START is None or JOB_START!=start:
        JOB_START=start;JOB_MONOTONIC_START=time.monotonic()-elapsed
    cap=CLEANUP_END if action=='cleanup' else PROVIDER_END
    ACTIVE_END=JOB_MONOTONIC_START+cap

def remaining():return 600.0 if ACTIVE_END is None else max(0,ACTIVE_END-time.monotonic())
def enough(seconds):
    if remaining()<seconds:raise BudgetExhausted('pg_real_campaign.wall_budget')

def call(argv,*,env=None,secret=None,timeout=1800,check=True):
    # Absolute job deadline covers checkout/preflight, Docker/build, every
    # subprocess and teardown. Kill the complete local process group on timeout.
    enough(2);seconds=min(timeout,remaining()-1)
    p=subprocess.Popen(argv,cwd=REPO,env=closed_env() if env is None else env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
    try:out,_=p.communicate(input=secret,timeout=seconds)
    except subprocess.TimeoutExpired:
        try:os.killpg(p.pid,signal.SIGKILL)
        except ProcessLookupError:pass
        try:p.communicate(timeout=1)
        except subprocess.TimeoutExpired:pass
        raise BudgetExhausted('pg_real_campaign.child_wall_budget') from None
    if p.returncode and check:raise RuntimeError('pg_real_campaign.child_failed')
    return out if check else p.returncode

def actions_get(path):
    # Fixed public GitHub repository read only; no token, provider secret,
    # redirects, arbitrary destinations or polling. curl's real total-time
    # bound and the parent process-group clock both apply.
    enough(10);raw=call(['curl','--proto','=https','--max-time','8','--max-filesize','2097152','--fail','--silent','--show-error','--header','Accept: application/vnd.github+json','--header','X-GitHub-Api-Version: 2022-11-28','--user-agent','ares-owner-pg-smoke','https://api.github.com'+path],timeout=9)
    need(len(raw)<=2*1024*1024,'ci_read_limit');return json.loads(raw)

def exact_installed_ci(sha):
    need(re.fullmatch('[a-f0-9]{40}',sha) is not None,'ci_sha')
    root='/repos/antonbezkrovnyy/ares/actions/'
    rows=actions_get(root+'workflows/stand-smoke.yml/runs?head_sha='+sha+'&status=completed&per_page=20')['workflow_runs']
    # Only actual successful installed PG/Vector/Rust/fake TLS gate from exact
    # reviewed source. A skipped job or unrelated green workflow does not count.
    valid=[r for r in rows if r.get('head_sha')==sha and r.get('head_branch')=='integration/next-acceptance' and r.get('status')=='completed' and r.get('path','').split('@',1)[0]=='.github/workflows/stand-smoke.yml' and type(r.get('id')) is int]
    for r in valid[:3]:
        jobs=actions_get(root+'runs/'+str(r['id'])+'/jobs?per_page=50')['jobs']
        for j in jobs:
            if j.get('name')=='fresh-postgres-pilot' and j.get('status')=='completed' and j.get('conclusion')=='success' and type(j.get('id')) is int:
                try:elapsed=(datetime.fromisoformat(j['completed_at'].replace('Z','+00:00'))-datetime.fromisoformat(j['started_at'].replace('Z','+00:00'))).total_seconds()
                except (KeyError,ValueError,TypeError,AttributeError):continue
                if not 0<=elapsed<=JOB_LIMIT:continue
                steps=j.get('steps',[])
                if any(s.get('name')=='Actual pinned Vector, native Rust, PostgreSQL and fake local TLS parser worker' and s.get('conclusion')=='success' for s in steps):return {'run_id':r['id'],'job_id':j['id']}
    raise RuntimeError('pg_real_campaign.exact_installed_ci_required')

def last_json(raw):
    for line in reversed(raw.decode().splitlines()):
        try:v=json.loads(line)
        except ValueError:continue
        if type(v) is dict:return v
    raise RuntimeError('pg_real_campaign.no_json')
def write_once(path,doc):
    b=json.dumps(doc,sort_keys=True,separators=(',',':')).encode('ascii')
    with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),'wb') as f:f.write(b)
    return hashlib.sha256(b).hexdigest()
def read_private(path):
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
        s=os.fstat(f.fileno());need(stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1 and s.st_size<=131072,'private_receipt')
        return json.load(f)
def owner_gate(sha):
    expected={'GITHUB_REPOSITORY':'antonbezkrovnyy/ares','GITHUB_REF':'refs/heads/integration/next-acceptance','GITHUB_EVENT_NAME':'workflow_dispatch','GITHUB_ACTOR':'antonbezkrovnyy','GITHUB_TRIGGERING_ACTOR':'antonbezkrovnyy','GITHUB_RUN_ATTEMPT':'1','RUNNER_ENVIRONMENT':'github-hosted','GITHUB_ACTIONS':'true','APPROVED_SHA':sha,'PG_REAL_SYNTHETIC_APPROVAL':'true','PG_REAL_INCLUDED_APPROVAL':'true','PG_REAL_BUDGET_APPROVAL':'true'}
    need(re.fullmatch('[a-f0-9]{40}',sha) is not None and os.getenv('GITHUB_SHA')==sha and all(os.getenv(k)==v for k,v in expected.items()),'owner_gate')
    run=os.getenv('GITHUB_RUN_ID','');need(run.isdigit(),'owner_gate')
    need(call(['git','rev-parse','HEAD']).decode().strip()==sha and not call(['git','status','--porcelain','--untracked-files=no']).strip(),'source_commit')
    return {'sha':sha,'run':run}
def workspace(path,*,create=False):
    need(path.resolve()==path and path.parent==Path(os.environ['RUNNER_TEMP']).resolve() and path.name=='ares-pg-real-'+os.environ['GITHUB_RUN_ID']+'-1','workspace_identity')
    if create:path.mkdir(mode=0o700)
    s=path.lstat();need(stat.S_ISDIR(s.st_mode) and s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o700,'workspace')
    return path

def sample(family,i):
    # No historical customer or vendor corpus; all six are independently generated
    # known synthetic values and two distinct structural codecs. No answer passed
    # to the agent beyond the individual occurrence it sees through normal tools.
    actor=MARKER+str(i);t=f'2027-01-02T10:{i:02d}:00Z';action=('read','list','write')[i%3]
    if family=='json':
        return json.dumps({'kind':'exercise-document-observation','timestamp':t,'actor':actor,'action':action,'object':'doc-'+str(100+i),'octets':str(256+i)},separators=(',',':')).encode()
    if family=='kv':return f'exercise-route at={t} principal={actor} verb={action} target=node-{200+i} count={i+1}'.encode()
    raise ValueError('family')

class Campaign:
    def __init__(self,path,identity):
        self.path=path;self.root=path/'stand';self.identity=identity;self.project=None;self.env=None;self.port=None;self.sent=0;self.last=None;self.dashboard_token=None;self.phase='setup';self.parser_heldout_verified=False;self.downstream_settled=False
    def stand(self,action,*args,**kw):return call(['sh','scripts/stand.sh',action,str(self.root),*args],**kw)
    def k01(self,action,*args,**kw):return call([sys.executable,'scripts/stand-k01.py',action,str(self.root),*args],**kw)
    def ctl(self,action,*args,**kw):return call([sys.executable,'scripts/stand-control.py',action,str(self.root),*args],**kw)
    def pg(self,action,*args,**kw):return call([sys.executable,'scripts/stand-pg-control.py',action,str(self.root),*args],**kw)
    def pilot(self,action,*args,**kw):
        profile=['--control-profile'] if action not in ('configure','activate-horizon') else []
        if action in ('start','stop','status','logs'):profile+=['--pg-control-profile']
        return call([sys.executable,'scripts/stand-pilot.py',action,str(self.root),'--delivery-v2','--disk-buffer',*profile,*args],**kw)
    def docker(self,*args,**kw):return call(['docker',*args],env=self.env,**kw)
    def set_identity(self):
        project,password=P.installation(self.root);self.project=project;self.env={**closed_env(),'ARES_STAND_NATS_PASSWORD':password}
    def running(self):
        raw=self.docker('ps','--no-trunc','--filter','label=com.docker.compose.project='+self.project,'--format','{{.Label "com.docker.compose.service"}} {{.ID}}')
        rows=[x.split() for x in raw.decode().splitlines()];need(all(len(r)==2 and re.fullmatch('[a-f0-9]{64}',r[1]) for r in rows),'container_identity')
        need(len(dict(rows))==len(rows),'duplicate_services');return dict(rows)
    def ownership(self):
        self.set_identity();need(read_private(self.path/'owned.json')=={**self.identity,'project':self.project},'project_ownership')
    def snapshot(self):
        pin=P.strict_json(P.read_file(self.root/'pg-control-postgres-image.json'))
        need(pin==P.strict_json(P.read_file(self.root/'k01-postgres-image.json')),'pg_image_pin')
        env={**self.env,'COMPOSE_PROJECT_NAME':self.project,'ARES_PG_CONTROL_IMAGE':pin['image'],'ARES_PG_CONTROL_SECRET_DIR':str(self.root/'pg-control-secrets'),'ARES_K01_PG_IMAGE':pin['image'],'ARES_K01_SECRET_DIR':str(self.root/'k01-secrets')}
        files=['compose.stand.yaml','compose.stand-pg-control.yaml','compose.stand-pg-live.yaml','compose.stand-k01.yaml','compose.stand-pg-live-k01.yaml','compose.stand-pg-results.yaml']
        argv=['docker','compose','--project-name',self.project,'--env-file',str(self.root/'stand.env')]
        for f in files:argv+=['-f',str(REPO/f)]
        argv+=['-f',str(self.root/'pg-live-worker.yaml'),'--profile','operator','--profile','pg-control','--profile','pg-live','run','--rm','--no-deps','--pull','never','-T','--entrypoint','python','pg-live-admin','/opt/ares/tests/stand_pg_real_campaign_snapshot.py']
        raw=call(argv,env=env,timeout=120);need(MARKER.encode() not in raw,'metadata_exposure');out=last_json(raw)
        need(out['authority']=='postgresql' and out['legacy_sqlite_business_rows']==0 and out['accepted_lifetime']<=self.sent and out['provider_possible_handoffs']<=MAX_HANDOFFS,'authority_or_budget')
        self.last=out;return out
    def worker_health(self):
        rows=self.running();need({'vector','ingress'}<=set(rows) and {'pg-control-db','k01-db','pg-control-scan','pg-live-parser','pg-results-publisher'}<=set(rows),'services_missing')
        need(not set(rows)&{'worker','stand-control','live-parser','k01-supervisor'},'legacy_services')
        for service in ('pg-live-parser','pg-control-scan','pg-results-publisher','ingress','vector'):
            v=json.loads(self.docker('inspect',rows[service],'--format','{{json .State}}'))
            restart=self.docker('inspect',rows[service],'--format','{{.RestartCount}}').decode().strip()
            need(v['Running'] and not v['Restarting'] and not v.get('OOMKilled') and restart=='0','service_unhealthy')
    def send(self,family,i):
        enough(TIMEOUT+25+5)
        need(self.sent<MAX_FRAMES,'synthetic_frame_budget')
        raw=sample(family,i)
        # Exactly one application send; never retry a potentially accepted frame.
        self.sent+=1
        with socket.create_connection(('127.0.0.1',self.port),timeout=min(5,remaining()-1)) as s:s.sendall(raw+b'\n')
    def wait(self,predicate,until,reason):
        while time.monotonic()<until and remaining()>12:
            self.worker_health();v=self.snapshot()
            need(v['f04_states'].get('unknown',0)==0,'unknown_effect')
            for k in ('review_states','normalization_states','taxonomy_states'):
                need((v.get(k) or {}).get('needs_reconcile',0)==0,'uncertain_downstream')
            if predicate(v):return v
            time.sleep(min(2,remaining()))
        return None
    def initialize(self,key):
        with socket.socket() as test:test.bind(('127.0.0.1',8765))
        with socket.socket() as tcp:
            tcp.bind(('127.0.0.1',0));self.port=tcp.getsockname()[1]
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:udp.bind(('127.0.0.1',self.port))
        self.stand('init');self.set_identity()
        # Preserve the existing local/rootful Docker verification, bounding its
        # nested helper subprocesses under this campaign clock as well.
        from unittest.mock import patch
        with patch.object(P,'run',side_effect=lambda args,**kw:call(args,env=kw.get('env'),timeout=10)):
            P.engine(self.env)
        for args in (('ps','-a','-q'),('volume','ls','-q'),('network','ls','-q')):
            need(not self.docker(*args,'--filter','label=com.docker.compose.project='+self.project).strip(),'fresh_project')
        write_once(self.path/'owned.json',{**self.identity,'project':self.project})
        self.k01('init');self.ctl('init','--collect-poll-seconds','1','--collect-limit','32','--temporal-poll-seconds','3','--max-ticks','64','--activity-timeout-seconds','780','--docker-stop-seconds','900','--retention-seconds','86400')
        self.pilot('configure','--source','synthetic.audit','--listen','127.0.0.1','--port',str(self.port),'--batch-rows','1','--frame-bytes','4096','--idle-seconds','1','--http-timeout-seconds','60','--retry-attempts','8','--approve-local-processing','--approve-persistent-raw-buffer','--vector-disk-bytes','268435488','--disk-headroom-bytes','268435456','--vector-shutdown-seconds','10','--docker-stop-seconds','15')
        self.pilot('install')
        self.stand('operator','init','--demo-policy','--source','synthetic.audit','--ttl-seconds',str(RAW_TTL),'--buffer-count','32','--buffer-bytes','131072','--max-observations','64')
        self.stand('sample-prepare');r='/var/lib/ares/synthetic-sample';b=last_json(self.stand('operator','admit-native','--rules',r+'/rules-kv.json','--examples',r+'/controls-kv.json'))['bundle_id']
        self.stand('operator','activate-native','--bundle-id',b,'--expected-bundle-id','none','--operation-id',str(uuid4()))
        self.pilot('activate-horizon','--delivery-horizon-seconds','480','--clock-skew-seconds','5','--min-completed-age-seconds',str(RAW_TTL),'--max-tombstones','128','--approve-v2-expiring-delivery-horizon','--approve-discard-unexported-complete')
        info=last_json(self.pilot('live-origin-info'));need(info['configured'] is False,'origin_already_bound')
        enough(DEADLINE+45);expiry=JOB_START+PROVIDER_END;ident={k:info[k] for k in ('scope','source','operator_id','runtime_stream_id')}
        origin={'format':'ares.runtime.live-origin.policy/1.0.0',**ident,'generation_id':str(uuid4()),'classification':'synthetic_live_test','collector_config_sha256':info['collector_config_sha256'],'expires_at_epoch':expiry,'max_raw_ttl_seconds':RAW_TTL,'local_capture_authorized':True}
        op=self.path/'origin.json';sha=write_once(op,origin)
        receipt=last_json(self.pilot('approve-live-origin','--policy',str(op),'--policy-sha256',sha,'--approve-local-live-origin','--approve-per-occurrence-research'));need(receipt['active'] and receipt['classification']=='synthetic_live_test','origin_receipt')
        self.k01('provision','--approve-fresh-k01')
        self.pg('init','--max-jobs',str(MAX_FRAMES),'--parallel',str(PARALLEL),'--expires-at-epoch',str(expiry),'--deadline',str(DEADLINE),'--timeout',str(TIMEOUT),'--model-calls',str(MODEL_CALLS),'--tool-calls',str(TOOL_CALLS),'--max-provider-handoffs',str(MAX_HANDOFFS),'--approve-fresh-postgres-control')
        self.pg('provision','--approve-live-neuraldeep',secret=key+b'\n');key=None
        ready=last_json(self.pg('readiness'));need(ready['source']=='synthetic.audit' and ready['active'] is not None,'pre_vector_readiness')
        need(not set(self.running())&{'vector','ingress','pg-control-scan','pg-live-parser'},'premature_services')
        enough(DEADLINE+20);self.pilot('start');self.pg('start','--approve-live-neuraldeep','--approve-provisional-publication');self.worker_health()
        # Campaign-specific no-restart fence before any synthetic input. Normal
        # installed operator policy is unchanged outside this disposable project.
        cid=self.running()['pg-live-parser'];self.docker('update','--restart=no',cid)
        need(self.docker('inspect',cid,'--format','{{.HostConfig.RestartPolicy.Name}}').decode().strip()=='no','campaign_restart_fence')
        token=self.pilot('url').decode().strip().split('#',1)[1];self.dashboard_token=token
        need(F.dashboard()[0]==403 and F.dashboard(token)[0]==200,'dashboard_auth')
        need(self.snapshot()['provider_possible_handoffs']==0,'unexpected_pretraffic_effect');enough(DEADLINE+10)
    def run(self,key):
        self.initialize(key);key=None;enough(DEADLINE+10)
        self.phase='initial_parser';start=time.monotonic();self.send('json',0);self.send('kv',1)
        first=self.wait(lambda s:s['accepted_lifetime']==2 and (s['publication_states'] or {}).get('provisional_published',0)==2 and s['exports'].get('exported',0)==2,start+DEADLINE,'initial_parser_publication')
        if first is None:return self.last
        self.phase='parser_published';enough(TIMEOUT+30)
        for i in range(2,4):self.send('json' if i%2==0 else 'kv',i)
        self.phase='independent_holdout'
        learned=self.wait(lambda s:s['accepted_lifetime']==4 and s['independent_observations']>=2 and s['independent_proposers']==2 and not s['queue'].get('claimed',0) and not s['queue'].get('queued',0),time.monotonic()+min(30,remaining()-12),'changed_values_not_recognized')
        if learned is None:return self.last
        need(learned['candidates']==first['candidates']==2,'heldout_researched_again');self.parser_heldout_verified=True
        self.phase='downstream_pending'
        while remaining()>15:
            self.worker_health();learned=self.snapshot()
            need(learned['f04_states'].get('unknown',0)==0,'unknown_effect')
            for k in ('review_states','normalization_states','taxonomy_states'):need((learned.get(k) or {}).get('needs_reconcile',0)==0,'uncertain_downstream')
            rv=learned.get('review_states') or {};nv=learned.get('normalization_states') or {};tv=learned.get('taxonomy_states')
            if rv.get('reviewed',0)>=2 and not rv.get('started',0) and (sum(nv.values())>=(learned.get('review_verdicts') or {}).get('agree',0) and not nv.get('started',0)) and (tv is None or sum(tv.values())>=nv.get('drafted',0) and not tv.get('started',0)) and (not nv.get('drafted',0) or (learned.get('chain_generations') or 0)>0):
                self.downstream_settled=True;self.phase='downstream_terminal';break
            time.sleep(min(2,remaining()))
        # Optional hot preview only if cache already exists AND a new possible
        # model operation still has time to settle. Never extend the clock.
        if self.downstream_settled and (learned.get('chain_generations') or 0)>0 and remaining()>=TIMEOUT+35:
            self.phase='hot_preview'
            for i in range(4,MAX_FRAMES):self.send('json' if i%2==0 else 'kv',i)
            result=self.wait(lambda s:s['accepted_lifetime']==MAX_FRAMES and s['independent_observations']>=MAX_FRAMES-2 and s['independent_proposers']==2 and not s['queue'].get('claimed',0) and not s['queue'].get('queued',0),time.monotonic()+min(30,remaining()-12),'final_changed_values_not_recognized')
            if result is not None:need(result['candidates']==2,'heldout_researched_again');learned=result
        if self.dashboard_token is not None and remaining()>8:
            code,body=F.dashboard(self.dashboard_token);need(code==200 and MARKER.encode() not in body,'dashboard_metadata')
        learned['downstream_settled']=self.downstream_settled;return learned
    def cleanup(self):
        if not (self.path/'owned.json').exists():return
        self.ownership()
        # No global removal. Stop only exact fresh project labels; no retries of
        # any model task. Use bounded graceful stop; uncertain termination remains
        # uncertain and no campaign restart is allowed.
        rows=self.running()
        if 'pg-live-parser' in rows:
            self.docker('stop','--timeout','15',rows.pop('pg-live-parser'),check=False,timeout=20)
        if rows:self.docker('stop','--timeout','5',*rows.values(),check=False,timeout=20)
        need(not self.running(),'cleanup_incomplete')


def aggregate(state,report,sent,*,phase=None):
    # Snapshot closed by private helper; include only scalar counts and fixed
    # enumerations, no task/observation IDs, rule body, credential, provider prose.
    report=report or {}
    scalar=('accepted_lifetime','runtime_cache_generation','pg_overlay_generation','provider_possible_handoffs','tasks','candidates','publications','independent_observations','independent_proposers','review_requests','normalization_requests','taxonomy_requests','chain_generations','chain_generation','chain_count','trace_records','legacy_sqlite_business_rows')
    maps={
      'runtime_outcomes':{'complete','unknown_format','parser_error','ambiguous_parser','normalization_error','taxonomy_error','received','invalid_input'},
      'runtime_preview':{'unique_match','unknown_format','ambiguous_parser','parser_error','expired','known','other'},
      'queue':{'queued','claimed','expired','blocked','needs_reconcile','staged','reused_lexical'},
      'dispositions':{'queued','expired','parser_preview_known','other_or_historical_failure','material_unavailable'},
      'f04_states':{'reserved','intent','dispatching','started','in_progress','settled','unknown','rejected','released','cancelled','denied'},
      'publication_states':{'provisional_published','reused_existing_lexical','blocked','other'},'exports':{'exported','pending'},
      'review_states':{'started','reviewed','needs_reconcile'},'review_verdicts':{'agree','disagree','unknown','insufficient','other'},
      'normalization_states':{'started','drafted','insufficient','needs_reconcile'},'taxonomy_states':{'started','drafted','proposed_unverified','insufficient','needs_reconcile'},
      'chain_preview':{'pending','not_evaluated','not_retained','baseline_mismatch','parser_nonmatch','preview_failed','no_chain_for_parser','provisional_normalized','provisional_normalization_error','provisional_classified','provisional_taxonomy_error'},
      'trace_kinds':{'call','decision','tool','task'},
    }
    count=lambda v:type(v) is int and 0<=v<=2**53-1
    safe={k:report[k] for k in scalar if k in report and (report[k] is None or count(report[k]))}
    for key,allowed in maps.items():
        if report.get(key) is None and key in report:safe[key]=None
        elif type(report.get(key)) is dict:
            vals=report[key];safe[key]={k:v for k,v in vals.items() if k in allowed and count(v)}
            other=sum(v for k,v in vals.items() if k not in allowed and count(v))
            if other:safe[key]['other_count']=other
    if type(report.get('downstream_settled')) is bool:safe['downstream_settled']=report['downstream_settled']
    return {'format':'ares.pg.real.synthetic-campaign/1','status':state,'phase':phase,'authority':'postgresql','frames_sent':sent,'max_provider_handoffs':MAX_HANDOFFS,'test_wall_limit_seconds':JOB_LIMIT,'test_task_deadline_seconds':DEADLINE,'test_transport_timeout_seconds':TIMEOUT,'test_parallel':PARALLEL,'test_model_calls_per_task':MODEL_CALLS,'test_tool_calls_per_task':TOOL_CALLS,'model':'qwen4-unlim-xl','customer_data':False,'automatic_retry':False,'semantic_release_verified':False,'product_imported':False,**safe}


def main(argv=None):
    c=argparse.ArgumentParser(allow_abbrev=False);c.add_argument('action',choices=('prepare','execute','cleanup','dry-run'));c.add_argument('--workspace',type=Path);c.add_argument('--expected-sha');a=c.parse_args(argv)
    vals={k:os.environ.pop(k,'') for k in SECRETS};campaign=None
    try:
        if a.action=='dry-run':need(not any(vals.values()) and len({sample('json' if i%2==0 else 'kv',i) for i in range(MAX_FRAMES)})==MAX_FRAMES,'synthetic_fixture');print(json.dumps({'status':'dry_run','frames':MAX_FRAMES,'provider_calls':0,'wall_limit_seconds':JOB_LIMIT}));return 0
        set_clock(a.action);ident=owner_gate(a.expected_sha);path=workspace(a.workspace,create=a.action=='prepare');campaign=Campaign(path,ident)
        receipt={**ident,'job_start':JOB_START,'max_frames':MAX_FRAMES,'max_handoffs':MAX_HANDOFFS,'wall_limit_seconds':JOB_LIMIT}
        if a.action=='prepare':
            need(not any(vals.values()),'secrets_in_preflight')
            evidence=exact_installed_ci(ident['sha']);write_once(path/'preflight.json',{**receipt,'installed_ci':evidence})
            print('{"status":"exact_pg_installed_ci_verified"}');return 0
        if a.action=='cleanup':need(not any(vals.values()),'cleanup_secrets');campaign.cleanup();return 0
        saved=read_private(path/'preflight.json');proof=saved.get('installed_ci')
        need({k:v for k,v in saved.items() if k!='installed_ci'}==receipt and type(proof) is dict and set(proof)=={'run_id','job_id'} and all(type(x) is int and x>0 for x in proof.values()) and not (path/'consumed.json').exists(),'preflight_required')
        enough(DEADLINE+30)
        key=vals['PARSER_AI_API_KEY'].encode('ascii');need(re.fullmatch(rb'[!-~]{1,4095}',key) is not None and vals['PARSER_AI_BASE_URL'].rstrip('/')=='https://api.neuraldeep.ru/v1' and vals['PARSER_AI_MODEL']=='qwen4-unlim-xl','provider_identity')
        write_once(path/'consumed.json',saved)
        report=campaign.run(key);key=None
        report=report or campaign.last or {}
        state=('parser_heldout_verified' if campaign.parser_heldout_verified and campaign.downstream_settled else
               'parser_heldout_verified_downstream_pending' if campaign.parser_heldout_verified else
               'provider_verified_learning_incomplete' if report.get('f04_states',{}).get('settled',0)>0 else 'blocked_or_uncertain')
        write_once(path/'aggregate.json',aggregate(state,report,campaign.sent,phase=campaign.phase));print(json.dumps({'status':state,'semantic_release_verified':False}));return 0 if state=='parser_heldout_verified' else 1
    except BaseException as exc:
        if campaign is not None and a.action=='execute' and not (campaign.path/'aggregate.json').exists():
            state='time_budget_exhausted' if isinstance(exc,BudgetExhausted) else 'blocked_or_uncertain'
            try:write_once(campaign.path/'aggregate.json',aggregate(state,campaign.last,campaign.sent,phase=campaign.phase))
            except BaseException:pass
        print('{"status":"failed_closed","retry":false}');return 1
    finally:
        if campaign is not None and a.action=='execute':
            try:set_clock('cleanup');campaign.cleanup()
            except BaseException:print('{"status":"cleanup_required"}')
if __name__=='__main__':raise SystemExit(main())
