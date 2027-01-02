#!/usr/bin/env python3
"""Actual installed fresh PG pilot acceptance, synthetic GitHub Actions only.

Real owner launcher + restricted PG roles + native Rust + pinned Vector V2
TCP/UDP/HTTP. The parser is invoked in a test-only one-shot *internal-network*
admin container with fake TLS; production service never starts/egresses.
"""
import argparse
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from uuid import uuid4

REPO=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,REPO/'scripts'/file)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
P=load('pg_pilot_ci_helpers','stand-pilot.py')
F=load('pg_pilot_ci_fixture','stand-pilot-ci.py')
MARKER='PRIVATE_SYNTHETIC_PG_INSTALLED'
FAKE_KEY=b'PG-CI-FAKE-KEY-NEVER-EXTERNAL'
ALPHA='pg-ci-alpha';BETA='pg-ci-beta';GAMMA='pg-ci-fault'
ENV_KEYS={'PATH','HOME','USER','LOGNAME','LANG','LC_ALL','DOCKER_CONFIG','XDG_RUNTIME_DIR'}
DEPENDENCIES={'nats','k01-db','pg-control-db'}
PILOT={'vector','dashboard','ingress','snapshot-anchor','pg-control-scan','pg-results-publisher','pg-retirement-publisher'}
FORBIDDEN={'stand-control','worker','live-parser','pg-live-parser','k01-supervisor'}


def need(ok,reason):
    if not ok:raise RuntimeError('pg_installed_ci.'+reason)


def last_json(raw):
    for line in reversed(raw.decode().splitlines()):
        try:v=json.loads(line)
        except ValueError:continue
        if type(v) is dict:return v
    raise RuntimeError('pg_installed_ci.no_json')


def private_policy(path,doc):
    raw=json.dumps(doc,sort_keys=True,separators=(',',':')).encode('ascii')
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'wb') as f:f.write(raw)
    return hashlib.sha256(raw).hexdigest()


def execute(argv,*,env=None,secret=None,timeout=1800,check=True):
    # Captured internally, never print Docker command environment, DB credentials,
    # synthetic raw sample or the fake API key, even upon failure.
    p=subprocess.run(argv,cwd=REPO,env=env,input=secret,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
    if p.returncode and check:
        # Only bounded closed reason tokens safe to display, not arbitrary logs.
        safe=[]
        for line in (p.stdout+p.stderr).decode(errors='replace').splitlines():
            if line.startswith(('pilot.','stand_pg_control.','pg_installed_ci.','stand_k01.','stand_control.')) and all(c.isalnum() or c in '._:; ' for c in line) and len(line)<160:
                safe.append(line)
        raise RuntimeError('pg_installed_ci.command_failed:'+str(p.returncode)+':'+';'.join(safe[-3:]))
    return p.stdout if check else p.returncode


def main():
    need(os.getenv('GITHUB_ACTIONS')=='true','synthetic_ci_only')
    with socket.socket() as test:test.bind(('127.0.0.1',8765))
    with socket.socket() as tcp:
        tcp.bind(('127.0.0.1',0));port=tcp.getsockname()[1]
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:udp.bind(('127.0.0.1',port))
    with tempfile.TemporaryDirectory(prefix='ares-pg-installed-ci-') as td:
        root=Path(td)/'stand'
        project=None;env=None;owned=False;installed=False;provisioned=False
        def stand(action,*args,**kw):return execute(['sh','scripts/stand.sh',action,str(root),*args],**kw)
        def k01(action,*args,**kw):return execute([sys.executable,'scripts/stand-k01.py',action,str(root),*args],**kw)
        def ctl(action,*args,**kw):return execute([sys.executable,'scripts/stand-control.py',action,str(root),*args],**kw)
        def pg(action,*args,**kw):return execute([sys.executable,'scripts/stand-pg-control.py',action,str(root),*args],**kw)
        def pilot(action,*args,**kw):
            profile=['--control-profile'] if action not in ('configure','activate-horizon') else []
            if action in ('start','stop','status','logs'):profile+=['--pg-control-profile']
            return execute([sys.executable,'scripts/stand-pilot.py',action,str(root),'--delivery-v2','--disk-buffer',*profile,*args],**kw)
        def docker(*args,**kw):return execute(['docker',*args],env=env,**kw)
        def running():
            raw=docker('ps','--no-trunc','--filter','label=com.docker.compose.project='+project,
                       '--format','{{.Label "com.docker.compose.service"}} {{.ID}}')
            rows=[ln.split() for ln in raw.decode().splitlines()]
            need(all(len(x)==2 and len(x[1])==64 for x in rows),'container_identity')
            result=dict(rows);need(len(result)==len(rows),'duplicate_services');return result
        def check_services():
            rows=running()
            need(not set(rows)&FORBIDDEN,'legacy_or_real_provider_running')
            need(DEPENDENCIES|PILOT<=set(rows),'missing_services')
            for name in DEPENDENCIES|{'ingress','snapshot-anchor','pg-control-scan','pg-results-publisher','pg-retirement-publisher'}:
                value=json.loads(docker('inspect',rows[name],'--format','{{json .HostConfig.PortBindings}}'))
                need(value in (None,{}),'unexpected_public_port')
            return rows
        def helper(action):
            pin=P.strict_json(P.read_file(root/'pg-control-postgres-image.json'))
            expected=P.strict_json(P.read_file(root/'k01-postgres-image.json'))
            need(pin==expected,'pg_image_pin')
            local={**env,'COMPOSE_PROJECT_NAME':project,'ARES_PG_CONTROL_IMAGE':pin['image'],
                   'ARES_PG_CONTROL_SECRET_DIR':str(root/'pg-control-secrets'),'ARES_K01_PG_IMAGE':pin['image'],
                   'ARES_K01_SECRET_DIR':str(root/'k01-secrets')}
            files=['compose.stand.yaml','compose.stand-pg-control.yaml','compose.stand-pg-live.yaml',
                   'compose.stand-k01.yaml','compose.stand-pg-live-k01.yaml']
            argv=['docker','compose','--project-name',project,'--env-file',str(root/'stand.env')]
            for f in files:argv+=['-f',str(REPO/f)]
            argv+=['-f',str(root/'pg-live-worker.yaml'),'--profile','operator','--profile','pg-control','--profile','pg-live',
                   'run','--rm','--no-deps','--pull','never','-T','--entrypoint','python','pg-live-admin',
                   '/opt/ares/tests/stand_pg_installed_fixture.py',action,'--deadline','300']
            try:raw=execute(argv,env=local,timeout=240)
            except (RuntimeError,subprocess.TimeoutExpired) as exc:
                # `execute` already emits only bounded safe reason tokens.
                # Keep the fixed helper action when no child diagnostic exists.
                reason=str(exc) if isinstance(exc,RuntimeError) and str(exc).startswith('pg_installed_ci.command_failed:') else 'pg_installed_ci.command_timeout'
                raise RuntimeError('pg_installed_ci.helper_'+action+':'+reason) from None
            need(MARKER.encode() not in raw and FAKE_KEY not in raw,'fixture_output_exposure')
            return last_json(raw)
        def wait(predicate,reason,timeout=150,max_accepted=None):
            end=time.monotonic()+timeout
            while time.monotonic()<end:
                try:value=helper('snapshot')
                except RuntimeError:
                    time.sleep(.5);continue
                if max_accepted is not None:need(value['accepted_lifetime']<=max_accepted,'duplicate_delivery')
                if predicate(value):return value
                time.sleep(.5)
            raise RuntimeError('pg_installed_ci.'+reason)
        def dashboard(token):
            code,body=F.dashboard(token)
            need(MARKER.encode() not in body and FAKE_KEY not in body,'dashboard_raw_exposed')
            need(code==200,'dashboard_unavailable')
            report=json.loads(body)
            need(report['snapshot']['observation_mode']=='owner_local_runtime_only_postgres_control','dashboard_legacy_authority')
            # Authenticated PG metadata projection is a separate fresh read.
            end=time.monotonic()+40
            while time.monotonic()<end:
                c=http.client.HTTPConnection('127.0.0.1',8765,timeout=5)
                try:
                    c.request('GET','/api/results',headers={'Authorization':'Bearer '+token})
                    r=c.getresponse();payload=r.read(2*1024*1024)
                    need(MARKER.encode() not in payload and FAKE_KEY not in payload,'pg_results_raw_exposed')
                    if r.status==200:
                        result=json.loads(payload)['results']
                        need(result.get('backend')=='postgres_control' and result['knowledge']['backend']=='postgres','pg_results_authority')
                        report['pg_results']=result;return report
                finally:c.close()
                time.sleep(.5)
            raise RuntimeError('pg_installed_ci.pg_dashboard_results_unavailable')
        def send(raw,udp=False):
            if udp:
                with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:s.sendto(raw,('127.0.0.1',port))
            else:
                with socket.create_connection(('127.0.0.1',port),timeout=10) as s:s.sendall(raw+b'\n')
        def sample(kind,i):
            return json.dumps({'kind':kind,'sensor':MARKER+'-'+str(i),'reading':i},separators=(',',':')).encode()
        def known(i):
            return ('2026-03-10T13:15:00+03:00 user='+MARKER+'-'+str(i)+' op=read object=doc-12 bytes=2048').encode()
        try:
            stand('init')
            project,password=P.installation(root)
            env={k:v for k,v in os.environ.items() if k in ENV_KEYS};env['ARES_STAND_NATS_PASSWORD']=password
            P.engine(env)
            # Never operate a prior container/volume/network even on collision.
            for kind,args in (('container',('ps','-a','-q')),('volume',('volume','ls','-q')),('network',('network','ls','-q'))):
                need(not docker(*args,'--filter','label=com.docker.compose.project='+project).strip(),'fresh_project_'+kind)
            owned=True
            k01('init')
            ctl('init','--collect-poll-seconds','1','--collect-limit','32','--temporal-poll-seconds','3',
                '--max-ticks','64','--activity-timeout-seconds','780','--docker-stop-seconds','900','--retention-seconds','86400')
            pilot('configure','--source','synthetic.audit','--listen','127.0.0.1','--port',str(port),'--batch-rows','1',
                  '--frame-bytes','4096','--idle-seconds','1','--http-timeout-seconds','60','--retry-attempts','200',
                  '--approve-local-processing','--approve-persistent-raw-buffer','--vector-disk-bytes','268435488',
                  '--disk-headroom-bytes','268435456','--vector-shutdown-seconds','10','--docker-stop-seconds','15')
            pilot('install');installed=True
            stand('operator','init','--demo-policy','--source','synthetic.audit','--ttl-seconds','600',
                  '--buffer-count','512','--buffer-bytes','2097152','--max-observations','1024')
            stand('sample-prepare');r='/var/lib/ares/synthetic-sample'
            bundle=last_json(stand('operator','admit-native','--rules',r+'/rules-kv.json','--examples',r+'/controls-kv.json'))['bundle_id']
            stand('operator','activate-native','--bundle-id',bundle,'--expected-bundle-id','none','--operation-id',str(uuid4()))
            pilot('activate-horizon','--delivery-horizon-seconds','1200','--clock-skew-seconds','5',
                  '--min-completed-age-seconds','600','--max-tombstones','1024',
                  '--approve-v2-expiring-delivery-horizon','--approve-discard-unexported-complete')
            info=last_json(pilot('live-origin-info'))
            need(info['configured'] is False,'origin_already_bound')
            ident={k:info[k] for k in ('scope','source','operator_id','runtime_stream_id')}
            expiry=int(time.time())+2400
            origin={'format':'ares.runtime.live-origin.policy/1.0.0',**ident,'generation_id':str(uuid4()),
                    'classification':'synthetic_live_test','collector_config_sha256':info['collector_config_sha256'],
                    'expires_at_epoch':expiry,'max_raw_ttl_seconds':600,'local_capture_authorized':True}
            op=Path(td)/'origin.json';sha=private_policy(op,origin)
            approved=last_json(pilot('approve-live-origin','--policy',str(op),'--policy-sha256',sha,
                                     '--approve-local-live-origin','--approve-per-occurrence-research'))
            need(approved['active'] and approved['classification']=='synthetic_live_test','origin_receipt')
            k01('provision','--approve-fresh-k01')
            pg('init','--max-jobs','32','--parallel','2','--expires-at-epoch',str(expiry),'--deadline','300','--timeout','5',
               '--model-calls','8','--tool-calls','16','--approve-fresh-postgres-control','--approve-expired-provisional-retirement')
            pg('provision','--approve-live-neuraldeep',secret=FAKE_KEY+b'\n');provisioned=True
            ready=last_json(pg('readiness'))
            need(ready['source']=='synthetic.audit' and ready['active'] is not None,'pre_vector_readiness')
            need(not running().keys()&{'vector','ingress','pg-control-scan','pg-live-parser'},'premature_services')
            pilot('start');pg('start-scan')
            first=check_services()
            token=pilot('url').decode().strip().split('#',1)[1]
            need(F.dashboard()[0]==403,'dashboard_unauthorized')
            dashboard(token)
            send(known(0));send(sample(ALPHA,1));send(sample(BETA,2),udp=True)
            wait(lambda s:s['accepted_lifetime']==3 and s['queue'].get('queued',0)==2,'initial_delivery',max_accepted=3)
            learned=helper('work')
            need(learned['fake_handoffs_this_run']==10 and learned['snapshot']['publications']==2,'concurrent_learning')
            send(sample(GAMMA,3),udp=True)
            wait(lambda s:s['accepted_lifetime']==4 and s['queue'].get('queued',0)==1,'fault_delivery',max_accepted=4)
            failed=helper('fault')
            need(failed['snapshot']['provider_possible_handoffs']==11 and failed['snapshot']['f04_states'].get('unknown')==1,'unknown_effect')
            # Quiesced control/collector restart with durable PG DB stop/start.
            pilot('drain','--approve-sources-quiesced','--wait-seconds','60')
            pilot('stop')
            rows=running()
            need(not set(rows)&(PILOT|FORBIDDEN) and DEPENDENCIES<=set(rows),'stop_scope')
            for s in DEPENDENCIES:need(rows[s]==first[s],'dependency_recreated')
            pg_id=rows['pg-control-db']
            docker('restart','--timeout','30',pg_id)
            end=time.monotonic()+90
            while time.monotonic()<end:
                health=docker('inspect',pg_id,'--format','{{.State.Health.Status}}').decode().strip()
                if health=='healthy':break
                time.sleep(.5)
            else:raise RuntimeError('pg_installed_ci.pg_restart_health')
            pg('readiness');pilot('start');pg('start-scan')
            after_restart=check_services()
            need(after_restart['pg-control-db']==pg_id,'postgres_recreated')
            new=pilot('url').decode().strip().split('#',1)[1]
            need(new!=token and F.dashboard(token)[0]==403 and F.dashboard()[0]==403,'dashboard_previous_capability')
            dashboard(new)
            recovered=helper('snapshot')
            need(recovered['candidates']==2 and recovered['publications']==2 and recovered['queue']=={'staged':2,'needs_reconcile':1}
                 and recovered['provider_possible_handoffs']==11,'restart_state')
            # Repeated known/full and parser-provisional families, 10 EPS target
            # send cadence for 100 actual collector TCP frames. No claim of
            # sustained production capacity or of normalized provisional events.
            start=time.monotonic()
            with socket.create_connection(('127.0.0.1',port),timeout=10) as tcp:
                for i in range(100):
                    data=sample(ALPHA if i%2 else BETA,100+i) if i%5==0 else known(100+i)
                    tcp.sendall(data+b'\n')
                    target=start+(i+1)/10
                    time.sleep(max(0,target-time.monotonic()))
            elapsed=time.monotonic()-start
            final=wait(lambda s:s['accepted_lifetime']==104 and s['runtime_preview'].get('unique_match',0)>=20 and
                       s['dispositions'].get('parser_preview_known',0)>=20,'steady_delivery',timeout=200,max_accepted=104)
            need(final['queue']=={'staged':2,'needs_reconcile':1} and final['provider_possible_handoffs']==11 and
                 final['candidates']==2 and final['publications']==2 and final['runtime_cache_generation']==2 and
                 final['legacy_sqlite_business_rows']==0,'known_requeued')
            quiet=helper('quiet')
            need(quiet['fake_handoffs_this_run']==0,'unknown_retried_after_restart')
            # Actual public status/readiness and private dashboard remain safe.
            stable=helper('snapshot')
            for _ in range(2):
                out=pg('status');need(MARKER.encode() not in out and FAKE_KEY not in out,'status_raw_exposed')
                pg('readiness');dashboard(new);check_services()
                pilot_report=pilot('status');need(MARKER.encode() not in pilot_report and FAKE_KEY not in pilot_report,'pilot_status_raw_exposed')
            need(helper('snapshot')==stable,'read_only_ops_mutated_state')
            print(json.dumps({'actual_vector_tcp_udp':True,'actual_PostgreSQL_and_Rust':True,'distinct_concurrent_unknowns':2,
                              'fake_TLS_handoffs':11,'settled':10,'unknown':1,'provisional_publications':2,
                              'accepted_lifetime':104,'load_sent':100,'target_send_eps':10,'send_elapsed_seconds':round(elapsed,3),
                              'provider_retries_after_restart':0,'legacy_sqlite_business_rows':0,
                              'production_throughput_claimed':False},sort_keys=True))
        finally:
            # Fresh synthetic project only; no volume deletion, no global cleanup.
            if owned:
                if provisioned:pg('stop','--approve',check=False)
                if installed:pilot('stop',check=False)
                k01('stop',check=False);stand('stop',check=False)
                for service,cid in running().items():
                    need(service in DEPENDENCIES|PILOT|FORBIDDEN|{'operator','pg-live-admin','pg-control-bind','pg-control-setup','k01-setup','k01-research','vector-buffer-metrics','temporal-db','temporal','temporal-bootstrap','temporal-schema','temporal-namespace'},
                         'cleanup_service_identity')
                    docker('stop',cid,check=False)

if __name__=='__main__':main()
