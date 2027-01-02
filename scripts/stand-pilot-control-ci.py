#!/usr/bin/env python3
"""Actual unified persistent Vector/K01/Temporal pilot, fresh synthetic CI only."""
import hashlib
import http.client
import importlib.util
import json
import os
import re
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from uuid import uuid4

REPO=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,REPO/'scripts'/file)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
P=load('stand_pilot_control_ci_helpers','stand-pilot.py')
F=load('stand_pilot_control_ci_fixture','stand-pilot-ci.py')
MARKER=F.SECRET_MARKER
DEPENDENCIES={'nats','k01-db','temporal-db','temporal'}
PILOT={'vector','dashboard','ingress','stand-control','snapshot-anchor'}
LIVE='live-parser'
FAKE='live-parser-ci'
LOAD_ROWS=600
FAKE_KNOWN_ROWS=298
FAKE_UNKNOWN_ROWS=3 # two studied unknowns plus one native preview reuse
COMPLETE_ROWS=LOAD_ROWS+FAKE_KNOWN_ROWS
LOAD_EPS=10
# Closed metadata: no container env/config, RAW, provider response, key or
# arbitrary Docker logs are ever printed.
_INSPECT='{{.Id}} {{.State.Status}} {{.State.Running}} {{.State.Restarting}} {{.State.OOMKilled}} {{.State.ExitCode}} {{.RestartCount}} {{.State.StartedAt}}'
_ACCOUNTING = """import json,sqlite3
with sqlite3.connect('file:/var/lib/ares/state.db?mode=ro',uri=True,timeout=2) as db:
    db.execute('PRAGMA query_only=ON')
    def count(name):
        # fixed names supplied only by the fixture below
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",(name,)).fetchone():
            if name!='f04_call':raise RuntimeError('ci.accounting_schema_missing')
            return 0
        return db.execute('SELECT count(*) FROM '+name).fetchone()[0]
    print(json.dumps({name:count(name) for name in ('f04_call','provider_egress_handoff','stand_live_parser_job','stand_live_raw_candidate')}))
"""
_PROGRESS = """import json,sqlite3
with sqlite3.connect('file:/var/lib/ares/state.db?mode=ro',uri=True,timeout=2) as db:
    db.execute('PRAGMA query_only=ON')
    def exists(name):return db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",(name,)).fetchone() is not None
    def groups(name,field):
        return dict(db.execute('SELECT '+field+',count(*) FROM '+name+' GROUP BY 1')) if exists(name) else {}
    p={'jobs':groups('stand_live_parser_job','state'),
       'candidates':groups('stand_live_raw_candidate',"json_extract(receipt,'$.state')"),
       'publications':groups('stand_live_provisional',"json_extract(body,'$.state')"),
       'calls':groups('f04_call','state'),
       'handoffs':db.execute('SELECT count(*) FROM provider_egress_handoff').fetchone()[0] if exists('provider_egress_handoff') else 0,
       'manifests':db.execute('SELECT count(*) FROM stand_live_raw_manifest').fetchone()[0] if exists('stand_live_raw_manifest') else 0,
       'raw_cursor':db.execute('SELECT max(cursor) FROM stand_live_raw_policy').fetchone()[0] if exists('stand_live_raw_policy') else None,
       'feedback_cursor':db.execute('SELECT max(seq) FROM k06_cursors').fetchone()[0] if exists('k06_cursors') else None,
       'proven':db.execute("SELECT count(*) FROM stand_live_raw_candidate WHERE json_extract(receipt,'$.state')='staged' AND json_extract(receipt,'$.trace.witness_verified')=1 AND json_extract(receipt,'$.trace.settled_calls')=4 AND json_extract(receipt,'$.trace.possible_handoffs')=4").fetchone()[0] if exists('stand_live_raw_candidate') else 0}
with sqlite3.connect('file:/var/lib/ares/runtime.db?mode=ro',uri=True,timeout=2) as db:
    db.execute('PRAGMA query_only=ON')
    p['failure_high']=db.execute('SELECT max(seq) FROM research_failures').fetchone()[0]
    p['preview_unique']=db.execute("SELECT count(*) FROM parser_preview_attempt p JOIN obs o ON o.id=p.observation WHERE p.state='unique_match' AND o.outcome='unknown_format'").fetchone()[0] if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='parser_preview_attempt'").fetchone() else 0
print(json.dumps(p))
"""


def exact_running(docker, services):
    ids=set(services.values())
    lines=docker('inspect','--format',_INSPECT,*sorted(ids)).decode().splitlines()
    found={}
    for line in lines:
        fields=line.split()
        if len(fields)!=8 or fields[0] not in ids or fields[0] in found:
            raise RuntimeError('unified_pilot.invalid_container_state')
        cid,state,running,restarting,oom,exitcode,restarts,started=fields
        if (state,running,restarting,oom,exitcode)!=('running','true','false','false','0') or not restarts.isdigit():
            raise RuntimeError('unified_pilot.service_not_running')
        found[cid]={'restarts':int(restarts),'started':started}
    if set(found)!=ids:raise RuntimeError('unified_pilot.service_missing')
    return {name:found[cid] for name,cid in services.items()}


def paced_known(port, known, stop, rows=LOAD_ROWS):
    # One actual TCP collector connection. Pace against the monotonic clock;
    # if writes are blocked, never compensate with an artificial burst.
    start=time.monotonic();next_at=start;sent=0
    with socket.create_connection(('127.0.0.1',port),timeout=10) as sock:
        sock.settimeout(5)
        for i in range(rows):
            if stop.wait(max(0,next_at-time.monotonic())):break
            row=known.replace(MARKER,MARKER+b'-'+str(i).encode('ascii'))
            sock.sendall(row+b'\n');sent+=1
            next_at=max(next_at+1/LOAD_EPS,time.monotonic()+1/LOAD_EPS)
    return sent,time.monotonic()-start


def require_zero_model(accounting):
    if set(accounting)!={'f04_call','provider_egress_handoff','stand_live_parser_job','stand_live_raw_candidate'} or any(type(n) is not int or n!=0 for n in accounting.values()):
        raise RuntimeError('unified_pilot.known_load_opened_research')


def wait_known_load(token, watchdog, *, complete_expected=LOAD_ROWS, unknown_expected=0):
    deadline=time.monotonic()+180
    while time.monotonic()<deadline:
        watchdog()
        try:code,payload=F.dashboard(token)
        except (OSError,ValueError,http.client.HTTPException):code=0;payload=b''
        if code==200:
            r=json.loads(payload)['snapshot']['runtime']
            got=r.get('retirement',{}).get('accepted_lifetime')
            complete=r['latest_outcomes']['complete']+r.get('retirement',{}).get('retired_complete',0)
            if got is not None and got>complete_expected+unknown_expected:raise RuntimeError('unified_pilot.duplicate_delivery')
            unknown=r['latest_outcomes']['unknown_format']
            if unknown>unknown_expected:raise RuntimeError('unified_pilot.known_load_unrecognized')
            if got==complete_expected+unknown_expected and complete==complete_expected and unknown==unknown_expected:
                assert r['delivery_horizon']['stale_delivery_attempts']==0
                return
        time.sleep(2)
    raise RuntimeError('unified_pilot.load_not_drained')


def fake_proved(p, *, preview=False):
    for group in ('jobs','candidates','publications','calls'):
        counts=p[group]
        if counts.get('needs_reconcile',0) or counts.get('unknown',0) or counts.get('blocked',0) or counts.get('blocked_conflict',0):
            raise RuntimeError('unified_pilot.fake_effect_not_confirmed')
    complete=(p['jobs']=={'staged':2} and p['candidates']=={'staged':2}
              and p['publications']=={'provisional_published':1,'reused_existing_lexical':1}
              and p['calls']=={'settled':8} and p['handoffs']==8 and p['proven']==2 and p['manifests']==2)
    if not preview:return complete
    return (complete and p['preview_unique']==1 and type(p['failure_high']) is int
            and p['raw_cursor']==p['feedback_cursor']==p['failure_high'])


def exercise_load(port,known,watchdog,rows):
    stop=Event()
    with ThreadPoolExecutor(max_workers=1) as pool:
        sender=pool.submit(paced_known,port,known,stop,rows)
        try:
            while not sender.done():
                watchdog();time.sleep(2)
            sent,elapsed=sender.result()
            assert sent==rows and (rows-1)/LOAD_EPS<=elapsed<=rows/LOAD_EPS+15
        finally:stop.set()
    watchdog()
    return sent,elapsed


def main():
    if os.getenv('GITHUB_ACTIONS')!='true' or os.getenv('RUNNER_ENVIRONMENT')!='github-hosted':
        raise RuntimeError('unified_pilot.ci_only')
    # Never displace a prior listener. This uses the same fixed dashboard
    # loopback port and an independently chosen loopback TCP/UDP collector.
    with socket.socket() as s:s.bind(('127.0.0.1',8765))
    with socket.socket() as s:
        s.bind(('127.0.0.1',0));port=s.getsockname()[1]
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as u:u.bind(('127.0.0.1',port))
    with tempfile.TemporaryDirectory(prefix='ares-unified-control-ci-') as td:
        root=Path(td)/'stand'
        def stand(action,*args,**kw):return F.execute('sh','scripts/stand.sh',action,str(root),*args,**kw)
        def pg(action,*args,**kw):return F.execute(sys.executable,'scripts/stand-k01.py',action,str(root),*args,**kw)
        def ctl(action,*args,**kw):return F.execute(sys.executable,'scripts/stand-control.py',action,str(root),*args,**kw)
        def pilot(action,*args,**kw):return F.execute(sys.executable,'scripts/stand-pilot.py',action,str(root),'--delivery-v2','--disk-buffer',*(['--control-profile'] if action not in ('configure','activate-horizon') else []),*args,**kw)
        project=None;env=None;owned=False
        def docker(*args):return subprocess.check_output(['docker',*args],cwd=REPO,env=env,timeout=60)
        def running():
            # Only inspect exact fresh project labels; no environment/secret
            # dumps. Containers from another project are never selected.
            lines=docker('ps','--no-trunc','--filter','label=com.docker.compose.project='+project,
                         '--format','{{.Label "com.docker.compose.service"}} {{.ID}}').decode().splitlines()
            pairs=[line.split() for line in lines]
            assert all(len(p)==2 and len(p[1])==64 for p in pairs)
            result=dict(pairs);assert len(result)==len(pairs)
            return result
        def check_services(*,live=False,fake=False):
            rows=running()
            extra=({LIVE} if live else set())|({FAKE} if fake else set())
            assert set(rows)==DEPENDENCIES|PILOT|extra,sorted(rows)
            for service in DEPENDENCIES|{'stand-control','ingress','snapshot-anchor'}|extra:
                # The only host-published surfaces are the dashboard and Vector.
                assert json.loads(docker('inspect',rows[service],'--format','{{json .HostConfig.PortBindings}}')) in (None,{})
            return rows
        def status(expected_ns):
            deadline=time.monotonic()+60
            while time.monotonic()<deadline:
                try:
                    raw=pilot('status',capture=True)
                    assert MARKER not in raw
                    report=json.loads(raw.decode().strip().splitlines()[-1])
                    st=report['control'];rec=st['latest_recorded']
                    assert report['temporal']==expected_ns and report['provider_mode']=='local_provider_unconfigured'
                    assert rec['provider_mode']=='local_provider_unconfigured' and rec['workflow'] is None
                    assert rec['recorded_polls']>=1 and rec['stopped'] is False
                    assert st['supervisor']['phase']=='disabled' and st['supervisor']['enabled'] is False
                    return rec
                except subprocess.CalledProcessError:
                    # Owner metadata lock may be busy during a local poll.
                    time.sleep(1)
            raise RuntimeError('unified_pilot.control_status_unavailable')
        def send(raw,*,udp=False):
            if udp:
                with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:s.sendto(raw,('127.0.0.1',port))
            else:
                with socket.create_connection(('127.0.0.1',port),timeout=10) as s:s.sendall(raw+b'\n')
        def live_command(action,*args,key=None,retry=False):
            cmd=[sys.executable,'scripts/stand-pilot.py',action,str(root),'--delivery-v2','--disk-buffer','--control-profile',*args]
            deadline=time.monotonic()+45
            while True:
                result=subprocess.run(cmd,cwd=REPO,input=key or b'',env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=180,check=False)
                if result.returncode==0:
                    assert MARKER not in result.stdout
                    return json.loads(result.stdout)
                # A concurrent owner's short lock can deny a metadata read;
                # no retry for any other nonzero result and never print stderr.
                code=result.stderr.decode('ascii',errors='ignore').strip()
                if not retry or code not in {'pilot.live_admin_busy','pilot.live_learning_not_configured','pilot.live_learning_status'} or time.monotonic()>=deadline:
                    raise RuntimeError('unified_pilot.live_service_command_failed')
                time.sleep(.5)

        def prove_offline(cid):
            networks=json.loads(docker('inspect',cid,'--format','{{json .NetworkSettings.Networks}}'))
            if networks:raise RuntimeError('unified_pilot.live_provider_network_present')

        def isolate_live(cid):
            # Real Compose daemon on the fresh test-owned project, but never
            # external egress even if the known synthetic input is misparsed.
            networks=json.loads(docker('inspect',cid,'--format','{{json .NetworkSettings.Networks}}'))
            assert type(networks) is dict and len(networks)==1
            name=next(iter(networks))
            labels=docker('network','inspect',name,'--format','{{index .Labels "com.docker.compose.project"}} {{index .Labels "com.docker.compose.network"}} {{len .Containers}}').decode().strip()
            assert labels==project+' live-provider-egress 1'
            docker('network','disconnect',name,cid)
            prove_offline(cid)

        def closed_logs(cid,format):
            raw=subprocess.run(['docker','logs','--tail','120',cid],cwd=REPO,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=20,check=True).stdout
            assert MARKER not in raw
            events=[]
            for line in raw.splitlines():
                try:record=json.loads(line)
                except (ValueError,TypeError):continue
                if isinstance(record,dict) and record.get('format')==format:events.append(record)
            return events

        def assert_stable(services,initial):
            try:
                current=exact_running(docker,services)
                if current==initial:return
            except RuntimeError:
                current={}
            # Never print arbitrary Docker logs or identifiers. Only closed
            # service names and existing bounded phase/category/error fields.
            for name,cid in services.items():
                if current.get(name)==initial.get(name):continue
                try:
                    fields=docker('inspect',cid,'--format','{{.State.Status}} {{.State.Running}} {{.State.Restarting}} {{.State.OOMKilled}} {{.State.ExitCode}} {{.RestartCount}}').decode().split()
                    if len(fields)==6 and fields[0] in ('created','running','restarting','exited','paused','dead') and all(x in ('true','false') for x in fields[1:4]) and all(x.isdigit() for x in fields[4:]):
                        print(json.dumps({'service':name,'state':fields[0],'running':fields[1]=='true','restarting':fields[2]=='true','oom':fields[3]=='true','exit':int(fields[4]),'restart_count':int(fields[5])}),flush=True)
                    if name in (LIVE,FAKE,'stand-control'):
                        got=subprocess.run(['docker','logs','--tail','10',cid],cwd=REPO,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=10,check=False).stdout
                        for line in got.splitlines():
                            try:v=json.loads(line)
                            except (ValueError,TypeError):continue
                            if not isinstance(v,dict):continue
                            allowed={k:v[k] for k in ('event','error','phase','category','error_class') if type(v.get(k)) is str and re.fullmatch(r'[A-Za-z0-9_.]{1,80}',v[k])}
                            if allowed and ('error' in allowed or allowed.get('event')=='failed_closed'):
                                print(json.dumps({'service':name,**allowed}),flush=True)
                except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):pass
            raise RuntimeError('unified_pilot.service_restart_detected')

        def live_status():
            deadline=time.monotonic()+45
            while time.monotonic()<deadline:
                state=live_command('live-learning-status',retry=True)
                assert state['service_running'] is True
                if 'counts' in state.get('queue',{}):return state
                assert state['queue'].get('available') is False
                time.sleep(.5)
            raise RuntimeError('unified_pilot.live_status_unavailable')

        def fake_network(cid):
            assert docker('inspect',cid,'--format','{{.HostConfig.NetworkMode}}').decode().strip()=='none'
            assert set(json.loads(docker('inspect',cid,'--format','{{json .NetworkSettings.Networks}}')) or {})<= {'none'}

        def launch_fake():
            volume=project+'_runtime-state'
            labels=docker('volume','inspect',volume,'--format','{{index .Labels "com.docker.compose.project"}} {{index .Labels "com.docker.compose.volume"}}').decode().strip()
            assert labels==project+' runtime-state'
            cid=docker('run','--detach','--pull','never','--network','none','--read-only','--init','--user','65532:65532','--cap-drop','ALL','--security-opt','no-new-privileges:true','--tmpfs','/tmp:rw,noexec,nosuid,nodev,size=128m,mode=1777',
                       '--label','com.docker.compose.project='+project,'--label','com.docker.compose.service='+FAKE,
                       '--mount','type=volume,source='+volume+',target=/var/lib/ares,volume-nocopy',
                       '--entrypoint','python',project+'-operator','/opt/ares/tests/stand_live_fake_service.py').decode().strip()
            assert len(cid)==64
            return cid

        def fake_progress(cid):
            r=subprocess.run(['docker','exec',cid,'python','-c',_PROGRESS],cwd=REPO,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15,check=False)
            if r.returncode:return None
            assert MARKER not in r.stdout
            return json.loads(r.stdout)

        def wait_fake(cid,watchdog,*,preview=False):
            deadline=time.monotonic()+120
            while time.monotonic()<deadline:
                watchdog()
                progress=fake_progress(cid)
                if progress is not None and fake_proved(progress,preview=preview):return progress
                time.sleep(1)
            raise RuntimeError('unified_pilot.fake_queue_not_proved')

        selected_installed=False;pg_provisioned=False;control_provisioned=False;fake_id=None
        try:
            stand('init');project,_=P.installation(root)
            env={k:v for k,v in os.environ.items() if k in {'PATH','HOME','USER','LOGNAME','LANG','LC_ALL','DOCKER_CONFIG','XDG_RUNTIME_DIR'}}
            P.engine(env)
            # Refuse even a hypothetical collision of the generated project.
            assert not docker('ps','-a','--filter','label=com.docker.compose.project='+project,'-q').strip()
            assert not docker('volume','ls','--filter','label=com.docker.compose.project='+project,'-q').strip()
            assert not docker('network','ls','--filter','label=com.docker.compose.project='+project,'-q').strip()
            owned=True
            pg('init')
            ctl('init','--collect-poll-seconds','1','--collect-limit','32','--temporal-poll-seconds','3',
                '--max-ticks','64','--activity-timeout-seconds','780','--docker-stop-seconds','900','--retention-seconds','86400')
            pilot('configure','--source','synthetic.audit','--listen','127.0.0.1','--port',str(port),
                  '--batch-rows','1','--frame-bytes','4096','--idle-seconds','1','--http-timeout-seconds','60',
                  '--retry-attempts','200','--approve-local-processing','--approve-persistent-raw-buffer',
                  '--vector-disk-bytes','268435488','--disk-headroom-bytes','268435456',
                  '--vector-shutdown-seconds','10','--docker-stop-seconds','15')
            # Exercise the actual unified install path, not separate image builds.
            pilot('install');selected_installed=True
            stand('operator','init','--demo-policy','--source','synthetic.audit','--ttl-seconds','600')
            stand('sample-prepare')
            source='/var/lib/ares/synthetic-sample'
            bundle=json.loads(stand('operator','admit-native','--rules',source+'/rules-kv.json','--examples',source+'/controls-kv.json',capture=True))['bundle_id']
            stand('operator','activate-native','--bundle-id',bundle,'--expected-bundle-id','none','--operation-id',str(uuid4()))
            pilot('activate-horizon','--delivery-horizon-seconds','1200','--clock-skew-seconds','5',
                  '--min-completed-age-seconds','600','--max-tombstones','128',
                  '--approve-v2-expiring-delivery-horizon','--approve-discard-unexported-complete')
            pg('provision','--approve-fresh-k01');pg_provisioned=True
            ctl('provision','--approve-fresh-temporal');control_provisioned=True
            receipt=P.strict_json(P.read_file(root/'control-provisioned.json'))
            expected_ns=receipt['namespace']
            assert expected_ns['grpc_health']=='verified' and expected_ns['retention_seconds']==86400
            # Attest the real Vector origin before any receiver or data exists,
            # then provision the separate live service with an unusable fixture key.
            info=json.loads(pilot('live-origin-info',capture=True))
            policy={'format':'ares.runtime.live-origin.policy/1.0.0',**{k:info[k] for k in ('scope','source','operator_id','runtime_stream_id','collector_config_sha256')},'generation_id':str(uuid4()),'classification':'synthetic_live_test','expires_at_epoch':int(time.time())+1800,'max_raw_ttl_seconds':600,'local_capture_authorized':True}
            path=root/'ci-live-policy.json';raw=json.dumps(policy,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode('utf-8')
            P.write_once(path,raw)
            approved=json.loads(pilot('approve-live-origin','--policy',str(path),'--policy-sha256',hashlib.sha256(raw).hexdigest(),'--approve-local-live-origin','--approve-per-occurrence-research',capture=True))
            assert approved['research_identity_mode']=='per_occurrence_v1' and approved['external_model_authorized'] is False
            configured=live_command('provision-live-learning','--approve-live-neuraldeep','--deadline','100','--timeout','5','--model-calls','8','--tool-calls','16','--poll-seconds','1','--parallel','2','--expires-at-epoch',str(policy['expires_at_epoch']),'--max-jobs','12',key=b'ci-fixture-no-real-provider-key\n')
            assert configured['configured'] is True and configured['provider_calls_added_by_command']==0
            pilot('start')
            before=check_services();first=status(expected_ns)
            token=pilot('url',capture=True).decode().strip().split('#',1)[1]
            assert F.dashboard()[0]==403
            known=b'2026-03-10T13:15:00+03:00 user='+MARKER+b' op=read object=doc-12 bytes=2048'
            # The regression gate is simultaneous live-parser, stand-control,
            # ingress/Vector and all private dependencies under a paced workload.
            assert live_command('start-live-learning','--approve-live-neuraldeep',retry=True)['service_running'] is True
            together=check_services(live=True);assert {k:v for k,v in together.items() if k!=LIVE}==before
            live_id=together[LIVE]
            isolate_live(live_id)
            initial=exact_running(docker,together)
            assert all(initial[k]['restarts']==0 for k in (LIVE,'stand-control','ingress','vector'))
            def watchdog():
                assert running()==together
                assert_stable(together,initial)
                prove_offline(live_id)
            sent,elapsed=exercise_load(port,known,watchdog,LOAD_ROWS)
            wait_known_load(token,watchdog)
            drained=json.loads(pilot('drain','--approve-sources-quiesced','--wait-seconds','60',capture=True))
            m=drained['observed_metrics']
            assert drained['observed_empty'] is True and m['buffer_size_events']==0
            assert m['buffer_received_events_total']>=LOAD_ROWS and m['buffer_sent_events_total']>=LOAD_ROWS
            assert (m['buffer_discarded_events_total'] or 0)==0 and (m['component_discarded_events_total'] or 0)==0
            current=status(expected_ns)
            assert current['run_id']==first['run_id'] and current['recorded_polls']>first['recorded_polls']
            known_polls=current['recorded_polls']
            live=live_status()
            assert set(live['queue']['counts'])=={'queued','claimed','expired','revoked','blocked','needs_reconcile','staged'} and not any(live['queue']['counts'].values())
            require_zero_model(json.loads(docker('exec',live_id,'python','-c',_ACCOUNTING)))
            # The bounded ops journal is a per-process heartbeat, independent of
            # Docker running=true. Only the closed fixture events are parsed.
            events=closed_logs(live_id,'ares.live-parser.ops/1')
            assert sum(x.get('event')=='ready' for x in events)==1
            assert not any(x.get('event') in ('failed_closed','stopped') for x in events)
            beats=[x for x in events if x.get('event')=='heartbeat']
            assert beats and all(all(x.get(k)==0 for k in ('active_futures','publication_failures','worker_failures','prepare_failures')) for x in beats)
            watchdog()
            assert live_command('stop-live-learning','--approve')['service_running'] is False
            assert docker('inspect',live_id,'--format','{{.State.Status}} {{.State.ExitCode}} {{.RestartCount}}').decode().strip()=='exited 0 0'
            assert check_services()==before
            print(f'Actual 10 EPS fixture: {sent} complete source events ({elapsed:.1f}s), live+control+ingress remained running without restart, Vector disk drained, fresh control polls and live heartbeat, no model calls.',flush=True)
            # Actual unknown path on the SAME fresh stand, with real ingress,
            # Vector, control, K01 and Temporal still running. Seed two durable
            # unknown occurrences while the real provider service is STOPPED,
            # then run the same live-service loop with an injected fake peer in
            # a permanently network-none test-only operator container. This
            # cannot send even a mistaken request to the production endpoint.
            unknown=json.dumps({'kind':'ci-unified-live-opaque-synthetic','sensor':'private-ci-fake-sample','reading':17},sort_keys=True,separators=(',',':')).encode('utf-8')
            send(unknown);send(unknown)
            wait_known_load(token,lambda:None,complete_expected=LOAD_ROWS,unknown_expected=2)
            fake_id=launch_fake()
            fake_network(fake_id)
            mix=check_services(fake=True);assert {k:v for k,v in mix.items() if k!=FAKE}==before
            snapshot=exact_running(docker,mix)
            assert snapshot[FAKE]['restarts']==0 and all(snapshot[k]==initial[k] for k in before)
            def fake_watchdog():
                assert running()==mix
                assert_stable(mix,snapshot)
                fake_network(fake_id)
            # While both detached learning jobs execute real F03/F04/native
            # tools against the fake peer, continue 10 EPS through actual Vector.
            # Polling the same private SQLite stores proves the incident path:
            # needs_reconcile before handoff is a failure, never counted success.
            def fake_load_watchdog():
                fake_watchdog()
                progress=fake_progress(fake_id)
                if progress is not None:fake_proved(progress) # fail closed early on any uncertain candidate/effect
            exercise_load(port,known,fake_load_watchdog,FAKE_KNOWN_ROWS)
            wait_fake(fake_id,fake_watchdog)
            wait_known_load(token,fake_watchdog,complete_expected=COMPLETE_ROWS,unknown_expected=2)
            # A new occurrence of the learned grammar reaches native parser
            # preview; it is NOT a complete normalized event and it must not
            # open another learning/model effect.
            send(unknown)
            wait_known_load(token,fake_watchdog,complete_expected=COMPLETE_ROWS,unknown_expected=FAKE_UNKNOWN_ROWS)
            proof=wait_fake(fake_id,fake_watchdog,preview=True)
            assert proof['handoffs']==8 and proof['calls']=={'settled':8}
            current=status(expected_ns);assert current['run_id']==first['run_id'] and current['recorded_polls']>known_polls
            fake_watchdog()
            docker('stop','--time','15',fake_id)
            assert docker('inspect',fake_id,'--format','{{.State.Status}} {{.State.ExitCode}} {{.RestartCount}}').decode().strip()=='exited 0 0'
            completed=[x for x in closed_logs(fake_id,'ares.live-fake-ci/1') if x.get('event')=='fixture_stopped']
            assert len(completed)==1 and completed[0]['fake_posts']==8 and completed[0]['fake_tasks']==2
            docker('rm',fake_id);fake_id=None
            assert check_services()==before
            print('Actual combined unknown fixture: 2 distinct queued occurrences staged, 8 settled fake HTTPS handoffs, provisional publication and lexical reuse, third occurrence native preview (no extra model call), concurrent real 10 EPS traffic, zero service restarts and zero external egress.',flush=True)
            # Retain original persistent K06/stop-start assertions, including
            # the two open parser research tasks and one preview-only occurrence.
            send(known);send(b'unknown '+MARKER,udp=True)
            F.wait_for_counts(token,v2=True,complete_count=COMPLETE_ROWS+1,unknown_count=FAKE_UNKNOWN_ROWS+1,awaiting_plan_count=2)
            assert status(expected_ns)['recorded_collected']>=1
            assert check_services()==before
            pilot('drain','--approve-sources-quiesced','--wait-seconds','60')
            pilot('stop')
            # The selected stop must preserve the separate dependencies.
            assert running()=={s:before[s] for s in DEPENDENCIES}
            pilot('start')
            after=check_services();assert after==before
            second=status(expected_ns);assert second['run_id']!=first['run_id']
            new=pilot('url',capture=True).decode().strip().split('#',1)[1]
            assert new!=token and F.dashboard(token)[0]==403 and F.dashboard()[0]==403
            F.wait_for_counts(new,v2=True,complete_count=COMPLETE_ROWS+1,unknown_count=FAKE_UNKNOWN_ROWS+1,awaiting_plan_count=2)
            send(known,udp=True)
            # Acceptance may precede the terminal interpretation commit; wait
            # for both rather than assuming a single dashboard sample is atomic.
            end=time.monotonic()+120
            while time.monotonic()<end:
                report=F.wait_v2_lifetime(new,COMPLETE_ROWS+FAKE_UNKNOWN_ROWS+3)
                assert report['delivery_horizon']['stale_delivery_attempts']==0
                if report['latest_outcomes']['complete']+report.get('retirement',{}).get('retired_complete',0)==COMPLETE_ROWS+2 and report['latest_outcomes']['unknown_format']==FAKE_UNKNOWN_ROWS+1:break
                time.sleep(.5)
            else:raise RuntimeError('unified_pilot.terminal_counts_not_observed')
            status(expected_ns);assert check_services()==before
            pilot('drain','--approve-sources-quiesced','--wait-seconds','60')
            print('Actual unified selected pilot: nine simultaneous private/loopback services, TCP/UDP, durable K06, no real provider, same containers/namespace and accepted traffic after stop/start verified.')
        finally:
            # Only these exact test-owned project services. No host-wide
            # cleanup, no volume deletion; partial startup is stopped locally.
            if owned:
                if fake_id is not None:
                    # Only the test container on this fresh, verified project.
                    docker('stop','--time','15',fake_id);docker('rm',fake_id)
                if selected_installed:pilot('stop',check=False)
                if control_provisioned:ctl('stop-services',check=False)
                if pg_provisioned:pg('stop',check=False)
                stand('stop',check=False)
                # Fallback for partial provision/start where owner receipts
                # were not finalized: re-read exact project service labels.
                for service,cid in running().items():
                    assert service in DEPENDENCIES|PILOT|{LIVE,FAKE,'operator','k01-setup','k01-research','temporal-bootstrap','temporal-schema','temporal-namespace','vector-buffer-metrics'}
                    docker('stop',cid)
                assert not running()
if __name__=='__main__':main()
