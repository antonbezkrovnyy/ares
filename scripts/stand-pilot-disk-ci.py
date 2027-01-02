#!/usr/bin/env python3
"""Actual Docker V2 disk queue recovery on a fresh synthetic project only."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from uuid import UUID,uuid4

REPO=Path(__file__).resolve().parents[1]
def load(name,file):
    s=importlib.util.spec_from_file_location(name,REPO/'scripts'/file)
    m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
pilot_mod=load('stand_pilot','stand-pilot.py')
fixture=load('stand_pilot_ci','stand-pilot-ci.py')


def main(argv=None):
    cli=argparse.ArgumentParser(allow_abbrev=False);cli.add_argument('--public-bind-local-test',action='store_true');cli.add_argument('--live-origin-test',action='store_true');a=cli.parse_args(argv)
    listen='127.0.0.1'
    if a.public_bind_local_test:
        if os.getenv('GITHUB_ACTIONS')!='true' or os.getenv('RUNNER_ENVIRONMENT')!='github-hosted':raise RuntimeError('pilot.public_bind_github_hosted_only')
        listen='192.0.2.37'
        interfaces=json.loads(subprocess.check_output(['/usr/sbin/ip','-j','address','show'],timeout=10))
        matches=[(i['ifname'],x.get('scope'),x.get('prefixlen')) for i in interfaces for x in i.get('addr_info',[]) if x.get('family')=='inet' and x.get('local')==listen]
        if matches!=[('lo','host',32)]:raise RuntimeError('pilot.public_bind_host_scoped_test_address_required')
    with socket.socket() as s:s.bind(('127.0.0.1',8765))
    with socket.socket() as s:
        s.bind((listen,0));port=s.getsockname()[1]
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as u:u.bind((listen,port))
    with tempfile.TemporaryDirectory(prefix='ares-vector-disk-ci-') as td:
        root=Path(td)/'stand'
        def stand(action,*args,**kw):return fixture.execute('sh','scripts/stand.sh',action,str(root),*args,**kw)
        def pilot(action,*args,**kw):return fixture.execute(sys.executable,'scripts/stand-pilot.py',action,str(root),'--delivery-v2','--disk-buffer',*args,**kw)
        installed=False;broker=False
        try:
            stand('init')
            pilot('configure','--source','synthetic.audit','--listen',listen,'--port',str(port),
                  '--batch-rows','1','--frame-bytes','4096','--idle-seconds','1','--http-timeout-seconds','60',
                  '--retry-attempts','200','--approve-local-processing','--approve-persistent-raw-buffer',
                  '--vector-disk-bytes','268435488','--disk-headroom-bytes','268435456',
                  '--vector-shutdown-seconds','10','--docker-stop-seconds','15',*(['--approve-public-vector-ingress'] if a.public_bind_local_test else []))
            pilot('install');installed=True
            stand('start');broker=True
            stand('operator','init','--demo-policy','--source','synthetic.audit','--ttl-seconds','120')
            stand('sample-prepare')
            source='/var/lib/ares/synthetic-sample'
            bundle=json.loads(stand('operator','admit-native','--rules',source+'/rules-kv.json','--examples',source+'/controls-kv.json',capture=True))['bundle_id']
            stand('operator','activate-native','--bundle-id',bundle,'--expected-bundle-id','none','--operation-id',str(uuid4()))
            pilot('activate-horizon','--delivery-horizon-seconds','600','--clock-skew-seconds','2',
                  '--min-completed-age-seconds','120','--max-tombstones','128',
                  '--approve-v2-expiring-delivery-horizon','--approve-discard-unexported-complete')
            if a.live_origin_test:
                info=json.loads(pilot('live-origin-info',capture=True))
                policy={'format':'ares.runtime.live-origin.policy/1.0.0',**{k:info[k] for k in ('scope','source','operator_id','runtime_stream_id','collector_config_sha256')},'generation_id':str(uuid4()),'classification':'synthetic_live_test','expires_at_epoch':int(time.time())+1800,'max_raw_ttl_seconds':120,'local_capture_authorized':True}
                path=root/'test-live-policy.json';raw=json.dumps(policy,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode();path.write_bytes(raw);path.chmod(0o600)
                approved=json.loads(pilot('approve-live-origin','--policy',str(path),'--policy-sha256',hashlib.sha256(raw).hexdigest(),'--approve-local-live-origin','--approve-per-occurrence-research',capture=True))
                assert approved['research_identity_mode']=='per_occurrence_v1'
                # Start the actual service container before any event exists;
                # no model call is possible and the only key is a test string.
                provision_cmd=[sys.executable,'scripts/stand-pilot.py','provision-live-learning',str(root),'--delivery-v2','--disk-buffer','--control-profile','--approve-live-neuraldeep','--deadline','100','--timeout','5','--model-calls','8','--tool-calls','16','--poll-seconds','1','--parallel','2','--expires-at-epoch',str(policy['expires_at_epoch']),'--max-jobs','12']
                proc=subprocess.run(provision_cmd,cwd=REPO,input=b'ci-fixture-no-real-provider-key\n',stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=180,check=False)
                if proc.returncode:
                    reason=proc.stderr.decode().strip()
                    if reason.startswith('pilot.') and len(reason)<128:print('Closed live provision diagnostic:',reason,flush=True)
                    raise RuntimeError('pilot.live_service_provision_failed')
                assert json.loads(proc.stdout)['provider_calls_added_by_command']==0
                state=json.loads(pilot('start-live-learning','--control-profile','--approve-live-neuraldeep',capture=True));assert state['service_running'] is True
                try:
                    state=json.loads(pilot('live-learning-status','--control-profile',capture=True));assert state['service_running'] is True and state['queue']['counts']['queued']==0
                finally:pilot('stop-live-learning','--control-profile','--approve')
                print('Actual configured live parser service container started and stopped without traffic or provider calls.')

            pilot('start')
            token=pilot('url',capture=True).decode().strip().split('#',1)[1]
            project,password=pilot_mod.installation(root)
            disk=pilot_mod.strict_json(pilot_mod.read_file(root/pilot_mod.DISK_POLICY))
            image=pilot_mod.strict_json(pilot_mod.read_file(root/'vector-image.json'))['image']
            env={k:v for k,v in os.environ.items() if k in {'PATH','HOME','USER','LOGNAME','LANG','LC_ALL','DOCKER_CONFIG','XDG_RUNTIME_DIR'}}
            env.update(COMPOSE_PROJECT_NAME=project,ARES_STAND_NATS_PASSWORD=password,ARES_PILOT_VECTOR_IMAGE=image,
                       ARES_PILOT_VECTOR_CONFIG=str(root/'pilot-vector-v2-disk.toml'),ARES_PILOT_SOURCE='synthetic.audit',
                       ARES_PILOT_LISTEN=listen,ARES_PILOT_PORT=str(port),ARES_PILOT_BATCH_ROWS='1',
                       ARES_PILOT_IDLE_SECONDS='1',ARES_PILOT_DISK_BINDING=disk['binding'],
                       ARES_PILOT_DISK_VOLUME=project+'_vector-buffer',ARES_PILOT_VECTOR_DISK_BYTES=str(disk['max_bytes']),
                       ARES_PILOT_DISK_HEADROOM_BYTES=str(disk['headroom_bytes']),
                       ARES_PILOT_VECTOR_SHUTDOWN_SECONDS=str(disk['vector_shutdown_seconds']),
                       ARES_PILOT_DOCKER_STOP_SECONDS=str(disk['docker_stop_seconds']))
            base=['docker','compose','--project-name',project,'--env-file',str(root/'stand.env')]
            overlays=['compose.stand.yaml','compose.stand-worker.yaml','compose.stand-pilot.yaml','compose.stand-pilot-v2.yaml']
            if a.live_origin_test:
                env.update(ARES_PILOT_LIVE_ORIGIN_DIGEST=approved['policy_digest'],ARES_PILOT_LIVE_CONFIG_SHA256=approved['collector_config_sha256']);overlays.append('compose.stand-pilot-live-origin.yaml')
            overlays.append('compose.stand-pilot-disk.yaml')
            for file in overlays:base+=['-f',str(REPO/file)]
            for profile in ('operator','worker','pilot','disk-tools'):base+=['--profile',profile]
            def compose(*args,capture=False):
                return subprocess.run(base+list(args),cwd=REPO,env=env,check=True,timeout=240,
                                      stdout=subprocess.PIPE if capture else None,
                                      stderr=subprocess.DEVNULL if capture else None).stdout
            if a.live_origin_test:
                test='import sys,unittest; sys.path.insert(0,"/opt/ares/tests"); suite=unittest.defaultTestLoader.loadTestsFromNames(["test_stand_live_detached","test_stand_live_service"]); result=unittest.TextTestRunner(verbosity=1).run(suite); raise SystemExit(not result.wasSuccessful() or bool(result.skipped))'
                compose('run','--rm','--no-deps','--pull','never','-T','--entrypoint','python','operator','-c',test)
            cid=compose('ps','-a','-q','vector',capture=True).decode().strip()
            assert len(cid)==64
            # This is the disposable test project's exact service. No live or
            # unrelated deployment is stopped. Source traffic is synthetic only.
            compose('stop','ingress')
            frames=[b'2026-03-10T13:15:00+03:00 user=PRIVATE_SYNTHETIC_PILOT'+str(i).encode()+b' op=read object=doc-12 bytes=2048' for i in range(8)]
            with socket.create_connection((listen,port),timeout=10) as s:s.sendall(b'\n'.join(frames[:-1])+b'\n')
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:s.sendto(frames[-1],(listen,port))
            end=time.monotonic()+60
            while time.monotonic()<end:
                m=json.loads(compose('run','--rm','--no-deps','--pull','never','-T','vector-buffer-metrics',capture=True))['observed_metrics']
                if (m.get('buffer_size_events') or 0)>0:break
                time.sleep(2)
            else:raise RuntimeError('pilot.disk_queue_not_observed')
            time.sleep(1)
            fixture.wait_v2_lifetime(token,0)
            compose('kill','-s','SIGKILL','vector')
            compose('stop','vector')
            # Normal owner entry verifies original external volume and restores
            # receiver then same Vector instance without a logging override.
            pilot('start')
            assert compose('ps','-a','-q','vector',capture=True).decode().strip()==cid
            token=pilot('url',capture=True).decode().strip().split('#',1)[1]
            r=fixture.wait_v2_lifetime(token,len(frames))
            assert r['delivery_horizon']['stale_delivery_attempts']==0
            pilot('drain','--approve-sources-quiesced','--wait-seconds','60')
            # Private metadata-only proof of UUID/digest identity, no raw or
            # database payload printed to CI output. Synthetic fixture only.
            check="import json,sqlite3; db=sqlite3.connect('file:/var/lib/ares/runtime.db?mode=ro',uri=True); print(json.dumps(db.execute('SELECT upload,digest,position,outcome FROM obs ORDER BY upload').fetchall()))"
            receipt=json.loads(compose('run','--rm','--no-deps','--pull','never','-T','--entrypoint','python','operator','-c',check,capture=True))
            assert len(receipt)==len(frames) and len({UUID(x[0]) for x in receipt})==len(frames)
            assert {x[1] for x in receipt}=={hashlib.sha256(raw).hexdigest() for raw in frames}
            assert all(x[2]==0 and x[3]=='complete' for x in receipt)
            pilot('stop');pilot('start')
            new=pilot('url',capture=True).decode().strip().split('#',1)[1]
            fixture.wait_v2_lifetime(new,len(frames))
            assert compose('ps','-a','-q','vector',capture=True).decode().strip()==cid
            if a.live_origin_test:
                unknown=b'private synthetic repeated exact unknown occurrence'
                with socket.create_connection((listen,port),timeout=10) as sock:sock.sendall(unknown+b'\n')
                with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:sock.sendto(unknown,(listen,port))
                fixture.wait_v2_lifetime(new,len(frames)+2)
                # use double quotes for the SQL string, avoiding quoted shell interpolation.
                check='import json,sqlite3; db=sqlite3.connect("file:/var/lib/ares/runtime.db?mode=ro",uri=True); print(json.dumps(db.execute("SELECT count(*),count(DISTINCT o.id),count(DISTINCT o.digest) FROM obs o JOIN live_origin_receipt a ON a.observation=o.id WHERE o.outcome=\'unknown_format\'").fetchone()))'
                counts=json.loads(compose('run','--rm','--no-deps','--pull','never','-T','--entrypoint','python','operator','-c',check,capture=True))
                assert counts==[2,2,1],counts
                print('Actual disk/live origin: TCP and UDP identical unknown payloads received as two attested observations.')
            print('Actual isolated V2 Vector disk queue recovered all synthetic UUID/digests after process death and restart.')
            if a.public_bind_local_test:print('Actual host-scoped TEST-NET public policy branch TCP and UDP verified; not public Internet reachability.')
        finally:
            if installed:pilot('stop',check=False)
            if broker:stand('stop',check=False)


if __name__=='__main__':main()
