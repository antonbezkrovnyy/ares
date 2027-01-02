#!/usr/bin/env python3
"""Actual unified persistent Vector/K01/Temporal pilot, fresh synthetic CI only."""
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
P=load('stand_pilot_control_ci_helpers','stand-pilot.py')
F=load('stand_pilot_control_ci_fixture','stand-pilot-ci.py')
MARKER=F.SECRET_MARKER
DEPENDENCIES={'nats','k01-db','temporal-db','temporal'}
PILOT={'vector','dashboard','ingress','stand-control'}


def main():
    if os.getenv('GITHUB_ACTIONS')!='true':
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
        def check_services():
            rows=running()
            assert set(rows)==DEPENDENCIES|PILOT,sorted(rows)
            for service in DEPENDENCIES|{'stand-control','ingress'}:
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
        selected_installed=False;pg_provisioned=False;control_provisioned=False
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
            pilot('start')
            before=check_services();first=status(expected_ns)
            token=pilot('url',capture=True).decode().strip().split('#',1)[1]
            assert F.dashboard()[0]==403
            known=b'2026-03-10T13:15:00+03:00 user='+MARKER+b' op=read object=doc-12 bytes=2048'
            send(known);send(b'unknown '+MARKER,udp=True)
            F.wait_for_counts(token,v2=True)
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
            F.wait_for_counts(new,v2=True)
            send(known,udp=True)
            # Acceptance may precede the terminal interpretation commit; wait
            # for both rather than assuming a single dashboard sample is atomic.
            end=time.monotonic()+120
            while time.monotonic()<end:
                report=F.wait_v2_lifetime(new,3)
                assert report['delivery_horizon']['stale_delivery_attempts']==0
                if report['latest_outcomes']['complete']==2 and report['latest_outcomes']['unknown_format']==1:break
                time.sleep(.5)
            else:raise RuntimeError('unified_pilot.terminal_counts_not_observed')
            status(expected_ns);assert check_services()==before
            pilot('drain','--approve-sources-quiesced','--wait-seconds','60')
            print('Actual unified selected pilot: eight simultaneous private/loopback services, TCP/UDP, durable K06, no provider, same containers/namespace and accepted traffic after stop/start verified.')
        finally:
            # Only these exact test-owned project services. No host-wide
            # cleanup, no volume deletion; partial startup is stopped locally.
            if owned:
                if selected_installed:pilot('stop',check=False)
                if control_provisioned:ctl('stop-services',check=False)
                if pg_provisioned:pg('stop',check=False)
                stand('stop',check=False)
                # Fallback for partial provision/start where owner receipts
                # were not finalized: re-read exact project service labels.
                for service,cid in running().items():
                    assert service in DEPENDENCIES|PILOT|{'operator','k01-setup','k01-research','temporal-bootstrap','temporal-schema','temporal-namespace','vector-buffer-metrics'}
                    docker('stop',cid)
                assert not running()
if __name__=='__main__':main()
