#!/usr/bin/env python3
"""Actual Docker/Vector synthetic acceptance, isolated disposable CI project."""
import argparse
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from uuid import uuid4


REPO = Path(__file__).resolve().parents[1]
SECRET_MARKER = b'PRIVATE_SYNTHETIC_PILOT'


def execute(*args, capture=False, check=True):
    return subprocess.run(args, cwd=REPO, check=check, timeout=1800,
                          stdout=subprocess.PIPE if capture else None).stdout


def dashboard(token=None):
    c = http.client.HTTPConnection('127.0.0.1', 8765, timeout=5)
    try:
        headers = {} if token is None else {'Authorization': 'Bearer ' + token}
        c.request('GET', '/api/snapshot', headers=headers)
        response = c.getresponse()
        payload = response.read()
        if SECRET_MARKER in payload:
            raise RuntimeError('pilot.raw_data_exposed')
        return response.status, payload
    finally:
        c.close()


def wait_for_counts(token, *, v2=False, complete_count=1, unknown_count=1, awaiting_plan_count=1):
    # The unified live-load fixture contributes additional complete rows.
    expected_accepted=complete_count+unknown_count
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        status, payload = dashboard(token)
        if status == 200:
            s = json.loads(payload)['snapshot']
            r = s['runtime']
            f = s['feedback']
            accepted=r.get('retirement',{}).get('accepted_lifetime') if v2 else r['accepted_observations']
            complete=r['latest_outcomes']['complete']+(r.get('retirement',{}).get('retired_complete',0) if v2 else 0)
            if (accepted == expected_accepted and complete == complete_count
                    and r['latest_outcomes']['unknown_format'] == unknown_count
                    and f.get('occurrences', {}).get('awaiting_plan') == awaiting_plan_count
                    and f.get('unconsumed_failure_journal_entries') == 0):
                return
            if accepted is not None and accepted > expected_accepted:
                raise RuntimeError('pilot.duplicate_delivery')
        time.sleep(2)
    raise RuntimeError('pilot.synthetic_counts_not_observed')


def wait_v2_lifetime(token,expected):
    deadline=time.monotonic()+180
    while time.monotonic()<deadline:
        code,payload=dashboard(token)
        if code==200:
            r=json.loads(payload)['snapshot']['runtime']
            got=r.get('retirement',{}).get('accepted_lifetime')
            if got==expected:return r
            if got is not None and got>expected:raise RuntimeError('pilot.duplicate_delivery')
        time.sleep(.5)
    raise RuntimeError('pilot.v2_lifetime_not_observed')

def main(argv=None):
    p=argparse.ArgumentParser(allow_abbrev=False);p.add_argument('--delivery-v2',action='store_true');a=p.parse_args(argv);v2=a.delivery_v2
    # The dashboard always selects loopback 8765. Do not disrupt a pre-existing
    # local listener, and reserve an ephemeral collector port for this new project.
    for sockname in [('127.0.0.1', 8765)]:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(sockname)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        port = s.getsockname()[1]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            u.bind(('127.0.0.1', port))
    with tempfile.TemporaryDirectory(prefix='ares-vector-ci-') as td:
        d = str(Path(td) / 'stand')
        def stand(action, *args, **kw):
            return execute('sh', 'scripts/stand.sh', action, d, *args, **kw)
        def pilot(action, *args, **kw):
            return execute(sys.executable, 'scripts/stand-pilot.py', action, d, *(['--delivery-v2'] if v2 else []), *args, **kw)
        installed = False
        broker = False
        try:
            stand('init')
            pilot('configure', '--source', 'synthetic.audit', '--listen', '127.0.0.1',
                  '--port', str(port), '--batch-rows', '8', '--frame-bytes', '4096',
                  '--vector-events', '64', '--idle-seconds', '10',
                  '--http-timeout-seconds', '300', '--retry-attempts', '20',
                  '--approve-local-processing')
            pilot('install')
            installed = True
            stand('start')
            broker = True
            stand('operator', 'init', '--demo-policy', '--source', 'synthetic.audit', *(['--ttl-seconds','2','--max-observations','4'] if v2 else []))
            stand('sample-prepare')
            root = '/var/lib/ares/synthetic-sample'
            bundle = json.loads(stand('operator', 'admit-native', '--rules',
                                      root+'/rules-kv.json','--examples',
                                      root+'/controls-kv.json',capture=True))['bundle_id']
            stand('operator', 'activate-native', '--bundle-id', bundle,
                  '--expected-bundle-id', 'none', '--operation-id', str(uuid4()))
            if v2:
                pilot('activate-horizon','--delivery-horizon-seconds','8','--clock-skew-seconds','1','--min-completed-age-seconds','1','--max-tombstones','4','--approve-v2-expiring-delivery-horizon','--approve-discard-unexported-complete')
            diagnostics = ['--ci-synthetic-startup-diagnostics'] if os.getenv('GITHUB_ACTIONS') == 'true' else []
            pilot('start', *diagnostics)
            # Verify real container mount boundary and the independent SQLite
            # sidecar keeper before exercising the authenticated HTTP entry.
            project=(Path(d)/'stand.env').read_text().splitlines()[0].split('=',1)[1]
            for service,writable in (('dashboard',False),('snapshot-anchor',True)):
                ids=execute('docker','ps','--filter','label=com.docker.compose.project='+project,'--filter','label=com.docker.compose.service='+service,'--format','{{.ID}}',capture=True).decode().split()
                if len(ids)!=1:raise RuntimeError('pilot.snapshot_service_missing')
                mounts=json.loads(execute('docker','inspect',ids[0],'--format','{{json .Mounts}}',capture=True))
                target=[m for m in mounts if m.get('Destination')=='/var/lib/ares']
                if len(target)!=1 or target[0].get('RW') is not writable:raise RuntimeError('pilot.snapshot_mount_boundary')
                if service=='snapshot-anchor':
                    health=execute('docker','inspect',ids[0],'--format','{{.State.Health.Status}}',capture=True).strip()
                    if health!=b'healthy':raise RuntimeError('pilot.snapshot_anchor_unhealthy')
            token = pilot('url', capture=True).decode().strip().split('#', 1)[1]
            if dashboard()[0] != 403:
                raise RuntimeError('pilot.dashboard_unauthorized')
            with socket.create_connection(('127.0.0.1',port),timeout=10) as s:
                s.sendall(b'2026-03-10T13:15:00+03:00 user='+SECRET_MARKER+
                          b' op=read object=doc-12 bytes=2048\n')
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
                s.sendto(b'unknown '+SECRET_MARKER, ('127.0.0.1',port))
            wait_for_counts(token,v2=v2)
            pilot('stop')
            pilot('start')
            new = pilot('url', capture=True).decode().strip().split('#', 1)[1]
            if new == token or dashboard(token)[0] != 403 or dashboard()[0] != 403:
                raise RuntimeError('pilot.dashboard_old_capability')
            wait_for_counts(new,v2=v2)
            if v2:
                # More known traffic than both configured hot + tombstone caps.
                # Each actual TCP/UDP frame passes the pinned VRL epoch binding.
                for i in range(10):
                    time.sleep(3)
                    frame=b'2026-03-10T13:15:00+03:00 user='+SECRET_MARKER+b' op=read object=doc-12 bytes=2048'
                    if i%2:
                        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:s.sendto(frame,('127.0.0.1',port))
                    else:
                        with socket.create_connection(('127.0.0.1',port),timeout=10) as s:s.sendall(frame+b'\n')
                    report=wait_v2_lifetime(new,3+i)
                retired=report['retirement'];h=report['delivery_horizon']
                if not (report['accepted_observations']<=4 and retired['tombstones']<=4 and h['expired_v2_tombstones']>0 and retired['accepted_lifetime']==12 and h['stale_delivery_attempts']==0):
                    raise RuntimeError('pilot.v2_horizon_not_exercised')
                print('Actual pinned Vector V2 TCP/UDP horizon churn and bounded receipts verified.')
            print('Actual Vector TCP/UDP, durable acceptance, K06 and private dashboard restart verified.')
        finally:
            # Only the fresh isolated CI project's four pilot services and NATS.
            # No volumes are deleted. Do not call this script for a real stand.
            if installed:
                pilot('stop', check=False)
            if broker:
                stand('stop', check=False)


if __name__ == '__main__':
    main()
