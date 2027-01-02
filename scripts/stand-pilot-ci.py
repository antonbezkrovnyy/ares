#!/usr/bin/env python3
"""Actual Docker/Vector synthetic acceptance, isolated disposable CI project."""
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


def wait_for_counts(token):
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        status, payload = dashboard(token)
        if status == 200:
            s = json.loads(payload)['snapshot']
            r = s['runtime']
            f = s['feedback']
            if (r['accepted_observations'] == 2 and r['latest_outcomes']['complete'] == 1
                    and r['latest_outcomes']['unknown_format'] == 1
                    and f.get('occurrences', {}).get('awaiting_plan') == 1
                    and f.get('unconsumed_failure_journal_entries') == 0):
                return
            if r['accepted_observations'] > 2:
                raise RuntimeError('pilot.duplicate_delivery')
        time.sleep(2)
    raise RuntimeError('pilot.synthetic_counts_not_observed')


def main():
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
            return execute(sys.executable, 'scripts/stand-pilot.py', action, d, *args, **kw)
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
            stand('operator', 'init', '--demo-policy', '--source', 'synthetic.audit')
            stand('sample-prepare')
            root = '/var/lib/ares/synthetic-sample'
            bundle = json.loads(stand('operator', 'admit-native', '--rules',
                                      root+'/rules-kv.json','--examples',
                                      root+'/controls-kv.json',capture=True))['bundle_id']
            stand('operator', 'activate-native', '--bundle-id', bundle,
                  '--expected-bundle-id', 'none', '--operation-id', str(uuid4()))
            diagnostics = ['--ci-synthetic-startup-diagnostics'] if os.getenv('GITHUB_ACTIONS') == 'true' else []
            pilot('start', *diagnostics)
            token = pilot('url', capture=True).decode().strip().split('#', 1)[1]
            if dashboard()[0] != 403:
                raise RuntimeError('pilot.dashboard_unauthorized')
            with socket.create_connection(('127.0.0.1',port),timeout=10) as s:
                s.sendall(b'2026-03-10T13:15:00+03:00 user='+SECRET_MARKER+
                          b' op=read object=doc-12 bytes=2048\n')
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
                s.sendto(b'unknown '+SECRET_MARKER, ('127.0.0.1',port))
            wait_for_counts(token)
            pilot('stop')
            pilot('start')
            new = pilot('url', capture=True).decode().strip().split('#', 1)[1]
            if new == token or dashboard(token)[0] != 403 or dashboard()[0] != 403:
                raise RuntimeError('pilot.dashboard_old_capability')
            wait_for_counts(new)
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
