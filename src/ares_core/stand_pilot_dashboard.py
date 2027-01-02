"""Detached pilot dashboard. Fixed loopback/auth and owner-private tmpfs URL."""
from __future__ import annotations
import argparse
import http.client
import json
import os
from pathlib import Path
import re
import signal
import sys
from .runtime_stand import _owned_file, _private_dir
from .stand_dashboard import DashboardSource, DashboardServer, FORMAT

CAP = Path('/tmp/ares-pilot-dashboard/url')
PREFIX = 'http://127.0.0.1:8765/#'


def _url_file():
    _private_dir(CAP.parent)
    fd = _owned_file(CAP, writable=False)
    with os.fdopen(fd, 'rb') as f:
        raw = f.read(256)
    value = raw.decode('ascii')
    if not re.fullmatch(re.escape(PREFIX) + r'[A-Za-z0-9_-]{43}\n', value):
        raise ValueError('pilot.dashboard_url')
    return value.rstrip('\n')


def _request(token=None):
    conn = http.client.HTTPConnection('127.0.0.1', 8765, timeout=4)
    try:
        headers = {} if token is None else {'Authorization': 'Bearer ' + token}
        conn.request('GET', '/api/snapshot', headers=headers)
        r = conn.getresponse()
        raw = r.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise ValueError('pilot.dashboard_response')
        return r.status, json.loads(raw)
    finally:
        conn.close()


def check():
    url = _url_file()
    code, body = _request()
    if code != 403 or body != {'format': FORMAT, 'available': False,
                               'reason': 'access_capability_required'}:
        raise ValueError('pilot.dashboard_denial')
    code, body = _request(url[len(PREFIX):])
    # Explicitly distinguish authenticated listener from state availability.
    if body.get('format') != FORMAT or not (
        (code == 200 and body.get('available') is True) or
        (code == 503 and body.get('reason') in {'stand_busy', 'uncheckpointed_state', 'postgres_control_results_required'})
    ):
        raise ValueError('pilot.dashboard_unavailable')
    return url


def serve(root, runtime):
    created = False
    try:
        source = DashboardSource(root, runtime_binary=runtime)
        with DashboardServer(source, port=8765) as server:
            CAP.parent.mkdir(mode=0o700, exist_ok=False)
            created = True
            _private_dir(CAP.parent)
            fd = _owned_file(CAP, create=True)
            with os.fdopen(fd, 'wb') as f:
                f.write((server.operator_url() + '\n').encode('ascii'))
                f.flush()
                os.fsync(f.fileno())
            def stop(*_):
                raise KeyboardInterrupt
            for sig in (signal.SIGTERM, signal.SIGINT):
                signal.signal(sig, stop)
            try:
                server.serve_forever(poll_interval=0.5)
            except KeyboardInterrupt:
                return 0
    finally:
        if created:
            CAP.unlink(missing_ok=True)
            CAP.parent.rmdir()
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument('--root', type=Path)
    p.add_argument('--runtime', type=Path)
    modes = p.add_mutually_exclusive_group()
    modes.add_argument('--check', action='store_true')
    modes.add_argument('--print-url', action='store_true')
    a = p.parse_args(argv)
    try:
        if a.check or a.print_url:
            if a.root or a.runtime:
                raise ValueError('pilot.dashboard_arguments')
            url = check()
            print(url if a.print_url else 'pilot.dashboard_listener_verified')
            return 0
        if a.root is None:
            raise ValueError('pilot.dashboard_arguments')
        return serve(a.root, a.runtime)
    except (Exception, KeyboardInterrupt):
        print('pilot.dashboard_unavailable', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
