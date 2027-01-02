"""Actual Rust-backed private detached dashboard, not external network access."""
import http.client
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from uuid import uuid4

from ares_core.domains import SOURCE, baseline_record
from ares_core.f07_pilot import runtime_binary
from ares_core.runtime_stand import RuntimeStand
from test_runtime_stand import provision


@unittest.skipUnless(runtime_binary(), 'actual Rust required')
class PilotDashboardTests(unittest.TestCase):
    def test_detached_private_capability_and_live_http(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)/'stand'
            cap = Path(td)/'private-dashboard'/'url'
            binary = runtime_binary()
            with RuntimeStand.create(root, SOURCE, demo_profile=True, runtime_binary=binary) as stand:
                provision(stand)
                stand.ingest(str(uuid4()), 0, baseline_record(user='PRIVATE_SYNTHETIC_PILOT'))
            prefix = ('import sys; from pathlib import Path; '
                      'from ares_core import stand_pilot_dashboard as p; '
                      'p.CAP=Path(sys.argv[1]); raise SystemExit(p.main(sys.argv[2:]))')
            command = [sys.executable, '-c', prefix, str(cap)]
            p = subprocess.Popen(command + ['--root', str(root), '--runtime', str(binary)],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                for _ in range(100):
                    if cap.exists() and cap.stat().st_size:
                        break
                    if p.poll() is not None:
                        self.fail('dashboard exited before receiving private capability')
                    time.sleep(.05)
                self.assertEqual(cap.stat().st_mode & 0o777, 0o600)
                self.assertEqual(cap.parent.stat().st_mode & 0o777, 0o700)
                check = subprocess.run(command+['--check'], capture_output=True, timeout=10)
                self.assertEqual(check.returncode, 0, check.stderr)
                self.assertEqual(check.stdout, b'pilot.dashboard_listener_verified\n')
                url = subprocess.run(command+['--print-url'], capture_output=True, timeout=10)
                self.assertEqual(url.returncode,0,url.stderr)
                self.assertEqual(url.stdout,cap.read_bytes())
                token = url.stdout.decode().strip().split('#',1)[1]
                for h,code in ({},403),({'Authorization':'Bearer '+token},200):
                    c = http.client.HTTPConnection('127.0.0.1',8765,timeout=5)
                    try:
                        c.request('GET','/api/snapshot',headers=h)
                        r=c.getresponse(); self.assertEqual(r.status,code)
                        b=r.read();self.assertNotIn(b'PRIVATE_SYNTHETIC_PILOT',b)
                        if code==200:
                            data=json.loads(b)['snapshot']
                            self.assertEqual(data['runtime']['accepted_observations'],1)
                    finally:c.close()
            finally:
                if p.poll() is None:p.terminate()
                try:out,err=p.communicate(timeout=10)
                except subprocess.TimeoutExpired:p.kill();out,err=p.communicate()
            self.assertEqual(p.returncode,0,err)
            self.assertEqual(out,b'')
            self.assertEqual(err,b'')
            self.assertFalse(cap.exists())
            self.assertFalse(cap.parent.exists())
