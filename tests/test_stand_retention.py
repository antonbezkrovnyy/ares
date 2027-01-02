"""Owner CLI, real native ingress retry, read-only snapshot and downgrade fence."""
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import unittest
from ares_core.contracts import canonical_json
from ares_core.domains import SOURCE,baseline_record
from ares_core.f07_pilot import runtime_binary
from ares_core.runtime_stand import RuntimeStand, _DEFAULT, FORMAT, RETIREMENT_FORMAT
from ares_core.runtime_retention import RetirementPolicy
from ares_core.stand_observability import snapshot,prometheus
from test_stand_ingress import provision, running, http, wire, row


def _hash(path): return hashlib.sha256(path.read_bytes()).hexdigest()


@unittest.skipUnless(runtime_binary(),'build actual Rust Runtime')
class NativeRetirementTests(unittest.TestCase):
    def test_owner_cli_dry_run_apply_and_vector_retry(self):
        with TemporaryDirectory() as td:
            root=Path(td)/'stand';policy=replace(_DEFAULT,ttl_seconds=2,max_observations=1)
            provision(root,policy)
            payload_row=row(baseline_record().encode())
            with RuntimeStand.open(root) as s:
                s.flow.clock=lambda: int(time.time())-10
                got=s.ingest_bytes(payload_row['id'],0,baseline_record().encode())
                self.assertEqual(got['outcome'],'complete')
                data=RetirementPolicy(s.scope,s.source,s.operator_id,1,1)
            path=Path(td)/'policy.json';path.write_bytes(canonical_json(data.body()));path.chmod(0o600)
            cmd=[sys.executable,'-m','ares_core.stand_retention','--root',str(root),'--policy',str(path),'--policy-sha256',_hash(path),'--limit','1']
            def run(args):return subprocess.run(cmd+args,capture_output=True,text=True,timeout=20)
            initial=json.loads((root/'stand.json').read_text());self.assertEqual(initial['format'],FORMAT)
            dry=run([]);self.assertEqual(dry.returncode,0,dry.stdout);self.assertEqual(json.loads(dry.stdout)['eligible_this_batch'],1)
            self.assertEqual(json.loads((root/'stand.json').read_text()),initial)
            self.assertEqual(run(['--apply']).returncode,1)
            self.assertEqual(json.loads((root/'stand.json').read_text()),initial)
            with RuntimeStand.open(root) as s:self.assertEqual(s.status()['runtime']['accepted'],1)
            # Projection journal is a separate reference domain; no unsafe deletion.
            (root/'projections.db').touch(mode=0o600)
            denied=run(['--apply','--approve-discard-unexported-complete']);self.assertEqual(denied.returncode,1)
            self.assertEqual(json.loads(denied.stdout)['error'],'retirement.projection_journal_present')
            (root/'projections.db').unlink()
            applied=run(['--apply','--approve-discard-unexported-complete']);self.assertEqual(applied.returncode,0,applied.stdout)
            self.assertEqual(json.loads(applied.stdout)['retired_this_batch'],1)
            self.assertEqual(json.loads((root/'stand.json').read_text()),{**initial,'format':RETIREMENT_FORMAT})
            result=snapshot(root);r=result['runtime']['retirement'];self.assertEqual((r['accepted_lifetime'],r['tombstones_remaining']),(1,0))
            self.assertIn('ares_runtime_retirement_accepted_lifetime 1',prometheus(result))
            with running(root) as (port,logs):
                code,response=http(port,wire([payload_row]));self.assertEqual((code,response['new'],response['duplicates']),(200,0,1))
                self.assertEqual(http(port,wire([row(b'changed',payload_row['id'])]))[0],409)
                self.assertEqual(http(port,wire([row(baseline_record().encode())]))[0],200)
                self.assertEqual(http(port,wire([row(baseline_record().encode())]))[0],429)
            with RuntimeStand.open(root) as s:
                r=s.status()['runtime'];self.assertEqual((r['accepted'],r['retirement']['accepted_lifetime'],r['retirement']['duplicate_deliveries_lifetime']),(1,2,1))
                self.assertEqual(s.status()['format'],RETIREMENT_FORMAT)
            # An optional exact prior checkout is used for a real old executable
            # launch, rather than a mock of the previous config decoder.
            prior=os.environ.get('ARES_RETIREMENT_PRIOR_SRC')
            if prior:
                before={n:_hash(root/n) for n in ('stand.json','runtime.db','bundles.db','state.db')}
                env={**os.environ,'PYTHONPATH':prior}
                for command in ('status','observe'):
                    old=subprocess.run([sys.executable,'-m','ares_core.runtime_stand','--root',str(root),command],env=env,capture_output=True,text=True,timeout=15)
                    self.assertEqual(old.returncode,1,old.stdout);self.assertIn(json.loads(old.stdout),({'error':'stand.config_invalid'},{'error':'stand.failed_closed'}))
                self.assertEqual(before,{n:_hash(root/n) for n in before})
