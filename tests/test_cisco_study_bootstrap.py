"""Fresh real Rust baseline and private approved route, no transport calls."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase,skipUnless,mock
from ares_core.f07_pilot import runtime_binary
from ares_core.contracts import load_json
from ares_core.cisco_independent_teaching import output
from ares_core.cisco_study_bootstrap import initialize,draft_route,approve_route,set_key,RETENTION,BUDGET
from ares_core.runtime_stand import RuntimeStand
from ares_core.stand_parser_round import ParserRound
from ares_core.stand_parser_round_cli import _installed

@skipUnless(runtime_binary(),'actual native Rust required')
class FreshBootstrapTests(TestCase):
    def test_native_baseline_private_exact_route_no_dispatch(self):
        with TemporaryDirectory() as td,mock.patch('socket.socket',side_effect=AssertionError('no network')),mock.patch('socket.getaddrinfo',side_effect=AssertionError('no DNS')):
            study=Path(td);runtime=runtime_binary();family='asa-106100-interval-host'
            with self.assertRaises(Exception):initialize(study,runtime,authorize=False)
            result=initialize(study,runtime,authorize=True);self.assertEqual(result['native_controls'],7);self.assertEqual(result['retention_seconds'],RETENTION)
            output(study/'independent',b'fresh-bootstrap-synthetic-only-seed',approve=True)
            with self.assertRaises(Exception):draft_route(study,runtime,[],['not-present'],4500)
            draft=draft_route(study,runtime,[],[family],4500);self.assertFalse(draft['owner_approved']);self.assertEqual(draft['shared_quota']['max_calls'],120);self.assertEqual(draft['shared_quota']['max_input_tokens'],120*121616)
            with self.assertRaises(Exception):approve_route(study,runtime,draft['campaign_sha256'],authorize=False)
            with self.assertRaises(Exception):approve_route(study,runtime,'0'*64,authorize=True)
            receipt=approve_route(study,runtime,draft['campaign_sha256'],authorize=True);self.assertEqual(receipt['possible_handoffs'],0);self.assertEqual(approve_route(study,runtime,draft['campaign_sha256'],authorize=True),receipt)
            self.assertEqual(set_key(study,runtime,'fake-test-only-key',authorize=True)['state'],'key_ready')
            with self.assertRaises(Exception):set_key(study,runtime,'another-key',authorize=True)
            with RuntimeStand.open(study/'stand',runtime_binary=runtime) as s:
                r=ParserRound(s);gate,e,h,_,_=_installed(r);self.assertEqual(gate.status()['possible_handoffs'],0);self.assertEqual(h['timeout_seconds'],900);self.assertEqual(e['plan']['max_concurrent'],12);self.assertEqual(e['plan']['requests_per_minute'],120)
                path=study/'route'/'keys'/(e['secret_version']+'.key');self.assertEqual(path.stat().st_mode&0o777,0o600);self.assertEqual(path.read_bytes(),b'fake-test-only-key\n');self.assertEqual(r.active_parser_pin()['baseline_pin'],s.active_pin())
                self.assertEqual(s.bundles.evidence(s.active_pin())['gate']['passed'],True)
                with s.session.atomic() as db:
                    table=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='f04_call'").fetchone();self.assertTrue(table is None or db.execute('SELECT count(*) FROM f04_call').fetchone()[0]==0)
