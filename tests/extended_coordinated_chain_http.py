"""Extended exact 1-test actual localhost K18 chain; not default discovery.

No external credential or traffic. The finite peer emits strict wire from
actual observations; this proves the transport/runtime workflow only.
"""
from pathlib import Path
from tempfile import TemporaryDirectory
from ares_core.contracts import content_digest,canonical_json,load_json
from ares_core.coordinated_chain_admission import ROLE_ORDER
from ares_core.coordinated_chain_live import run_http_chain
from ares_core.coordinated_chain_trace import prepare_upload,OWNER_FILE,PUBLIC_FILE,decrypt_owner_shard
from ares_core.diverse_chain_peer import decide
from test_parser_study_http import peer,KEY
from test_coordinated_chain_live import ChainHTTPFixture

class ExtendedChainHTTP(ChainHTTPFixture):
    def test_actual_full_18_role_loopback_rust_gate_and_repeat(self):
        with TemporaryDirectory()as tmp,peer(decide)as server:
            root=Path(tmp)/'run';a=self.admission(server)
            r=run_http_chain(self.binary,root,a)
            self.assertEqual(server.failures,[]);self.assertEqual(r['status'],'complete')
            self.assertEqual(r['external_model_calls'],0);self.assertFalse(r['live_autonomous_proof'])
            self.assertEqual(tuple(t['role']for t in r['tasks']),ROLE_ORDER)
            self.assertEqual(r['usage']['settled_rows'],len(server.views));self.assertEqual(r['possible_http_handoffs'],len(server.views))
            self.assertTrue(r['usage']['accounting_complete']);self.assertEqual(r['usage']['unsettled_rows'],0)
            self.assertEqual(r['cases'][0]['replay_outcome'],'complete');self.assertEqual(r['cases'][0]['repeat_outcome'],'complete')
            self.assertEqual(r['cases'][0]['repeat_ledger_rows'],0);self.assertEqual(r['cases'][0]['repeat_http_handoff_attempts'],0)
            self.assertEqual(r['cases'][0]['required_rechecks'],2);self.assertEqual(r['chain']['ordered_action_steps'],2)
            self.assertTrue(r['graph']['blind_passed']);self.assertEqual(r['initial_subject_registry_publications'],0)
            index=prepare_upload(root,Path(tmp)/'upload',a);self.assertEqual(index['status'],'complete')
            self.assertEqual(content_digest(index),r['trace_index_digest']);self.assertTrue(all(x['status']=='owner_accepted'for x in index['roles']))
            wire=canonical_json(server.views)
            for secret in ('actor-final','object-final','object;final','actor-graph-blind','object;graph-blind','object;graph-boundary',KEY):
                self.assertNotIn(secret.encode(),wire)
            for row in index['roles']:
                d=root/f'{row["ordinal"]:02d}';p=load_json((d/PUBLIC_FILE).read_bytes());e=load_json((d/OWNER_FILE).read_bytes())
                owner=decrypt_owner_shard(e,p,self.private);self.assertEqual(owner['public'],p)
                secure=canonical_json([p,owner]);self.assertNotIn(KEY.encode(),secure);self.assertNotIn(b'actor-final-',secure)
