"""Full actual K18/K05 HTTP chain against an explicit local test wire peer.

This fixture is deliberately a scripted HTTP *test*, not live model quality.
The production composition never imports/constructs this peer.
"""
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import os,unittest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from ares_core.contracts import content_digest,canonical_json,load_json
from ares_core.coordinated_chain_admission import (ChainExperiment,CoordinatedChainRoute,ChainManualAdmission,
    RoleBudget,ROLE_ORDER,REQUIRED_FORMATS)
from ares_core.coordinated_chain_live import prepare_http_manifest,run_http_chain
from ares_core.coordinated_chain_trace import prepare_upload,INDEX_FILE,OWNER_FILE,PUBLIC_FILE,decrypt_owner_shard
from ares_core.diverse_chain_peer import decide
from ares_core.experiment_admission import ProviderPlan
from ares_core.research_gateway import ResearchProviderConfig
from ares_core.f07_pilot import runtime_binary
from test_parser_study_http import peer,KEY,MODEL

class ChainHTTPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private=rsa.generate_private_key(public_exponent=65537,key_size=3072);key=cls.private.public_key()
        cls.pem=key.public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
        cls.fp=sha256(key.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()
        cls.binary=runtime_binary(os.environ.get('ARES_RUNTIME_BIN'))
        if cls.binary is None:raise unittest.SkipTest('actual native ARES Rust required')
    def admission(self,server):
        cfg=ResearchProviderConfig(f'http://127.0.0.1:{server.server_port}/v1/chat/completions',MODEL,'SYNTHETIC_LOOPBACK_ONLY',
          'customer_local','customer','RUB','0','0',60,True,tuple(sorted(REQUIRED_FORMATS)))
        money={'currency':'RUB','amount':'0'}
        # Explicit engineering test allocation, not an observed or recommended
        # budget for an actual external model. Larger owner-admitted budgets
        # remain supported by the separate sharded representation.
        cap=24;calls=18*cap
        a=ChainExperiment(ProviderPlan(12,120,138000,16384),calls,120000,16384,1800,60,2,
            tuple(RoleBudget(n,cap,48,cap*120000,cap*16384,money)for n in ROLE_ORDER))
        r=CoordinatedChainRoute(cfg,a,cfg.endpoint,money,money,calls*120000,calls*16384,True,True,False,self.pem,self.fp,
            lambda:KEY,None)
        m=prepare_http_manifest(r,self.binary)
        return ChainManualAdmission(r,m['runtime_sha256'],m['source_tree_digest'],content_digest(m),True,False)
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
    def test_unknown_first_http_no_retry_no_publication_or_activation(self):
        with TemporaryDirectory()as tmp,peer(lambda _:None,unknown=True)as server:
            root=Path(tmp)/'run';a=self.admission(server)
            with self.assertRaises(Exception):run_http_chain(self.binary,root,a)
            r=load_json((root/'report.json').read_bytes());self.assertEqual(server.failures,[]);self.assertEqual(len(server.views),1)
            self.assertEqual(r['status'],'stopped');self.assertFalse(r['cases'][0]['activated']);self.assertEqual(r['authored_assets'],[])
            self.assertIsNone(r['usage']['actual_input_tokens']);self.assertEqual(r['usage']['unsettled_rows'],1)
            self.assertEqual(r['possible_http_handoffs'],1);self.assertFalse(r['usage']['accounting_complete'])
            with self.assertRaises(FileExistsError):run_http_chain(self.binary,root,a)
            self.assertEqual(len(server.views),1)
