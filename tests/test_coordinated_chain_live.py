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

class ChainHTTPFixture(unittest.TestCase):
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
class ChainHTTPTests(ChainHTTPFixture):
    def test_unknown_first_http_no_retry_no_publication_or_activation(self):
        with TemporaryDirectory()as tmp,peer(lambda _:None,unknown=True)as server:
            root=Path(tmp)/'run';a=self.admission(server)
            with self.assertRaises(Exception):run_http_chain(self.binary,root,a)
            r=load_json((root/'report.json').read_bytes());self.assertEqual(server.failures,[]);self.assertEqual(len(server.views),1)
            self.assertEqual(r['status'],'stopped');self.assertFalse(r['cases'][0]['activated']);self.assertEqual(r['authored_assets'],[])
            self.assertIsNone(r['usage']['actual_input_tokens']);self.assertEqual(r['usage']['unsettled_rows'],1)
            self.assertEqual(r['possible_http_handoffs'],1);self.assertFalse(r['usage']['accounting_complete'])
            shard=load_json((root/'01'/PUBLIC_FILE).read_bytes());turn=shard['task']['turns'][0]
            self.assertEqual(turn['transport_provenance'],{'handoff':'possible','category':'http_status_non200','status_class':'5xx'})
            envelope=load_json((root/'01'/OWNER_FILE).read_bytes());owner=decrypt_owner_shard(envelope,shard,self.private)
            detail=next(x['detail']['transport_provenance']for x in owner['owner_diagnostics']if 'transport_provenance'in x.get('detail',{}))
            self.assertEqual(detail,{'stage':'response_headers',**turn['transport_provenance']})
            self.assertNotIn(b'UNTRUSTED_MOCK_BODY',canonical_json([shard,owner]))
            with self.assertRaises(FileExistsError):run_http_chain(self.binary,root,a)
            self.assertEqual(len(server.views),1)

    def test_isolated_rust_child_no_ambient_credential(self):
        from unittest.mock import patch
        from types import SimpleNamespace
        from ares_core.f07_pilot import RustRuntime
        runtime=RustRuntime(self.binary,isolated_environment=True)
        def execute(*args,**kwargs):
            self.assertNotIn("ARES_SYNTHETIC_PROVIDER_SECRET",kwargs["env"])
            self.assertEqual(set(kwargs["env"]),{"PATH","LANG","LC_ALL"})
            return SimpleNamespace(stdout=b"{}")
        with patch.dict(os.environ,{"ARES_SYNTHETIC_PROVIDER_SECRET":"not-a-real-key"}),patch("ares_core.f07_pilot.subprocess.run",side_effect=execute):
            self.assertEqual(runtime._call("gate",{},[]),{})
