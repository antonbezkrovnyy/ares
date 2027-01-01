"""Manual profile admission/protected trace tests; deliberately no provider send."""
import base64,hashlib,json,tempfile,unittest
from dataclasses import replace
from pathlib import Path
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import rsa,padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from ares_core.contracts import canonical_json,content_digest
from ares_core.domains.parser_graph import COMPONENT_FORMAT,GRAPH_FORMAT
from ares_core.experiment_admission import ExperimentAdmission,ProviderPlan,OWNER_EVIDENCE
from ares_core.research_gateway import ResearchProviderConfig
from ares_core.study_route import StudyRoute
from ares_core.graph_learning_admission import prepare_manual_manifest,GraphManualAdmission
from ares_core.graph_learning_profile import run_manual
from ares_core.graph_learning_trace import GraphLearningTrace,ENVELOPE_FORMAT
from ares_core import graph_learning_fixture as f

class ManualLearningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key=rsa.generate_private_key(public_exponent=65537,key_size=3072)
        pub=cls.key.public_key()
        cls.pem=pub.public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
        cls.fp=hashlib.sha256(pub.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()

    def route(self,*,formats=(COMPONENT_FORMAT,GRAPH_FORMAT),public=True,explicit=True):
        cfg=ResearchProviderConfig("http://127.0.0.1:65535/v1/chat/completions","no-send-test-model",
            "NO_PROFILE_KEY_REQUIRED","customer_local","customer","USD","0","0",10,True,supported_rule_formats=formats)
        a=ExperimentAdmission(ProviderPlan(1,60,65536,4096),40,32768,2048,600,10,1,OWNER_EVIDENCE,
            task_model_calls=12 if explicit else None,task_tool_calls=16 if explicit else None)
        def no_secret():raise AssertionError("preflight must never read credential")
        return StudyRoute(cfg,a,cfg.endpoint,{"currency":"USD","amount":"0"},{"currency":"USD","amount":"0"},
            500000,80000,True,True,False,self.pem if public else None,self.fp if public else None,no_secret,None)

    def test_exact_manual_manifest_preflight_no_credentials_or_dispatch(self):
        route=self.route();manifest=prepare_manual_manifest(route);digest=content_digest(manifest)
        admission=GraphManualAdmission(route,digest,True)
        self.assertEqual(content_digest(admission.manifest()),digest)
        self.assertEqual(manifest["profile"],f.PROFILE)
        self.assertEqual(manifest["admission"]["task_calls"],12)
        self.assertEqual(manifest["manual_admission"]["budget"]["max_input_total"],500000)
        self.assertNotIn("NO_PROFILE_KEY_REQUIRED",canonical_json(manifest).decode())
        with self.assertRaises(ValueError):GraphManualAdmission(route,"f"*64,True)
        with self.assertRaises(ValueError):GraphManualAdmission(route,digest,False)
        for other in (self.route(formats=(COMPONENT_FORMAT,)),self.route(public=False),self.route(explicit=False)):
            with self.assertRaises(ValueError):prepare_manual_manifest(other)
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/"no"
            with self.assertRaisesRegex(ValueError,"manual_activation"):run_manual(None,root,admission)
            self.assertFalse(root.exists())

    def test_profile_specific_authenticated_owner_envelope(self):
        route=self.route();manifest=prepare_manual_manifest(route)
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/"private";root.mkdir(mode=0o700)
            trace=GraphLearningTrace(root,run_id="test-run",manifest_digest=content_digest(manifest),
                synthetic_authorized=True,transport="http-loopback-test",recipient=self.pem,fingerprint=self.fp,
                task_call_limit=12,global_call_limit=40)
            public=trace.snapshot(outcome="not_run")
            env=json.loads((root/"trace-owner.enc.json").read_text())
            h=env["header"];self.assertEqual(h["format"],ENVELOPE_FORMAT);self.assertEqual(h["profile"],f.PROFILE)
            self.assertEqual(h["public_digest"],content_digest(public))
            self.assertEqual(h["recipient_sha256"],self.fp)
            key=self.key.decrypt(base64.b64decode(env["wrapped_key"]),padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                algorithm=hashes.SHA256(),label=None))
            private=json.loads(AESGCM(key).decrypt(base64.b64decode(env["nonce"]),base64.b64decode(env["ciphertext"]),
                                                  canonical_json(h)))
            self.assertEqual(private["public_digest"],h["public_digest"])
            self.assertFalse((root/"trace-owner-private.json").exists())
            self.assertEqual((root/"trace-owner.enc.json").stat().st_mode&0o777,0o600)
            self.assertEqual(public["external_model_calls"],0)
