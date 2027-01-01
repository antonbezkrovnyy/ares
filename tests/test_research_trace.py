"""Trace projections, ordering, encryption and artifact allowlist; no provider traffic."""
import hashlib
from pathlib import Path
import tempfile
import unittest
from uuid import uuid4

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from ares_core.contracts import canonical_json, load_json
from ares_core.research_trace import (OWNER_FILE, PUBLIC_FILE, ResearchTrace, analyze, decrypt_owner,
                                      prepare_upload, public_projection, seal, validate_recipient)


def ident():
    return str(uuid4())


class TraceProjection(unittest.TestCase):
    def row(self, owner, tool, data=None, *, action="tool", args=None, receipt="success"):
        return {"state":"settled", "call_id":ident(), "step_id":ident(),
                "decision":{"action":action, "tool_id":owner+"."+tool, "args":args or {}},
                "receipt":receipt, "summary":data or {}, "reason":None}

    def test_ordered_private_feedback_and_missing_phase_not_misreported(self):
        d = "normalization"
        rows = [
            self.row(d,"search",{"count":1}),
            self.row(d,"catalog",{"entries":2}),
            self.row(d,"draft",{"drafted":True},action="propose",args={"slot":0}),
            self.row(d,"inspect",{"observations":2}),
            self.row(d,"preview",{"compatible":True,"accepted":1},args={"slot":0}),
            self.row(d,"test",{"passed":False,"negative":False},args={"slot":0}),
            self.row(d,"report_feedback",{"feedback_slot":1,"created":True,"status":"open"},
                     action="report_feedback",args={"slot":0,"category":"validation","problem":"controls_failed",
                                                      "remedy":"review_rule","evidence":"validation","blocking":True}),
            self.row(d,"repair",{"drafted":True},action="propose",args={"slot":2,"base":0}),
            self.row(d,"test",{"passed":True},args={"slot":2}),
            self.row(d,"stage",{"staged":True},args={"slot":2}),
            {"decision":{"action":"finish","slot":2},"state":"settled","call_id":ident()},
        ]
        result = public_projection({"run":{"status":"stopped"},"tasks":[{"domain":d,"state":"SUCCEEDED","turns":rows}]})
        t = result["tasks"][0]; a = t["analysis"]
        self.assertEqual([r["sequence"] for r in t["turns"]], list(range(1,12)))
        self.assertEqual(a["early_proposals"], [{"sequence":3,"slot":0,"missing":["inspect"]}])
        self.assertEqual(a["missing_at_finish"], ["preview","test","stage"])
        self.assertTrue(a["false_acceptance"])
        self.assertEqual(a["validation_failures"][0]["failed_checks"], ["negative"])
        self.assertEqual(a["feedback"][0]["context"]["problem"],"controls_failed")
        self.assertEqual(a["feedback"][0]["context"]["remedy"],"review_rule")
        self.assertEqual(public_projection(result),result)

    def test_untrusted_text_and_unknown_fields_never_public(self):
        bad = "PRIVATE_API_BEARER_EXAMPLE"
        row = self.row("taxonomy","report_feedback",{"status":"open","problem":bad,"sample":bad},
                       action="report_feedback",args={"slot":0,"category":"taxonomy","problem":"unknown_semantics",
                                                        "remedy":"owner_review","narrative":bad})
        row["decision"].update({"feedback":{"problem":bad,"requested":bad}, "rule":{"secret":bad}})
        row.update({"reason":bad,"extra":bad,"result_digest":bad})
        report = public_projection({"version":bad,"run":{"model":bad,"reason":bad,"gate":{"reason":bad}},
                                    "tasks":[{"domain":"taxonomy","state":"FAILED","turns":[row],"secret":bad}]})
        body = canonical_json(report)
        self.assertNotIn(bad.encode(), body)
        self.assertIn(b"unknown_semantics",body)
        self.assertNotIn(b"narrative",body)
        self.assertEqual(report["tasks"][0]["turns"][0]["reason"],"unknown")

    def test_new_inspection_tool_enums_and_closed_diagnostics(self):
        p = self.row("parser","inspect_format",{"supported":False,"next":"request_capability"},
                     args={"codec":"csv"})
        n = self.row("normalization","operation_preview",{"compatible":False,"status":"unknown_enum","passed":False},
                     args={"field":2,"sample":0,"operation":"enum"})
        n["diagnostic_codes"]=["candidate.dictionary","UNRECOGNIZED_PROVIDER_TEXT"]
        result=public_projection({"tasks":[{"domain":"parser","turns":[p]},
                                                  {"domain":"normalization","turns":[n]}]})
        rows=[t["turns"][0] for t in result["tasks"]]
        self.assertEqual(rows[0]["decision"]["args"],{"codec":"csv"})
        self.assertEqual(rows[0]["summary"],{"supported":False,"next":"request_capability"})
        self.assertEqual(rows[1]["decision"]["args"],{"field":2,"sample":0,"operation":"enum"})
        self.assertEqual(rows[1]["summary"]["status"],"unknown_enum")
        self.assertEqual(rows[1]["diagnostic_codes"],["candidate.dictionary"])


class TraceEnvelope(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537,key_size=3072)
        cls.pem = cls.key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
        cls.fingerprint = hashlib.sha256(cls.key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()

    def test_recipient_validation_and_authenticated_envelope(self):
        key = validate_recipient(self.pem,self.fingerprint)
        bad = "f"*64
        with self.assertRaises(ValueError):
            validate_recipient(self.pem,bad)
        pub = public_projection({"run":{"status":"stopped"},"tasks":[]})
        private = {"explicit_feedback":[{"problem":"Capture missing in draft", "requested":"Check input contract and rerun"}]}
        envelope = seal(pub,private,key,self.fingerprint)
        self.assertNotIn(b"Capture missing",canonical_json(envelope))
        self.assertEqual(decrypt_owner(envelope,pub,self.key,self.fingerprint), private)
        with self.assertRaises(ValueError):
            decrypt_owner(envelope,public_projection({"run":{"status":"running"}}),self.key,self.fingerprint)
        envelope["ciphertext"] = ("A" if envelope["ciphertext"][0] != "A" else "B")+envelope["ciphertext"][1:]
        from cryptography.exceptions import InvalidTag
        with self.assertRaises(InvalidTag):
            decrypt_owner(envelope,pub,self.key,self.fingerprint)

    def test_allowlist_copy_refuses_extra_fields_and_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp); state=p/"state"; state.mkdir(mode=0o700)
            trace=ResearchTrace(state,synthetic_authorized=True,public_key=self.pem,fingerprint=self.fingerprint)
            trace.snapshot({"status":"stopped","reason":"research.missing_tool_evidence","http_attempts":16})
            (state/"turns.db").write_text("unrestricted private data")
            public=load_json((state/PUBLIC_FILE).read_bytes())
            owner=load_json((state/OWNER_FILE).read_bytes())
            self.assertEqual(decrypt_owner(owner,public,self.key,self.fingerprint)["public"],public)
            dest=p/"upload"; prepare_upload(state,dest,self.fingerprint)
            self.assertEqual({x.name for x in dest.iterdir()},{PUBLIC_FILE,OWNER_FILE})
            # A new encrypted envelope without matching public commit (kill
            # between writes) never carries mismatched owner ciphertext forward.
            (state/OWNER_FILE).write_bytes(canonical_json({**owner,"header":{**owner["header"],"public_sha256":"f"*64}}))
            self.assertFalse(prepare_upload(state,p/"prior-public",self.fingerprint,allow_public_only=True))
            self.assertEqual({x.name for x in (p/"prior-public").iterdir()},{PUBLIC_FILE})
            (state/PUBLIC_FILE).write_bytes(canonical_json({**public,"arbitrary": "secret"}))
            with self.assertRaises(ValueError):
                prepare_upload(state,p/"rejected",self.fingerprint)
            self.assertFalse((p/"rejected").exists())
            (state/PUBLIC_FILE).unlink(); (state/PUBLIC_FILE).symlink_to(state/"turns.db")
            with self.assertRaises(OSError):
                prepare_upload(state,p/"rejected2",self.fingerprint)

    def test_owner_envelope_only_with_explicit_synthetic_scope_and_private_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp); public=p/"public";public.mkdir(mode=0o755)
            with self.assertRaises(ValueError):
                ResearchTrace(public,synthetic_authorized=True)
            with self.assertRaises(ValueError):
                ResearchTrace(p)


class TraceDurableCapture(unittest.TestCase):
    def test_real_owner_gateway_history_and_heldout_redaction(self):
        # Actual local F02/F03/F04/K05, no HTTP provider, no model or legacy rule.
        from test_research_gateway import Harness, HELD, TRAINING
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            trace = ResearchTrace(root, synthetic_authorized=True)
            harness = Harness(root)
            try:
                result = harness.run()
                self.assertEqual(result.state,"SUCCEEDED")
                trace.capture(harness.session,harness.store,harness.domain,harness.adm["task_ref"],
                              harness.route,harness.wf,harness.gateway)
                report = load_json((root/PUBLIC_FILE).read_bytes())
                turns = report["tasks"][0]["turns"]
                self.assertEqual([t["decision"].get("tool_id", "finish") for t in turns],
                                 ["parser.search","parser.probe","parser.draft","parser.evaluate",
                                  "parser.repair","parser.evaluate","finish"])
                self.assertEqual([t["receipt"] for t in turns], ["success"]*6+["not_applicable"])
                self.assertEqual(len({t["call_id"] for t in turns}),7)
                self.assertEqual(turns[3]["summary"]["boundary"],False)
                self.assertEqual(turns[3]["mismatches"], ["outcome"])
                self.assertTrue(all(t["result_digest"] for t in turns[:-1]))
                self.assertTrue(all(t["state"]=="settled" for t in turns))
                data = canonical_json(report)
                self.assertNotIn(HELD.encode(),data)
                self.assertNotIn(TRAINING.encode(),data)
                self.assertNotIn(b'"rule":',data)
                self.assertEqual(report,public_projection(report))
            finally:
                harness.close()


class TraceActualCLI(unittest.TestCase):
    def test_actual_feedback_defer_keeps_safe_public_and_encrypted_owner_trace(self):
        # Uses the actual CLI, Rust, F02/F03/F04/K01 and localhost scripted HTTP,
        # never external provider. The ephemeral recipient exists only in this test.
        from test_knowledge_live import EXPLICIT_FEEDBACK, cli, flags, peer
        from ares_core.f07_pilot import runtime_binary
        if runtime_binary() is None:
            self.skipTest("build trusted Rust binary or supply ARES_RUNTIME_BIN")
        key = rsa.generate_private_key(public_exponent=65537,key_size=3072)
        pem = key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
        pin = hashlib.sha256(key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()
        with tempfile.TemporaryDirectory() as tmp, peer("feedback_defer") as server:
            base = Path(tmp); pubkey = base/"test-pub.pem"; pubkey.write_bytes(pem); state=base/"run"
            code, report, err = cli(flags(state,server)+["--trace-public-key",pubkey,"--trace-key-sha256",pin])
            self.assertEqual(err,"")
            self.assertEqual((code,report["status"],report["http_attempts"]),(1,"stopped",11),report)
            self.assertEqual(server.problems,[])
            self.assertFalse(report["activated"])
            self.assertEqual(report["published_rule_refs"],[])
            doc=load_json((state/PUBLIC_FILE).read_bytes())
            env=load_json((state/OWNER_FILE).read_bytes())
            self.assertEqual(doc["run"]["status"],"stopped")
            turns=doc["tasks"][0]["turns"]
            self.assertEqual(len(turns), report["http_attempts"])
            self.assertEqual([t["decision"].get("tool_id") for t in turns[-4:]],
                             ["parser.report_feedback","parser.list_open_feedback","parser.get_feedback",None])
            self.assertEqual([t["receipt"] for t in turns[-4:]],["success","success","success","not_applicable"])
            self.assertEqual(turns[-4]["decision"]["args"]["problem"],"controls_failed")
            self.assertEqual(turns[-4]["summary"]["status"],"open")
            self.assertEqual(doc["tasks"][0]["analysis"]["validation_failures"][0]["failed_checks"],["positive","boundary"])
            self.assertNotIn(EXPLICIT_FEEDBACK["problem"].encode(), (state/PUBLIC_FILE).read_bytes())
            private = decrypt_owner(env,doc,key,pin)
            self.assertEqual(private["public"],doc)
            self.assertEqual([r["feedback"] for r in private["explicit_feedback"]],[EXPLICIT_FEEDBACK])
            self.assertNotIn(b"synthetic-test-credential", canonical_json(private))
            self.assertNotIn(b"check-user",canonical_json(private))
            details = [r["detail"] for r in private["owner_diagnostics"]]
            hypotheses = [d["hypothesis"] for d in details if "hypothesis" in d]
            self.assertEqual(len(hypotheses),1)
            self.assertIn("captures",hypotheses[0])
            self.assertNotIn("source",hypotheses[0])
            self.assertTrue(any(d.get("observation_metadata",{}).get("discriminator")=="family" for d in details))
            self.assertNotIn(b'"hypothesis"',(state/PUBLIC_FILE).read_bytes())
            prepare_upload(state,base/"artifact",pin)
            self.assertEqual({x.name for x in (base/"artifact").iterdir()},{PUBLIC_FILE,OWNER_FILE})
