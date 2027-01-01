"""Regression for a public synthetic study; no private live artifact or secret read.

The local peer derives a draft from authorized fixture observations. This is a
test of F03/K05/K09 transport and evidence integrity, not LLM quality.
"""
from contextlib import contextmanager
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4
import hashlib
import json
import threading
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from ares_core.contracts import content_digest, load_json
from ares_core.domains.examples import demo_scope
from ares_core.downstream_acceptance import PROFILES, _action, _decider, profile_manifest_entry, run_profile, samples
from ares_core.downstream_research import document_rule
from ares_core.knowledge_pilot import _TeachingTarget, _PublicDescriptor
from ares_core.research_feedback import FeedbackError, reject_corpus_copy
from ares_core.research_gateway import _script_rule
from ares_core.study_trace import validate_public_study_trace, PUBLIC_FILE
from test_downstream_http_study import MODEL, CREDENTIAL, route
from test_research_gateway import Harness

PROFILE=next(p for p in PROFILES if p.name=="taxonomy-missing-subject")
NOTE={"problem":"Preview reports taxonomy.missing_capability even though the independent test passed. The subject is absent in the current observation.",
      "requested":"Extend the capability catalog or request the missing mandatory subject evidence."}
ARGS={"slot":0,"category":"evidence","problem":"missing_field","remedy":"supply_examples",
      "evidence":"observation","blocking":True}


@contextmanager
def peer():
    # A deterministic loopback substitute; no model vendor or live credential.
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*_): pass
        def do_POST(self):
            try:
                assert self.headers["Authorization"]=="Bearer "+CREDENTIAL
                assert self.path=="/chat/completions"
                raw=self.rfile.read(int(self.headers["Content-Length"]))
                assert b"blind-actor" not in raw and b"audit-actor" not in raw
                payload=json.loads(raw)
                view=json.loads(payload["messages"][1]["content"])
                name=view["domain"]; hist=view["history"]
                self.server.domains.append(name)
                t=_TeachingTarget(_PublicDescriptor(name),"transfer."+name,"1.0.0")
                def seen(tool): return [r for r in hist if r.get("tool_id")==name+"."+tool]
                if name=="normalization":
                    a=_decider(t,"clean")(view)
                    if a["action"]=="propose":
                        a={**a,"rule":_script_rule(a["rule"],{"view":{"domain":name}})}
                elif not seen("catalog"):
                    a=_action(name,"catalog")
                elif not seen("inspect"):
                    a=_action(name,"inspect")
                elif not seen("draft"):
                    native=document_rule(t,inspect=seen("inspect")[-1]["observation"]["material"],
                                         catalog=seen("catalog")[-1]["observation"]["material"])
                    a={"action":"propose","tool_id":name+".draft","args":{"slot":0},
                       "rule":_script_rule(native,{"view":{"domain":name}})}
                elif not seen("preview"):
                    a=_action(name,"preview",slot=0)
                elif not seen("test"):
                    assert seen("preview")[-1]["observation"]["data"]["accepted"]==0
                    a=_action(name,"test",slot=0)
                elif not seen("case_status"):
                    assert seen("test")[-1]["observation"]["data"]["passed"] is True
                    a=_action(name,"case_status",sample=0)
                elif not seen("report_feedback"):
                    d=seen("case_status")[-1]["observation"]["data"]
                    assert d["status"]=="needs_input" and d["missing_required"]==1
                    a={"action":"report_feedback","tool_id":name+".report_feedback","args":ARGS,"feedback":NOTE}
                elif not seen("get_feedback"):
                    d=seen("report_feedback")[-1]["observation"]["data"]
                    assert d["status"]=="open" and d["occurrences"]==1
                    a=_action(name,"get_feedback",feedback_slot=d["feedback_slot"])
                else:
                    assert seen("get_feedback")[-1]["observation"]["material"]==NOTE
                    a={"action":"defer","reason":"insufficient_information"}
                out={"model":MODEL,"choices":[{"finish_reason":"stop","message":{"content":json.dumps({"decision":a})}}],
                     "usage":{"prompt_tokens":100,"completion_tokens":30,"total_tokens":130}}
                body=json.dumps(out).encode();self.send_response(200);self.send_header("Content-Length",str(len(body)))
                self.end_headers();self.wfile.write(body)
            except Exception as exc:
                self.server.errors.append(type(exc).__name__)
                self.send_error(400)
    srv=ThreadingHTTPServer(("127.0.0.1",0),Handler)
    srv.errors=[];srv.domains=[]
    worker=threading.Thread(target=srv.serve_forever,kwargs={"poll_interval":.02},daemon=True)
    worker.start()
    try:yield srv
    finally:srv.shutdown();srv.server_close();worker.join()


class FeedbackRepair(unittest.TestCase):
    def test_public_structural_diagnosis_not_confused_with_private_literal(self):
        train,frozen=samples(PROFILE,{"scope":demo_scope()},lambda _:
                                {"outcome":"normalized","diagnostics":[],"values":{}})
        # The exact same paraphrased note failed under the older general scan.
        self.assertEqual(reject_corpus_copy(NOTE,(train,frozen),owner="taxonomy"),NOTE)
        for part in ("value","lineage","diagnostics"):
            private={"outcome":"normalized","diagnostics":[],"values":{"private":{part:"taxonomy.missing_capability"}}}
            tampered=[{**train[0],"stage":private}]
            with self.subTest(part=part), self.assertRaisesRegex(FeedbackError,"feedback.corpus_copy"):
                reject_corpus_copy(NOTE,(tampered,frozen),owner="taxonomy")
        hidden_note={"problem":"A dynamic diagnostic normalization.secret_field.missing appears.","requested":"Review the mapping."}
        changed=[{**train[0],"stage":{"outcome":"normalized","diagnostics":["normalization.secret_field.missing"],"values":{}}}]
        with self.assertRaisesRegex(FeedbackError,"feedback.corpus_copy"):
            reject_corpus_copy(hidden_note,(changed,frozen),owner="taxonomy")
        # Exemption does not extend to arbitrary malformed trees or unvalidated owners.
        with self.assertRaisesRegex(FeedbackError,"feedback.corpus_copy"):
            reject_corpus_copy(NOTE,(train,frozen))
        with self.assertRaisesRegex(FeedbackError,"feedback.corpus_copy"):
            reject_corpus_copy(NOTE,(["taxonomy.missing_capability"],[]),owner="parser")

    def test_real_loopback_feedback_after_failed_preview_and_passing_frozen_test(self):
        # Generate a test-only public encryption key; never read/decrypt any
        # owner artifact (whether in the user's live run or this fixture).
        public=rsa.generate_private_key(public_exponent=65537,key_size=3072).public_key()
        pem=public.public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
        fingerprint=hashlib.sha256(public.public_bytes(serialization.Encoding.DER,
                                         serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()
        case_id,run_id=str(uuid4()),str(uuid4())
        entry=profile_manifest_entry(PROFILE,case_id)
        manifest=content_digest({"version":"ares.synthetic.study.manifest/1","cases":[entry]})
        with TemporaryDirectory() as tmp, peer() as server:
            folder=Path(tmp)/"case"
            result=run_profile(PROFILE,folder,study_route=route(server,CREDENTIAL,pem,fingerprint),
                               run_id=run_id,case_id=case_id,manifest_digest=manifest)
            self.assertEqual(server.errors,[])
            self.assertTrue(result["acceptance_passed"],result["study_case"]["status"])
            self.assertEqual(result["study_case"]["status"],"abstained")
            self.assertEqual(result["result"]["state"],"WAIT_INPUT")
            self.assertIsNone(result["publication"])
            trace=validate_public_study_trace(load_json((folder/PUBLIC_FILE).read_bytes()))
            report=next(row for t in trace["tasks"] if t["domain"]=="taxonomy" for row in t["turns"]
                        if row["decision"].get("action")=="report_feedback")
            self.assertEqual(report["receipt"],"success")
            self.assertEqual(report["summary"]["status"],"open")
            self.assertEqual(report["decision"]["args"]["evidence"],"observation")
            self.assertNotIn(NOTE["problem"],json.dumps(trace))
            self.assertNotIn(NOTE["requested"],json.dumps(trace))
            self.assertEqual(result["study_case"]["usage"]["model_calls"],len(server.domains))

    def test_known_local_precondition_rejection_is_sealed_without_dispatch(self):
        contexts=[]
        def choose(view):
            if not view["history"]:
                return {"action":"report_feedback","tool_id":"parser.report_feedback",
                        "args":{**ARGS,"evidence":"validation"},
                        "feedback":{"problem":"A case has no independent confirmation.","requested":"Request an independent assessment."}}
            h=view["history"][-1]
            self.assertEqual(h["local_rejection"],"feedback.evidence_unavailable")
            self.assertNotIn("feedback",h)
            return {"action":"defer","reason":"insufficient_information"}
        with TemporaryDirectory() as tmp:
            h=Harness(Path(tmp),script=choose)
            try:
                h.limits=replace(h.limits,max_corrections=1)
                decide=h.bridge.decide
                def record(ctx):
                    contexts.append(ctx);return decide(ctx)
                with patch.object(h.bridge,"decide",side_effect=record):
                    h.run(1)
                entry=h.calls()[0]
                self.assertEqual(entry["state"],"settled")
                self.assertEqual(h.store._resolution(entry["call_id"]),{"feedback_rejected":"feedback.evidence_unavailable"})
                self.assertEqual(h.session.get_checkpoint(h.tid)["checkpoint"]["tool_calls"],0)
                with patch.object(h.domain,"bind_feedback",side_effect=AssertionError("sealed note rebound")):
                    self.assertEqual(h.bridge._resolve_current(entry,contexts[0]),{})
                self.assertEqual(len(h.calls()),1)
                # An explicitly configured independent correction budget permits a
                # fresh decision, never an implicit retry of the refused operation.
                state=h.run(1)
                self.assertEqual(state.state,"WAIT_INPUT")
                self.assertEqual(len(h.calls()),2)
                self.assertEqual(h.session.get_checkpoint(h.tid)["checkpoint"]["tool_calls"],0)
            finally:h.close()

    def test_legacy_rejection_and_invalid_text_do_not_reopen_or_retain_text(self):
        note={"problem":"An independent assessment is missing.","requested":"Review the declared limits."}
        action={"action":"report_feedback","tool_id":"parser.report_feedback",
                "args":{**ARGS,"evidence":"validation"},"feedback":note}
        with TemporaryDirectory() as tmp:
            h=Harness(Path(tmp),script=lambda _:action)
            try:
                h.limits=replace(h.limits,max_corrections=1)
                contexts=[]
                decide=h.bridge.decide
                record=h.store._record_resolution
                def legacy(call_id, wire):
                    record(call_id,{} if "feedback_rejected" in wire else wire)
                def capture(ctx):
                    contexts.append(ctx);return decide(ctx)
                with patch.object(h.store,"_record_resolution",side_effect=legacy), patch.object(h.bridge,"decide",side_effect=capture):
                    h.run(1)
                entry=h.calls()[0]
                self.assertEqual(h.store._resolution(entry["call_id"]),{})
                with patch.object(h.domain,"bind_feedback",side_effect=AssertionError("legacy note reopened")):
                    self.assertEqual(h.bridge._resolve_current(entry,contexts[0]),{})
                self.assertEqual(len(h.calls()),1)
            finally:h.close()
        with TemporaryDirectory() as tmp:
            invalid={**action,"feedback":{"problem":"https://private.invalid/value","requested":"Review the contract."}}
            h=Harness(Path(tmp),script=lambda _:invalid)
            try:
                h.limits=replace(h.limits,max_corrections=0)
                h.run(1)
                entry=h.calls()[0]
                self.assertEqual(entry["state"],"settled")
                _, stored=h.store._settled(entry,h.adm["task_ref"],h.route)
                self.assertEqual(stored,{"action":"invalid","reason":"feedback.invalid_text",
                    "diagnostic":{"stage":"feedback_text","category":"constraint_rejected","path":["decision","feedback"]}})
                self.assertEqual(h.session.get_checkpoint(h.tid)["checkpoint"]["tool_calls"],0)
            finally:h.close()
