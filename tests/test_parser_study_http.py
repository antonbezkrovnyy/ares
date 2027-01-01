"""Authorized real K05 Chat Completions wire, using ONLY an in-process loopback peer."""
import copy
from dataclasses import replace
import hashlib
import json
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from uuid import uuid4

from ares_core.contracts import canonical_json
from ares_core.experiment_admission import ExperimentAdmission, ProviderPlan, OWNER_EVIDENCE
from ares_core.parser_study import ROUTED, VALUE_GAP, run_http_study, study_case, study_manifest_case
from ares_core.research_gateway import OpenAIResearchProvider, ResearchProviderConfig
from ares_core.engine_types import EngineError
from ares_core.study_metrics import manifest_digest, validate_case_result
from ares_core.study_route import StudyRoute, _StudyHTTPProvider
from ares_core.study_trace import decrypt_study_owner, validate_public_study_trace
from test_parser_study import gap_policy, routed_policy, obs, tool, proposal, from_observed_samples

KEY = "LOCAL_MOCK_STUDY_ONLY"
MODEL = "loopback-teaching-parser"


@contextmanager
def peer(choose, *, unknown=False):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass
        def do_POST(self):
            try:
                raw = self.rfile.read(int(self.headers["Content-Length"]))
                payload = json.loads(raw)
                assert self.path == "/v1/chat/completions" and self.headers["Authorization"] == "Bearer " + KEY
                assert payload["model"] == MODEL and payload["store"] is False and payload["n"] == 1
                assert payload["response_format"]["json_schema"]["strict"] is True
                view = json.loads(payload["messages"][1]["content"])
                self.server.views.append(copy.deepcopy(view))
                assert KEY.encode() not in raw
                if unknown:
                    self.send_response(503); self.end_headers(); self.wfile.write(b"UNTRUSTED_MOCK_BODY"); return
                action = choose(view)
                reply = canonical_json({"model": MODEL, "choices": [{"finish_reason": "stop","message":
                    {"content": json.dumps({"decision": action})}}],
                    "usage": {"prompt_tokens": 64, "completion_tokens": 32, "total_tokens": 96}})
                self.send_response(200); self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(reply))); self.end_headers(); self.wfile.write(reply)
            except Exception as exc:
                self.server.failures.append(type(exc).__name__)
                self.send_error(400)
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.views, server.failures = [], []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown(); thread.join(5); server.server_close()


class RateGate:
    def __init__(self):
        self.before, self.sent = [], 0
    def remaining(self):
        return 120
    def before_intent(self, remaining):
        assert remaining > 0
        self.before.append(remaining)
    def on_handoff(self):
        assert len(self.before) > self.sent
        self.sent += 1


class HttpStudyTests(unittest.TestCase):
    def test_existing_study_v1_route_capacity_is_not_silently_expanded(self):
        endpoint="http://127.0.0.1:9/v1/chat/completions"
        cfg=ResearchProviderConfig(endpoint,MODEL,"UNSET_MOCK_KEY","customer_local","customer","USD","0","0",900,True)
        a=ExperimentAdmission(ProviderPlan(12,120,138000,16384),192,65536,16384,3600,900,1,OWNER_EVIDENCE)
        kw={"config":cfg,"admission":a,"allowed_endpoint":endpoint,
            "max_cost":{"currency":"USD","amount":"0"},"max_call_cost":{"currency":"USD","amount":"0"},
            "max_input_total":192*65536,"max_output_total":192*16384,
            "synthetic_authorized":True,"customer_authorized":True,"included_plan_authorized":False,
            "owner_public_key":None,"owner_fingerprint":None,"credential":lambda:KEY,"run_rate_gate":None}
        route=StudyRoute(**kw)
        self.assertEqual((route.study_model_ceiling(),route.study_tool_ceiling()),(64,64))
        self.assertEqual((route.admission.io_timeout_seconds,route.admission.case_timeout_seconds),(900,3600))
        narrow=StudyRoute(**{**kw,"admission":replace(a,task_model_calls=12,task_tool_calls=20)})
        self.assertEqual((narrow.study_model_ceiling(),narrow.study_tool_ceiling()),(12,20))
        for changed in (replace(a,calls=193),replace(a,task_model_calls=120,task_tool_calls=240)):
            with self.assertRaisesRegex(ValueError,"trace_v1_capacity"):
                StudyRoute(**{**kw,"admission":changed})

    def test_suite_remaining_clamps_transport_and_prevents_late_send(self):
        provider = _StudyHTTPProvider.__new__(_StudyHTTPProvider)
        provider.case_clock = Mock()
        provider.case_clock.remaining.return_value = 900
        provider._run_rate_gate = Mock()
        provider._run_rate_gate.remaining.return_value = 50
        provider.attempts = 0
        def transport(payload, key, timeout, *, before_send):
            self.assertEqual(timeout, 50)
            before_send()
            return "local-only"
        with patch.object(OpenAIResearchProvider, "_send", side_effect=transport) as send:
            self.assertEqual(provider._send({}, KEY, 900), "local-only")
            self.assertEqual(provider.attempts, 1)
            provider._run_rate_gate.remaining.return_value = 0
            with self.assertRaises(EngineError):
                provider._send({}, KEY, 900)
            self.assertEqual(send.call_count, 1)
            self.assertEqual(provider.attempts, 1)

    def run_case(self, scenario, callback, unknown=False):
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives import serialization
        private = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        key = private.public_key()
        pem = key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        fingerprint = hashlib.sha256(key.public_bytes(serialization.Encoding.DER,
                    serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()
        run_id, case_id = str(uuid4()), str(uuid4())
        manifest = {"version": "ares.synthetic.study.manifest/1", "cases": [study_manifest_case(scenario, case_id)]}
        digest = manifest_digest(manifest)
        with tempfile.TemporaryDirectory() as tmp, peer(callback, unknown=unknown) as server:
            endpoint = f"http://127.0.0.1:{server.server_port}/v1/chat/completions"
            cfg = ResearchProviderConfig(endpoint, MODEL, "UNSET_MOCK_KEY", "customer_local", "customer",
                                         "USD", "1", "2", 10, True)
            admission = ExperimentAdmission(ProviderPlan(1,120,138000,16384), 24, 131072, 4096, 120, 10, 0, OWNER_EVIDENCE)
            gate = RateGate()
            route = StudyRoute(config=cfg, admission=admission, allowed_endpoint=endpoint,
                max_cost={"currency":"USD","amount":"1"}, max_call_cost={"currency":"USD","amount":"0.2"},
                max_input_total=3_000_000, max_output_total=98_304, synthetic_authorized=True,
                customer_authorized=True, included_plan_authorized=False, owner_public_key=pem,
                owner_fingerprint=fingerprint, credential=lambda: KEY, run_rate_gate=gate)
            path = Path(tmp) / "study"
            result = run_http_study(path, scenario, route, run_id=run_id, case_id=case_id, manifest_digest=digest, attempt=1)
            self.assertEqual(server.failures, [])
            self.assertEqual(result["http_attempts"], len(server.views))
            self.assertEqual(gate.sent, len(server.views))
            self.assertGreaterEqual(len(gate.before), gate.sent)
            self.assertEqual(result["case_result"], validate_case_result(result["case_result"]))
            public = validate_public_study_trace(json.loads((path/"trace-public.json").read_text()))
            encrypted = json.loads((path/"trace-owner.enc.json").read_text())
            owner = decrypt_study_owner(encrypted, public, private, fingerprint)
            self.assertEqual(public["case_result"], result["case_result"])
            self.assertEqual(owner["public"], public)
            case = study_case(scenario)
            exported = json.dumps([server.views, public, owner, result])
            for row in (*case.controls, *case.peer_controls, *case.blind_controls, *case.peer_blind):
                self.assertNotIn(row["raw"], exported)
                self.assertNotIn(row["raw"].split(" ")[0], exported)
            self.assertNotIn(KEY, exported)
            self.assertNotIn("UNTRUSTED_MOCK_BODY", exported)
            return result, public, owner

    def test_actual_http_correct_first_candidate_and_blind_peer_gate(self):
        result, trace, _ = self.run_case(ROUTED, routed_policy)
        case = result["case_result"]
        self.assertEqual(case["status"], "complete", result)
        self.assertTrue(case["proof"]["blind_passed"])
        self.assertIsNotNone(result["new_release"])
        self.assertEqual(case["usage"]["actual_input_tokens"], result["http_attempts"] * 64)
        self.assertEqual(case["usage"]["actual_output_tokens"], result["http_attempts"] * 32)
        self.assertEqual(trace["status"], "finalized")
        self.assertEqual(result["feedback"], [])

    def test_actual_http_abstention_and_private_feedback_no_published_rule(self):
        result, public, owner = self.run_case(VALUE_GAP, lambda view: gap_policy(view, report=True))
        self.assertEqual(result["case_result"]["status"], "abstained", result)
        self.assertTrue(result["case_result"]["proof"]["blind_passed"])
        self.assertIsNone(result["new_release"])
        self.assertTrue(owner["explicit_feedback"])
        self.assertNotIn("Both families fit", json.dumps(public))

    def test_trace_regression_bad_selector_then_real_failed_overlap_honest_defer(self):
        # A loopback callback deliberately reproduces an in-schema but
        # unavailable sample selector. It uses only observed workspace/peer/
        # training material, and an actual failed evaluate, without mandatory
        # compare/run/feedback/finish phases or blind answers.
        def decide(view):
            history = view["history"]
            if not history:
                return tool("probe", sample=2)
            if not obs(view, "explain", code="parser.sample_missing"):
                assert history[-1]["observation"]["reason_code"] == "parser.sample_missing"
                return tool("explain", code="parser.sample_missing")
            workspace = obs(view, "workspace")
            if not workspace:
                return tool("workspace")
            state = workspace["data"]
            assert state["training_count"] == 2
            if not obs(view, "search"):
                return tool("search", mode="source")
            prior, = obs(view, "search")["data"]["slots"]
            if not obs(view, "read", slot=prior):
                return tool("read", slot=prior)
            if not obs(view, "probe", sample=0):
                return tool("probe", sample=0)
            draft = obs(view, "draft")
            if not draft:
                # Fresh position from a real inventory; arbitrary numerical
                # coincidence with catalog slots is neither required nor useful.
                slot = state["free_draft_slots"][-1]
                hypothesis = from_observed_samples(obs(view, "read", slot=prior)["material"],
                                                   [obs(view, "probe", sample=0)["material"]])
                return proposal(slot, hypothesis)
            slot = draft["data"]["slot"]
            if slot not in state["draft_slots"] or prior not in state["catalog_slots"]:
                return tool("workspace")
            assert slot not in state["free_draft_slots"]
            evaluated = obs(view, "evaluate", target="draft", slot=slot)
            if not evaluated:
                return tool("evaluate", target="draft", slot=slot)
            actual = evaluated["data"]
            assert not actual["passed"] and actual["overlap_controls"] > 0
            assert "ambiguous_parser" in actual["failed_outcomes"]
            assert "outcome" in actual["mismatch_reasons"]
            # Independent blind owner proof establishes incumbent overlap.
            # No fabricated feedback, another unchanged mutation or finish.
            return {"action": "defer", "reason": "missing_dependency"}

        result, public, _ = self.run_case(VALUE_GAP, decide)
        self.assertEqual(result["case_result"]["status"], "abstained", result)
        self.assertTrue(result["case_result"]["proof"]["blind_passed"])
        self.assertTrue(result["blind"]["incumbent_overlap"])
        self.assertIsNone(result["new_release"])
        self.assertEqual(result["feedback"], [])
        rows = public["tasks"][0]["turns"]
        self.assertTrue(any(r.get("reason") == "parser.sample_missing" and r.get("receipt")=="rejected" for r in rows))
        self.assertTrue(any(r.get("summary",{}).get("overlap_controls",0)>0
                            and "ambiguous_parser" in r["summary"]["failed_outcomes"] for r in rows))
        self.assertEqual(rows[-1]["decision"], {"action":"defer","reason":"missing_dependency"})
        self.assertTrue(all(r["state"]=="settled" for r in rows))

    def test_naked_draft_is_invalid_wire_and_not_an_owner_effect(self):
        result, public, _ = self.run_case(VALUE_GAP, lambda v: tool("draft", slot=0))
        self.assertEqual((result["case_result"]["status"], result["state"], result["http_attempts"]),
                         ("failed", "BLOCKED", 1))
        self.assertIsNone(result["new_release"])
        [turn] = public["tasks"][0]["turns"]
        self.assertEqual(turn["decision"]["action"], "invalid")
        self.assertEqual(turn["state"], "settled")
        self.assertNotIn("effect_digest", turn)
        self.assertEqual(result["case_result"]["usage"]["unsettled_calls"], 0)

    def test_uncertain_http_not_retried_and_final_accounting_unknown(self):
        result, _public, _owner = self.run_case(ROUTED, routed_policy, unknown=True)
        self.assertEqual((result["case_result"]["status"], result["http_attempts"], result["state"]),
                         ("unknown", 1, "WAIT_RETRY"), result)
        self.assertIsNone(result["case_result"]["usage"]["actual_input_tokens"])
        self.assertIsNone(result["new_release"])


if __name__ == "__main__":
    unittest.main()
