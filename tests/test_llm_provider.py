"""F07 protocol and accounting integration with an actual loopback fake HTTP peer."""
import copy
import http.client
import json
import os
import threading
import time
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

from ares_core._f04 import ControlError, timestamp
from ares_core.domains.adapter import DomainTools
from ares_core.domains.examples import SOURCE, baseline_examples, baseline_record, baseline_rules, demo_scope
from ares_core.engine import AgentEngine
from ares_core.engine_fixture import FixturePolicy, ScriptedGateway
from ares_core.engine_types import Decision, ToolCall
from ares_core.gateway import Limits, ModelGateway, ModelRequest, RoutePolicy
from ares_core.llm_brief import SMOKE_PROFILE
from ares_core.llm_provider import (OpenAIProposalProvider, ProposalError, ProposalStore,
                                   ProviderConfig, validate_candidate_set)
from ares_core.scheduler import Scheduler
from ares_core.state import SQLiteStateStore

MODEL = "fake.model"
SECRET = "fake-credential-not-a-real-key"

def uid(): return str(uuid4())

def money(amount): return {"currency": "USD", "amount": amount}


def wire_rule(rule, domain):
    data = copy.deepcopy(rule)
    for k in ("format", "id", "version"):
        del data[k]
    if domain == "parser":
        del data["source"], data["capture_schema"]
        data["discriminators"] = [{"key": k, "value": v} for k, v in data["discriminators"].items()]
    elif domain == "normalization":
        del data["parser"], data["capture_schema"]
        for field in data["fields"]:
            field["mapping"] = [{"key": k, "value": v} for k, v in field["mapping"].items()]
    else:
        del data["normalization"]
    return {"decision": {"kind": "candidate", "rule": data}}


def response(decision, *, usage=True, finish="stop", model=MODEL):
    reply = {"model": model, "choices": [{"finish_reason": finish,
             "message": {"role": "assistant", "content": json.dumps(decision)}}]}
    if usage:
        reply["usage"] = {"prompt_tokens": 100, "completion_tokens": 50}
    return reply


class FakePeer:
    def __init__(self):
        self.requests = []
        self.reply = {}
        self.status = 200
        self.delay = 0
        self.drip_headers = False
        owner = self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                owner.requests.append((self.path, self.headers.get("Authorization"), data))
                time.sleep(owner.delay)
                body = json.dumps(owner.reply).encode("utf-8")
                try:
                    if owner.drip_headers:
                        # Each line arrives within the socket idle timeout, but
                        # the complete headers exceed the configured deadline.
                        self.wfile.write(b"HTTP/1.1 200 OK\r\n")
                        for i in range(20):
                            time.sleep(.1)
                            self.wfile.write(f"X-Drip-{i}: bounded\r\n".encode())
                        self.wfile.write(f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
                        return
                    self.send_response(owner.status)
                    if owner.status == 302:
                        self.send_header("Location", "/should-not-follow")
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except OSError:
                    pass
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join()

    @property
    def endpoint(self):
        return f"http://127.0.0.1:{self.httpd.server_port}/v1/chat/completions"


class ProposalTests(unittest.TestCase):
    def setUp(self):
        root = self.enterContext(TemporaryDirectory())
        self.peer = FakePeer()
        self.addCleanup(self.peer.close)
        self.enterContext(patch.dict(os.environ, {"ARES_TEST_FAKE_KEY": SECRET}))
        self.db = self.enterContext(SQLiteStateStore(root + "/state.sqlite"))
        self.scope = demo_scope()
        self.session = self.db.session(self.scope, uid(), roles=("owner",))
        self.store = ProposalStore(self.scope)
        self.config = ProviderConfig(self.peer.endpoint, MODEL, "ARES_TEST_FAKE_KEY",
                                     "customer_local", "customer", "USD", "1.50", "3.00",
                                     timeout_seconds=0.5, allow_loopback_http=True)
        self.provider = OpenAIProposalProvider(self.config, self.store)
        self.sch = Scheduler(self.session, {"research": 4})
        self.gw = ModelGateway(self.session, self.sch, providers={"fake": self.provider},
                               context_access=self.provider.access, platform_admin=True)
        self.limit = Limits(4, 20, 500000, 100000, money("100"))
        for dim, key in (("provider", "fake"), ("tenant", self.scope["tenant_id"]), ("payer", "customer")):
            self.gw.set_limits(dim, key, self.limit)
        self.rules = baseline_rules().to_dict()

    def request(self, domain="parser", upstream=None):
        rule = self.rules[{"parser": "parsers", "normalization": "normalizers", "taxonomy": "taxonomies"}[domain]][0]
        task = self.session.create_task(uid(), owner_domain=domain, kind="propose_rule", operation_id=uid())
        task = self.session.transition_task(task["task_id"], "READY", expected_revision=task["revision"], operation_id=uid())
        admission = self.sch.start(task["task_id"], uid(), expected_revision=task["revision"], operation_id=uid(), ttl_seconds=60)
        policy = self.gw.install_route(RoutePolicy(uid(), domain, "fake", MODEL, "customer_local", "customer",
                                                   ("synthetic",), self.limit, customer_authorized=True))
        samples = {
            "parser": [baseline_record()],
            "normalization": [{"timestamp": "2026-03-10T13:15:00+03:00", "user": "demo-7", "op": "read",
                               "object": "doc-12", "bytes": "2048"}],
            "taxonomy": [{"event_time": "2026-03-10T10:15:00Z", "actor": "demo-7", "action": "read",
                          "document": "doc-12", "size_bytes": 2048}],
        }
        ctx = self.store.provision(task_ref=admission["task_ref"], route_policy_ref=policy,
            domain=domain, rule_id=rule["id"], source=SOURCE, samples=samples[domain],
            upstream=upstream, synthetic_authorized=True)
        request = ModelRequest(uid(), uid(), self.scope, admission["task_ref"], admission["attempt_id"],
                               admission["epoch"], uid(), policy, MODEL, "customer", "customer_local", ctx,
                               10000, 1000, money("0.1"), timestamp(datetime.now(timezone.utc) + timedelta(seconds=60)),
                               ("synthetic",))
        return request, admission["admission_id"]

    def invoke(self, req, aid):
        entry = self.gw.invoke(req, admission_id=aid)
        return entry, self.store.resolve(entry, task_ref=req.task_ref)

    def assert_control(self, code, f):
        with self.assertRaises(ControlError) as e:
            f()
        self.assertEqual(e.exception.code, code)

    def test_three_domain_http_proposals_independent_suite_and_f03(self):
        results = []
        for domain, group in (("parser", "parsers"), ("normalization", "normalizers"), ("taxonomy", "taxonomies")):
            req, aid = self.request(domain, results[-1]["rule"] if results else None)
            self.peer.reply = response(wire_rule(self.rules[group][0], domain))
            entry, result = self.invoke(req, aid)
            self.assertEqual(result["rule"], self.rules[group][0])
            self.assertEqual(entry["actual_input_tokens"], 100)
            self.assertEqual(entry["actual_cost"], money("0.0003"))
            self.assertEqual(entry, self.gw.invoke(req, admission_id=aid))
            self.assertEqual(self.session.get_effect(req.operation_id)["dispatch_count"], 1)
            results.append(result)
        self.assertEqual(len(self.peer.requests), 3)
        for path, auth, request_body in self.peer.requests:
            self.assertEqual(path, "/v1/chat/completions")
            self.assertEqual(auth, "Bearer " + SECRET)
            self.assertTrue(request_body["response_format"]["json_schema"]["strict"])
            self.assertFalse(request_body["store"])
            self.assertNotIn(SECRET, json.dumps(request_body))
            self.assertNotIn(self.scope["tenant_id"], json.dumps(request_body))
        rules, report = validate_candidate_set(results, baseline_examples())
        self.assertTrue(report["passed"])
        bad_examples = baseline_examples()
        bad_examples[0]["expected"]["modules"][0]["fields"]["size"] = 0
        self.assertFalse(validate_candidate_set(results, bad_examples)[1]["passed"])
        policy = FixturePolicy(self.scope)
        policy.permissions |= {"tool.validate"}
        for owner, result in zip(("parser", "normalization", "taxonomy"), results):
            domain = DomainTools(self.scope, owner, result["rule"]["id"], rules, baseline_examples())
            task = self.session.create_task(uid(), owner_domain=owner, kind="validate_rule", operation_id=uid(),
                                             goal_criteria=domain.goal_criteria, input_refs=domain.task_inputs)
            tid, aid = task["task_id"], uid()
            task = self.session.transition_task(tid, "READY", expected_revision=task["revision"], operation_id=uid())
            task = self.session.start_attempt(tid, aid, expected_revision=task["revision"], operation_id=uid())
            gw = ScriptedGateway([Decision.tools(ToolCall("validate.rule", {})), Decision.finish(domain.candidate_ref)])
            outcome = AgentEngine(self.session, domain, gw, policy=policy).run(tid, aid, task["current_epoch"])
            self.assertEqual(outcome.state, "SUCCEEDED")
            self.assertNotIn("demo-7", json.dumps(self.session.get_checkpoint(tid)))

    def test_unknown_semantics_and_invalid_candidate_settle_with_usage(self):
        for decision, expected in (
                ({"decision": {"kind": "unknown", "reason": "unsupported_format"}},
                 {"kind": "unknown", "reason": "unsupported_format"}),
                ({"decision": {"kind": "candidate", "rule": {"execute": "forbidden"}}},
                 {"kind": "rejected", "reason": "proposal.invalid_output"})):
            req, aid = self.request()
            self.peer.reply = response(decision)
            accounting, result = self.invoke(req, aid)
            self.assertEqual(result, expected)
            self.assertEqual(accounting["state"], "settled")
        self.assertEqual(len(self.peer.requests), 2)

    def test_budget_scope_context_key_and_quota_deny_before_dispatch(self):
        req, aid = self.request()
        for modified in (replace(req, estimated_max_cost=money("0")),
                         replace(req, estimated_input_tokens=10),
                         replace(req, data_categories=("raw_client_log",)),
                         replace(req, context_ref={**req.context_ref, "size_bytes": 1})):
            self.assert_control("policy.denied", lambda: self.gw.invoke(modified, admission_id=aid))
        with patch.dict(os.environ, {}, clear=True):
            self.assert_control("policy.denied", lambda: self.gw.invoke(req, admission_id=aid))
        self.gw.set_limits("payer", "customer", replace(self.limit, max_calls=0), expected_revision=1)
        self.assert_control("resource.quota_exhausted", lambda: self.gw.invoke(req, admission_id=aid))
        self.assertEqual(self.peer.requests, [])

    def test_no_raw_client_material_or_unattested_context(self):
        req, _ = self.request()
        with self.assertRaisesRegex(ProposalError, "policy.denied"):
            self.store.provision(task_ref=req.task_ref, route_policy_ref=req.route_policy_ref, domain="parser",
                                 rule_id="test", source=SOURCE, samples=["not authorized"])
        other, aid = self.request()
        self.assert_control("policy.denied", lambda: self.gw.invoke(replace(other, context_ref=req.context_ref), admission_id=aid))
        self.store.revoke(other.context_ref)
        self.assert_control("policy.denied", lambda: self.gw.invoke(other, admission_id=aid))
        self.assertEqual(self.peer.requests, [])

    def test_profile_is_enumerated_and_source_bound(self):
        req, _ = self.request()
        for profile, source in (("arbitrary.instructions", SOURCE), (SMOKE_PROFILE, "other.synthetic")):
            with self.assertRaisesRegex(ProposalError, "policy.denied"):
                self.store.provision(task_ref=req.task_ref, route_policy_ref=req.route_policy_ref,
                    domain="parser", rule_id="test", source=source, samples=[baseline_record()],
                    synthetic_authorized=True, research_profile=profile)
        self.assertEqual(self.peer.requests, [])

    def test_timeout_unknown_and_no_replay(self):
        req, aid = self.request()
        self.peer.delay = 0.8
        self.peer.reply = response(wire_rule(self.rules["parsers"][0], "parser"))
        self.assert_control("effect.unknown", lambda: self.gw.invoke(req, admission_id=aid))
        row = self.gw.get(req.call_id)
        self.assertEqual(row["state"], "unknown")
        self.assertEqual(row["reserved_output_tokens"], req.estimated_output_tokens)
        self.assertNotIn("actual_cost", row)
        self.assert_control("effect.unknown", lambda: self.gw.invoke(req, admission_id=aid))
        self.assertEqual(len(self.peer.requests), 1)

    def test_revocation_after_connect_sends_no_post_and_keeps_uncertain_reservation(self):
        req, aid = self.request()
        self.peer.reply = response(wire_rule(self.rules["parsers"][0], "parser"))
        old = http.client.HTTPConnection.connect
        def revoked(connection):
            old(connection)
            self.store.revoke(req.context_ref)
        with patch.object(http.client.HTTPConnection,"connect",revoked):
            self.assert_control("effect.unknown", lambda: self.gw.invoke(req, admission_id=aid))
        self.assertEqual(len(self.peer.requests),0)
        self.assertEqual(self.gw.get(req.call_id)["state"],"unknown")
        self.assert_control("effect.unknown", lambda: self.gw.invoke(req, admission_id=aid))

    def test_whole_call_deadline_interrupts_drip_response_headers(self):
        req, aid = self.request()
        self.peer.drip_headers = True
        self.peer.reply = response(wire_rule(self.rules["parsers"][0], "parser"))
        started = time.monotonic()
        self.assert_control("effect.unknown", lambda: self.gw.invoke(req, admission_id=aid))
        self.assertLess(time.monotonic()-started,1.5)
        self.assertEqual(self.gw.get(req.call_id)["state"],"unknown")
        self.assert_control("effect.unknown", lambda: self.gw.invoke(req, admission_id=aid))
        self.assertEqual(len(self.peer.requests),1)

    def test_http_redirect_and_missing_usage_remain_unknown(self):
        req, aid = self.request()
        self.peer.status = 302
        self.assert_control("effect.unknown", lambda: self.gw.invoke(req, admission_id=aid))
        self.assertEqual(len(self.peer.requests), 1)
        req, aid = self.request()
        self.peer.status = 200
        self.peer.reply = response({}, usage=False)
        self.assert_control("effect.unknown", lambda: self.gw.invoke(req, admission_id=aid))
        self.assertEqual(len(self.peer.requests), 2)

    def test_response_bound_and_refusal_do_not_leak(self):
        req, aid = self.request()
        self.peer.reply = response({"decision": {"kind": "unknown", "reason": "unsupported_format"}})
        self.peer.reply["choices"][0]["message"]["refusal"] = "untrusted response text"
        entry, result = self.invoke(req, aid)
        self.assertEqual(result, {"kind": "rejected", "reason": "proposal.refused"})
        self.assertNotIn("untrusted response text", json.dumps(entry))
        req, aid = self.request()
        self.peer.reply = response({})
        self.peer.reply["choices"][0]["message"]["content"] = "a" * (128 * 1024)
        self.assert_control("effect.unknown", lambda: self.gw.invoke(req, admission_id=aid))
        self.assertEqual(self.gw.get(req.call_id)["state"], "unknown")
        self.assertEqual(len(self.peer.requests), 2)

    def test_endpoint_opt_in_and_actual_overrun(self):
        with self.assertRaisesRegex(ProposalError, "provider.endpoint_invalid"):
            replace(self.config, allow_loopback_http=False)
        with self.assertRaisesRegex(ProposalError, "provider.endpoint_invalid"):
            replace(self.config, endpoint="https://example.org/v1/chat/completions?key=secret")
        req, aid = self.request()
        self.peer.reply = response(wire_rule(self.rules["parsers"][0], "parser"))
        self.peer.reply["usage"]["completion_tokens"] = 2000
        accounting, result = self.invoke(req, aid)
        self.assertEqual(accounting["actual_output_tokens"], 2000)
        self.assertEqual(result, {"kind": "rejected", "reason": "proposal.budget_overrun"})


if __name__ == "__main__":
    unittest.main()
