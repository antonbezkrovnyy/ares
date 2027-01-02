"""K08: actual scoped K01/F02/F04, durable file material, a simulated peer (no external service)."""
import io
import json
import os
import sqlite3
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

from ares_core._f04 import timestamp
from ares_core.contracts import content_digest
from ares_core.domains import demo_scope
from ares_core.embedding_gateway import EmbeddingDeployment, EmbeddingGateway, EmbeddingMaterial
from ares_core.gateway import Limits, RoutePolicy
from ares_core.knowledge_registry import KnowledgeRegistry
from ares_core.knowledge_search import EmbeddingProfile, KnowledgeSearch, SQLiteVectors, SearchError
from ares_core.scheduler import Scheduler
from ares_core.state import SQLiteStateStore

KEY_NAME = "ARES_FICTITIOUS_TEST_CREDENTIAL"
KEY_VALUE = "synthetic-placeholder"
ENDPOINT = "https://127.0.0.1/v1/embeddings"
QUERY = "Synthetic time catalogue lookup"
BODY_ONLY = "BODY_ONLY_NEVER_SEND"
ID = lambda: str(uuid4())


def gate(context):
    ok = context["candidate"]["content"].get("type") == "timestamp"
    return {"passed": ok, "validator": "test/1", "policy": "test/1",
            "checks": dict.fromkeys(("positive", "negative", "boundary", "regression"), ok)}


class Lab:
    def __init__(self, testcase, endpoint=ENDPOINT):
        self.case = testcase
        self.folder = Path(testcase.enterContext(TemporaryDirectory()))
        self.scope, self.principal = demo_scope(), ID()
        self.profile = EmbeddingProfile("encoder-bucket", "test-encoder", "immutable-deployment-1", 3)
        self.config = EmbeddingDeployment(self.profile, endpoint, KEY_NAME, "customer", "customer_local",
                                          "USD", "2.5", 2048, 3)
        self.now = datetime(2027, 1, 1, 8, tzinfo=timezone.utc)
        self.until = timestamp(self.now + timedelta(hours=1))
        self.blocked, self.hidden = set(), set()
        self.trusted_controls = []
        def publish(ctx):
            if ctx["candidate"]["ref"]["kind"] == "rule":
                from ares_core.parser_controls import parser_publication_gate
                return parser_publication_gate(ctx, trusted_controls=self.trusted_controls)
            return gate(ctx)
        self.registry = KnowledgeRegistry(self.folder / "registry", gate=publish, policy=self._policy)
        testcase.addCleanup(self.registry.close)
        self.reader = self.registry.session(self.scope, "researcher")
        self.owner = self.registry.session(self.scope, "owner", roles=("owner",), domain="parser")
        self.limit = Limits(4, 20, 100000, 0, {"currency": "USD", "amount": "1"})
        self.s, self.state, self._mat = self.restart()
        for dim, key in (("provider", self.profile.provider), ("tenant", self.scope["tenant_id"]), ("payer", "customer")):
            self.s.gateway.set_limits(dim, key, self.limit)
        self.policy = RoutePolicy(ID(), "parser", self.profile.provider, self.profile.model, "customer_local",
                                  "customer", ("synthetic",), self.limit, customer_authorized=True)
        self.route = self.s.gateway.install_route(self.policy)
        self.a = self.admit()
        self.port = self.s.bind(self.a["admission_id"], self.route)
        self.cache = testcase.enterContext(SQLiteVectors(self.folder / "vectors"))
        self.search = KnowledgeSearch(self.reader, vectors=self.cache, embedder=self.port)

    def _policy(self, who, action, target):
        return not (action == "metadata.read" and target and target["id"] in self.hidden)

    def restart(self, *, cfg=None, reader=None):
        cfg = cfg or self.config
        db = self.case.enterContext(SQLiteStateStore(self.folder / "state", policy=lambda _, a, __: a not in self.blocked))
        sess = db.session(self.scope, self.principal, roles=("owner",))
        sch = Scheduler(sess, {"research": 8}, clock=lambda: self.now)
        material = self.case.enterContext(EmbeddingMaterial(self.folder / "protected-receipts"))
        return (EmbeddingGateway(sess, sch, reader or self.reader, material, cfg,
                                 allowed_endpoints=(cfg.endpoint,), platform_admin=True), sess, material)

    def admit(self):
        t = self.state.create_task(ID(), owner_domain="parser", kind="test", operation_id=ID())
        t = self.state.transition_task(t["task_id"], "READY", expected_revision=t["revision"], operation_id=ID())
        return self.s.scheduler.start(t["task_id"], ID(), expected_revision=t["revision"], operation_id=ID(), ttl_seconds=300)

    def record(self, *, version="1.0.0", previous=None):
        r = self.owner.stage(kind="component", id="clock-conversion", version=version, title="Synthetic clock helper",
                             description="Public teaching description", tags=("clock",),
                             content={"type": "timestamp", "private": BODY_ONLY}, operation_id=ID())
        return self.owner.publish(r, expected_head=previous, operation_id=ID())

    def approve(self, q=QUERY):
        return self.s.approve_query(self.port, q, confirmed_synthetic=True, available_until=self.until)


def reply(profile, usage=10, vector=None):
    return {"model": profile.model, "usage": {"prompt_tokens": usage, "total_tokens": usage},
            "data": [{"index": 0, "embedding": [3, 4, 0] if vector is None else vector}]}


class MeteredTests(unittest.TestCase):
    def setUp(self):
        self.lab = h = Lab(self)
        self.enterContext(patch.dict(os.environ, {KEY_NAME: KEY_VALUE}, clear=True))
        self.http = self.enterContext(patch("ares_core.knowledge_search.http.client.HTTPSConnection"))
        self.http.return_value.sock.fileno.return_value = 7
        self.response = reply(h.profile)
        self.wire = []
        def send(method, path, body, headers):
            self.assertEqual((method, path, headers["Authorization"]), ("POST", "/v1/embeddings", "Bearer " + KEY_VALUE))
            self.wire.append(json.loads(body))
        self.http.return_value.request.side_effect = send
        class Response:
            status, length = 200, None
            def __init__(self, r): self.read1 = io.BytesIO(json.dumps(r).encode()).read
            def close(self): pass
        self.http.return_value.getresponse.side_effect = lambda: Response(self.response)

    def test_legacy_deployment_digest_remains_exact(self):
        from dataclasses import asdict
        from ares_core.knowledge_search import EMBEDDING_REQUEST_EXPLICIT
        cfg=self.lab.config;self.assertEqual(cfg.request_shape,EMBEDDING_REQUEST_EXPLICIT)
        d=asdict(cfg)
        for k in ('request_shape','shared_resource_key','data_category','included_plan_authorized','credential_version'):d.pop(k)
        self.assertEqual(self.lab.s._deployment,content_digest(d))

    def test_real_k01_search_index_and_query_only_once_offline_reuse(self):
        h = self.lab
        ref = h.record()
        doc = h.s.approve_document(h.port, ref, confirmed_synthetic=True, available_until=h.until)
        q = h.approve()
        self.assertEqual(h.search.query_pin(QUERY), q.pin)
        self.assertEqual(h.search.document_pin(ref), doc.pin)
        self.assertEqual(h.search.keyword("clock").hits[0].ref, ref)
        self.assertEqual(h.search.exact(ref).ref, ref)
        self.assertFalse(h.search.semantic(QUERY).hits)  # empty vector cache: no call
        self.assertEqual(self.wire, [])
        self.assertEqual(h.search.index().written, 1)
        self.assertEqual(h.search.index().reused, 1)
        self.assertEqual(h.search.semantic(QUERY).hits[0].ref, ref)
        for grant in (doc, q):
            entry = h.s.gateway.get(grant.call_id)
            self.assertEqual((entry["state"], entry["reserved_input_tokens"], entry["reserved_output_tokens"],
                              entry["actual_input_tokens"], entry["actual_output_tokens"]), ("settled", 2048, 0, 10, 0))
            self.assertEqual(entry["actual_cost"], {"currency": "USD", "amount": "0.000025"})
            self.assertEqual(entry["result_ref"]["content_kind"], "embedding_result")
            self.assertEqual(h.state.get_effect(grant.operation_id)["dispatch_count"], 1)
            self.assertEqual(h.state.get_effect(grant.operation_id)["state"], "CONFIRMED")
        self.assertEqual(len(self.wire), 2)
        self.assertEqual(self.wire[1]["input"], [QUERY])
        self.assertEqual(set(self.wire[0]), {"input", "encoding_format", "model", "dimensions"})
        md = json.loads(self.wire[0]["input"][0])
        self.assertEqual(set(md), {"projection", "domain", "kind", "id", "title", "tags", "description"})
        self.assertNotIn(BODY_ONLY, json.dumps(self.wire))
        self.assertEqual(h.port.readback(q.pin), (.6, .8, 0.))
        srv, _, _ = h.restart()
        port = srv.bind(h.a["admission_id"], h.route)
        self.assertEqual(port.encode(q.pin, QUERY), h.port.readback(q.pin))
        self.assertEqual(srv.approve_query(port, QUERY, confirmed_synthetic=True, available_until=h.until), q)
        offline = KnowledgeSearch(h.reader, vectors=h.cache, profile=h.profile)
        self.assertEqual(offline.semantic_by_vector(QUERY, q.pin, port.readback(q.pin)).hits[0].ref, ref)
        self.assertEqual(len(self.wire), 2)
        disk = (h.folder / "protected-receipts").read_bytes()
        self.assertTrue(all(x.encode() not in disk for x in (KEY_VALUE, QUERY, BODY_ONLY, md["description"])))
        with sqlite3.connect(h.folder / "state") as db:
            rows = db.execute("SELECT request,result FROM f04_call").fetchall()
            self.assertEqual(len(rows), 2)
            self.assertTrue(all(x not in str(rows) for x in (QUERY, BODY_ONLY, "vector_le_f64", md["description"], KEY_VALUE)))

    def test_nothing_egresses_without_owner_exact_pin_and_real_scope_and_route(self):
        h = self.lab
        with self.assertRaises(SearchError): h.s.approve_query(h.port, QUERY, available_until=h.until)
        with self.assertRaises(SearchError): h.port.encode(h.search.query_pin(QUERY), QUERY)
        q = h.approve()
        for pin, text in [(replace(q.pin, purpose="document", ref_digest="a"*64), QUERY),
                          (replace(q.pin, scope_digest="a"*64), QUERY),
                          (replace(q.pin, profile=replace(h.profile, dimensions=2)), QUERY),
                          (q.pin, "raw unregistered client input"),
                          (h.search.query_pin("not approved"), "not approved")]:
            with self.assertRaises(SearchError): h.port.encode(pin, text)
        other = h.s.bind(h.admit()["admission_id"], h.route)
        with self.assertRaises(SearchError): other.encode(q.pin, QUERY)
        current = h.record()
        d = h.s.approve_document(h.port, current, confirmed_synthetic=True, available_until=h.until)
        new = h.record(version="1.1.0", previous=current)
        with self.assertRaises(SearchError): h.port.readback(h.search.document_pin(new))
        h.hidden.add(current["id"])
        with self.assertRaises(Exception): h.port.readback(d.pin)
        with self.assertRaises(SearchError): h.port.encode_checked(q.pin, QUERY, lambda: False)
        h.s.gateway.install_route(replace(h.policy, enabled=False), expected_revision=1)
        with self.assertRaises(SearchError): h.port.encode(q.pin, QUERY)
        self.assertEqual(self.wire, [])

    def test_strict_locality_tariff_unchanged_deployment_and_utf8_preflight(self):
        h = self.lab
        for cfg in [dict(endpoint="https://example.invalid/v1/embeddings"), dict(endpoint="https://localhost/v1/embeddings"),
                    dict(endpoint="https://127.0.0.1.example.invalid/embeddings"),
                    dict(route_kind="customer_provider", input_price_per_million="0"),
                    dict(route_kind="community_hosted", payer="ares", input_price_per_million="0")]:
            with self.subTest(cfg=cfg), self.assertRaises(SearchError): replace(h.config, **cfg)
        q = h.approve()
        srv, _, _ = h.restart(cfg=replace(h.config, input_price_per_million="3"))
        with self.assertRaises(SearchError): srv.bind(h.a["admission_id"], h.route).encode(q.pin, QUERY)
        other, _, _ = h.restart(cfg=replace(h.config, reserve_input_tokens=400))
        p = other.bind(h.a["admission_id"], h.route)
        text = "в"*190  # 380 UTF-8 bytes even before the wire wrapper and token allowance
        q2 = other.approve_query(p, text, confirmed_synthetic=True, available_until=h.until)
        with self.assertRaisesRegex(SearchError, "gateway_denied"): p.encode(q2.pin, text)
        self.assertIsNone(other.gateway.get(q2.call_id))
        with self.assertRaises(SearchError):
            EmbeddingGateway(h.state, h.s.scheduler, h.reader, h._mat, h.config, allowed_endpoints=("https://other.invalid/embeddings",))
        self.assertEqual(self.wire, [])

    def test_missing_or_malformed_configured_key_creates_no_financial_effect(self):
        h = self.lab
        q = h.approve()
        for env in ({}, {KEY_NAME: "not a header value"}, {"OTHER_KEY": KEY_VALUE}):
            with patch.dict(os.environ, env, clear=True), self.assertRaisesRegex(SearchError, "credential_unavailable"):
                h.port.encode(q.pin, QUERY)
        self.assertIsNone(h.s.gateway.get(q.call_id))
        self.assertFalse(self.wire)

    def test_shared_quota_wait_no_paid_fallback_or_reservation_after_refusal(self):
        h = self.lab
        h.s.gateway.set_limits("provider", h.profile.provider, replace(h.limit, max_calls=1), expected_revision=1)
        q = h.approve()
        h.port.encode(q.pin, QUERY)
        z = h.approve("second synthetic query")
        with self.assertRaisesRegex(SearchError, "gateway_denied"): h.port.encode(z.pin, "second synthetic query")
        self.assertIsNone(h.s.gateway.get(z.call_id))
        self.assertEqual(h.state.get_task(h.a["task_ref"]["id"])["state"], "WAIT_RESOURCE")
        self.assertEqual(len(self.wire), 1)
        # Resume with a live new attempt. The first F04 denial is not a paid UNKNOWN
        # and is not permission to send, even if an operator later replenishes the quota.
        task = h.state.get_task(h.a["task_ref"]["id"])
        task = h.state.transition_task(task["task_id"], "READY", expected_revision=task["revision"], operation_id=ID())
        a = h.s.scheduler.start(task["task_id"], ID(), expected_revision=task["revision"], operation_id=ID())
        port = h.s.bind(a["admission_id"], h.route)
        with self.assertRaisesRegex(SearchError, "gateway_denied"): port.encode(z.pin, "second synthetic query")
        self.assertEqual(len(self.wire), 1)

    def test_uncertain_usage_holds_reservation_after_restart_never_resends(self):
        h = self.lab
        self.response["usage"]["total_tokens"] = 11  # extra unexplained units cannot be silently priced as output or free
        q = h.approve()
        with self.assertRaisesRegex(SearchError, "outcome_unknown"): h.port.encode(q.pin, QUERY)
        original = h.s.gateway.get(q.call_id)
        self.assertEqual(original["state"], "unknown")
        self.assertNotIn("actual_cost", original)
        self.assertEqual(original["estimated_max_cost"], h.config.cost(h.config.reserve_input_tokens))
        srv, _, _ = h.restart()
        again = srv.bind(h.a["admission_id"], h.route)
        self.response = reply(h.profile)
        for action in (lambda: again.encode(q.pin, QUERY), lambda: again.readback(q.pin),
                       lambda: srv.reconcile_saved_receipt(q.call_id)):
            with self.assertRaisesRegex(SearchError, "outcome_unknown"): action()
        self.assertEqual(h.state.get_effect(q.operation_id)["state"], "UNKNOWN")
        self.assertEqual(h.state.get_effect(q.operation_id)["dispatch_count"], 1)
        self.assertEqual(len(self.wire), 1)

    def test_model_mismatch_and_http_timeout_are_unknown_no_receipt(self):
        h = self.lab
        self.response["model"] = "unexpected-deployment"
        a = h.approve()
        with self.assertRaisesRegex(SearchError, "outcome_unknown"): h.port.encode(a.pin, QUERY)
        self.assertEqual(h.s.gateway.get(a.call_id)["state"], "unknown")
        self.http.return_value.getresponse.side_effect = TimeoutError("private-peer-error")
        b = h.approve("timeout synthetic")
        with self.assertRaisesRegex(SearchError, "^embedding.outcome_unknown$"): h.port.encode(b.pin, "timeout synthetic")
        with self.assertRaisesRegex(SearchError, "^embedding.outcome_unknown$"): h.port.encode(b.pin, "timeout synthetic")
        self.assertEqual(len(self.wire), 2)

    def test_invalid_vector_and_known_overrun_are_charged_once_not_returned(self):
        h = self.lab
        for name, vec, n, error in [("invalid", [1, 2], 11, "invalid_vector"), ("overrun", [1, 2, 3], 2500, "gateway_denied")]:
            q = h.approve(name)
            self.response = reply(h.profile, usage=n, vector=vec)
            for run in (lambda: h.port.encode(q.pin, name), lambda: h.port.readback(q.pin)):
                with self.assertRaisesRegex(SearchError, error): run()
            entry = h.s.gateway.get(q.call_id)
            self.assertEqual((entry["state"], entry["actual_input_tokens"], entry["actual_cost"]), ("settled", n, h.config.cost(n)))
        self.assertEqual(len(self.wire), 2)

    def test_settlement_crash_reconciles_only_own_saved_measured_receipt_no_resend(self):
        h = self.lab
        q = h.approve()
        with patch.object(h.s.gateway, "_settle", side_effect=OSError("synthetic accounting failure")):
            with self.assertRaisesRegex(SearchError, "outcome_unknown"): h.port.encode(q.pin, QUERY)
        srv, _, _ = h.restart()
        p = srv.bind(h.a["admission_id"], h.route)
        with self.assertRaisesRegex(SearchError, "outcome_unknown"): p.encode(q.pin, QUERY)
        self.assertEqual(srv.reconcile_saved_receipt(q.call_id)["state"], "settled")
        self.assertEqual(srv.reconcile_saved_receipt(q.call_id)["actual_input_tokens"], 10)
        self.assertEqual(p.readback(q.pin), (.6, .8, 0))
        self.assertEqual(len(self.wire), 1)

    def test_exact_readback_rejects_corruption_revoke_expiry_and_result_acl(self):
        h = self.lab
        q = h.approve()
        h.port.encode(q.pin, QUERY)
        h.blocked.add("gateway.read_result")
        with self.assertRaises(SearchError): h.port.readback(q.pin)
        h.blocked.clear()
        with sqlite3.connect(h.folder / "protected-receipts") as db:
            record = json.loads(db.execute("SELECT receipt FROM k08_grant_v1 WHERE call=?", (q.call_id,)).fetchone()[0])
            record["vector_le_f64"] = "000000000000f03f" + "0000000000000000"*2  # valid alternate unit vector
            db.execute("UPDATE k08_grant_v1 SET receipt=?,receipt_digest=? WHERE call=?",
                       (json.dumps(record), content_digest(record), q.call_id))
        with self.assertRaisesRegex(SearchError, "outcome_unknown"): h.port.readback(q.pin)
        h.s.revoke(h.port, q.pin)
        with self.assertRaises(SearchError): h.approve()
        with self.assertRaises(SearchError): h.port.encode(q.pin, QUERY)
        r = h.s.approve_query(h.port, "expire", confirmed_synthetic=True, available_until=timestamp(h.now+timedelta(seconds=1)))
        h.now += timedelta(seconds=2)
        with self.assertRaises(SearchError): h.port.encode(r.pin, "expire")
        self.assertEqual(len(self.wire), 1)

    def test_registry_revoked_while_tls_connects_discloses_no_content_or_bearer(self):
        h = self.lab
        ref = h.record()
        q = h.s.approve_document(h.port, ref, confirmed_synthetic=True, available_until=h.until)
        self.http.return_value.connect.side_effect = lambda: h.hidden.add(ref["id"])
        with self.assertRaises(SearchError): h.search.index()
        self.assertEqual(h.s.gateway.get(q.call_id)["state"], "unknown")  # F04 handoff crossed before connect
        self.assertEqual(self.wire, [])

    def test_two_independent_workers_share_one_claim_and_effect(self):
        h = self.lab
        q = h.approve()
        other, _, _ = h.restart()
        p = other.bind(h.a["admission_id"], h.route)
        barrier = threading.Barrier(2, timeout=5)
        def go(port):
            barrier.wait()
            try:
                return port.encode(q.pin, QUERY)
            except SearchError as e:
                return e.code
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = [f.result(timeout=8) for f in (pool.submit(go, h.port), pool.submit(go, p))]
        self.assertIn((.6, .8, 0), results)
        self.assertTrue(set(results) <= {(.6, .8, 0), "embedding.outcome_unknown"})
        self.assertEqual(h.state.get_effect(q.operation_id)["dispatch_count"], 1)
        self.assertEqual(len(self.wire), 1)


if __name__ == "__main__":
    unittest.main()
