"""Real certificate-verified TLS on numeric loopback only. Peer is a fixture, not a model.

No stored/developer/API credentials are read; the temporary test CA/key and all
material disappear with their isolated directory. No downloads or provider spend.
"""
import json
import os
import shutil
import ssl
import subprocess
import sys
from dataclasses import asdict
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from ares_core.knowledge_search import SearchError
from test_embedding_gateway import BODY_ONLY, ID, KEY_NAME, KEY_VALUE, Lab, QUERY


class Peer:
    def __init__(self, folder):
        self.cert = folder / "test-ca-and-loopback.pem"
        key = folder / "test-only.key"
        subprocess.run([shutil.which("openssl"), "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-days", "1", "-subj", "/CN=ARES loopback fixture", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-addext", "basicConstraints=critical,CA:TRUE", "-keyout", str(key), "-out", str(self.cert)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
        self.requests = []
        peer = self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_): pass
            def do_POST(self):
                # Record only synthetic request under an isolated test; never log authorization.
                if self.path != "/v1/embeddings" or self.headers["Authorization"] != "Bearer " + KEY_VALUE:
                    self.send_error(403)
                    return
                wire = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                peer.requests.append(wire)
                body = json.dumps({"model": wire["model"], "usage": {"prompt_tokens": 11, "total_tokens": 11},
                                   "data": [{"index": 0, "embedding": [3, 4, 0]}]}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.cert, key)
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.endpoint = f"https://127.0.0.1:{self.server.server_port}/v1/embeddings"
        self.worker = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.025}, daemon=True)
        self.worker.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.worker.join(3)


@unittest.skipUnless(shutil.which("openssl"), "local test CA generation requires the openssl CLI")
class TLSIntegration(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(TemporaryDirectory()))
        self.peer = Peer(self.tmp)
        self.addCleanup(self.peer.close)
        self.h = Lab(self, self.peer.endpoint)

    def test_scoped_k01_index_search_and_new_process_bind_over_verified_socket(self):
        h = self.h
        ref = h.record()
        d = h.s.approve_document(h.port, ref, confirmed_synthetic=True, available_until=h.until)
        q = h.approve()
        with patch.dict(os.environ, {KEY_NAME: KEY_VALUE, "SSL_CERT_FILE": str(self.peer.cert)}, clear=True):
            self.assertEqual(h.search.index().written, 1)
            self.assertEqual(h.search.semantic(QUERY).hits[0].ref, ref)
        # A fresh F04 + protected material handle has no key at all. Readback and
        # explicit re-index/search use settled pins; no socket, second bill or grant.
        with patch.dict(os.environ, {}, clear=True):
            again, _, _ = h.restart()
            port = again.bind(h.a["admission_id"], h.route)
            self.assertEqual(port.encode(q.pin, QUERY), (.6, .8, 0))
            self.assertEqual(port.readback(d.pin), (.6, .8, 0))
        # Also prove a real interpreter restart, not just two SQLite handles.
        program = '''
import json, os, sys
from datetime import datetime
from pathlib import Path
from unittest.mock import patch
from ares_core.embedding_gateway import EmbeddingDeployment, EmbeddingGateway, EmbeddingMaterial
from ares_core.knowledge_registry import KnowledgeRegistry
from ares_core.knowledge_search import EmbeddingProfile
from ares_core.scheduler import Scheduler
from ares_core.state import SQLiteStateStore
b = json.loads(sys.stdin.read())
path, cfg = Path(b["path"]), b["config"]
cfg["profile"] = EmbeddingProfile(**cfg["profile"])
deployment = EmbeddingDeployment(**cfg)
assert not os.environ.get(cfg["api_key_env"])
registry = KnowledgeRegistry(path / "registry")
reader = registry.session(b["scope"], "researcher")
with SQLiteStateStore(path / "state") as state, EmbeddingMaterial(path / "protected-receipts") as records:
    session = state.session(b["scope"], b["principal"], roles=("owner",))
    sched = Scheduler(session, clock=lambda: datetime.fromisoformat(b["now"]))
    svc = EmbeddingGateway(session, sched, reader, records, deployment, allowed_endpoints=(cfg["endpoint"],))
    p = svc.bind(b["admission_id"], b["route"])
    with patch("http.client.HTTPSConnection", side_effect=AssertionError("no network on restart")):
        print(json.dumps(p.encode(p.query_pin(b["query"]), b["query"])))
registry.close()
'''
        boot = dict(path=str(h.folder), config=asdict(h.config), scope=h.scope, principal=h.principal,
                    now=h.now.isoformat(), admission_id=h.a["admission_id"], route=h.route, query=QUERY)
        run = subprocess.run([sys.executable, "-c", program], input=json.dumps(boot), text=True,
                             capture_output=True, timeout=12, check=True,
                             env={"PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
                                  "PYTHONDONTWRITEBYTECODE": "1"})
        self.assertEqual(json.loads(run.stdout), [.6, .8, 0])
        self.assertEqual(len(self.peer.requests), 2)
        self.assertEqual(self.peer.requests[1]["input"], [QUERY])
        self.assertNotIn(BODY_ONLY, json.dumps(self.peer.requests))
        for grant in (d, q):
            entry = h.s.gateway.get(grant.call_id)
            self.assertEqual((entry["state"], entry["actual_input_tokens"], entry["actual_cost"]),
                             ("settled", 11, {"currency": "USD", "amount": "0.0000275"}))
            self.assertEqual(h.state.get_effect(grant.operation_id)["dispatch_count"], 1)

    def test_f03_parser_selects_and_validates_exact_release_using_its_own_recovered_vector(self):
        from ares_core.engine import AgentEngine
        from ares_core.engine_fixture import FixturePolicy, ScriptedGateway
        from ares_core.engine_types import Decision, ToolCall
        from ares_core.knowledge_registry import to_version_ref
        from ares_core.knowledge_search import KnowledgeSearch
        from ares_core.parser_research import DeferredParserQuery, ParserResearchDomain
        from test_parser_research import RID, SOURCE, TRAIN, cases, rule

        h = self.h
        evidence = h.owner.record_evidence("k08-owner-suite", kind="controls",
                                           content={"target": RID, "cases": cases()}, operation_id=ID())
        h.trusted_controls.append(evidence)
        ref = h.owner.stage(kind="rule", id=RID, version="1.0.0", title="Synthetic meter parser",
                            description="Teaching metadata only", tags=("meter",), content=rule(),
                            evidence=[evidence], operation_id=ID())
        h.owner.publish(ref, expected_head=None, operation_id=ID())
        target = {"id": ID(), "kind": "task", "scope": h.scope}
        reader = h.s.query_reader(target, h.route, QUERY)
        catalog = h.registry.session(h.scope, "parser-worker", roles=("researcher",), domain="parser")
        d = ParserResearchDomain(h.scope, source=SOURCE, rule_id="new-semantic-hypothesis", training=[TRAIN],
                                 controls=cases(), owner_contract={"n": "raw reading; site may be absent"},
                                 catalog=catalog, semantic_query=DeferredParserQuery(QUERY, reader.pin, h.cache, reader))
        self.addCleanup(d.close)
        # These inputs were frozen before dispatch; no guessed or other task's vector.
        task = h.state.create_task(target["id"], owner_domain="parser", kind="research_parser",
                                   operation_id=ID(), goal_criteria=d.goal_criteria, input_refs=d.task_inputs)
        task = h.state.transition_task(target["id"], "READY", expected_revision=task["revision"], operation_id=ID())
        a = h.s.scheduler.start(target["id"], ID(), expected_revision=task["revision"], operation_id=ID())
        port = h.s.bind(a["admission_id"], h.route)
        with self.assertRaises(SearchError): reader(target["id"], reader.pin)
        with self.assertRaises(SearchError): reader(h.a["task_ref"]["id"], reader.pin)
        self.assertFalse(self.peer.requests)
        h.s.approve_document(port, ref, confirmed_synthetic=True, available_until=h.until)
        q = h.s.approve_query(port, QUERY, confirmed_synthetic=True, available_until=h.until)
        self.assertEqual(reader.pin, q.pin)
        with patch.dict(os.environ, {KEY_NAME: KEY_VALUE, "SSL_CERT_FILE": str(self.peer.cert)}, clear=True):
            search = KnowledgeSearch(catalog, vectors=h.cache, embedder=port)
            self.assertEqual(search.index(kind="rule", domain="parser").written, 1)
            port.encode(q.pin, QUERY)
        decisions = ScriptedGateway([
            Decision.tools(ToolCall("parser.search", {"mode": "semantic"})),
            lambda _ctx: Decision.finish(d.candidate_for_slot(target["id"], 6, target="catalog"))])
        policy = FixturePolicy(h.scope)
        policy.permissions |= d.tool_permissions
        with patch.dict(os.environ, {}, clear=True), patch("http.client.HTTPSConnection", side_effect=AssertionError("no network")):
            self.assertEqual(reader(target["id"], q.pin), (.6, .8, 0))
            out = h.s.workflow.run_engine(AgentEngine(h.state, d, decisions, policy=policy), target["id"], a)
        self.assertEqual((out.state, out.tool_calls), ("SUCCEEDED", 1))
        self.assertEqual(h.state.get_task(target["id"])["result_refs"], [to_version_ref(ref, published=True)])
        self.assertEqual(len(self.peer.requests), 2)
        self.assertNotIn(TRAIN, json.dumps(self.peer.requests))
        self.assertNotIn("HELD_OUT_MARKER", json.dumps(self.peer.requests))
        self.assertEqual(h.state.get_effect(q.operation_id)["dispatch_count"], 1)

    def test_untrusted_loopback_cert_never_receives_a_bearer_or_input(self):
        h = self.h
        q = h.approve()
        with patch.dict(os.environ, {KEY_NAME: KEY_VALUE, "SSL_CERT_FILE": os.devnull}, clear=True):
            with self.assertRaisesRegex(SearchError, "embedding.outcome_unknown"):
                h.port.encode(q.pin, QUERY)
        self.assertFalse(self.peer.requests)
        self.assertEqual(h.s.gateway.get(q.call_id)["state"], "unknown")


if __name__ == "__main__":
    unittest.main()
