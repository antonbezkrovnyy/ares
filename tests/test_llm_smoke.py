"""Exercise real CLI process + HTTP fake + F04 state, no external provider."""
import json
import os
import sqlite3
import subprocess
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory

from ares_core.domains.examples import baseline_rules, baseline_examples
from ares_core.llm_brief import SMOKE_PROFILE
from test_llm_provider import MODEL, SECRET, response, wire_rule


class CliPeer:
    def __init__(self):
        owner = self
        self.requests = []
        self.mode = "candidate"
        self.rules = baseline_rules().to_dict()
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass
            def do_POST(self):
                request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                owner.requests.append((self.path, self.headers.get("Authorization"), request))
                domain = request["response_format"]["json_schema"]["name"].split("_")[1]
                if owner.mode == "timeout":
                    time.sleep(0.4)
                if owner.mode == "unknown":
                    result = {"decision": {"kind": "unknown", "reason": "insufficient_information"}}
                else:
                    result = wire_rule(owner.rules[{"parser": "parsers", "normalization": "normalizers",
                                                    "taxonomy": "taxonomies"}[domain]][0], domain)
                if owner.mode == "validation_failure" and domain == "taxonomy":
                    result["decision"]["rule"]["class_id"] = "incorrect.class"
                body = json.dumps(response(result)).encode("utf-8")
                try:
                    self.send_response(200)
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


class SmokeCliTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.peer = CliPeer()
        self.addCleanup(self.peer.close)
        self.state = self.root / "accounting"
        self.env = {**os.environ, "ARES_MODEL_API_KEY": SECRET}
        self.flags = ["--endpoint", self.peer.endpoint, "--model", MODEL,
            "--route", "customer_local", "--payer", "customer", "--currency", "USD",
            "--input-rate", "1.50", "--output-rate", "3.00", "--max-cost", "0.1",
            "--max-input-tokens", "12000", "--max-output-tokens", "1000",
            "--state-dir", str(self.state), "--allow-loopback-http", "--timeout-seconds", "0.2"]

    def cli(self, *flags, env=None):
        p = subprocess.run([sys.executable, "-m", "ares_core.llm_smoke", *flags],
                           env=env if env is not None else self.env, capture_output=True, text=True, timeout=15)
        self.assertNotIn(SECRET, p.stdout + p.stderr)
        self.assertEqual(p.stderr, "")
        return p.returncode, json.loads(p.stdout)

    def test_dry_run_even_with_live_flags_and_key(self):
        code, report = self.cli(*self.flags)
        self.assertEqual(code, 0)
        self.assertEqual(report["status"], "no_network")
        self.assertEqual(self.peer.requests, [])
        self.assertFalse(self.state.exists())

    def test_execute_requires_explicit_policy_and_budget_and_key(self):
        code, report = self.cli("--execute")
        self.assertNotEqual(code, 0)
        self.assertEqual(report["reason"], "config.explicit_options_required")
        low = self.flags.copy()
        low[low.index("--max-cost") + 1] = "0.0001"
        code, report = self.cli("--execute", *low)
        self.assertNotEqual(code, 0)
        self.assertEqual(report["reason"], "config.insufficient_total_budget")
        no_key = {k: v for k, v in self.env.items() if k != "ARES_MODEL_API_KEY"}
        code, report = self.cli("--execute", *self.flags, env=no_key)
        self.assertNotEqual(code, 0)
        self.assertEqual(report["reason"], "config.missing_key")
        self.assertEqual(self.peer.requests, [])
        self.assertFalse(self.state.exists())

    def test_execute_three_calls_then_f03_validated_no_publish_and_durable_accounting(self):
        code, report = self.cli("--execute", *self.flags)
        self.assertEqual((code, report["status"]), (0, "validated_not_published"), report)
        self.assertEqual(report["f03_owner_validation"], {d: "SUCCEEDED" for d in ("parser", "normalization", "taxonomy")})
        self.assertEqual(len(self.peer.requests), 3)
        self.assertEqual(len(report["calls"]), 3)
        self.assertFalse(report["published"])
        self.assertFalse(report["activated"])
        for _, auth, body in self.peer.requests:
            self.assertEqual(auth, "Bearer " + SECRET)
            self.assertNotIn("demo-7", json.dumps(body))
            self.assertNotIn("doc-12", json.dumps(body))
        with sqlite3.connect(self.state / "accounting.sqlite") as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM f04_call WHERE state='settled'").fetchone()[0], 3)
        self.assertNotIn(SECRET.encode(), (self.state / "accounting.sqlite").read_bytes())
        self.assertNotIn(b"training-a", (self.state / "accounting.sqlite").read_bytes())
        # Reusing the same run directory is explicitly refused, no repeat sends.
        code, report = self.cli("--execute", *self.flags)
        self.assertNotEqual(code, 0)
        self.assertEqual(report["reason"], "config.state_directory_unavailable")
        self.assertEqual(len(self.peer.requests), 3)

    def test_owner_profile_and_visible_schema_reach_all_three_model_requests(self):
        code, report = self.cli("--execute", *self.flags)
        self.assertEqual((code, report["status"]), (0, "validated_not_published"), report)
        contexts = {}
        for _, _, body in self.peer.requests:
            system, user = body["messages"]
            content = json.loads(user["content"])
            domain = content["domain"]
            contexts[domain] = content
            self.assertEqual(content["research_profile"], SMOKE_PROFILE)
            self.assertEqual(content["output_schema"], body["response_format"]["json_schema"]["schema"])
            self.assertIn("Never fabricate a rule to avoid unknown", system["content"])
            self.assertNotIn("expected", content)
            self.assertNotIn("diagnostics", content)
            self.assertNotIn("observation_id", content)
            self.assertNotIn("rule", content["owner_contract"])
            self.assertNotIn("demo-7", json.dumps(content))
            self.assertNotIn("doc-12", json.dumps(content))
        self.assertEqual(set(contexts), {"parser", "normalization", "taxonomy"})
        parser = contexts["parser"]["owner_contract"]["source_contract"]
        fields = parser["ordered_fields"]
        self.assertEqual([f["logical_name"] for f in fields], ["timestamp", "user", "op", "object", "bytes"])
        self.assertEqual([f["required"] for f in fields], [True, False, True, True, True])
        self.assertEqual(parser["record_limit_bytes"], 4096)
        self.assertTrue(all(sample not in {e["raw"] for e in baseline_examples()}
                            for sample in contexts["parser"]["samples"]))
        normal = contexts["normalization"]["owner_contract"]["normalized_interface"]
        self.assertEqual([f["field"] for f in normal], ["event_time", "actor", "action", "document", "size_bytes"])
        self.assertEqual(normal[-1]["unit"], "bytes")
        self.assertEqual(contexts["taxonomy"]["owner_contract"]["class_catalog"]["class_name"], "document.read")
        self.assertEqual(contexts["taxonomy"]["owner_contract"]["module_catalog"]["fields"][0]["unit"], "bytes")

    def test_independent_validation_rejects_wrong_semantics(self):
        self.peer.mode = "validation_failure"
        code, report = self.cli("--execute", *self.flags)
        self.assertNotEqual(code, 0)
        self.assertEqual(report["reason"], "proposal.independent_validation_failed")
        self.assertFalse(report["validation"]["suite_passed"])
        self.assertFalse(report["published"])
        self.assertFalse(report["activated"])
        self.assertEqual(len(self.peer.requests), 3)
        self.assertNotIn("f03_owner_validation", report)

    def test_unknown_accounting_retains_reservation_and_stops_without_retry(self):
        self.peer.mode = "timeout"
        code, report = self.cli("--execute", *self.flags)
        self.assertNotEqual(code, 0)
        self.assertEqual(report["calls"][0]["accounting_state"], "unknown")
        self.assertEqual(len(self.peer.requests), 1)
        with sqlite3.connect(self.state / "accounting.sqlite") as conn:
            self.assertEqual(conn.execute("SELECT state FROM f04_call").fetchone()[0], "unknown")
        self.assertNotIn("f03_owner_validation", report)

    def test_unknown_proposal_settled_and_stops_without_extra_send(self):
        self.peer.mode = "unknown"
        code, report = self.cli("--execute", *self.flags)
        self.assertNotEqual(code, 0)
        self.assertEqual(report["calls"][0]["accounting_state"], "settled")
        self.assertEqual(report["calls"][0]["result"], "unknown")
        self.assertEqual(len(self.peer.requests), 1)


if __name__ == "__main__":
    unittest.main()
