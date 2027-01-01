"""A real Rust binary is required. Container acceptance also requires actual PG + Temporal."""
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from ares_core.f07_pilot import runtime_binary
from ares_core.knowledge_pilot import run


@unittest.skipUnless(runtime_binary(), "build the real Rust runtime or set ARES_RUNTIME_BIN")
class KnowledgePilot(unittest.TestCase):
    def test_three_admitted_researchers_publish_then_fresh_process_reuses_without_model(self):
        dsn, address = os.getenv("ARES_TEST_POSTGRES_DSN"), os.getenv("TEMPORAL_ADDRESS")
        # With both smoke services configured there is no SQLite/Temporal fallback.
        # Native Rust alone still exercises a full local profile, not a mocked gate.
        with TemporaryDirectory() as root:
            d = Path(root) / "pilot"
            r = run(runtime_binary(), d, postgres_dsn=dsn, temporal_address=address)
            self.assertEqual(r["registry_adapter"], "postgresql" if dsn else "sqlite")
            self.assertEqual(r["state_adapter"], r["registry_adapter"])
            self.assertEqual(r["workflow_transport"], "temporal-server" if address else "in-process-activity-backend")
            self.assertEqual(r["first_outcome"], "unknown_format")
            self.assertEqual(r["external_model_calls"], 0)
            self.assertEqual([(t["domain"], t["state"], t["unsettled_effects"]) for t in r["tasks"]],
                             [(n, "SUCCEEDED", 0) for n in ("parser", "normalization", "taxonomy")])
            self.assertTrue(all(t["tool_calls"] >= 5 and t["scripted_calls"] > t["tool_calls"] for t in r["tasks"]))
            self.assertEqual([(x["requester"], x["target"], x["parent_after_recheck"]) for x in r["requirements"]],
                             [("normalization", "parser", "READY"), ("taxonomy", "normalization", "READY")])
            self.assertTrue(r["gate"]["passed"] and r["gate"]["engine"] == "rust" and r["gate"]["checks"] >= 18)
            self.assertNotEqual(r["active_bundle"], r["baseline_bundle"])
            self.assertEqual(r["closure_count"], 7)
            self.assertEqual(r["replay"], {"original_attempt": 1, "attempt": 2, "outcome": "complete",
                                            "same_observation": True})
            self.assertEqual(r["second_observation"], {"fresh_runtime_process": True, "outcome": "complete",
                           "additional_model_calls": 0, "additional_tasks": 0, "class": "document.read"})
            self.assertEqual(r["still_unknown"], "unknown_format")
            [path] = (d / "events").glob("*.json")
            events = json.loads(path.read_bytes())
            self.assertEqual({e["core"]["subject"] for e in events}, {"doc-user", "independent-user"})
            self.assertEqual({e["bundle_id"] for e in events}, {r["active_bundle"]})
            self.assertEqual(r, json.loads((d / "report.json").read_bytes()))

    def test_zero_budget_keeps_failed_observation_and_active_bundle_unchanged(self):
        with TemporaryDirectory() as root:
            d = Path(root) / "budget"
            with self.assertRaisesRegex(RuntimeError, "parser.WAIT_RESOURCE"):
                run(runtime_binary(), d, max_scripted_calls=0)
            with sqlite3.connect(d / "state.db") as db:
                history = db.execute("SELECT value FROM f02_history WHERE kind='task' ORDER BY revision DESC LIMIT 1")
                terminal = json.loads(history.fetchone()[0])
                self.assertEqual((terminal["state"], terminal["reason_code"]), ("WAIT_RESOURCE", "resource.quota_exhausted"))
                self.assertEqual(db.execute("SELECT count(*) FROM f04_call WHERE state IN ('settled','unknown','dispatched')").fetchone()[0], 0)
                self.assertEqual(db.execute("SELECT count(*) FROM k06_publications").fetchone()[0], 0)
                self.assertEqual(db.execute("SELECT count(*) FROM k06_assemblies").fetchone()[0], 0)
            with sqlite3.connect(d / "flow.db") as db:
                self.assertEqual(db.execute("SELECT outcome,event FROM attempts").fetchall(), [("unknown_format", None)])
            with sqlite3.connect(d / "bundles.db") as db:
                self.assertEqual(db.execute("SELECT count(*) FROM bundles").fetchone()[0], 1)
                self.assertEqual(db.execute("SELECT count(*) FROM active").fetchone()[0], 1)


if __name__ == "__main__":
    unittest.main()
