"""Cross-component F07 acceptance using the real Rust executable, no provider."""
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import unittest

from ares_core.contracts import content_digest, digest_bytes, load_json
from ares_core.domains import baseline_examples
from ares_core.f07_pilot import run, runtime_binary

VECTORS = Path(__file__).resolve().parents[1] / "schemas/f01/fixtures/contract-vectors.json"


class F07FixtureGuardTests(unittest.TestCase):
    def test_refuses_nonfixture_before_processing_or_creating_directory(self):
        vectors = load_json(VECTORS.read_bytes())
        vectors["raw_synthetic_fixture"]["records"][0] = "not the known synthetic row"
        with TemporaryDirectory() as tmp:
            directory = Path(tmp) / "scenario"
            with self.assertRaisesRegex(RuntimeError, "synthetic_fixture_only"):
                run(vectors, Path("/not-used-runtime"), directory)
            self.assertFalse(directory.exists())


class F07PilotTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.binary = runtime_binary()
        if cls.binary is None:
            if os.getenv("ARES_RUNTIME_BIN"):
                raise RuntimeError("configured ARES_RUNTIME_BIN is unavailable")
            raise unittest.SkipTest("Build Rust runtime to run synthetic F07 acceptance")
        cls.tmp = TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.directory = Path(cls.tmp.name) / "scenario"
        cls.report = run(load_json(VECTORS.read_bytes()), cls.binary, cls.directory)

    def test_real_gates_bind_frozen_agent_examples(self):
        r = self.report
        self.assertEqual(r["f06"]["task_state"], "SUCCEEDED")
        self.assertEqual(r["f06"]["scripted_model_calls"], 6)
        self.assertEqual(r["f06"]["unsettled_effects"], 0)
        self.assertEqual(r["external_model_calls"], 0)
        self.assertEqual(r["paid_calls"], 0)
        scope = r["initial"][0]["scope"]
        examples = baseline_examples()
        for example in examples:
            example["scope"] = scope
        self.assertEqual(r["baseline"]["examples_digest"], content_digest(examples))
        for manifest, gate, count in ((r["baseline"], r["baseline_gate"], 12),
                                      (r["candidate"], r["candidate_gate"], 14)):
            self.assertTrue(gate["passed"])
            self.assertEqual(len(gate["checks"]), count)
            self.assertTrue(all(c["expected"] == c["actual"] for c in gate["checks"]))
            for key in ("bundle_id", "runtime_version", "artifact_digest", "examples_digest"):
                self.assertEqual(gate[key], manifest[key])

    def test_runtime_pins_replay_identity_and_rollback(self):
        r = self.report
        first, second = r["baseline"]["bundle_id"], r["candidate"]["bundle_id"]
        self.assertNotEqual(first, second)
        self.assertEqual(r["candidate"]["previous_bundle_id"], first)
        self.assertEqual(r["old_attempt"]["pin"]["bundle_id"], first)
        self.assertEqual(r["old_attempt"]["outcome"], "normalization_error")
        self.assertEqual(r["replay"]["pin"]["bundle_id"], second)
        self.assertEqual(r["replay"]["observation_id"], r["old_attempt"]["observation_id"])
        self.assertEqual(r["replay"]["outcome"], "complete")
        self.assertEqual(r["replay"]["attempt"], 2)
        self.assertEqual(r["activation"]["active_after_rollback"], first)
        self.assertEqual(r["after_rollback"]["pin"]["bundle_id"], first)
        self.assertEqual(r["after_rollback"]["outcome"], "normalization_error")

    def test_bounded_identity_and_reconciled_complete_only_output(self):
        r = self.report
        self.assertEqual(r["initial"][0]["observation_id"], r["duplicate"]["observation_id"])
        self.assertNotEqual(r["initial"][0]["observation_id"], r["independent"]["observation_id"])
        counts = r["reconciliation"]
        self.assertEqual(counts["accepted"], 8)
        self.assertEqual(counts["duplicate_deliveries"], 1)
        self.assertEqual(counts["confirmed_current"], 4)
        self.assertEqual(counts["outcomes"], {"complete": 4, "normalization_error": 2, "taxonomy_error": 1,
                                             "unknown_format": 1})
        self.assertEqual(counts["accepted"], sum(counts["outcomes"].values()))
        self.assertLessEqual(counts["retained_count"], 3)
        self.assertLessEqual(counts["retained_bytes"], 512)
        self.assertEqual(counts["availability"]["evicted"], 1)
        manifest = r["event_export"]
        files = list((self.directory / "events").glob("*.json"))
        self.assertEqual(len(files), 1)
        self.assertEqual(files[0].name, manifest["filename"])
        data = files[0].read_bytes()
        self.assertEqual(digest_bytes(data), manifest["digest"])
        events = load_json(data)
        self.assertEqual(events, r["events"])
        self.assertEqual(len(events), manifest["count"])
        self.assertEqual(len({e["observation_id"] for e in events}), 4)
        self.assertTrue(all("lineage" in e and "bundle_id" in e for e in events))
        rejected = {r["initial"][2]["observation_id"], r["initial"][3]["observation_id"],
                    r["after_rollback"]["observation_id"], r["unknown"]["observation_id"]}
        self.assertTrue(all(e["observation_id"] not in rejected for e in events))

    def test_rule_source_package_is_not_runtime_ir_or_events(self):
        r = self.report
        path = self.directory / r["rule_export"]["path"]
        self.assertEqual(path.parent, self.directory / "rules")
        self.assertEqual(digest_bytes(path.read_bytes()), r["rule_export"]["digest"])
        package = load_json(path.read_bytes())
        self.assertEqual(set(package), {"manifest", "source_rules", "control_examples", "format_guide",
                                        "validation_summary"})
        self.assertEqual(content_digest(package["source_rules"]), r["candidate"]["rules_digest"])
        self.assertEqual(content_digest(package["control_examples"]), r["candidate"]["examples_digest"])
        self.assertEqual({e["category"] for e in package["control_examples"]}, {"positive", "negative", "boundary"})
        self.assertEqual(package["manifest"]["export_id"], r["rule_export"]["export_id"])
        self.assertEqual(package["manifest"]["source_bundle_id"], r["candidate"]["bundle_id"])
        self.assertTrue(package["validation_summary"]["passed"])


if __name__ == "__main__":
    unittest.main()
