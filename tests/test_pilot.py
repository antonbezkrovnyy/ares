"""F06 local synthetic acceptance (not held-out quality or production runtime)."""
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from ares_core.contracts import content_digest
from ares_core.pilot import run

VECTORS = Path(__file__).resolve().parents[1] / "schemas/f01/fixtures/contract-vectors.json"


class PilotTests(unittest.TestCase):
    def test_pinned_research_validation_and_separate_outputs(self):
        result = run(json.loads(VECTORS.read_text()))
        self.assertEqual(result["task_state"], "SUCCEEDED")
        self.assertTrue(result["duplicated_delivery_reused"])
        self.assertEqual(result["research_revision"], 1)
        self.assertEqual(result["admission"], "released")
        self.assertEqual(result["model_calls"], 6)
        self.assertEqual([t["owner_domain"] for t in result["domain_tasks"]], ["parser", "normalization", "taxonomy"])
        self.assertTrue(all(t["state"] == "SUCCEEDED" and t["tool_calls"] == 1 for t in result["domain_tasks"]))
        self.assertEqual(result["external_calls"], 0)
        self.assertEqual(result["unsettled_effects"], 0)
        self.assertTrue(result["validation"]["passed"])
        self.assertEqual(result["candidate_ref"]["content_digest"], content_digest(result["rule_examples_export"]))
        self.assertEqual(result["evidence_ref"]["content_digest"], content_digest(result["validation"]))
        self.assertEqual(result["input_count"], 4)
        self.assertEqual(len(result["events"]), result["outcome_counts"]["complete"])
        self.assertEqual(len(result["events"]), 2)
        self.assertGreater(len(result["outcomes"]) - len(result["events"]), 0)
        # Rejected observations do not appear in complete events. Export contains
        # source/rule examples, not a copy of the normalized event stream.
        emitted = {e["observation_id"] for e in result["events"]}
        self.assertTrue(all(o["observation_id"] not in emitted for o in result["outcomes"] if o["outcome"] != "complete"))
        self.assertEqual(set(result["rule_examples_export"]), {"format", "rules", "examples"})
        self.assertEqual(result["activation"], "not_performed")
        self.assertEqual(result["native_siem_export"], "not_implemented")

    def test_failed_gate_never_emits_or_exports(self):
        with patch("ares_core.pilot.validate_rules", return_value={"passed": False, "checks": []}):
            result = run(json.loads(VECTORS.read_text()))
        self.assertNotEqual(result["task_state"], "SUCCEEDED")
        self.assertEqual(result["events"], [])
        self.assertIsNone(result["rule_examples_export"])
        self.assertEqual(result["external_calls"], 0)


if __name__ == "__main__":
    unittest.main()
