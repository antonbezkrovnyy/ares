"""Offline K19 fixture integrity and opt-in full synthetic actual runtime test."""
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase,skipUnless
from ares_core import learning_fixture as f
from ares_core.contracts import content_digest
from ares_core.domains import demo_scope,validate_rules
from ares_core.domains.pipeline import parse
from ares_core.learning_acceptance import run,LearningError
from ares_core.f07_pilot import runtime_binary

class Fixtures(TestCase):
    def test_preregistered_diverse_sources_and_structural_sentinel(self):
        scope=demo_scope();a,b=f.SOURCES
        self.assertNotEqual(a.codec,b.codec);self.assertNotEqual(a.keys,b.keys)
        self.assertEqual(content_digest(f.preregister(scope)),content_digest(f.preregister(scope)))
        for s in f.SOURCES:
            rules,examples=f.sentinel(s,scope)
            self.assertTrue(validate_rules(rules,examples)["passed"])
            self.assertEqual(parse(rules,s.wire(s.teaching[0]),s.source)["outcome"],"unknown_format")
            self.assertFalse({s.wire(v) for v in s.teaching}&{x["raw"] for x in s.parser_controls()})
            self.assertTrue(all(r["id"].startswith("bootstrap.") for rows in rules.to_dict().values() for r in rows))
    def test_explicit_synthetic_authorization(self):
        with TemporaryDirectory() as root:
            dest=Path(root)/"new"
            with self.assertRaisesRegex(LearningError,"learning.explicit_synthetic_activation"):
                run(None,dest)
            self.assertFalse(dest.exists())

@skipUnless(os.getenv("ARES_TEST_LEARNING")=="1" and runtime_binary(),"explicit longer synthetic learning run with Rust binary")
class NativeLearning(TestCase):
    def test_two_sources_empty_registry_to_known_runtime(self):
        with TemporaryDirectory() as root:
            report=run(runtime_binary(),Path(root)/"run",synthetic_authorized=True)
            self.assertEqual(report["status"],"complete")
            self.assertEqual(report["initial_subject_registry_publications"],0)
            self.assertEqual([c["initial_outcome"] for c in report["cases"]],["unknown_format"]*2)
            self.assertEqual([c["status"] for c in report["cases"]],["complete"]*2)
            self.assertEqual([c["initial_source_rules_present"] for c in report["cases"]],[0]*2)
            self.assertEqual([c["required_rechecks"] for c in report["cases"]],[2]*2)
            self.assertEqual([c["repeat_script_calls"] for c in report["cases"]],[0]*2)
            self.assertEqual(report["external_model_calls"],0)
            self.assertTrue(report["all_call_rows_settled"])
            self.assertGreaterEqual(len(report["authored_assets"]),14)
            self.assertGreaterEqual(len(report["reused_assets"]),12)
            self.assertTrue(all(x["state"]=="SUCCEEDED" for x in report["tasks"]))
            self.assertEqual(sum(x["ledger_rows"] for x in report["tasks"]),report["script_peer_calls"])
            self.assertFalse(report["live_autonomous_proof"])
