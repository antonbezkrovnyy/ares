"""Actual local K19 graph acceptance; no external provider model proof."""
import json,tempfile,unittest
from pathlib import Path
from ares_core.f07_pilot import runtime_binary
from ares_core.graph_learning_profile import run,GraphLearningError
from ares_core import graph_learning_fixture as f
from ares_core.contracts import content_digest

class LearningProfile(unittest.TestCase):
    def test_requires_explicit_synthetic_activation_before_work(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/"no"
            with self.assertRaisesRegex(GraphLearningError,"explicit_synthetic_activation"):
                run(None,root)
            self.assertFalse(root.exists())

    @unittest.skipUnless(runtime_binary(),"explicit actual Rust executable required")
    def test_real_local_graph_learning_known_repeat_and_abstention(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/"study"
            report=run(runtime_binary(),root,synthetic_authorized=True)
            self.assertEqual(report["state"],"complete")
            self.assertEqual(report["planned_cases"],report["completed_cases"])
            self.assertEqual(report["initial_subject_registry_publications"],0)
            self.assertEqual(len(report["authored_components"]),3)
            self.assertTrue(all(c["blind_passed"]and c["release_gate_passed"]for c in report["authored_components"]))
            supported=report["supported"];unsupported=report["unsupported"]
            self.assertEqual(supported["status"],"complete")
            self.assertTrue(supported["graph_blind_passed"]and supported["rust_gate_passed"])
            self.assertEqual((supported["replay_outcome"],supported["repeat_outcome"]),("complete","complete"))
            self.assertEqual((supported["repeat_model_calls"],supported["repeat_ledger_rows"],supported["unknown_model_calls"]),(0,0,0))
            self.assertEqual(supported["unknown_feedback_status"],"awaiting_plan")
            self.assertEqual((unsupported["status"],unsupported["reason"],unsupported["candidate_published"],unsupported["activated"]),
                             ("abstained","unsupported_format",False,False))
            self.assertEqual(report["external_model_calls"],0)
            self.assertFalse(report["live_autonomous_proof"])
            trace=json.loads((root/"trace-public.json").read_text())
            manifest=json.loads((root/"manifest-owner-private.json").read_text())
            self.assertEqual(content_digest(manifest),trace["manifest_digest"])
            self.assertEqual(content_digest(trace),report["trace_digest"])
            self.assertEqual(report["ledger_rows"],trace["ledger_rows"])
            self.assertEqual(trace["unsettled"],0);self.assertTrue(trace["accounting_complete"])
            self.assertEqual({t["role"]:t["ledger_rows"]for t in trace["tasks"]if t["role"].startswith("repeat_")},
                             {"repeat_component":0,"repeat_graph":0})
            self.assertEqual(root.stat().st_mode & 0o777,0o700)
            for name in ("manifest-owner-private.json","trace-owner-private.json"):
                self.assertEqual((root/name).stat().st_mode&0o777,0o600)
            for name in ("trace-public.json","report-public.json"):
                txt=(root/name).read_text()
                for marker in ("heldtoken","blindtoken","held-graph","blind-graph","base-held","base-blind","repeat-graph-device"):
                    self.assertNotIn(marker,txt)

    @unittest.skipUnless(runtime_binary(),"explicit actual Rust executable required")
    def test_known_unsolved_peer_not_forced_or_counted_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/"unsolved"
            with self.assertRaises(GraphLearningError):
                run(runtime_binary(),root,synthetic_authorized=True,
                    peer=lambda _:{"action":"defer","reason":"insufficient_information"})
            report=json.loads((root/"report-public.json").read_text())
            self.assertEqual(report["state"],"stopped")
            self.assertEqual(report["planned_cases"],2)
            self.assertEqual(report["completed_cases"],0)
            self.assertEqual(report["authored_components"],[])
            self.assertEqual(report["ledger_rows_so_far"],1)
            self.assertEqual(report["unsettled_rows_so_far"],0)
            self.assertEqual(report["tasks"][0]["state"],"WAIT_INPUT")
            self.assertEqual(report["unsupported"]["status"],"not_run")
