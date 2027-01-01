"""Independent offline downstream acceptance profiles: actual scoped owner lifecycle."""
from pathlib import Path
import tempfile
import unittest

from ares_core.downstream_acceptance import PROFILES, run_profile


class DownstreamAcceptance(unittest.TestCase):
    def test_profiles_have_independent_preregistered_outcomes(self):
        self.assertEqual(len(PROFILES),6)
        self.assertEqual([(p.owner,p.expected_state) for p in PROFILES],
                         [("normalization","SUCCEEDED"),("taxonomy","SUCCEEDED"),
                          ("normalization","WAIT_DEPENDENCY"),("taxonomy","WAIT_DEPENDENCY"),
                          ("normalization","WAIT_INPUT"),("taxonomy","WAIT_INPUT")])

    def test_all_real_scoped_profiles(self):
        with tempfile.TemporaryDirectory() as d:
            for p in PROFILES:
                with self.subTest(profile=p.name):
                    report=run_profile(p,Path(d)/p.name)
                    result=report["result"]
                    self.assertEqual(result["state"],p.expected_state)
                    self.assertEqual(report["external_model_calls"],0)
                    self.assertFalse(report["activated"])
                    self.assertGreater(result["calls"],0)
                    self.assertLessEqual(result["calls"],16)
                    self.assertTrue(all(t["status"]=="success" for t in result["tools"]))
                    if p.scenario=="repair":
                        self.assertIsNotNone(report["publication"])
                        self.assertEqual(report["reuse"]["calls"],0)
                        self.assertTrue(report["blind"]["passed"])
                        self.assertEqual(report["blind"]["additional_model_calls"],0)
                        tests=[t for t in result["tools"] if t["tool"].endswith(".test")]
                        self.assertEqual([t["result"]["passed"] for t in tests],[False,True])
                        self.assertEqual([t["args"]["slot"] for t in tests],[0,3])
                        expected={"candidate.type","candidate.unit"} if p.owner=="normalization" else {"candidate.roles"}
                        self.assertTrue(expected<=set(tests[0]["codes"]))
                        self.assertFalse(result["requirements"])
                    elif p.scenario=="interface":
                        self.assertIsNone(report["publication"])
                        self.assertIsNone(report["blind"])
                        self.assertEqual(len(result["requirements"]),1)
                        self.assertEqual(result["requirements"][0]["capability_kind"],p.capability)
                        self.assertEqual(report["gap_requests"][0]["kind"],p.capability)
                        self.assertEqual(report["neighbor_task"]["owner"],"parser" if p.owner=="normalization" else "normalization")
                        self.assertTrue(report["neighbor_task"]["goal_bound"])
                        self.assertGreater(report["neighbor_task"]["inputs"],0)
                        self.assertEqual(report["neighbor_task"]["state"],"REQUESTED")
                        self.assertEqual(report["recheck"],{"premature_signal_denied":True,"predicate_invoked":False,"parent_state":"WAIT_DEPENDENCY"})
                        self.assertFalse(result["result_refs"])
                    else:
                        self.assertIsNone(report["publication"])
                        self.assertFalse(result["result_refs"])
                        self.assertEqual(result["reason"],"input.unavailable")
                        self.assertFalse(result["requirements"])
                        feedback=[t for t in result["tools"] if t["tool"].endswith(".report_feedback")]
                        self.assertEqual(len(feedback),1)
                        self.assertEqual(feedback[0]["result"]["status"],"open")
                        self.assertEqual(feedback[0]["args"]["problem"],
                                         "unknown_semantics" if p.owner=="normalization" else "insufficient_evidence")
