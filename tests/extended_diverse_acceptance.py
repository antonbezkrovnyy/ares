"""Explicit long K20 acceptance; not part of default test*.py discovery.

Run both cases via the existing no-skip acceptance runner and a verified,
absolute ARES_RUNTIME_BIN. Missing capability is a failure, not a skip.
All material is synthetic; no external model is used.
"""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ares_core.contracts import content_digest
from ares_core.f07_pilot import runtime_binary
from ares_core import diverse_acceptance as m
from ares_core import diverse_chain_learning as cl
from ares_core.coordinated_research import CoordinationError


class _RequiredRuntime(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        configured = os.environ.get("ARES_RUNTIME_BIN")
        if not configured or not Path(configured).is_absolute():
            raise RuntimeError("extended K20 requires explicit absolute ARES_RUNTIME_BIN")
        cls.binary = runtime_binary(configured)
        if cls.binary is None or not os.access(cls.binary, os.X_OK):
            raise RuntimeError("extended K20 requires actual executable Rust runtime")


class GraphChain(_RequiredRuntime):
    def test_all_owner_pipeline_and_exact_graph_release_rejection(self):
        seen=[];test=self
        class CheckedHost(cl.Host):
            def accept(self,cid,name,domain,pin):
                if name=="parser":
                    original=domain._terminal_definition
                    def forged(task,candidate):
                        actual,native=original(task,candidate)
                        return {**actual,"digest":"f"*64},native
                    self.release_grants.add((cid,name,content_digest(pin)))
                    with patch.object(domain,"_terminal_definition",side_effect=forged):
                        with test.assertRaisesRegex(CoordinationError,"coordination.release"):
                            self.co.accept_release(cid,name,self.owners[name],pin,domain)
                    seen.append(True)
                return super().accept(cid,name,domain,pin)
        with tempfile.TemporaryDirectory()as tmp,patch.object(cl,"Host",CheckedHost):
            r=cl.run(self.binary,Path(tmp)/"run",synthetic_authorized=True)
            self.assertTrue(seen);self.assertEqual(r["status"],"complete")
            self.assertEqual(r["graph"]["native_format"],"ares.parser/1.1.0")
            self.assertEqual(r["chain"]["ordered_action_steps"],2)
            c=r["cases"][0]
            self.assertEqual(c["required_rechecks"],2)
            self.assertEqual((c["initial_outcome"],c["replay_outcome"],c["repeat_outcome"]),("unknown_format","complete","complete"))
            self.assertEqual(c["repeat_ledger_rows"],0);self.assertTrue(r["all_call_rows_settled"])

class FullMatrix(_RequiredRuntime):
    def test_fixed_denominator_complete_local(self):
        with tempfile.TemporaryDirectory()as tmp:
            r=m.run(self.binary,Path(tmp)/"matrix",synthetic_authorized=True)
            self.assertEqual(r["status"],"complete")
            self.assertEqual(r["summary"],{"planned":6,"matched_expected":6,"complete":4,"abstain":2,"unknown":0,"not_run":0,"failed":0,
                                           "full_three_owner_learned":3,"wrong_complete":0})
            self.assertGreater(r["confirmed_matrix_ledger_rows"],0)
            self.assertLessEqual(r["confirmed_matrix_ledger_rows"],m.preregister(r["runtime_sha256"])["max_total_ledger_rows"])
            self.assertEqual(r["external_model_calls"],0)
