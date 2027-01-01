"""Closed owner reason mapping through actual F03/K05, using no real provider."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ares_core.engine_types import NoEffect
from ares_core.tool_rejection import is_public_tool_rejection, rejection_reason
from test_research_gateway import Harness


class ToolRejections(unittest.TestCase):
    def test_allowlist_no_arbitrary_text_prefix_or_cross_owner(self):
        self.assertEqual(rejection_reason("parser","parser.sample_missing"),"parser.sample_missing")
        self.assertEqual(rejection_reason("taxonomy","research.no_draft"),"research.no_draft")
        for owner, reason in [
                ("parser","research.no_draft"),("other","research.no_draft"),
                ("normalization","parser.sample_missing"),("parser","parser.some_private_name"),
                ("parser","parser.sample_missing; raw PRIVATE_SECRET"),("parser",{"private":"SECRET"}),
                ({"private":"SCOPE"},"parser.sample_missing"),("parser","policy.denied")]:
            self.assertEqual(rejection_reason(owner,reason),"tool.rejected")
            self.assertFalse(is_public_tool_rejection(owner,reason))
        self.assertTrue(is_public_tool_rejection("fixture","tool.rejected"))

    def harness(self, views):
        temp=self.enterContext(tempfile.TemporaryDirectory())
        def script(view):
            views.append(view)
            if len(views)==1:
                return {"action":"tool","tool_id":"parser.probe","args":{"sample":15}}
            return {"action":"defer","reason":"insufficient_information"}
        h=Harness(Path(temp),script=script)
        self.addCleanup(h.close)
        return h

    def check_receipt(self,h,views,reason):
        cp=h.session.get_checkpoint(h.tid)["checkpoint"]
        outcome,=cp["outcomes"]
        self.assertEqual((outcome["status"],outcome["reason_code"]),("rejected",reason))
        ledger=h.session.get_effect(outcome["operation_id"])
        self.assertEqual((ledger["state"],ledger["dispatch_count"]),("REJECTED",1))
        self.assertEqual(views[-1]["history"][0]["observation"],{"status":"rejected","reason_code":reason})
        self.assertTrue(all(c["state"]=="settled" for c in h.calls()))

    def test_real_parser_missing_sample_reason_reaches_next_bounded_model_step(self):
        views=[];h=self.harness(views)
        result=h.run()
        self.assertEqual((result.state,result.model_calls,result.tool_calls),("WAIT_INPUT",2,1),result)
        self.check_receipt(h,views,"parser.sample_missing")

    def test_private_or_cross_owner_no_effect_reason_stays_generic(self):
        for reason in ("parser.private_SECRET", "research.no_draft"):
            with self.subTest(reason=reason):
                views=[];h=self.harness(views)
                with patch.object(h.domain,"execute",side_effect=NoEffect(reason)) as execute:
                    result=h.run()
                self.assertEqual((result.state,result.model_calls,result.tool_calls,execute.call_count),
                                 ("WAIT_INPUT",2,1,1),result)
                self.check_receipt(h,views,"tool.rejected")
                self.assertNotIn(reason,json.dumps(views))
                with sqlite3.connect(h.root/"f02.sqlite") as db:
                    self.assertNotIn(reason,"\n".join(db.iterdump()))

    def test_unknown_effect_never_becomes_a_retry_or_safe_rejection(self):
        views=[];h=self.harness(views)
        with patch.object(h.domain,"execute",side_effect=RuntimeError("PRIVATE_ERROR")) as execute:
            result=h.run()
        self.assertEqual((result.state,result.reason_code,len(views),execute.call_count),
                         ("WAIT_RETRY","effect.unknown",1,1),result)
        pending=h.session.list_pending_effects(h.tid)
        self.assertTrue(any(row["state"]=="UNKNOWN" for row in pending))
        self.assertNotIn("PRIVATE_ERROR",json.dumps(views))


if __name__ == "__main__":
    unittest.main()
