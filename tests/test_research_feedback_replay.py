"""A replay is the same owner receipt, not a second feedback occurrence."""
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from uuid import uuid4

from ares_core.engine_types import Invocation, OwnerFence
from ares_core.parser_research import ParserResearchDomain
from ares_core.state import SQLiteStateStore
from test_research_feedback import CODES, TEXT, drive, tool
import test_parser_research as p

ID = lambda: str(uuid4())


class FeedbackReplay(unittest.TestCase):
    def test_owner_receipt_replay_fence_and_reopen(self):
        with tempfile.TemporaryDirectory() as tmp, SQLiteStateStore(Path(tmp)/"state") as db:
            scope=p.demo_scope()
            session=db.session(scope,ID())
            args=dict(source=p.SOURCE,rule_id="feedback-target",training=[p.TRAIN],controls=p.cases(),
                      store_path=Path(tmp)/"private",synthetic_authorized=True)
            d=ParserResearchDomain(scope,**args)
            try:
                result,t,cp=drive(session,d,"parser","research_parser",tool("parser","probe",sample=0))
                self.assertEqual(result.state,"RUNNING")
                tid=t["task_id"]
                receipt=cp["outcomes"][1]
                request=session.get_effect(receipt["operation_id"])["request"]
                desc=d._tools["parser.report_feedback"]
                typed=desc.input.check({"slot":0,**CODES},"schema.invalid")
                call=Invocation(receipt["invocation_id"],receipt["operation_id"],scope,tid,t["active_attempt_id"],
                                t["current_epoch"],receipt["step_id"],desc.definition_ref,desc.tool_id,typed,
                                request["policy_ref"],tuple(request["input_refs"]),lambda:None,
                                tuple(request["precondition_refs"]))
                auth=lambda action,obj: obj["task"]==tid and obj["owner"]=="parser" and obj["scope"]==scope
                original=d.read_feedback(t,1,authorize=auth)
                old=d.readback(call)
                self.assertEqual(old.effect_ref,receipt["effect_ref"])
                self.assertEqual(d.execute(call),old)
                self.assertEqual(d.read_feedback(t,1,authorize=auth),original)
                conflict=replace(call,typed_args=desc.input.check({"slot":0,**CODES,"blocking":False},"schema.invalid"))
                with self.assertRaises(Exception): d.readback(conflict)
                # Same task and valid text, but revoked fence at the private commit.
                new_step,new_op,new_inv=ID(),ID(),ID()
                body=dict(CODES,slot=2)
                d.bind_feedback(tid,new_step,2,TEXT)
                basis=d.preconditions(t,desc.tool_id,desc.input.check(body,"schema.invalid"))
                calls=[0]
                def deny_commit():
                    calls[0]+=1
                    if calls[0] == 2:
                        raise OwnerFence("executor.stale_epoch")
                proposed=replace(call,invocation_id=new_inv,operation_id=new_op,step_id=new_step,
                                 typed_args=desc.input.check(body,"schema.invalid"),precondition_refs=basis,
                                 reauthorize=deny_commit)
                with self.assertRaises(OwnerFence): d.execute(proposed)
                self.assertEqual(d.read_feedback(t,1,authorize=auth),original)
                self.assertIsNone(d.readback(replace(proposed,reauthorize=lambda:None)))
            finally: d.close()
            again=ParserResearchDomain(scope,**args)
            self.addCleanup(again.close)
            def revoked():
                raise OwnerFence("scope.denied")
            with self.assertRaises(OwnerFence): again.readback(replace(call,reauthorize=revoked))
            self.assertEqual(again.readback(call),old)
            self.assertEqual(again.read_feedback(t,1,authorize=auth),original)
