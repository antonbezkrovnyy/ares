"""Scalable F03 acceptance: real durable F02/F03, non-billing local ports only."""
from __future__ import annotations

from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4

from ares_core.contracts import canonical_json
from ares_core.control_capacity import (MAX_CHECKPOINT_BYTES, MAX_TASK_MODEL_CALLS, MAX_TASK_TOOL_CALLS,
    MAX_TOOL_CHECKPOINT_GROWTH, MAX_TOOL_RECEIPT_BYTES, MAX_VALIDATION_CHECKPOINT_GROWTH,
    MAX_VERSION_REF_BYTES, checkpoint_fits)
from ares_core.engine import AgentEngine
from ares_core.engine_fixture import FixtureDomain, ScriptedGateway
from ares_core.engine_types import Decision, EngineError, Limits, ToolCall, checked_ref
from ares_core.state import SQLiteStateStore, StateError


def uid():
    return str(uuid4())


def reads(n):
    return Decision.tools(*(ToolCall("lookup", {"slot": "a" if i%2==0 else "b"}) for i in range(n)))


class ScalableKernelTests(TestCase):
    def setup(self):
        self.temp = self.enterContext(TemporaryDirectory())
        self.path = str(Path(self.temp)/"state.db")
        self.scope = {k: uid() for k in ("installation_id","tenant_id","environment_id")}
        self.actor = uid()
        self.store = SQLiteStateStore(self.path)
        self.addCleanup(lambda: self.store.close())
        self.session = self.store.session(self.scope,self.actor)
        self.domain = FixtureDomain(self.scope)
        self.tid = uid()
        t=self.session.create_task(self.tid, owner_domain="fixture",kind="investigate",operation_id=uid())
        self.admit(t)

    def admit(self,t):
        ready=self.session.transition_task(self.tid,"READY",expected_revision=t["revision"],operation_id=uid())
        self.attempt=uid()
        running=self.session.start_attempt(self.tid,self.attempt,expected_revision=ready["revision"],operation_id=uid())
        self.epoch=running["current_epoch"]

    def tick(self,g,limit,steps=64):
        return AgentEngine(self.session,self.domain,g,limits=limit).run(self.tid,self.attempt,self.epoch,max_steps=steps)

    def test_120_models_240_tools_exact_budget_and_reopen_same_attempt(self):
        self.setup()
        limit=Limits(max_model_calls=120,max_tool_calls=240,context_results=32,context_evidence=64)
        actions=[reads(2) for _ in range(118)]+[reads(4),Decision.finish(self.domain.candidate_ref)]
        g=ScriptedGateway(actions)
        first=self.tick(g,limit)
        self.assertEqual((first.state,first.model_calls,first.tool_calls),("RUNNING",64,128))
        # Reopen actual SQLite control store; model and domain test ports are local,
        # but every invocation/evidence/checkpoint is real durable F02 state.
        self.store.close()
        self.store=SQLiteStateStore(self.path)
        self.session=self.store.session(self.scope,self.actor)
        r=self.tick(g,limit)
        self.assertEqual((r.state,r.model_calls,r.tool_calls,g.calls),("SUCCEEDED",120,240,120))
        self.assertEqual(len(self.domain.executions),240)
        cp=self.session.get_checkpoint(self.tid)["checkpoint"]
        self.assertEqual(len(cp["outcomes"]),240)
        self.assertEqual(len({x["operation_id"] for x in cp["outcomes"]}),240)
        self.assertTrue(all(self.session.get_effect(x["operation_id"])["state"]=="CONFIRMED" for x in cp["outcomes"]))
        self.assertFalse(self.session.list_pending_effects(self.tid))
        self.assertTrue(all(len(c.results)<=32 and len(c.evidence_refs)<=64 for c in g.contexts))
        self.assertEqual(cp["budget"]["model"],120);self.assertEqual(cp["budget"]["tool"],240)
        print("F03 actual max exercise:",len(canonical_json(cp)),"checkpoint bytes; DB",Path(self.path).stat().st_size,"bytes",flush=True)

    def test_unknown_after_64_model_calls_does_not_start_another_model_or_tool_on_readback(self):
        self.setup()
        def unknown(_):
            raise EngineError("effect.unknown")
        g=ScriptedGateway([reads(2)]*64+[unknown,reads(2)])
        limit=Limits(max_model_calls=120,max_tool_calls=240)
        first=self.tick(g,limit,steps=64)
        self.assertEqual((first.model_calls,first.tool_calls),(64,128))
        old_attempt,old_epoch=self.attempt,self.epoch
        r=self.tick(g,limit,steps=2)
        self.assertEqual((r.state,r.model_calls,r.tool_calls,g.calls),("WAIT_RETRY",65,128,65))
        saved=self.session.get_checkpoint(self.tid)["checkpoint"]
        pending=saved["pending"]["call_id"]
        self.admit(self.session.get_task(self.tid))
        with self.assertRaisesRegex(StateError,"executor.stale_epoch"):
            self.session.save_checkpoint(self.tid,epoch=old_epoch,attempt_id=old_attempt,
                expected_revision=self.session.get_checkpoint(self.tid)["revision"],checkpoint=saved,
                operation_id=uid())
        again=self.tick(g,limit)
        self.assertEqual((again.state,g.calls,len(self.domain.executions)),("WAIT_RETRY",65,128))
        self.assertEqual(self.session.get_checkpoint(self.tid)["checkpoint"]["pending"]["call_id"],pending)

    def test_byte_budget_preflight_stops_known_model_before_any_tool_intent(self):
        self.setup()
        limit=Limits(max_model_calls=120,max_tool_calls=240)
        g=ScriptedGateway([reads(2)])
        # A deliberately tight byte profile exercises pre-dispatch growth reserve
        # without allocating multi-megabyte fixtures per historical revision.
        with patch("ares_core.control_capacity.MAX_CHECKPOINT_BYTES", MAX_TOOL_CHECKPOINT_GROWTH):
            r=self.tick(g,limit)
            self.assertEqual((r.state,r.reason_code,r.model_calls,r.tool_calls,g.calls),
                             ("WAIT_RESOURCE","resource.quota_exhausted",1,0,1))
            self.assertEqual(self.domain.executions,[])
        saved=self.session.get_checkpoint(self.tid)["checkpoint"]
        self.assertIsNone(saved["pending"])
        note=saved["capacity_stop"]
        self.assertEqual(note["kind"],"checkpoint_bytes")
        self.assertGreater(note["planned_bytes"]+note["reserved_growth_bytes"],note["limit_bytes"])

    def test_actual_f02_checkpoint_byte_limit_rejects_before_write(self):
        self.setup()
        huge={"opaque_control_marker":"a"*MAX_CHECKPOINT_BYTES}
        with self.assertRaisesRegex(StateError,"resource.quota_exhausted"):
            self.session.save_checkpoint(self.tid,epoch=self.epoch,attempt_id=self.attempt,
                expected_revision=0,checkpoint=huge,operation_id=uid())
        self.assertIsNone(self.session.get_checkpoint(self.tid))

    def test_counts_alone_not_capacity_and_worst_case_bounded_receipts_fit_documented_wire(self):
        # Project full distinct opaque refs/receipt shapes once rather than writing
        # every enormous revision. Actual 120/240 execution is tested separately.
        scope={k:uid() for k in ("installation_id","tenant_id","environment_id")}
        def ref():
            return {"entity":{"scope":scope,"kind":"X"*96,"id":uid()},"revision":2**53-1,"content_digest":"f"*64}
        row_ref=ref()
        self.assertEqual(len(canonical_json(row_ref)),MAX_VERSION_REF_BYTES)
        bad=deepcopy(row_ref); bad["entity"]["kind"]="X"*97
        with self.assertRaisesRegex(EngineError,"schema.invalid"):
            checked_ref(bad,scope)
        rows=[]; all_refs=[]
        for _ in range(MAX_TASK_TOOL_CALLS):
            refs=[ref() for _ in range(32)];all_refs+=refs
            r={"step_id":uid(),"tool_id":"X"*96,"invocation_id":uid(),"operation_id":uid(),
               "status":"success","result_ref":ref(),"effect_ref":ref(),"evidence_refs":refs}
            self.assertEqual(len(canonical_json(r)),MAX_TOOL_RECEIPT_BYTES)
            rows.append(r)
        cp={"outcomes":rows,"evidence_refs":all_refs,"last_mutation":ref(),"model_calls":120,"tool_calls":240}
        size=len(canonical_json(cp))
        self.assertTrue(checkpoint_fits(cp,reserve=MAX_VALIDATION_CHECKPOINT_GROWTH))
        self.assertFalse(checkpoint_fits({**cp,"oversized_planned_input":"x"*(MAX_CHECKPOINT_BYTES-size+1)}))
        self.assertLess(MAX_TASK_TOOL_CALLS*MAX_TOOL_CHECKPOINT_GROWTH,MAX_CHECKPOINT_BYTES)
        print("F03 worst bounded refs projection:",size,"bytes; independent byte cap",MAX_CHECKPOINT_BYTES,flush=True)

