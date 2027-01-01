"""F03 hostile-control, restart and deterministic owner-verification acceptance tests."""
import copy
import json
import os
import tempfile
import threading
import unittest
from dataclasses import replace
from uuid import uuid4

from ares_core.engine import (AgentEngine, Decision, EngineError, EngineWait, Limits, ModelNotDispatched, Schema,
                              ToolCall, Validation)
from ares_core.engine_fixture import FixtureDomain, ScriptedGateway
from ares_core.state import SQLiteStateStore, StateError


def uid():
    return str(uuid4())


def action(tool, slot="a"):
    return Decision.tools(ToolCall(tool, {"slot": slot}))


class Crash(BaseException):
    """Process death, not an adapter's ordinary timeout or unknown response."""


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "control.db")
        self.scope = {k: uid() for k in ("installation_id", "tenant_id", "environment_id")}
        self.actor = uid()
        self.open_store()
        self.d = FixtureDomain(self.scope)

    def open_store(self):
        self.db = SQLiteStateStore(self.path)
        self.addCleanup(self.db.close)
        self.s = self.db.session(self.scope, self.actor)

    def start(self, *, domain=None, kind="investigate"):
        t = self.s.create_task(uid(), owner_domain=domain or self.d.descriptor.domain_id,
                               kind=kind, operation_id=uid())
        self.tid = t["task_id"]
        self.admit()

    def admit(self):
        t = self.s.get_task(self.tid)
        t = self.s.transition_task(self.tid, "READY", expected_revision=t["revision"], operation_id=uid())
        self.aid = uid()
        t = self.s.start_attempt(self.tid, self.aid, expected_revision=t["revision"], operation_id=uid())
        self.epoch = t["current_epoch"]

    def drive(self, g, *, limits=Limits(), steps=8, domain=None):
        return AgentEngine(self.s, domain or self.d, g, limits=limits).run(
            self.tid, self.aid, self.epoch, max_steps=steps)

    def cp(self):
        return self.s.get_checkpoint(self.tid)["checkpoint"]

    def test_fc07_actual_parallel_reads_complete_in_reverse_with_stable_ids(self):
        self.start()
        b_done = threading.Event()

        def before(call):
            if call.typed_args["data"]["slot"] == "a" and not b_done.wait(5):
                raise AssertionError("independent reads were serialized")
        self.d.before_execute = before
        self.d.after_execute = lambda call: b_done.set() if call.typed_args["data"]["slot"] == "b" else None
        g = ScriptedGateway([Decision.tools(ToolCall("lookup", {"slot": "a"}), ToolCall("lookup", {"slot": "b"})),
                             Decision.finish(self.d.candidate_ref)])
        res = self.drive(g)
        self.assertEqual((res.state, res.tool_calls, res.model_calls), ("SUCCEEDED", 2, 2))
        outcomes = self.cp()["outcomes"]
        self.assertEqual(self.d.completed, [outcomes[1]["invocation_id"], outcomes[0]["invocation_id"]])
        for slot, out in zip("ab", outcomes):
            self.assertEqual(self.d.private_results[out["invocation_id"]]["data"], {"slot": slot})
            self.assertEqual(self.s.get_effect(out["operation_id"])["evidence"]["outcome"], out)
        self.assertNotEqual(outcomes[0]["operation_id"], outcomes[1]["operation_id"])
        self.assertNotEqual(outcomes[0]["operation_id"], g.contexts[0].call_id)

    def test_fc08_identical_failed_mutation_stops_before_second_dispatch(self):
        self.start()
        g = ScriptedGateway([action("fail_draft")] * 3)
        res = self.drive(g)
        self.assertEqual((res.state, res.reason_code), ("BLOCKED", "tool.repeated_failed_mutation"))
        self.assertEqual((len(self.d.executions), self.d.mutations, g.calls), (1, 0, 2))
        self.assertEqual(self.s.get_effect(self.d.executions[0][2])["state"], "REJECTED")

    def test_unrelated_successful_mutation_does_not_reset_failed_guard(self):
        self.start()
        g = ScriptedGateway([action("fail_draft"), action("draft", "b"), action("fail_draft")])
        self.assertEqual(self.drive(g).reason_code, "tool.repeated_failed_mutation")
        self.assertEqual([d[0] for d in self.d.executions], ["fail_draft", "draft"])

    def test_changing_pinned_resource_allows_one_new_mutation(self):
        self.start()
        basis = copy.deepcopy(self.d.candidate_ref)
        self.d.preconditions = lambda task, tool, args: (copy.deepcopy(basis),)
        def after_first(c):
            basis["revision"] += 1
            return action("fail_draft")
        g = ScriptedGateway([action("fail_draft"), after_first, action("fail_draft")])
        self.assertEqual(self.drive(g).reason_code, "tool.repeated_failed_mutation")
        self.assertEqual(len(self.d.executions), 2)

    def test_fc09_existing_child_succeeds_with_owner_evidence_and_zero_model(self):
        self.d = FixtureDomain(self.scope, existing=True, domain_id="parser")
        self.start()
        g = ScriptedGateway()
        r = self.drive(g)
        self.assertEqual((r.state, g.calls, self.d.validated_tasks), ("SUCCEEDED", 0, [self.tid]))
        self.assertEqual(self.s.get_task(self.tid)["result_refs"], [self.d.candidate_ref])
        self.assertEqual(r.evidence_refs, (self.d.evidence_ref,))

    def test_fc10_parent_criterion_is_independent_of_child_result(self):
        self.d = FixtureDomain(self.scope, existing=True, domain_id="parser")
        self.start()
        child = self.drive(ScriptedGateway())
        self.assertEqual(child.state, "SUCCEEDED")
        self.d = FixtureDomain(self.scope, existing=True, domain_id="normalization",
                               criterion=lambda task, ref: False)
        self.start()
        g = ScriptedGateway([Decision.finish(self.d.candidate_ref)])
        res = self.drive(g)
        self.assertEqual((res.state, res.reason_code, g.calls), ("BLOCKED", "validation.failed", 0))
        self.assertEqual(self.d.validated_tasks, [self.tid])
        self.assertEqual(self.s.get_task(self.tid)["result_refs"], [])

    def test_suggested_success_and_empty_evidence_are_not_proof(self):
        self.start()
        self.d.validate = lambda task, ref: Validation(True, ref, self.d.validator_ref, ())
        r = self.drive(ScriptedGateway([Decision.finish(self.d.candidate_ref)]))
        self.assertEqual((r.state, r.reason_code), ("BLOCKED", "validation.failed"))
        self.assertEqual(self.s.get_task(self.tid)["result_refs"], [])

    def test_fc15_stale_report_blocks_publication_of_modified_candidate(self):
        self.start()
        old = copy.deepcopy(self.d.candidate_ref)
        self.d.candidate_ref["revision"] += 1
        self.d.candidate_ref["content_digest"] = "3" * 64
        self.d.report_candidate = old
        res = self.drive(ScriptedGateway([action("publish")]))
        self.assertEqual((res.state, res.reason_code), ("BLOCKED", "artifact.stale_validation"))
        self.assertEqual(self.d.publications, 0)
        self.assertEqual(self.s.list_pending_effects(self.tid), [])

    def test_accepted_publication_has_immutable_result_not_activation(self):
        self.start()
        res = self.drive(ScriptedGateway([action("publish"), Decision.finish(self.d.candidate_ref)]))
        self.assertEqual((res.state, self.d.publications, self.d.mutations), ("SUCCEEDED", 1, 1))
        out = self.cp()["outcomes"][0]
        self.assertEqual(out["effect_ref"]["entity"]["kind"], "release")
        self.assertEqual(self.s.get_effect(out["operation_id"])["dispatch_count"], 1)

    def test_fc17_policy_revoked_after_model_preparation_never_authorizes_tool(self):
        self.start()
        def revoke(ctx):
            self.assertIn("draft", ctx.tools)
            self.d.policy.denied.add("tool.draft_mutation")
            return action("draft")
        res = self.drive(ScriptedGateway([revoke]))
        self.assertEqual((res.state, res.reason_code, self.d.mutations), ("BLOCKED", "policy.denied", 0))

    def test_stale_model_artifact_ref_never_reaches_validator(self):
        self.start()
        class Expired:
            def decide(self, ctx):
                raise EngineError("input.expired")
        res = self.drive(Expired())
        self.assertEqual((res.state, res.reason_code), ("WAIT_INPUT", "input.expired"))
        self.assertEqual(self.d.validated_tasks, [])

    def test_domain_exception_text_is_never_returned_or_stored(self):
        self.start()
        def unavailable(task):
            raise RuntimeError("NEVER_STORE_THIS")
        self.d.find_existing = unavailable
        r = self.drive(ScriptedGateway())
        self.assertEqual((r.state, r.reason_code), ("WAIT_INPUT", "input.unavailable"))
        self.assertNotIn("NEVER_STORE_THIS", json.dumps(self.cp()))

    def test_scope_even_with_equal_opaque_ids_and_no_caller_authority(self):
        self.start()
        foreign = copy.deepcopy(self.d.candidate_ref)
        foreign["entity"]["scope"]["tenant_id"] = uid()
        r = self.drive(ScriptedGateway([Decision.finish(foreign)]))
        self.assertEqual((r.state, r.reason_code), ("BLOCKED", "scope.denied"))
        self.assertNotIn(foreign["entity"]["scope"]["tenant_id"], json.dumps(self.cp()))

    def test_closed_tool_arguments_no_raw_or_log_leak_and_bounded_correction(self):
        self.start()
        unsafe = Decision.tools(ToolCall("draft", {"slot":"a", "raw":"NEVER_STORE_THIS"}))
        g = ScriptedGateway([unsafe] * 4)
        r = self.drive(g)
        self.assertEqual((r.state, r.reason_code, g.calls), ("BLOCKED", "tool.invalid_arguments", 2))
        self.assertEqual(self.d.executions, [])
        self.assertNotIn("NEVER_STORE_THIS", json.dumps(self.cp()))
        self.assertNotIn("NEVER_STORE_THIS", repr(g.contexts))

    def test_undeclared_tool_and_model_added_fields_cannot_grant_permission(self):
        self.start()
        r = self.drive(ScriptedGateway([action("arbitrary")]))
        self.assertEqual((r.state, r.reason_code, self.d.executions), ("BLOCKED", "policy.denied", []))
        with self.assertRaises(EngineError):
            Decision.from_wire({"kind": "finish", "candidate_ref": self.d.candidate_ref, "permissions": ["owner"]})

    def test_registration_rejects_open_objects_and_remote_schema_refs(self):
        for body in ({"type": "object", "properties": {}, "additionalProperties": True},
                     {"type":"object", "properties":{"slot":{"$ref":"https://unused.invalid/never"}},
                      "additionalProperties":False},
                     {"type":"object", "properties":{"slot":{"type":"string"}}, "additionalProperties":False}):
            with self.subTest(schema=body), self.assertRaises(EngineError):
                Schema("local.fields", "1.0.0", body).register()

    def test_gateway_denied_without_send_preserves_budget_and_waits(self):
        self.start()
        class Deny:
            def decide(self, ctx): raise EngineWait("resource.quota_exhausted")
        r = self.drive(Deny())
        self.assertEqual((r.state,r.model_calls), ("WAIT_RESOURCE",0))
        self.assertIsNone(self.cp()["pending"])
        self.assertEqual(self.s.get_task(self.tid)["active_attempt_id"], None)
        self.admit()
        self.assertEqual(self.drive(ScriptedGateway([Decision.finish(self.d.candidate_ref)])).state, "SUCCEEDED")

    def test_gateway_unknown_does_not_refund_or_redispatch_on_restart(self):
        self.start()
        class Lost(ScriptedGateway):
            def decide(self, ctx):
                self.contexts.append(ctx)
                raise TimeoutError("NEVER_STORE_THIS")
        gateway = Lost()
        first = self.drive(gateway)
        self.assertEqual((first.state,first.model_calls), ("WAIT_RETRY",1))
        self.admit()
        second = self.drive(gateway)
        self.assertEqual((second.state, gateway.calls, second.model_calls), ("WAIT_RETRY",1,1))
        self.assertNotIn("NEVER_STORE_THIS", json.dumps(self.cp()))

    def test_admission_lease_expires_inside_owner_transaction_before_first_write(self):
        self.start()
        now = [0]
        def live(task, attempt, epoch):
            self.assertEqual((task, attempt, epoch), (self.tid, self.aid, self.epoch))
            if now[0] >= 5:
                raise EngineError("resource.unavailable")
        self.d.before_execute = lambda call: now.__setitem__(0, 5)
        g = ScriptedGateway([action("draft")])
        r = AgentEngine(self.s, self.d, g).run(self.tid, self.aid, self.epoch, admission_guard=live)
        self.assertEqual((r.state, r.reason_code, self.d.mutations, g.calls),
                         ("WAIT_RESOURCE", "resource.unavailable", 0, 1))
        op = self.cp()["pending"]["invocations"][0]["operation_id"]
        self.assertEqual(self.s.get_effect(op)["state"], "REJECTED")

    def test_crash_model_intent_before_gateway_authoritatively_sealed_resumes_once(self):
        self.start()
        class Sealed(ScriptedGateway):
            lost_once = True
            def decide(self, ctx):
                if self.lost_once:
                    self.lost_once = False
                    raise Crash()
                if ctx.call_id in self.closed:
                    raise AssertionError("attempted use of sealed call")
                return super().decide(ctx)
            def recover_context(self, ctx):
                if ctx.call_id not in self.known:
                    self.closed.add(ctx.call_id)
                    raise ModelNotDispatched()
                return self.known[ctx.call_id]
        g = Sealed([Decision.finish(self.d.candidate_ref)])
        g.closed = set()
        with self.assertRaises(Crash):
            self.drive(g)
        old = self.cp()["pending"]["call_id"]
        self.assertEqual(g.calls,0)
        self.open_store()
        r = self.drive(g)
        self.assertEqual((r.state, r.model_calls, g.calls), ("SUCCEEDED",1,1))
        self.assertIn(old, g.closed)
        self.assertNotEqual(g.contexts[0].call_id, old)
        self.assertEqual([i["call_id"] for i in self.cp()["never_sent"]], [old])

    def test_recovery_uses_original_offered_tools_not_later_policy_expansion(self):
        self.start()
        self.d.policy.denied.add("tool.draft_mutation")
        class RespondThenCrash(ScriptedGateway):
            def decide(self, ctx):
                super().decide(ctx)
                raise Crash()
        # Deliberate unauthorized old model suggestion. A grant added after this
        # response must NOT retrospectively authorize the unoffered tool.
        g = RespondThenCrash([action("draft")])
        with self.assertRaises(Crash):
            self.drive(g)
        pending = self.cp()["pending"]
        self.assertNotIn("draft", pending["offered_tools"])
        self.assertNotIn("draft", g.contexts[0].tools)
        self.assertIn("context_digest", pending)
        self.open_store()
        self.d.policy.denied.remove("tool.draft_mutation")
        r = self.drive(g)
        self.assertEqual((r.state, r.reason_code, g.calls, self.d.mutations),
                         ("BLOCKED", "policy.denied", 1, 0))

    def test_crashed_model_response_recovers_same_call_id_not_new_provider_call(self):
        self.start()
        class DoneLost(ScriptedGateway):
            def decide(self, ctx):
                super().decide(ctx)
                raise Crash()
        g = DoneLost([Decision.finish(self.d.candidate_ref)])
        with self.assertRaises(Crash):
            self.drive(g)
        op = self.cp()["pending"]["call_id"]
        self.open_store()
        r = self.drive(g)
        self.assertEqual((r.state, r.model_calls, g.calls), ("SUCCEEDED",1,1))
        self.assertEqual(op, g.contexts[0].call_id)

    def test_crash_after_remote_commit_before_local_ack_exactly_one_physical_effect(self):
        self.start()
        g = ScriptedGateway([action("draft"), Decision.finish(self.d.candidate_ref)])
        self.d.after_execute = lambda call: (_ for _ in ()).throw(Crash())
        with self.assertRaises(Crash):
            self.drive(g)
        op = self.cp()["pending"]["invocations"][0]["operation_id"]
        self.assertEqual(self.s.get_effect(op)["state"], "DISPATCHED")
        self.open_store()
        self.d.after_execute = lambda call: None
        r = self.drive(g)
        self.assertEqual((r.state, self.d.mutations, self.d.readbacks), ("SUCCEEDED", 1, 1))
        self.assertEqual(self.s.get_effect(op)["dispatch_count"], 1)

    def test_crash_after_local_confirmation_replays_receipt_not_mutation(self):
        self.start()
        g = ScriptedGateway([action("draft"), Decision.finish(self.d.candidate_ref)])
        original = self.s.save_checkpoint
        def fail_on_first_result(*args, **kw):
            if kw["checkpoint"]["outcomes"]:
                raise Crash()
            return original(*args, **kw)
        self.s.save_checkpoint = fail_on_first_result
        with self.assertRaises(Crash):
            self.drive(g)
        op = self.cp()["pending"]["invocations"][0]["operation_id"]
        self.assertEqual(self.s.get_effect(op)["state"], "CONFIRMED")
        self.open_store()
        self.assertEqual(self.drive(g).state, "SUCCEEDED")
        self.assertEqual((self.d.mutations, self.d.readbacks), (1, 0))

    def test_unused_intent_crash_before_dispatch_can_continue_once_in_same_epoch(self):
        self.start()
        g = ScriptedGateway([action("draft"), Decision.finish(self.d.candidate_ref)])
        original = self.s.claim_dispatch
        def stop(*args, **kw):
            raise Crash()
        self.s.claim_dispatch = stop
        with self.assertRaises(Crash):
            self.drive(g)
        op = self.cp()["pending"]["invocations"][0]["operation_id"]
        self.assertEqual((self.s.get_effect(op)["state"], self.d.mutations), ("INTENT", 0))
        self.s.claim_dispatch = original
        self.assertEqual(self.drive(g).state, "SUCCEEDED")
        self.assertEqual((self.s.get_effect(op)["dispatch_count"], self.d.mutations), (1, 1))

    def test_unknown_effect_new_epoch_reconciles_does_not_repeat(self):
        self.start()
        g = ScriptedGateway([action("draft"), Decision.finish(self.d.candidate_ref)])
        def timeout(call): raise TimeoutError("NEVER_STORE_THIS")
        self.d.after_execute = timeout
        first = self.drive(g)
        op = self.cp()["pending"]["invocations"][0]["operation_id"]
        old_attempt, old_epoch = self.aid, self.epoch
        self.assertEqual((first.state, self.s.get_effect(op)["state"]), ("WAIT_RETRY", "UNKNOWN"))
        self.assertNotIn("NEVER_STORE_THIS", json.dumps(self.cp()))
        self.open_store()
        self.admit()
        with self.assertRaises(StateError) as err:
            AgentEngine(self.s,self.d,g).run(self.tid, old_attempt, old_epoch)
        self.assertEqual(err.exception.code, "executor.stale_epoch")
        self.d.after_execute = lambda call: None
        r = self.drive(g)
        self.assertEqual((r.state,self.d.mutations,self.d.readbacks), ("SUCCEEDED",1,1))
        self.assertEqual(self.s.get_effect(op)["state"], "CONFIRMED")

    def test_cancel_inside_owner_before_write_fences_already_dispatched_call(self):
        self.start()
        def cancel(call):
            t = self.s.get_task(self.tid)
            self.s.transition_task(self.tid,"CANCELLED", expected_revision=t["revision"],operation_id=uid())
        self.d.before_execute = cancel
        with self.assertRaises(StateError) as err:
            self.drive(ScriptedGateway([action("draft")]))
        self.assertEqual((err.exception.code, self.d.mutations), ("executor.stale_epoch",0))
        self.assertEqual(self.s.get_task(self.tid)["state"], "CANCELLED")
        self.assertEqual(len(self.s.list_pending_effects(self.tid)), 1)

    def test_fc18_prompt_compaction_restart_preserves_version_refs_and_budget(self):
        self.start()
        g = ScriptedGateway([action("lookup", "a"), action("lookup", "b"), action("lookup","a"),
                             Decision.finish(self.d.candidate_ref)])
        limits = Limits(context_results=1, context_evidence=0)
        r1 = self.drive(g, limits=limits, steps=2)
        durable = self.cp()
        self.assertEqual((r1.state,r1.model_calls,len(durable["outcomes"])), ("RUNNING",2,2))
        self.open_store()
        r2 = self.drive(g, limits=limits)
        self.assertEqual((r2.state,r2.model_calls,r2.tool_calls), ("SUCCEEDED",4,3))
        self.assertEqual(self.cp()["outcomes"][:2], durable["outcomes"])
        self.assertEqual(len(g.contexts[-1].results), 1)
        self.assertEqual(g.contexts[-1].evidence_refs, ())
        for row in self.cp()["outcomes"]:
            self.assertEqual(self.s.get_effect(row["operation_id"])["evidence"]["outcome"], row)
            self.assertNotIn("data", row)
        self.assertIn(self.d.evidence_ref, self.cp()["evidence_refs"])

    def test_expired_evidence_after_compaction_is_not_success(self):
        self.start()
        g = ScriptedGateway([action("lookup"), Decision.finish(self.d.candidate_ref)])
        self.assertEqual(self.drive(g, steps=1).state,"RUNNING")
        self.d.policy.expired.add(self.d.evidence_ref["entity"]["id"])
        r = self.drive(g)
        self.assertEqual((r.state, r.reason_code, len(self.d.validated_tasks)), ("BLOCKED","policy.denied",0))
        self.assertEqual(g.calls,1)
        # No dispatch happened, so the blocked call wasn't charged.
        self.assertEqual(r.model_calls,1)

    def test_more_permissive_constructor_does_not_expand_persisted_budget(self):
        self.start()
        g = ScriptedGateway([action("lookup"), Decision.finish(self.d.candidate_ref)])
        self.drive(g, limits=Limits(max_model_calls=1), steps=1)
        self.open_store()
        r = self.drive(g, limits=Limits(max_model_calls=5))
        self.assertEqual((r.state, r.reason_code, g.calls),("WAIT_RESOURCE","resource.quota_exhausted",1))

    def test_descriptor_replacement_between_decision_and_dispatch_blocks(self):
        self.start()
        def replace_tools(ctx):
            self.d.descriptor = replace(self.d.descriptor, instruction_ref=copy.deepcopy(self.d.evidence_ref))
            return action("draft")
        r = self.drive(ScriptedGateway([replace_tools]))
        self.assertEqual((r.state, r.reason_code, self.d.mutations),("BLOCKED","artifact.stale_validation",0))


if __name__ == "__main__":
    unittest.main()
