"""Negative, restart and idempotency tests for K06; end-to-end Rust in test_knowledge_pilot."""
from copy import deepcopy
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4

from ares_core.bundle_registry import BundleRegistry
from ares_core.contracts import canonical_json, content_digest, digest_bytes
from ares_core.domains import SOURCE, baseline_examples, baseline_rules, demo_scope
from ares_core.f07_pilot import RustRuntime, runtime_binary
from ares_core.engine_fixture import fixture_ref
from ares_core.gateway import ModelGateway
from ares_core.knowledge_pilot import _PilotGate, _parser_controls, _parser_suite
from ares_core.knowledge_registry import KnowledgeError, KnowledgeRegistry, to_version_ref
from ares_core.orchestration import LocalWorkflow
from ares_core.research_reconcile import ResearchReconciler, TaskPlan, ReconcileError, admit_releases
from ares_core.runtime_flow import FlowError, FlowPolicy, RuntimeFlow
from ares_core.scheduler import Scheduler
from ares_core.state import SQLiteStateStore, StateError


def uid():
    return str(uuid4())


class Feedback(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d = Path(self.tmp.name)
        self.scope, self.actor, self.now = demo_scope(), uid(), 127
        self.bundle = "1" * 64
        self.outcome = "unknown_format"
        self.policy = None
        self.open()

    def open(self):
        def pin(scope, source):
            return {"scope": scope, "source_id": source, "bundle_id": self.bundle, "artifact_digest": "9"*64}
        def evaluate(_, raw, sc, source, obs):
            if self.outcome == "broken":
                raise RuntimeError(raw)  # sanitized by F07
            return {"outcome": self.outcome, "event": None, "diagnostics": ["parser.no_match"], "matched_parsers": []}
        self.flow = RuntimeFlow(self.d / "flow.db", self.d / "events", pin, evaluate,
                                policy=FlowPolicy(ttl_seconds=12), clock=lambda: self.now)
        self.addCleanup(self.flow.close)
        self.store = SQLiteStateStore(self.d / "state.db", policy=self.policy)
        self.addCleanup(self.store.close)
        self.s = self.store.session(self.scope, self.actor)
        self.recon = ResearchReconciler(self.s, self.flow)

    def write(self, raw="PRIVATE_MATERIAL_NOT_CONTROL", *, scope=None, source=SOURCE):
        return self.flow.ingest(scope or self.scope, source, uid(), 0, raw)

    @staticmethod
    def plan(_, domain):
        return TaskPlan("research_" + domain)

    def collect(self, **kwargs):
        return self.recon.collect(SOURCE, task_plan=self.plan, **kwargs)

    def start_parent(self, id_, name="normalization"):
        task = self.recon.related_task(id_, name, TaskPlan("research_rule"))
        return self.s.transition_task(task["task_id"], "READY", expected_revision=task["revision"], operation_id=uid())

    def test_exact_repeat_coalesces_but_observations_and_attempts_do_not(self):
        first = self.write()
        second = self.write()
        a, b = self.collect(limit=2)
        self.assertEqual((a["feedback_ref"], a["task_ref"]), (b["feedback_ref"], b["task_ref"]))
        self.assertNotEqual(first["observation_id"], second["observation_id"])
        self.assertEqual(self.collect(), [])
        self.assertEqual(self.recon.lookup(first["observation_id"], 1), a)
        self.assertEqual(self.recon.lookup(second["observation_id"], 1), b)
        self.assertEqual(self.s.get_task(a["task_ref"]["id"])["trigger_ref"], a["feedback_ref"])
        self.bundle = "2" * 64
        self.write()
        [c] = self.collect()
        self.assertNotEqual(a["task_ref"], c["task_ref"])
        self.assertTrue(c["workflow_id"].endswith(c["task_ref"]["id"]))
        self.assertNotIn(b"PRIVATE_MATERIAL", canonical_json(self.flow.research_failures(self.scope, SOURCE)))
        for table in ("k06_feedback", "k06_occurrences", "f02_history", "f02_outbox"):
            with self.s.atomic() as db:
                self.assertNotIn("PRIVATE_MATERIAL", repr([tuple(r) for r in db.execute("SELECT * FROM " + table)]))

    def test_completion_order_not_intake_order(self):
        earlier = self.flow.intake(self.scope, SOURCE, uid(), 0, "early")
        later = self.write("later")
        [a] = self.collect()
        self.assertEqual(a["observation_id"], later["observation_id"])
        self.flow.process(self.scope, earlier["observation_id"])
        [b] = self.collect()
        self.assertEqual(b["observation_id"], earlier["observation_id"])
        for lim in (0, True, 129):
            with self.subTest(lim=lim), self.assertRaises(FlowError):
                self.collect(limit=lim)

    def test_crash_before_cursor_commit_is_recoverable_once_after_restart(self):
        first = self.write("one")
        self.write("two")
        # SIGKILL-style process death after the first nested F02 task creation
        # but before the page/cursor commit. No explicit rollback runs.
        self.store.close()
        self.flow.close()
        script = """
import os,sys
from pathlib import Path
from ares_core.research_reconcile import ResearchReconciler,TaskPlan
from ares_core.domains import SOURCE,demo_scope
from ares_core.runtime_flow import RuntimeFlow
from ares_core.state import SQLiteStateStore
d=Path(sys.argv[1])
s=SQLiteStateStore(d/'state.db').session(demo_scope(),sys.argv[2])
f=RuntimeFlow(d/'flow.db',d/'events',None,None,clock=lambda:127)
n=[]
def interrupted(_,d):
    n.append(1)
    if len(n)==2: os._exit(23)
    return TaskPlan('research_parser')
ResearchReconciler(s,f).collect(SOURCE,task_plan=interrupted)
"""
        child = subprocess.run([sys.executable, "-c", script, str(self.d), self.actor], timeout=30, check=False)
        self.assertEqual(child.returncode, 23)
        self.open()
        with self.assertRaisesRegex(ReconcileError, "feedback.not_found"):
            self.recon.lookup(first["observation_id"], 1)
        self.assertEqual(len(self.collect()), 2)
        self.store.close()
        self.flow.close()
        self.open()
        self.assertEqual(self.collect(), [])
        self.assertEqual(len([row for row in self.s.list_outbox() if row["event_type"] == "task.requested"]), 2)

    def test_two_consumers_cannot_schedule_two_tasks(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        a = self.write()
        start = Barrier(2)
        def consume(_):
            with SQLiteStateStore(self.d / "state.db") as state, RuntimeFlow(self.d / "flow.db", self.d / "events",
                       None, None, clock=lambda: self.now) as flow:
                c = ResearchReconciler(state.session(self.scope, self.actor), flow)
                start.wait(timeout=8)
                return c.collect(SOURCE, task_plan=self.plan)
        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(consume, range(2)))
        self.assertEqual(sorted(map(len, results)), [0, 1])
        self.assertEqual(self.recon.lookup(a["observation_id"], 1)["status"], "open")

    def test_missing_inputs_hold_feedback_and_late_authorization_binds_only_once(self):
        obs = self.write()
        [a] = self.recon.collect(SOURCE)
        self.assertEqual(a["status"], "awaiting_plan")
        self.assertIsNone(a["task_ref"])
        self.assertIsNone(a["workflow_id"])
        self.assertEqual(self.s.list_outbox(), [])
        self.store.close()
        self.flow.close()
        self.open()
        recovered = self.recon.recover_pending(SOURCE)
        self.assertTrue(recovered["done"])
        self.assertEqual(recovered["pending"], [a])
        # Runtime material can be read separately under owner approval to resolve the missing pin.
        raw = self.recon.read_input(obs["observation_id"], 1, authorize_material=lambda _: True)
        chosen = TaskPlan("research_parser", (fixture_ref(self.scope, "input", 12, {"digest": digest_bytes(raw.encode())}),),
                          {"criterion": "registered_parser_suite"})
        self.write()
        [bound] = self.recon.collect(SOURCE, task_plan=lambda origin, domain: chosen)
        self.assertEqual(bound["feedback_ref"], a["feedback_ref"])
        self.assertEqual(bound["status"], "open")
        again = self.recon.related_task(a["feedback_ref"]["entity"]["id"], "parser", chosen)
        self.assertEqual(again["task_id"], bound["task_ref"]["id"])
        self.assertEqual(again["goal_criteria"], chosen.goal_criteria)
        self.assertEqual(self.recon.lookup(obs["observation_id"], 1)["task_ref"], bound["task_ref"])
        self.assertEqual(len(self.s.list_outbox()), 1)
        self.assertEqual(self.recon.recover_pending(SOURCE)["pending"], [])

    def test_other_scope_source_and_denied_scope_do_not_disclose_or_move_cursor(self):
        a = self.write()
        other = {**self.scope, "tenant_id": uid()}
        one = self.write(scope=other)
        self.write(source="different")
        outsider = ResearchReconciler(self.store.session(other, uid()), self.flow)
        [only_theirs] = outsider.collect(SOURCE, task_plan=self.plan)
        self.assertEqual(only_theirs["observation_id"], one["observation_id"])
        with self.assertRaisesRegex(ReconcileError, "feedback.not_found"):
            outsider.lookup(a["observation_id"], 1)
        with self.assertRaises(StateError):
            ResearchReconciler(self.store.session(self.scope, uid(), roles=("reader",)), self.flow)
        self.store.close()
        self.flow.close()
        self.policy = lambda actor, action, subject: action != "task.enqueue"
        self.open()
        with self.assertRaises(StateError):
            self.collect()
        self.store.close()
        self.flow.close()
        self.policy = None
        self.open()
        [own] = self.collect()
        self.assertEqual(own["observation_id"], a["observation_id"])
        self.assertEqual(len(self.recon.collect("different")), 1)

    def test_material_scope_digest_authorization_and_ttl(self):
        o = self.write("private-input")
        [a] = self.collect()
        get = lambda grant: self.recon.read_input(o["observation_id"], 1, authorize_material=grant)
        with self.assertRaisesRegex(ReconcileError, "material_denied"):
            get(lambda *_: False)
        self.assertEqual(get(lambda r: r["task_ref"] == a["task_ref"]), "private-input")
        with self.assertRaises(FlowError):
            self.flow.research_input(self.scope, "other", o["observation_id"], 1, digest_bytes(b"private-input"))
        with self.assertRaises(FlowError):
            self.flow.research_input(self.scope, SOURCE, o["observation_id"], 1, "0"*64)
        self.now += 13
        with self.assertRaisesRegex(FlowError, "research_input_unavailable"):
            get(lambda _: True)
        self.assertEqual(self.flow.status(self.scope, o["observation_id"])["availability"], "expired")
        self.assertEqual(self.recon.lookup(o["observation_id"], 1)["status"], "open")

    def test_only_domain_outcomes_create_work(self):
        cases = {"unknown_format": "parser", "normalization_error": "normalization", "taxonomy_error": "taxonomy",
                 "missing_capability": None, "incomplete": None, "broken": None}
        for outcome, target in cases.items():
            self.outcome = outcome
            self.write(outcome)
            [row] = self.collect()
            self.assertEqual(row["owner_domain"], target)
            self.assertEqual(row["status"], "open" if target else "blocked")
            if target is None:
                self.assertIsNone(row["task_ref"])
                with self.assertRaises(ReconcileError):
                    self.recon.related_task(row["feedback_ref"]["entity"]["id"], "parser", TaskPlan("research_parser"))

    def test_bound_plan_and_projection_are_exact(self):
        self.write()
        [a] = self.collect()
        fid = a["feedback_ref"]["entity"]["id"]
        with self.assertRaisesRegex(ReconcileError, "plan_conflict"):
            self.recon.related_task(fid, "parser", TaskPlan("changed"))
        with self.assertRaisesRegex(ReconcileError, "unbound_bundle"):
            self.recon.replay(a["observation_id"], 1, pin={"scope": self.scope, "source_id": SOURCE, "bundle_id": "6"*64},
                              operation_id=uid())
        self.assertEqual(len(self.flow.history(self.scope, a["observation_id"])), 1)
        with self.assertRaisesRegex(FlowError, "replay_pin_mismatch"):
            self.flow.replay(self.scope, a["observation_id"], uid(), expected_pin={"bundle_id": "x"})

    def test_draft_and_child_success_do_not_satisfy_parent_without_independent_recheck(self):
        first = self.write()
        [signal] = self.collect()
        fid = signal["feedback_ref"]["entity"]["id"]
        child = self.s.get_task(signal["task_ref"]["id"])
        parent = self.start_parent(fid)
        scheduler = Scheduler(self.s, {"research": 1})
        workflow = LocalWorkflow(self.s, scheduler, ModelGateway(self.s, scheduler))
        criterion = fixture_ref(self.scope, "suite", 190, {"needs": "capture"})
        rid = self.recon.require_neighbor(workflow, parent["task_id"], child["task_id"],
                                          capability_kind="captured", criterion_ref=criterion)["requirement_id"]
        self.assertEqual(self.recon.require_neighbor(workflow, parent["task_id"], child["task_id"],
            capability_kind="captured", criterion_ref=criterion)["requirement_id"], rid)
        with self.assertRaisesRegex(ReconcileError, "release_missing"):
            self.recon.close_neighbor(workflow, rid, None, parent_recheck=lambda *_: True)

        gate = _PilotGate()
        registry = KnowledgeRegistry(self.d / "registry", gate=gate)
        self.addCleanup(registry.close)
        writer = registry.session(self.scope, uid(), domain="parser", roles=("researcher",))
        publisher = registry.session(self.scope, uid(), domain="parser", roles=("publisher",))
        rule = baseline_rules().to_dict()["parsers"][0]
        ev = _parser_controls(writer, gate, rule["id"], _parser_suite(True))
        staged = writer.stage(kind="rule", id=rule["id"], version=rule["version"], content=rule, title="rule",
                              tags=[], description="Synthetic rule", evidence=[ev], operation_id="stage.demo")
        # Unit fixture: install a checked F02 task result. The full pilot uses F03.
        cand = fixture_ref(self.scope, "candidate", 191, rule)
        child = self.s.transition_task(child["task_id"], "READY", expected_revision=child["revision"], operation_id=uid())
        child = self.s.start_attempt(child["task_id"], uid(), expected_revision=child["revision"], operation_id=uid())
        for state in ("VALIDATING", "VALIDATED", "SUCCEEDED"):
            args = {"evidence_refs": [criterion]} if state in ("VALIDATED", "SUCCEEDED") else {}
            if state == "SUCCEEDED":
                args["result_refs"] = [cand]
            child = self.s.transition_task(child["task_id"], state, epoch=child["current_epoch"],
                                           expected_revision=child["revision"], operation_id=uid(), **args)
        read = lambda tid, exact: rule if tid == child["task_id"] and exact == cand else {}
        with self.assertRaises(KnowledgeError):
            self.recon.bind_publication(child["task_id"], writer, staged, read_validated_rule=read)
        released = publisher.publish(staged, operation_id="publish.demo")
        with self.assertRaisesRegex(ReconcileError, "candidate_mismatch"):
            self.recon.bind_publication(child["task_id"], writer, released, read_validated_rule=lambda *_: {})
        bound = self.recon.bind_publication(child["task_id"], writer, released, read_validated_rule=read)
        seen = []
        def recheck(t, criterion_seen, record):
            self.assertEqual((t["task_id"], criterion_seen["criterion_ref"], record["ref"]),
                             (parent["task_id"], criterion, released))
            seen.append(True)
            return False  # published child's actual captures don't satisfy this requester
        unchanged = self.recon.close_neighbor(workflow, rid, writer, parent_recheck=recheck)
        self.assertEqual(unchanged["state"], "BLOCKED")
        self.assertEqual(self.s.get_requirement(rid)["resolved_artifact_refs"], [bound["release"]])
        self.assertEqual(self.recon.close_neighbor(workflow, rid, writer, parent_recheck=lambda *_: True)["state"], "BLOCKED")
        self.assertEqual(seen, [True])
        self.assertEqual(self.recon.lookup(first["observation_id"], 1)["status"], "open")

    def test_partial_or_foreign_release_closure_never_calls_bundle_gate(self):
        class Read:
            def read(_, r):
                self.fail("a foreign ref must not be read")
        with self.assertRaisesRegex(ReconcileError, "release.scope"):
            admit_releases(Read(), None, self.scope, SOURCE,
                [{"scope": {**self.scope, "environment_id": uid()}, "kind": "rule"}], suite_digest="a"*64, previous_pin=None)

    def test_superseded_pin_is_readable_but_cannot_authorize_new_admission(self):
        registry = KnowledgeRegistry(self.d / "registry", gate=(gate := _PilotGate()))
        self.addCleanup(registry.close)
        writer = registry.session(self.scope, uid(), domain="parser", roles=("researcher",))
        pub = registry.session(self.scope, uid(), domain="parser", roles=("publisher",))
        rule = baseline_rules().to_dict()["parsers"][0]
        ev = _parser_controls(writer, gate, rule["id"], _parser_suite(True))
        def release(version, previous):
            staged = writer.stage(kind="rule", id=rule["id"], version=version, content={**rule, "version": version},
                                  title="rule", description="synthetic", tags=[], evidence=[ev], operation_id="s." + version)
            return pub.publish(staged, expected_head=previous, operation_id="p." + version)
        original = release("1.0.0", None)
        release("1.1.0", original)
        self.assertEqual(writer.read(original)["content"], rule)
        with self.assertRaisesRegex(ReconcileError, "stale_dependency"):
            admit_releases(writer, None, self.scope, SOURCE, [original], suite_digest="a"*64, previous_pin=None)

    @unittest.skipUnless(runtime_binary(), "build the real Rust runtime for F07 activation receipt test")
    def test_lost_activation_ack_after_new_head_is_readback_not_reactivation(self):
        registry = KnowledgeRegistry(self.d / "registry", gate=(gate := _PilotGate()))
        self.addCleanup(registry.close)
        writer = registry.session(self.scope, uid(), domain="parser", roles=("researcher",))
        pub = registry.session(self.scope, uid(), domain="parser", roles=("publisher",))
        rules = baseline_rules()
        rule = rules.to_dict()["parsers"][0]
        ev = _parser_controls(writer, gate, rule["id"], _parser_suite(True))
        def release(version, previous):
            c = writer.stage(kind="rule", id=rule["id"], version=version, content={**rule, "version": version},
                             title="rule", description="synthetic", tags=[], evidence=[ev], operation_id="s." + version)
            return pub.publish(c, expected_head=previous, operation_id="p." + version)
        original = release("1.0.0", None)
        bundles = BundleRegistry(self.d / "b.db", RustRuntime(runtime_binary()).gate)
        suite = bundles.freeze_examples(self.scope, SOURCE, baseline_examples())
        first = bundles.admit(self.scope, SOURCE, rules, suite)
        bundles.activate(self.scope, SOURCE, first["bundle_id"], None, uid())
        next_pin = self.recon.admit(writer, bundles, SOURCE, [original], suite_digest=suite, previous_pin=first)["pin"]
        op = uid()
        activate = lambda k: self.recon.activate(writer, bundles, next_pin, expected_bundle_id=first["bundle_id"], operation_id=k)
        self.assertEqual(activate(op), next_pin)
        bundles.rollback(self.scope, SOURCE, first["bundle_id"], next_pin["bundle_id"], uid())
        release("1.1.0", original)
        self.assertEqual(activate(op), next_pin)
        self.assertEqual(bundles.pin(self.scope, SOURCE), first)
        with self.assertRaisesRegex(ReconcileError, "release.stale_dependency"):
            activate(uid())
        self.assertEqual(bundles.pin(self.scope, SOURCE), first)

    def test_terminal_result_selects_exact_one_of_multiple_drafts_and_recovers_after_publish(self):
        self.write()
        [signal] = self.collect()
        tid = signal["task_ref"]["id"]
        gate = _PilotGate()
        registry = KnowledgeRegistry(self.d / "registry", gate=gate)
        self.addCleanup(registry.close)
        writer = registry.session(self.scope, uid(), domain="parser", roles=("researcher",))
        pub = registry.session(self.scope, uid(), domain="parser", roles=("publisher",))
        rule = baseline_rules().to_dict()["parsers"][0]
        proof = _parser_controls(writer, gate, rule["id"], _parser_suite(True))
        def stage(maximum):
            return writer.stage(kind="rule", id=rule["id"], version=rule["version"], content={**rule, "max_bytes": maximum},
                         title="rule", tags=[], description="Synthetic candidate", evidence=[proof], operation_id="stage." + str(maximum))
        drafts = [stage(1024), stage(2048), stage(4096)]
        # Not the first, highest/latest or only candidate. All three look plausible.
        actual = to_version_ref(drafts[1])
        task = self.s.get_task(tid)
        task = self.s.transition_task(tid, "READY", expected_revision=task["revision"], operation_id=uid())
        task = self.s.start_attempt(tid, uid(), expected_revision=task["revision"], operation_id=uid())
        support = fixture_ref(self.scope, "evidence", 191, {"selected": drafts[1]["digest"]})
        for state in ("VALIDATING", "VALIDATED", "SUCCEEDED"):
            args = {"evidence_refs": [support]} if state != "VALIDATING" else {}
            if state == "SUCCEEDED":
                args["result_refs"] = [actual]
            task = self.s.transition_task(tid, state, epoch=task["current_epoch"], expected_revision=task["revision"],
                                          operation_id=uid(), **args)
        self.assertEqual(self.recon.publish_terminal(tid, writer, pub), drafts[1])
        self.assertEqual(self.recon.publish_terminal(tid, writer, pub), drafts[1])
        self.assertEqual(writer.head("rule", rule["id"]), drafts[1])
        for other in (drafts[0], drafts[2]):
            with self.assertRaises(KnowledgeError):
                writer.read(other)


if __name__ == "__main__":
    unittest.main()
