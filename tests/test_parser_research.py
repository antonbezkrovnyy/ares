"""K03 acceptance: real F03 + K01/K02, fresh synthetic grammar, offline scripted decisions."""
import copy
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from uuid import uuid4

from ares_core.domains.examples import demo_scope
from ares_core.engine import AgentEngine
from ares_core.engine_fixture import FixturePolicy, ScriptedGateway
from ares_core.engine_types import Decision, Invocation, Limits, NoEffect, OwnerFence, ToolCall
from ares_core.knowledge_registry import KnowledgeError, KnowledgeRegistry, to_version_ref
from ares_core.knowledge_search import EmbeddingProfile, KnowledgeSearch, SQLiteVectors
from ares_core.parser_research import DeferredParserQuery, FrozenParserQuery, ParserResearchDomain, ParserResearchError, evaluate_parser, run_parser
from ares_core.parser_controls import parser_publication_gate, probe_format
from ares_core.state import SQLiteStateStore


def uid():
    return str(uuid4())


# No F05 run output or pre-existing rule supplies these expected values.
SOURCE, RID = "synthetic.meter", "meter.sample.parser"
TRAIN = '{"family":"sample","reading":9,"site":"DEMO_TRAIN_ONLY"}'
POS = '{"site":"HELD_OUT_MARKER","reading":3,"family":"sample"}'
NEG = '{"site":"never-visible","reading":3,"family":"other"}'
BORDER = '{"reading":0,"family":"sample"}'


def captures(num, site=None):
    return {"n": {"state": "present", "path": "/reading", "value": num},
            "site": ({"state": "missing", "path": "/site"} if site is None else
                     {"state": "present", "path": "/site", "value": site})}


def control(name, category, raw, c):
    return {"id": name, "category": category, "raw": raw,
            "expected": {"outcome": "unknown_format" if c is None else "unique_match", "captures": c,
                         "residual": raw if c is None else ""}}


def cases():
    return [control("p", "positive", POS, captures(3, "HELD_OUT_MARKER")),
            control("n", "negative", NEG, None),
            control("boundary", "boundary", BORDER, captures(0)),
            control("n-tail", "negative", POS + " trailing", None)]


def rule():
    return {"format": "ares.parser/1.0.0", "id": RID, "version": "1.0.0", "source": SOURCE,
            "capture_schema": "1.0.0", "max_bytes": 4096, "codec": "json-object",
            "discriminators": {"family": "sample"},
            "captures": [{"key": "reading", "name": "n", "required": True},
                         {"key": "site", "name": "site", "required": False}]}


class ParserControlsTests(unittest.TestCase):
    def test_strict_positive_negative_boundary_and_provenance(self):
        result = run_parser(rule(), POS, source=SOURCE)
        self.assertEqual(result["captures"], captures(3, "HELD_OUT_MARKER"))
        self.assertEqual(result["provenance"]["input_bytes"], len(POS.encode()))
        self.assertEqual(result["provenance"]["target"], result["parser"])
        self.assertEqual(result["residual"], "")
        report = evaluate_parser(rule(), cases())
        self.assertTrue(report["passed"])
        self.assertTrue(all(report["checks"].values()))
        self.assertEqual(set(report["checks"]), {"positive", "negative", "boundary"})
        self.assertTrue(all(r["expected_digest"] == r["projection_digest"] for r in report["rows"]))
        self.assertNotIn("HELD_OUT_MARKER", json.dumps(report))

    def test_exact_types_values_states_paths_residual_and_category_completeness(self):
        for mutate in (lambda c: c[0]["expected"]["captures"]["n"].update(path="/site"),
                       lambda c: c[0]["expected"]["captures"]["n"].update(value="3"),
                       lambda c: c[2]["expected"]["captures"]["n"].update(value=False),
                       lambda c: c[2]["expected"]["captures"]["site"].update(state="present", value=None),
                       lambda c: c[0]["expected"].update(residual="x"),
                       lambda c: c.__delitem__(2)):
            rows = cases()
            mutate(rows)
            self.assertFalse(evaluate_parser(rule(), rows)["passed"])
        rows = cases()
        rows[1]["expected"]["residual"] = ""
        self.assertEqual(evaluate_parser(rule(), rows)["rows"][1]["reason"], "residual")

    def test_false_positive_wrong_winner_partial_and_resource_never_accepted(self):
        target = rule()
        peer = {**rule(), "id": "meter.overlap"}
        self.assertEqual(run_parser(target, POS, source=SOURCE, competing_rules=[peer])["outcome"], "ambiguous_parser")
        self.assertFalse(evaluate_parser(target, cases(), competing_rules=[peer])["passed"])
        # Peer can parse a valid sample, but candidate cannot take credit for its captures.
        wrong = {**rule(), "discriminators": {"family": "absent"}}
        self.assertEqual(evaluate_parser(wrong, cases(), competing_rules=[peer])["rows"][0]["reason"], "different_rule")
        error = run_parser(target, POS, source=SOURCE, competing_rules=[{**peer, "max_bytes": 1}])
        self.assertEqual((error["outcome"], error["captures"], error["residual"]), ("parser_error", None, POS))
        # Explicit per-rule negative differs from a demand that *no* rule matches.
        other = {**peer, "discriminators": {"family": "other"}}
        rows = cases()
        rows[1]["expected"]["outcome"] = "candidate_rejected"
        self.assertTrue(evaluate_parser(target, rows, competing_rules=[other])["passed"])
        self.assertFalse(evaluate_parser(target, cases(), competing_rules=[other])["passed"])
        self.assertFalse(evaluate_parser(other, rows)["passed"])
        # Exact peers repeated in inventory are one artifact; two different identities are not.
        self.assertTrue(evaluate_parser(target, cases(), competing_rules=[rule()])["passed"])
        for raw in (POS + " ", POS + " trailing", '{"family":"sample","reading":0,"reading":1}', "x" * 4097):
            r = run_parser(target, raw, source=SOURCE)
            # Trailing JSON whitespace is valid JSON whitespace; garbage, duplicates and oversized records are not.
            if raw != POS + " ":
                self.assertIsNone(r["captures"])
                self.assertEqual(r["residual"], raw)
        duplicate = {**rule(), "discriminators": {"family": "other"}}
        self.assertFalse(evaluate_parser(duplicate, cases())["passed"])

    def test_bounded_f05_kv_and_no_author_code(self):
        p = {**rule(), "codec": "ordered-kv", "discriminators": {},
             "captures": [{"key": "ts", "name": "clock", "required": True}, {"key": "site", "name": "site", "required": True}]}
        out = run_parser(p, "when site=L2", source=SOURCE)
        self.assertEqual(out["captures"]["clock"]["path"], "token:ts")
        self.assertEqual(probe_format("when site=L2"), {"format": "ordered-kv", "bytes": 12, "fields": 2})
        self.assertEqual(probe_format("when site=L2 site=L3")["format"], "unsupported")
        self.assertEqual(probe_format('{"key":[1]}')["format"], "unsupported")
        self.assertEqual(probe_format("x"*4097)["format"], "over_budget")
        for unsafe in ({**p, "program": "forbidden"}, {**p, "codec": "regex"}, {**p, "max_bytes": 10**6}):
            with self.assertRaises(ParserResearchError):
                run_parser(unsafe, "x", source=SOURCE)
        with self.assertRaises(ParserResearchError):
            evaluate_parser(rule(), cases() * 20)

        duplicate = copy.deepcopy(cases()[0])
        duplicate.update(id="new-boundary", category="boundary")
        with self.assertRaisesRegex(ParserResearchError, "duplicate_control_input"):
            evaluate_parser(rule(), [*cases(), duplicate])


class ParserResearchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        self.scope = demo_scope()
        self.db = SQLiteStateStore(self.path / "f02.sqlite")
        self.addCleanup(self.db.close)
        self.control = self.db.session(self.scope, uid())
        self.policy = FixturePolicy(self.scope)

    def domain(self, **kwargs):
        args = {"source": SOURCE, "rule_id": RID, "training": [TRAIN], "controls": cases(),
                "owner_contract": {"n": "raw reading; site may be absent"}, **kwargs}
        d = ParserResearchDomain(self.scope, **args)
        self.addCleanup(d.close)
        self.policy.permissions |= d.tool_permissions
        return d

    def start(self, d):
        task = self.control.create_task(uid(), owner_domain="parser", kind="research_parser", operation_id=uid(),
                                        goal_criteria=d.goal_criteria, input_refs=d.task_inputs)
        self.tid, self.aid = task["task_id"], uid()
        task = self.control.transition_task(self.tid, "READY", expected_revision=task["revision"], operation_id=uid())
        task = self.control.start_attempt(self.tid, self.aid, expected_revision=task["revision"], operation_id=uid())
        self.epoch = task["current_epoch"]

    def drive(self, d, gateway):
        return AgentEngine(self.control, d, gateway, policy=self.policy, limits=Limits(max_model_calls=16)).run(
            self.tid, self.aid, self.epoch, max_steps=16)

    def action(self, op, **args):
        return Decision.tools(ToolCall("parser." + op, args))

    def propose(self, d, rule_, s, base=None):
        def approved_response(ctx):
            d.bind_proposal(ctx.task_id, ctx.step_id, s, rule_)
            return self.action("draft" if base is None else "repair", **({"slot": s} if base is None else {"slot": s, "base": base}))
        return approved_response

    def test_training_samples_disjoint_from_frozen_controls_regardless_of_attestation(self):
        for authorized in (True, False):
            with self.assertRaisesRegex(ParserResearchError, "training_control_overlap"):
                self.domain(training=[TRAIN, POS], synthetic_authorized=authorized)
        # Same exact bytes relabelled as a boundary do not manufacture coverage.
        duplicate = copy.deepcopy(cases()[0])
        duplicate.update(id="copied-boundary", category="boundary")
        with self.assertRaisesRegex(ParserResearchError, "duplicate_control_input"):
            self.domain(controls=cases() + [duplicate])

    def test_f03_observe_failed_draft_repair_and_owner_revalidate(self):
        d = self.domain(synthetic_authorized=True)
        self.start(d)
        wrong = rule()
        wrong["captures"][0]["name"] = "wrong"
        def observe_then_repair(ctx):
            observed, evidence = ctx.results[-1]["result_ref"], ctx.evidence_refs
            self.assertFalse(d.model_summary(ctx.task_id, observed)["passed"])
            self.assertEqual(d.model_material(ctx.task_id, observed), {"mismatches": ["captures"]})
            self.assertTrue(any(r["entity"]["kind"] == "validation_report" for r in evidence))
            return self.propose(d, rule(), 1, 0)(ctx)
        def finish(ctx):
            self.assertTrue(d.model_summary(ctx.task_id, ctx.results[-1]["result_ref"])["passed"])
            return Decision.finish(d.candidate_for_slot(ctx.task_id, 1))
        g = ScriptedGateway([self.action("probe", sample=0), self.propose(d, wrong, 0),
                             self.action("run", target="draft", slot=0, sample=0),
                             self.action("evaluate", target="draft", slot=0), observe_then_repair,
                             self.action("evaluate", target="draft", slot=1), finish])
        result = self.drive(d, g)
        self.assertEqual((result.state, result.model_calls, result.tool_calls), ("SUCCEEDED", 7, 6))
        receipt = d.evidence(self.tid, result.evidence_refs[0])
        self.assertEqual(receipt["candidate"], d.candidate_for_slot(self.tid, 1))
        self.assertEqual(d.rule_for_candidate(self.tid, receipt["candidate"]), rule())
        self.assertNotEqual(d.candidate_for_slot(self.tid, 0), d.candidate_for_slot(self.tid, 1))
        self.assertEqual(d.model_material(self.tid, g.contexts[1].results[0]["result_ref"])["sample"], TRAIN)
        cp = self.control.get_checkpoint(self.tid)["checkpoint"]
        for forbidden in ("DEMO_TRAIN_ONLY", "HELD_OUT_MARKER", "ares.parser/1.0.0", "never-visible"):
            self.assertNotIn(forbidden, json.dumps(cp))
        self.assertFalse(d.validate(self.control.get_task(self.tid), d.candidate_for_slot(self.tid, 0)).passed)

    def test_f03_finish_without_truth_and_publish_denied(self):
        d = self.domain()
        self.start(d)
        bad = {**rule(), "discriminators": {"family": "absent"}}
        rr = self.drive(d, ScriptedGateway([self.propose(d, bad, 0), lambda c: Decision.finish(d.candidate_for_slot(self.tid, 0))]))
        self.assertEqual((rr.state, rr.reason_code), ("BLOCKED", "validation.failed"))
        self.start(d)
        g = ScriptedGateway([self.action("publish")])
        self.assertEqual(self.drive(d, g).reason_code, "policy.denied")
        self.assertNotIn("parser.publish", g.contexts[0].tools)

    def test_f03_no_inline_material_and_no_promoted_signal(self):
        d = self.domain()
        self.start(d)
        g = ScriptedGateway([self.action("draft", slot=0), self.action("draft", slot=0)])
        self.assertEqual(self.drive(d, g).reason_code, "tool.repeated_failed_mutation")
        self.assertIsNone(d.candidate_for_slot(self.tid, 0))
        first, = self.control.get_checkpoint(self.tid)["checkpoint"]["outcomes"]
        self.assertEqual((first["status"], first["reason_code"]), ("rejected", "parser.slot_unbound"))
        effect = self.control.get_effect(first["operation_id"])
        self.assertEqual((effect["state"], effect["dispatch_count"]), ("REJECTED", 1))
        self.start(d)
        g = ScriptedGateway([self.action("feedback", reason="ambiguous")] * 2)
        self.assertEqual(self.drive(d, g).reason_code, "tool.repeated_failed_mutation")
        first, = self.control.get_checkpoint(self.tid)["checkpoint"]["outcomes"]
        self.assertEqual((first["status"], first["reason_code"]), ("rejected", "parser.unsupported_signal"))
        effect = self.control.get_effect(first["operation_id"])
        self.assertEqual((effect["state"], effect["dispatch_count"]), ("REJECTED", 1))
        self.start(d)
        g = ScriptedGateway([self.action("probe", sample=0), self.action("draft", slot=0, rule=rule())] +
                            [self.action("draft", slot=0, rule=rule())])
        self.assertEqual(self.drive(d, g).reason_code, "tool.invalid_arguments")
        rr = g.contexts[1].results[0]["result_ref"]
        self.assertIsNone(d.model_material(self.tid, rr))
        self.assertEqual(d.model_summary(self.tid, rr)["format"], "json-object")
        with self.assertRaises(ParserResearchError):
            d.model_summary(uid(), rr)
        with self.assertRaises(ParserResearchError):
            d.model_summary(self.tid, {**rr, "content_digest": "0"*64})

    def test_grounded_owner_signal_and_stale_slot_guards(self):
        d = self.domain(training=[])
        self.start(d)
        g = ScriptedGateway([self.action("probe", sample=0), self.action("feedback", reason="missing_sample"),
                             self.action("publish")])
        self.drive(d, g)
        signal_ref = self.control.get_checkpoint(self.tid)["checkpoint"]["outcomes"][1]["effect_ref"]
        signal = d.evidence(self.tid, signal_ref)
        self.assertEqual((signal["kind"], signal["status"]), ("evidence_request", "proposed"))
        self.assertNotIn("target_task_id", signal)
        forged = copy.deepcopy(signal_ref)
        forged["entity"]["kind"] = "validation_report"
        with self.assertRaises(ParserResearchError):
            d.evidence(self.tid, forged)
        step = uid()
        d.bind_proposal(self.tid, step, 0, rule())
        with self.assertRaisesRegex(ParserResearchError, "immutable_conflict"):
            d.bind_proposal(self.tid, uid(), 0, rule())
        with self.assertRaisesRegex(ParserResearchError, "wrong_identity"):
            d.bind_proposal(self.tid, uid(), 1, {**rule(), "source": "other"})

    def test_uncertain_effect_reopens_readback_without_double_mutation(self):
        path = self.path / "private.sqlite"
        d = self.domain(store_path=path)
        self.start(d)
        executed = []
        real = d.execute
        class Crash(BaseException):
            pass
        def crash(call):
            output = real(call)
            executed.append(call)
            raise Crash
        d.execute = crash
        g = ScriptedGateway([self.propose(d, rule(), 0), lambda c: Decision.finish(reopen.candidate_for_slot(self.tid, 0))])
        with self.assertRaises(Crash):
            self.drive(d, g)
        self.assertEqual(self.control.get_effect(executed[0].operation_id)["state"], "DISPATCHED")
        reopen = self.domain(store_path=path)
        reopen.execute = lambda c: self.fail("must not re-dispatch an uncertain operation")
        self.assertEqual(self.drive(reopen, g).state, "SUCCEEDED")
        self.assertEqual(self.control.get_effect(executed[0].operation_id)["state"], "CONFIRMED")
        self.assertEqual(reopen.rule_for_candidate(self.tid, reopen.candidate_for_slot(self.tid, 0)), rule())
        with self.assertRaises(ParserResearchError):
            reopen.readback(replace(executed[0], invocation_id=uid()))

    def test_owner_guard_rollback_and_unrelated_authority(self):
        d = self.domain()
        self.start(d)
        policy = self.policy
        desc = next(t for t in d.descriptor.tools if t.tool_id == "parser.draft")
        step = uid()
        p = d.bind_proposal(self.tid, step, 0, rule())
        calls = []
        def guard():
            calls.append(1)
            if len(calls) == 2:
                raise OwnerFence("policy.denied")
        call = Invocation(uid(), uid(), self.scope, self.tid, self.aid, self.epoch, step, desc.definition_ref, desc.tool_id,
                          desc.input.check({"slot": 0}, "schema.invalid"), policy.policy_ref,
                          tuple(d.task_inputs), guard, (p,))
        with self.assertRaises(OwnerFence):
            d.execute(call)
        self.assertIsNone(d.candidate_for_slot(self.tid, 0))
        self.assertIsNone(d.readback(replace(call, reauthorize=lambda: None)))
        with self.assertRaises(NoEffect):
            d.execute(replace(call, step_id=uid(), reauthorize=lambda: None))
        with self.assertRaises(NoEffect):
            d.execute(replace(call, input_refs=(), reauthorize=lambda: None))

    def test_real_k01_k02_exact_reuse_not_search_score(self):
        trusted = []
        allow = {"content.read": True, "metadata.read": True}
        registry = KnowledgeRegistry(self.path / "catalog.db",
                                     gate=lambda ctx: parser_publication_gate(ctx, trusted_controls=trusted),
                                     policy=lambda _p, action, _r: allow.get(action, True))
        self.addCleanup(registry.close)
        session = registry.session(self.scope, uid(), roles=("researcher", "publisher"), domain="parser")
        evidence = session.record_evidence("fixture-controls", kind="controls", content={"target": RID, "cases": cases()}, operation_id=uid())
        trusted.append(evidence)
        committed = session.stage(kind="rule", id=RID, version="1.0.0", title="Synthetic meter", description="Flat numeric sample.",
                                  tags=("meter",), content=rule(), evidence=[evidence], operation_id=uid())
        old_snapshot = self.domain(catalog=session)
        session.publish(committed, expected_head=None, operation_id=uid())

        # Exact published identity and independently checked *new task* inputs:
        # F03 find_existing returns exact ref; finish still invokes owner validator.
        reused = self.domain(catalog=session, store_path=self.path / "exact.sqlite")
        self.start(reused)
        g0 = ScriptedGateway()
        result = self.drive(reused, g0)
        self.assertEqual((result.state, result.model_calls, result.tool_calls, g0.calls), ("SUCCEEDED", 0, 0, 0))
        task = self.control.get_task(self.tid)
        expected = to_version_ref(committed, published=True)
        self.assertEqual(task["result_refs"], [expected])
        self.assertTrue(reused.evidence(self.tid, result.evidence_refs[0])["report"]["observed_inputs_passed"])
        self.assertEqual(reused.rule_for_candidate(self.tid, expected), rule())
        reopened = self.domain(catalog=session, store_path=self.path / "exact.sqlite")
        self.assertEqual(reopened.rule_for_candidate(task["task_id"], expected), rule())
        # A cached exact alias/proof never bypasses fresh owner content policy.
        allow["content.read"] = False
        self.assertFalse(reopened.validate(task, expected).passed)
        allow["content.read"] = True

        # No hidden reuse of a release newer than a task's pinned snapshot.
        self.start(old_snapshot)
        self.assertIsNone(old_snapshot.find_existing(self.control.get_task(self.tid)))
        for options in ({"capture_schema": "2.0.0"}, {"training": ["unsupported framing"]},
                        {"competing_rules": [{**rule(), "id": "competing"}]}, {"version": "2.0.0"},
                        {"source": "synthetic.other"}):
            miss = self.domain(catalog=session, **options)
            self.start(miss)
            self.assertIsNone(miss.find_existing(self.control.get_task(self.tid)))
        denied = self.domain(catalog=session)
        self.start(denied)
        allow["content.read"] = False
        self.assertIsNone(denied.find_existing(self.control.get_task(self.tid)))
        allow["content.read"] = True

        # Different intended candidate identity still uses discovery, then *real*
        # execution / independent evaluation; similarity is not the closing test.
        d = self.domain(catalog=session, synthetic_authorized=True, rule_id="meter.new.hypothesis")
        self.start(d)
        g = ScriptedGateway([self.action("search", mode="source"), self.action("get", slot=0),
                             self.action("read", slot=0), self.action("run", target="catalog", slot=0, sample=0),
                             self.action("evaluate", target="catalog", slot=0),
                             lambda c: Decision.finish(d.candidate_for_slot(self.tid, 0, target="catalog"))])
        self.assertEqual(self.drive(d, g).state, "SUCCEEDED")
        self.assertIsNone(d.candidate_for_slot(self.tid, 0))
        self.assertEqual(d.candidate_for_slot(self.tid, 0, target="catalog"), to_version_ref(committed, published=True))
        self.assertIsNone(d.model_material(self.tid, g.contexts[3].results[-1]["result_ref"]))  # release body not exported
        self.assertIsNone(d.model_material(self.tid, g.contexts[4].results[-1]["result_ref"]))  # no implicit field export
        public_read = g.contexts[3].results[-1]["result_ref"]
        allow["content.read"] = False
        with self.assertRaises(KnowledgeError):  # cached observation cannot prolong a grant
            d.model_summary(self.tid, public_read)
        allow["content.read"] = True
        altered = cases()
        altered[0]["expected"]["captures"]["n"]["value"] = "3"
        d = self.domain(catalog=session, controls=altered)
        self.start(d)
        g = ScriptedGateway([self.action("search", mode="source"),
                             lambda c: Decision.finish(d.candidate_for_slot(self.tid, 0, target="catalog"))])
        self.assertEqual(self.drive(d, g).reason_code, "validation.failed")

        # Precompute the index and query vector explicitly. The F03 domain holds
        # NO encoder/provider; its semantic search can only rank approved local data.
        class DocumentEncoder:
            profile = EmbeddingProfile("fixture", "offline", "v1", 2)
            calls = 0
            def encode(self, pin, text):
                self.calls += 1
                return [1.0, 0.0]
        encoder = DocumentEncoder()
        cache = SQLiteVectors(self.path / "vectors.sqlite")
        self.addCleanup(cache.close)
        idx = KnowledgeSearch(session, vectors=cache, embedder=encoder)
        idx.index(kind="rule", domain="parser")
        q = FrozenParserQuery("approved metadata only", idx.query_pin("approved metadata only"), (0.9, 0.1), cache)
        sem = self.domain(catalog=session, semantic_query=q, rule_id="meter.new.hypothesis")
        self.start(sem)
        g = ScriptedGateway([self.action("search", mode="semantic"),
                             lambda c: Decision.finish(sem.candidate_for_slot(self.tid, 6, target="catalog"))])
        self.assertEqual(self.drive(sem, g).state, "SUCCEEDED")
        self.assertEqual(encoder.calls, 1)
        self.assertEqual(sem.model_summary(self.tid, g.contexts[1].results[0]["result_ref"])["slots"], [6])

        # A task can pin a K08 query *before* an embedding grant exists. Search
        # merely reads its eventual metered result: no dispatch or default vector.
        requested, settled = [], {}
        def readback(task, pin):
            requested.append((task, pin))
            return settled.get((task, pin))
        query = DeferredParserQuery(q.query, q.pin, cache, readback)
        pending = self.domain(catalog=session, semantic_query=query, rule_id="meter.new.hypothesis")
        self.assertEqual(requested, [])
        self.start(pending)
        self.assertEqual(requested, [])
        first_task = self.tid
        settled[(first_task, q.pin)] = q.vector
        g = ScriptedGateway([self.action("search", mode="semantic"),
                             lambda c: Decision.finish(pending.candidate_for_slot(c.task_id, 6, target="catalog"))])
        self.assertEqual(self.drive(pending, g).state, "SUCCEEDED")
        receipt = g.contexts[1].results[0]["result_ref"]
        self.assertEqual(pending.model_summary(first_task, receipt)["slots"], [6])
        self.assertEqual(requested, [(first_task, q.pin), (first_task, q.pin)])
        self.assertEqual(encoder.calls, 1)

        self.start(pending)
        g = ScriptedGateway([self.action("search", mode="semantic"), self.action("publish")])
        self.assertEqual(self.drive(pending, g).reason_code, "policy.denied")
        self.assertEqual(g.contexts[-1].results[-1]["status"], "rejected")
        self.assertIsNone(pending.candidate_for_slot(self.tid, 6, target="catalog"))
        self.assertEqual(requested[-1], (self.tid, q.pin))

        # A changed or revoked grant cannot make a cached receipt appear fresh.
        settled[(first_task, q.pin)] = (0.1, 0.9)
        with self.assertRaisesRegex(ParserResearchError, "semantic_vector_changed"):
            pending.model_summary(first_task, receipt)
        del settled[(first_task, q.pin)]
        with self.assertRaisesRegex(ParserResearchError, "semantic_vector_unavailable"):
            pending.model_summary(first_task, receipt)

    def test_publication_rejects_self_attestation_peer_regression_and_unknown_impact(self):
        trusted = []
        registry = KnowledgeRegistry(self.path / "gate.sqlite",
                                     gate=lambda ctx: parser_publication_gate(ctx, trusted_controls=trusted))
        self.addCleanup(registry.close)
        s = registry.session(self.scope, uid(), roles=("researcher", "publisher"), domain="parser")

        def stage(p, controls, trust=True):
            proof = s.record_evidence(uid(), kind="controls", content={"target": p["id"], "cases": controls}, operation_id=uid())
            if trust:
                trusted.append(proof)
            return s.stage(kind="rule", id=p["id"], version=p["version"], title="Synthetic parser",
                           description="Frozen parser suite", tags=(), content=p, evidence=[proof], operation_id=uid())

        prior = stage(rule(), cases())
        s.publish(prior, expected_head=None, operation_id=uid())
        # Both rules deliberately use the same shape; only the discriminator differs.
        other = {**rule(), "id": "other.parser", "discriminators": {"family": "other"}}
        rows = cases()
        for row in rows:
            if row["category"] != "negative":
                row["raw"] = row["raw"].replace('"sample"', '"other"')
        rows[1] = control("cross-family", "negative", POS, None)
        rows[1]["expected"]["outcome"] = "candidate_rejected"
        # The new rule itself passes; baseline's frozen *global* negative would now emit.
        self.assertTrue(evaluate_parser(other, rows, competing_rules=[rule()])["passed"])
        with self.assertRaises(KnowledgeError):
            s.publish(stage(other, rows), expected_head=None, operation_id=uid())
        phantom = {**rule(), "id": "untrusted.parser"}
        with self.assertRaises(KnowledgeError):
            s.publish(stage(phantom, cases(), trust=False), expected_head=None, operation_id=uid())
        self.assertIsNone(s.head("rule", other["id"]))
        denied = parser_publication_gate({"candidate": {"ref": prior, "content": rule()},
                                          "previous": None, "dependencies": [], "dependency_closure": [],
                                          "impacted": [{"ref": {"domain": "normalization"}}]}, trusted_controls=trusted)
        self.assertFalse(denied["passed"])
        self.assertFalse(denied["checks"]["regression"])


if __name__ == "__main__":
    unittest.main()
