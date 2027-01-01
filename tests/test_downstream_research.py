"""K04: real F03 + K01 scoped registry + K02 search, no live model."""
import copy
import json
import os
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4

from ares_core.contracts import content_digest
from ares_core.domains import demo_rules, demo_scope, normalize, parse
from ares_core.domains.rules import DomainError
from ares_core.downstream_research import (DownstreamResearchDomain, document_cases, document_catalog,
                                            document_plan, document_rule, verify_staged)
from ares_core.engine import AgentEngine
from ares_core.engine_fixture import FixturePolicy, ScriptedGateway, fixture_ref
from ares_core.engine_types import Decision, Limits, ToolCall
from ares_core.knowledge_registry import KnowledgeError, KnowledgeRegistry, to_version_ref
from ares_core.state import SQLiteStateStore


def uid():
    return str(uuid4())


class View:
    def __init__(self, p, n):
        self.data = {"parsers": [p], "normalizers": [] if n is None else [n], "taxonomies": []}

    def to_dict(self):
        return copy.deepcopy(self.data)


class Research(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.path, self.scope = Path(d.name), demo_scope()
        self.db = SQLiteStateStore(str(self.path / "state.sqlite"))
        self.addCleanup(self.db.close)
        self.state = self.db.session(self.scope, uid(), roles=("owner",))
        self.trusted, self.contexts, self.assets = [], [], {}
        self.k = KnowledgeRegistry(self.path / "knowledge.sqlite", gate=self.gate)
        self.addCleanup(self.k.close)
        self.p = demo_rules().to_dict()["parsers"][0]
        self.p.update(id="archive.parser", discriminators={"family": "archive-read"})
        self.n = None
        self.sessions = {o: self.k.session(self.scope, uid(), roles=("researcher",), domain=o)
                         for o in ("parser", "normalization", "taxonomy")}
        self.publishers = {o: self.k.session(self.scope, uid(), roles=("publisher",), domain=o)
                           for o in self.sessions}
        self.p_ref = self.bootstrap("parser", kind="rule", id=self.p["id"], version=self.p["version"],
            title="Archive parser", description="Synthetic parser test fixture.", tags=[], content=self.p)
        self.catalogs = {"normalization": [], "taxonomy": []}
        for spec in document_catalog():
            owner = spec.pop("domain")
            self.catalogs[owner].append(self.bootstrap(owner, **spec))

    def gate(self, ctx):
        self.contexts.append(ctx)
        name = ctx["candidate"]["ref"]["id"]
        if name in self.assets:
            match = ctx["candidate"]["content"] == self.assets[name]
            return {"passed": match, "validator": "test-fixture/1", "policy": "test-only/1",
                    "checks": {k: match for k in ("positive", "negative", "boundary", "regression")}}
        return verify_staged(ctx, trusted_controls=self.trusted)

    def bootstrap(self, owner, **spec):
        self.assets[spec["id"]] = copy.deepcopy(spec["content"])
        proof = self.sessions[owner].record_evidence(uid(), kind="controls", content={"fixture": spec["id"]},
                                                     operation_id=uid())
        pin = self.sessions[owner].stage(**spec, evidence=[proof], operation_id=uid())
        return self.publishers[owner].publish(pin, expected_head=None, operation_id=uid())

    def args(self, owner, *, up=None, override=None, cat=None):
        up = up or self.p_ref
        view = View(self.p, self.n)
        def observe(row):
            res = parse(view, json.dumps(row, separators=(",", ":")), self.p["source"])
            return res if owner == "normalization" else normalize(view, res)
        training, frozen = document_cases(owner, self.sessions[owner].read(up), observe)
        args = dict(owner=owner, rule_id="archive." + owner, upstream_ref=up,
                    catalog_refs=cat or self.catalogs[owner], training=training, frozen=frozen,
                    state_path=self.path / (owner + ".sqlite"), allow_model_material=True)
        args.update(override or {})
        return args

    def create(self, owner, args=None):
        dom = DownstreamResearchDomain(self.sessions[owner], **(args or self.args(owner)))
        self.addCleanup(dom.close)
        return dom

    def run_script(self, d, steps):
        t = self.state.create_task(uid(), owner_domain=d.owner, kind=d.task_type, operation_id=uid(),
                                   input_refs=d.task_inputs, goal_criteria=d.goal_criteria)
        t = self.state.transition_task(t["task_id"], "READY", expected_revision=t["revision"], operation_id=uid())
        aid = uid()
        t = self.state.start_attempt(t["task_id"], aid, expected_revision=t["revision"], operation_id=uid())
        pol = FixturePolicy(self.scope)
        pol.permissions |= {"tool.validate"}
        gw = ScriptedGateway(steps)
        engine = AgentEngine(self.state, d, gw, policy=pol, limits=Limits(max_model_calls=16, max_tool_calls=32))
        r = engine.run(t["task_id"], aid, t["current_epoch"], max_steps=32)
        return r, t, gw

    def normalizer(self):
        d = self.create("normalization")
        r, t, _ = self.run_script(d, document_plan(d))
        self.assertEqual(r.state, "SUCCEEDED", r)
        pin = d.registry_ref
        self.trusted.append(d.controls_ref)
        self.publishers["normalization"].publish(pin, expected_head=None, operation_id=uid())
        self.n = d.candidate_rule
        return pin

    def test_multistep_owners_proof_and_deterministic_reuse(self):
        up = self.p_ref
        for owner in ("normalization", "taxonomy"):
            dom = self.create(owner, self.args(owner, up=up))
            script = document_plan(dom)
            script.insert(1, Decision.tools(ToolCall(owner + ".read_hit", {"kind": "dictionary", "hit": 0})))
            result, task, gw = self.run_script(dom, script)
            self.assertEqual(result.state, "SUCCEEDED", result)
            self.assertEqual((result.model_calls, result.tool_calls), (8, 9))
            self.assertTrue(all(x.effect_class not in {"publish", "external"} for x in dom.descriptor.tools))
            proof = dom.validate(task, dom.candidate_ref)
            self.assertTrue(proof.passed)
            stored = dom.read_proof(task["task_id"], proof.evidence_refs[0])
            self.assertEqual(stored["candidate"], dom.candidate_ref)
            self.assertTrue(stored["report"]["passed"])
            self.assertFalse(dom.validate({**task, "goal_criteria": {}}, dom.candidate_ref).passed)
            self.assertIsNone(self.sessions[owner].head("rule", dom.rule_id))
            published = dom.registry_ref
            checkpoint = json.dumps(self.state.get_checkpoint(task["task_id"]))
            for private in ("doc-user", "teach-user", '"captures":', '"lineage":', '"mapping":', '"upstream_ref":'):
                self.assertNotIn(private, checkpoint)
            receipt = next(x for ctx in gw.contexts for x in ctx.results if x["tool_id"] == owner + ".inspect")
            material = dom.model_material(task["task_id"], receipt["result_ref"])
            self.assertIn("teach-user", json.dumps(material))
            self.assertNotIn("doc-user", json.dumps(material))
            with self.assertRaises(DomainError):
                dom.model_material(uid(), receipt["result_ref"])
            self.trusted.append(dom.controls_ref)
            self.publishers[owner].publish(published, expected_head=None, operation_id=uid())
            self.assertTrue(verify_staged(self.contexts[-1], trusted_controls=self.trusted)["passed"])
            self.assertFalse(verify_staged(self.contexts[-1], trusted_controls=[])["passed"])
            second = self.create(owner, self.args(owner, up=up))
            reused, _, _ = self.run_script(second, [])
            self.assertEqual((reused.state, reused.model_calls, reused.tool_calls), ("SUCCEEDED", 0, 0))
            if owner == "normalization":
                self.n = dom.candidate_rule
            up = published


    def test_invalid_proposal_repair_restart(self):
        d = self.create("normalization")
        good = document_rule(d)
        wrong = copy.deepcopy(good)
        wrong["fields"][-1].update(operation="nonempty-string", unit=None)
        def calls(tool, **kw):
            return Decision.tools(ToolCall(d.owner + "." + tool, kw))
        def bind(slot, proposal, tool, **extra):
            def decide(ctx):
                d.bind_proposal(ctx.task_id, ctx.step_id, slot, proposal)
                return calls(tool, slot=slot, **extra)
            return decide
        steps = [bind(0, wrong, "draft"), calls("preview", slot=0), calls("test", slot=0),
                 calls("stage", slot=0), bind(1, good, "repair", base=0), calls("test", slot=1),
                 calls("stage", slot=1), lambda ctx: Decision.finish(d.candidate_for_slot(ctx.task_id, 1))]
        r, t, gw = self.run_script(d, steps)
        self.assertEqual(r.state, "SUCCEEDED", r)
        self.assertIsNone(d.candidate_for_slot(t["task_id"], 0))
        prev = next(x["result_ref"] for c in gw.contexts for x in c.results if x["tool_id"].endswith("preview"))
        self.assertFalse(d.model_summary(t["task_id"], prev)["compatible"])
        testr = next(x["result_ref"] for c in gw.contexts for x in c.results if x["tool_id"].endswith("test"))
        self.assertFalse(d.model_summary(t["task_id"], testr)["passed"])
        diagnostics = d.model_material(t["task_id"], testr)
        # Recovery tools deliberately added teaching-sample feedback. Preserve
        # the exact pre-existing diagnostic vocabulary and no held-out output,
        # and assert the additive contract rather than an obsolete whole dict.
        self.assertEqual(set(diagnostics), {"candidate_diagnostics", "control_mismatch_codes",
                                           "validation_scope", "training_feedback"})
        self.assertEqual(diagnostics["candidate_diagnostics"], [
            {"code": "candidate.type", "field": "size_bytes"},
            {"code": "candidate.unit", "field": "size_bytes"}])
        self.assertEqual(diagnostics["control_mismatch_codes"], [])
        self.assertEqual(diagnostics["validation_scope"], "frozen_controls")
        self.assertEqual([(row["sample"], row["accepted"]) for row in diagnostics["training_feedback"]],
                         [(0, False), (1, False)])
        self.assertTrue(all(set(row) == {"sample", "accepted", "observation_assessment"}
                            for row in diagnostics["training_feedback"]))
        self.assertEqual(d.model_summary(t["task_id"], testr)["training_rejected"], 2)
        self.assertNotIn("doc-user", json.dumps(diagnostics))
        self.assertNotIn("overflow", json.dumps(diagnostics))
        recovered = self.create("normalization")
        self.assertEqual(recovered.candidate_for_slot(t["task_id"], 1), d.candidate_ref)
        self.assertEqual(recovered.model_summary(t["task_id"], prev), d.model_summary(t["task_id"], prev))
        self.assertTrue(recovered.validate(t, d.candidate_ref).passed)
        with self.assertRaises(DomainError):
            recovered.bind_proposal(t["task_id"], uid(), 0, good)

    def test_frozen_examples_scope_and_capture_lineage(self):
        args = self.args("normalization")
        for change in ("scope", "upstream", "extra", "multi", "schema", "path", "coverage", "overlap"):
            with self.subTest(change=change):
                altered = copy.deepcopy(args)
                ex = altered["frozen"][0]["upstream"]
                if change == "scope":
                    ex["scope"]["tenant_id"] = uid()
                elif change == "upstream":
                    ex["upstream_ref"]["version"] = "2.0.0"
                elif change == "extra":
                    ex["stage"]["raw"] = "never permitted"
                elif change == "multi":
                    ex["stage"]["matched_parsers"] *= 2
                elif change == "schema":
                    ex["stage"]["capture_schema"] = "2.0.0"
                elif change == "path":
                    ex["stage"]["captures"]["timestamp"]["path"] = "/other"
                elif change == "coverage":
                    altered["frozen"] = [c for c in altered["frozen"] if c["category"] != "negative"]
                else:
                    ex["stage"] = copy.deepcopy(altered["training"][0]["stage"])
                with self.assertRaises(DomainError):
                    self.create("normalization", altered)
        args["frozen"][0]["expected"]["fields"]["size_bytes"]["value"] = 999
        d = self.create("normalization", args)
        args["frozen"][0]["expected"]["fields"]["size_bytes"]["value"] = 2048
        steps = document_plan(d)[:-1] + [Decision.finish(fixture_ref(self.scope, "candidate", 99, {"x": 1}))]
        r, _, _ = self.run_script(d, steps)
        self.assertNotEqual(r.state, "SUCCEEDED")
        self.assertIsNone(d.registry_ref)

    def test_taxonomy_refuses_role_swap_wrong_type_stale_incomplete(self):
        up = self.normalizer()
        for variant in ("lineage", "type", "required-missing", "source", "wrong-version"):
            with self.subTest(variant=variant):
                args = self.args("taxonomy", up=up)
                obs = args["training"][0]["stage"]
                v = obs["values"]["size_bytes"]
                if variant == "lineage":
                    v["lineage"]["capture"] = "user"
                elif variant == "type":
                    v["unit"] = None
                elif variant == "required-missing":
                    del obs["values"]["size_bytes"]
                elif variant == "source":
                    v["lineage"]["parser"]["digest"] = "0" * 64
                else:
                    obs["normalization"]["version"] = "2.0.0"
                with self.assertRaises(DomainError):
                    self.create("taxonomy", args)
        d = self.create("taxonomy", self.args("taxonomy", up=up))
        rule = document_rule(d)
        rule["core"].update(subject="document", object="actor")
        def draft(ctx):
            d.bind_proposal(ctx.task_id, ctx.step_id, 0, rule)
            return Decision.tools(ToolCall("taxonomy.draft", {"slot": 0}))
        steps = [draft] + document_plan(d)[3:-1] + [Decision.finish(to_version_ref(up, published=True))]
        r, _, _ = self.run_script(d, steps)
        self.assertNotEqual(r.state, "SUCCEEDED")
        self.assertIsNone(d.registry_ref)

    def test_typed_gap_not_a_candidate(self):
        spec = next(x for x in document_catalog() if x["kind"] == "capability")
        owner = spec.pop("domain")
        spec["id"] += ".needs-wire-size"
        spec["content"]["fields"][-1]["capture"] = "wire_size"
        cap = self.bootstrap(owner, **spec)
        evidence = []
        child = self.state.create_task(uid(), owner_domain="parser", kind="research_rule", operation_id=uid())
        def sink(call, request):
            evidence.append(request)
            need = d.resolve_criterion(call.task_id, request["criterion_ref"])
            self.assertEqual(need["field"], "wire_size")
            # F02 create only; do not park/fence the running F03 invocation.
            req = self.state.create_requirement(call.operation_id, source_task_id=call.task_id,
                target_task_id=child["task_id"], requester_domain=request["requester_domain"],
                target_domain=request["target_domain"], capability_kind=request["capability_kind"],
                criteria=[{"criterion_ref": request["criterion_ref"]}], evidence_refs=[request["evidence_ref"]],
                epoch=call.epoch, attempt_id=call.attempt_id, operation_id=call.invocation_id)
            return {"entity": {"scope": self.scope, "kind": "requirement", "id": req["requirement_id"]},
                    "revision": req["revision"], "content_digest": content_digest(req)}
        args = self.args(owner, cat=[cap, self.catalogs[owner][1]], override={"gap_sink": sink})
        d = self.create(owner, args)
        r, t, gw = self.run_script(d, [
            Decision.tools(ToolCall(owner + ".catalog", {})), Decision.tools(ToolCall(owner + ".gap", {"index": 0})),
            Decision.tools(ToolCall(owner + ".gap", {"index": 0})),
            Decision.finish(to_version_ref(self.p_ref, published=True))])
        self.assertNotEqual(r.state, "SUCCEEDED")
        self.assertEqual(len(evidence), 1)
        self.assertEqual(len(self.state.list_requirements(source_task_id=t["task_id"])), 1)
        self.assertEqual((evidence[0]["requester_domain"], evidence[0]["target_domain"],
                          evidence[0]["capability_kind"]), ("normalization", "parser", "capture.missing"))
        self.assertEqual(evidence[0]["upstream_ref"], d.task_inputs[0])
        gap = gw.contexts[-1].results[-1]["result_ref"]
        self.assertEqual(d.model_material(t["task_id"], gap)["capability"]["field"], "wire_size")
        self.assertIsNone(d.registry_ref)

    def test_cannot_finish_another_task_staged_ref(self):
        d = self.create("normalization")
        r, t, _ = self.run_script(d, document_plan(d))
        self.assertEqual(r.state, "SUCCEEDED", r)
        old = d.candidate_ref
        r2, _, _ = self.run_script(d, [Decision.finish(old)])
        self.assertEqual((r2.state, r2.reason_code), ("BLOCKED", "validation.failed"))
        self.assertTrue(d.validate(t, old).passed)
        with self.assertRaises(KnowledgeError):
            self.sessions["normalization"].publish(d.staged_for(t["task_id"]), operation_id=uid())


    def test_k01_crash_at_stage_recovers_exact_committed_operation(self):
        d = self.create("normalization")
        captured = []
        def die(call, *args):
            captured.append(call)
            raise RuntimeError("lost-local-receipt")
        d._stage = die
        r, t, _ = self.run_script(d, document_plan(d))
        self.assertEqual((r.state, r.reason_code), ("WAIT_RETRY", "effect.unknown"))
        recovered = self.create("normalization")
        self.assertIsNone(recovered.candidate_for_slot(t["task_id"], 0))
        receipt = recovered.readback(captured[0])
        self.assertEqual(recovered.readback(captured[0]), receipt)
        self.assertEqual(receipt.effect_ref, recovered.candidate_for_slot(t["task_id"], 0))
        self.assertTrue(recovered.validate(t, receipt.effect_ref).passed)
        self.assertIsNone(self.sessions["normalization"].head("rule", d.rule_id))

    def test_search_hit_is_not_model_egress_permission(self):
        owner = "normalization"
        other = self.bootstrap(owner, kind="dictionary", id="aaa.secret", version="1.0.0",
            title="Other private glossary", description="Other allowed local glossary.", tags=["internal"],
            content={"internal": "NOT-AUTHORIZED-FOR-MODEL"})
        d = self.create(owner)
        calls = lambda name, **args: Decision.tools(ToolCall(owner + "." + name, args))
        steps = [calls("search", kind="dictionary"), calls("read_hit", kind="dictionary", hit=0),
                 calls("search", kind="dictionary", focus="catalog"),
                 Decision.finish(to_version_ref(self.p_ref, published=True))]
        r, t, gw = self.run_script(d, steps)
        self.assertNotEqual(r.state, "SUCCEEDED")
        tids = t["task_id"]
        search = gw.contexts[1].results[0]["result_ref"]
        self.assertEqual(d.model_summary(tids, search), {"count": 2, "complete": True})
        self.assertNotIn(other["id"], json.dumps(d.model_material(tids, search)))
        exact = next(x for x in gw.contexts[-1].results if x["tool_id"].endswith("read_hit"))
        self.assertTrue(d.model_summary(tids, exact["result_ref"])["found"])
        self.assertIsNone(d.model_material(tids, exact["result_ref"]))
        self.assertNotIn("NOT-AUTHORIZED-FOR-MODEL", json.dumps(self.state.get_checkpoint(tids)))

    def test_native_conflicting_profile_cannot_publish_even_if_each_suite_passes(self):
        self.normalizer()
        d = self.create("normalization", self.args("normalization", override={"rule_id": "another.normalizer"}))
        result, _, _ = self.run_script(d, document_plan(d))
        self.assertEqual(result.state, "SUCCEEDED")
        self.trusted.append(d.controls_ref)
        with self.assertRaises(KnowledgeError) as err:
            self.publishers["normalization"].publish(d.registry_ref, expected_head=None, operation_id=uid())
        self.assertEqual(err.exception.code, "knowledge.gate_rejected")
        self.assertFalse(verify_staged(self.contexts[-1], trusted_controls=self.trusted)["checks"]["regression"])

    def test_private_store_requires_owned_single_link_regular_file(self):
        args = self.args("normalization")
        target = self.path / "material"
        target.write_bytes(b"")
        target.chmod(0o600)
        symlink = self.path / "sym"
        symlink.symlink_to(target)
        hard = self.path / "hard"
        os.link(target, hard)
        for path in (symlink, hard, target):
            with self.subTest(path=path.name), self.assertRaisesRegex(DomainError, "private_store"):
                self.create("normalization", {**args, "state_path": path})
        hard.unlink()
        target.chmod(0o644)
        with self.assertRaisesRegex(DomainError, "private_store"):
            self.create("normalization", {**args, "state_path": target})
