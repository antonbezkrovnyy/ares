"""Real F03 K03 owner inspection tools: capabilities, exact components and receipt-based status."""
import copy
import json
import tempfile
import unittest
from pathlib import Path

from ares_core.engine import AgentEngine
from ares_core.engine_fixture import FixturePolicy, ScriptedGateway
from ares_core.engine_types import Decision, Limits, ToolCall
from ares_core.knowledge_registry import KnowledgeError, KnowledgeRegistry
from ares_core.parser_controls import parser_publication_gate
from ares_core.parser_research import ParserResearchDomain
from ares_core.state import SQLiteStateStore
import test_parser_research as fixtures


def action(name, **args):
    return Decision.tools(ToolCall("parser." + name, args))


class ParserInspectionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        self.scope = fixtures.demo_scope()
        self.db = SQLiteStateStore(self.path / "control.db")
        self.addCleanup(self.db.close)
        self.control = self.db.session(self.scope, fixtures.uid())
        self.policy = FixturePolicy(self.scope)

    def domain(self, **kw):
        args = {"source": fixtures.SOURCE, "rule_id": fixtures.RID,
                "training": [fixtures.TRAIN], "controls": fixtures.cases(),
                "synthetic_authorized": True, **kw}
        d = ParserResearchDomain(self.scope, **args)
        self.addCleanup(d.close)
        self.policy.permissions |= d.tool_permissions
        return d

    def start(self, domain):
        task = self.control.create_task(fixtures.uid(), owner_domain="parser", kind="research_parser",
            operation_id=fixtures.uid(), goal_criteria=domain.goal_criteria, input_refs=domain.task_inputs)
        tid, aid = task["task_id"], fixtures.uid()
        task = self.control.transition_task(tid, "READY", expected_revision=task["revision"], operation_id=fixtures.uid())
        task = self.control.start_attempt(tid, aid, expected_revision=task["revision"], operation_id=fixtures.uid())
        return tid, aid, task["current_epoch"]

    def drive(self, domain, task, gateway):
        return AgentEngine(self.control, domain, gateway, policy=self.policy,
            limits=Limits(max_model_calls=24, max_tool_calls=32, context_results=32, context_evidence=64)
            ).run(*task, max_steps=24)

    @staticmethod
    def receipts(gateway):
        return [(row["tool_id"], row["result_ref"]) for row in gateway.contexts[-1].results if row["status"] == "success"]

    def test_case_status_from_pinned_evaluation_and_format_introspection(self):
        domain = self.domain()
        task = self.start(domain)
        wrong = fixtures.rule()
        wrong["captures"][0]["name"] = "mistake"
        def propose(ctx, slot, value, base=None):
            domain.bind_proposal(ctx.task_id, ctx.step_id, slot, value)
            return action("draft", slot=slot) if base is None else action("repair", slot=slot, base=base)
        scripts = [
            Decision.tools(ToolCall("parser.capabilities", {}),
                           ToolCall("parser.inspect_format", {"codec": "ordered-kv"}),
                           ToolCall("parser.inspect_format", {"codec": "grok"}),
                           ToolCall("parser.case_status", {"target": "draft", "slot": 0})),
            lambda c: propose(c, 0, wrong),
            Decision.tools(ToolCall("parser.inspect_component", {"target": "draft", "slot": 0, "component": "capture", "index": 0}),
                           ToolCall("parser.inspect_component", {"target": "draft", "slot": 0, "component": "discriminator", "index": 0}),
                           ToolCall("parser.inspect_component", {"target": "draft", "slot": 0, "component": "atom", "index": 0})),
            action("evaluate", target="draft", slot=0),
            action("case_status", target="draft", slot=0),
            action("explain", code="captures"),
            lambda c: propose(c, 1, fixtures.rule(), 0),
            action("evaluate", target="draft", slot=1),
            action("case_status", target="draft", slot=1),
            lambda c: Decision.finish(domain.candidate_for_slot(c.task_id, 1)),
        ]
        gw = ScriptedGateway(scripts)
        result = self.drive(domain, task, gw)
        self.assertEqual(result.state, "SUCCEEDED")
        rows = self.receipts(gw)
        tid = task[0]
        def summaries(name):
            return [domain.model_summary(tid, ref) for tool, ref in rows if tool == "parser." + name]
        def materials(name):
            return [domain.model_material(tid, ref) for tool, ref in rows if tool == "parser." + name]
        cap, = summaries("capabilities")
        self.assertEqual(cap["formats"], ["ordered-kv", "json-object", "literal-template"])
        self.assertFalse(cap["pipeline_execution"])
        self.assertEqual([x["supported"] for x in summaries("inspect_format")], [True, False])
        self.assertEqual([x["next"] for x in summaries("inspect_format")], ["probe", "request_capability"])
        self.assertEqual([x["present"] for x in summaries("inspect_component")], [True, True, False])
        self.assertEqual(materials("inspect_component")[0]["capture"]["path"], "/reading")
        self.assertFalse(materials("inspect_component")[1]["discriminator"]["value_disclosed"])
        before, fail, done = summaries("case_status")
        self.assertEqual((before["present"], before["next"]), (False, "draft"))
        self.assertEqual((fail["validation"], fail["next"]), ("failed", "repair"))
        self.assertGreater(fail["failed_controls"], 0)
        self.assertIn("capture_gap", fail["observed_signals"])
        self.assertEqual((done["validation"], done["next"], done["failed_controls"]), ("passed", "finish_candidate", 0))
        self.assertEqual(summaries("explain")[0]["next"], "repair")
        self.assertFalse(summaries("explain")[0]["retry_unchanged"])
        self.assertIn("capture", materials("explain")[0]["recovery"])
        inspect_material = json.dumps([domain.model_material(tid, r) for name, r in rows if name in {
            "parser.capabilities", "parser.inspect_format", "parser.inspect_component", "parser.case_status", "parser.explain"}])
        for secret in ("HELD_OUT_MARKER", "DEMO_TRAIN_ONLY", "never-visible"):
            self.assertNotIn(secret, inspect_material)
        cp = self.control.get_checkpoint(tid)["checkpoint"]
        self.assertNotIn("/reading", json.dumps(cp))
        for row in cp["outcomes"]:
            if row["tool_id"] == "parser.case_status":
                self.assertNotIn("effect_ref", row)

    def test_scope_and_catalog_material_rechecked_without_releasing_rule_value(self):
        trusted, allow = [], {"content.read": True}
        registry = KnowledgeRegistry(self.path / "registry.db",
            gate=lambda ctx: parser_publication_gate(ctx, trusted_controls=trusted),
            policy=lambda _p, a, _r: allow.get(a, True))
        self.addCleanup(registry.close)
        s = registry.session(self.scope, fixtures.uid(), roles=("researcher", "publisher"), domain="parser")
        proof = s.record_evidence("controls", kind="controls",
            content={"target": fixtures.RID, "cases": fixtures.cases()}, operation_id=fixtures.uid())
        trusted.append(proof)
        ref = s.stage(kind="rule", id=fixtures.RID, version="1.0.0", content=fixtures.rule(), evidence=[proof],
            operation_id=fixtures.uid(), title="Synthetic meter", description="Numeric sample", tags=["meter"])
        s.publish(ref, operation_id=fixtures.uid(), expected_head=None)
        for disclose in (False, True):
            domain = self.domain(rule_id="meter.new", catalog=s, model_catalog_refs=[ref] if disclose else [])
            task = self.start(domain)
            gw = ScriptedGateway([action("search", mode="source"),
                action("inspect_component", target="catalog", slot=0, component="discriminator", index=0),
                action("case_status", target="catalog", slot=0), action("publish")])
            self.assertEqual(self.drive(domain, task, gw).reason_code, "policy.denied")
            refs = {k: r for k, r in self.receipts(gw)}
            receipt = refs["parser.inspect_component"]
            summary = domain.model_summary(task[0], receipt)
            self.assertTrue(summary["present"])
            mat = domain.model_material(task[0], receipt)
            self.assertEqual(mat, {"discriminator": {"key": "family", "value_type": "string", "value_disclosed": False}}
                             if disclose else None)
            allow["content.read"] = False
            with self.assertRaises(KnowledgeError):
                domain.model_summary(task[0], receipt)
            allow["content.read"] = True

    def test_no_data_and_policy_filtered_tool_catalog(self):
        domain = self.domain(training=[], controls=[])
        task = self.start(domain)
        gw = ScriptedGateway([action("case_status", target="catalog", slot=7), action("publish")])
        self.drive(domain, task, gw)
        receipt = dict(self.receipts(gw))["parser.case_status"]
        self.assertEqual(domain.model_summary(task[0], receipt)["next"], "request_evidence")
        self.assertIsNotNone(domain.model_material(task[0], receipt))
        self.policy.permissions -= {"parser.catalog"}
        nt = self.start(domain)
        gw = ScriptedGateway([action("inspect_component", target="draft", slot=0, component="rule", index=0)])
        self.assertEqual(self.drive(domain, nt, gw).reason_code, "policy.denied")
        self.assertNotIn("parser.inspect_component", gw.contexts[0].tools)
        self.assertNotIn("parser.case_status", gw.contexts[0].tools)

if __name__ == "__main__":
    unittest.main()
