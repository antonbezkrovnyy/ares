"""Actual local owner/F03 tools: no model, invented input or external catalog."""
import unittest

from ares_core.contracts import canonical_json
from ares_core.downstream_research import document_plan, document_rule
from ares_core.engine import AgentEngine
from ares_core.engine_fixture import FixturePolicy
from ares_core.engine_types import Decision, EngineError, Limits as EngineLimits, ToolCall
from ares_core.gateway import Limits, ModelGateway, RoutePolicy
from ares_core.orchestration import LocalWorkflow
from ares_core.research_gateway import ResearchBridge, ResearchScriptProvider
from ares_core.research_material import ResearchMaterial
from ares_core.scheduler import Scheduler
from ares_core.knowledge_registry import KnowledgeError
import test_downstream_research as fixtures


def choose(owner, tool, **args):
    return Decision.tools(ToolCall(owner + "." + tool, args))


class Inspection(unittest.TestCase):
    # Reuse genuine K01 + F02 testing host setup, not its test methods.
    setUp = fixtures.Research.setUp
    gate = fixtures.Research.gate
    bootstrap = fixtures.Research.bootstrap
    args = fixtures.Research.args
    create = fixtures.Research.create
    run_script = fixtures.Research.run_script
    normalizer = fixtures.Research.normalizer

    def visible(self, d, task, gateway, tool):
        receipt = next(x for c in gateway.contexts for x in c.results if x["tool_id"] == d.owner + "." + tool)
        return (d.model_summary(task["task_id"], receipt["result_ref"]),
                d.model_material(task["task_id"], receipt["result_ref"]))

    def test_normalization_exact_catalog_and_real_transform_on_training(self):
        d = self.create("normalization")
        o = d.owner
        calls = [
            choose(o, "catalog_find", kind="capability", mode="all"),
            choose(o, "catalog_get", kind="capability", index=4),  # stable sorted size_bytes
            choose(o, "operation_preview", field=4, sample=0, operation="uint-bytes"),
            choose(o, "case_status", sample=0),
        ]
        # One native hypothesis through F03 before explaining it.
        def propose(ctx):
            d.bind_proposal(ctx.task_id, ctx.step_id, 0, document_rule(d))
            return choose(o, "draft", slot=0)
        calls += [propose, choose(o, "explain", slot=0, sample=0), choose(o, "preview", slot=0),
                  choose(o, "test", slot=0), choose(o, "stage", slot=0),
                  lambda ctx: Decision.finish(d.candidate_for_slot(ctx.task_id, 0))]
        result, task, gw = self.run_script(d, calls)
        self.assertEqual(result.state, "SUCCEEDED", result)
        data, material = self.visible(d, task, gw, "catalog_find")
        self.assertEqual(data, {"count": 5, "total": 5, "slots": [0, 1, 2, 3, 4]})
        self.assertEqual(material["entries"][-1]["name"], "size_bytes")
        data, material = self.visible(d, task, gw, "catalog_get")
        self.assertTrue(data["found"])
        self.assertEqual(material["entry"]["spec"]["capture"], "bytes")
        data, material = self.visible(d, task, gw, "operation_preview")
        self.assertEqual(data, {"status": "ok", "passed": True, "compatible": True,
                                "capability_index": 4, "availability_reason":"operation_available"})
        self.assertEqual((material["observed_input"]["value"], material["output"]), ("128", 128))
        data, material = self.visible(d, task, gw, "explain")
        self.assertTrue(data["compatible"])
        self.assertEqual(material["training_projection"]["fields"]["size_bytes"]["value"], 128)
        control_plane = canonical_json(self.state.get_checkpoint(task["task_id"]))
        for secret in (b'"observed_input"', b'"training_projection"', b'teach-user'):
            self.assertNotIn(secret, control_plane)
        self.assertIsNone(self.sessions[o].head("rule", d.rule_id))
        # A previous valid receipt is not a grant to keep showing a revoked
        # catalog; every new projection read crosses live K01 authorization.
        pin = self.catalogs[o][0]
        self.k._policy = lambda actor, action, target: not (action == "content.read" and target == pin)
        try:
            with self.assertRaises(KnowledgeError):
                self.visible(d, task, gw, "catalog_get")
        finally:
            self.k._policy = None

    def test_taxonomy_classes_roles_modules_only_its_pinned_vocabulary(self):
        n = self.normalizer()
        d = self.create("taxonomy", self.args("taxonomy", up=n))
        o = d.owner
        self.assertNotIn(o + ".operation_preview", [t.tool_id for t in d.descriptor.tools])
        calls = [
            choose(o, "catalog_find", kind="class", mode="available"),
            choose(o, "catalog_get", kind="role", index=2),
            choose(o, "catalog_get", kind="module_field", index=0),
            choose(o, "case_status", sample=0),
        ] + document_plan(d)
        result, task, gw = self.run_script(d, calls)
        self.assertEqual(result.state, "SUCCEEDED", result)
        summary, material = self.visible(d, task, gw, "catalog_find")
        self.assertEqual(summary, {"count": 1, "total": 1, "slots": [0]})
        self.assertEqual(material["entries"][0]["name"], "document.read")
        _, material = self.visible(d, task, gw, "catalog_get")
        self.assertEqual((material["entry"]["name"], material["entry"]["field"]), ("subject", "actor"))

    def test_material_disabled_and_no_held_out_or_arbitrary_values(self):
        o = "normalization"
        d = self.create(o, self.args(o, override={"allow_model_material": False}))
        calls = [choose(o, "catalog_find", kind="lookup", mode="all"),
                 choose(o, "operation_preview", field=4, sample=0, operation="enum"),
                 choose(o, "case_status", sample=15),
                 *document_plan(d)]
        result, task, gw = self.run_script(d, calls)
        self.assertEqual(result.state, "SUCCEEDED", result)
        data, material = self.visible(d, task, gw, "operation_preview")
        self.assertEqual(data["status"], "unavailable")
        self.assertIsNone(material)
        data, material = self.visible(d, task, gw, "catalog_find")
        self.assertEqual(data["count"], 2)
        self.assertIsNone(material)
        row = next(x for c in gw.contexts for x in c.results if x["tool_id"] == o + ".case_status")
        self.assertEqual(row["status"], "rejected")
        t = next(t for t in d.descriptor.tools if t.tool_id == o + ".operation_preview")
        with self.assertRaises(EngineError):
            t.input.check({"field":4, "sample":0, "operation":"python", "value":"injected"}, "schema.invalid")

    def test_actual_k05_bridge_projects_only_real_training_observations(self):
        d, o = self.create("normalization"), "normalization"
        seen = []
        def action(name, **args):
            return {"action":"tool", "tool_id":o+"."+name, "args":args}
        def decide(view):
            seen.append(view)
            h = {row["tool_id"]: row["observation"] for row in view["history"] if "observation" in row}
            if o+".catalog_find" not in h:
                return action("catalog_find",kind="capability",mode="all")
            if o+".catalog_get" not in h:
                self.assertEqual(h[o+".catalog_find"]["material"]["entries"][-1]["name"], "size_bytes")
                return action("catalog_get",kind="capability",index=4)
            if o+".operation_preview" not in h:
                return action("operation_preview",field=4,sample=0,operation="uint-bytes")
            self.assertEqual(h[o+".operation_preview"]["material"]["output"], 128)
            if o+".case_status" not in h:
                return action("case_status",sample=0)
            if o+".inspect" not in h:
                return action("inspect")
            if o+".catalog" not in h:
                return action("catalog")
            if o+".draft" not in h:
                r = document_rule(d, inspect=h[o+".inspect"]["material"], catalog=h[o+".catalog"]["material"])
                return {"action":"propose","tool_id":o+".draft","args":{"slot":0},"rule":r}
            if o+".explain" not in h:
                return action("explain",sample=0,slot=0)
            self.assertEqual(h[o+".explain"]["data"]["outcome"], "normalized")
            if o+".test" not in h:
                return action("test",slot=0)
            if o+".stage" not in h:
                return action("stage",slot=0)
            return {"action":"finish","slot":0}
        store = self.enterContext(ResearchMaterial(self.path/"model-private.sqlite", self.scope))
        provider = ResearchScriptProvider(store, decide)
        scheduler = Scheduler(self.state, {"research":1})
        gateway = ModelGateway(self.state, scheduler, providers={"chosen":provider}, context_access=provider.access,
                               platform_admin=True)
        workflow = LocalWorkflow(self.state, scheduler, gateway)
        limit = Limits(1, 16, 2_000_000, 100_000, {"currency":"USD","amount":"0"})
        uid = fixtures.uid
        for dim,key in (("provider","chosen"),("tenant",self.scope["tenant_id"]),("payer","ares")):
            gateway.set_limits(dim,key,limit)
        route = gateway.install_route(RoutePolicy(uid(),o,"chosen",provider.config.model,"community_hosted","ares",
                                                   ("synthetic",),limit))
        task = self.state.create_task(uid(),owner_domain=o,kind=d.task_type,operation_id=uid(),
                                      input_refs=d.task_inputs,goal_criteria=d.goal_criteria)
        tid = task["task_id"]
        task = self.state.transition_task(tid,"READY",expected_revision=task["revision"],operation_id=uid())
        admission = scheduler.start(tid,uid(),expected_revision=task["revision"],operation_id=uid(),ttl_seconds=300)
        store.authorize_task(admission["task_ref"],route,o,synthetic_authorized=True)
        policy = FixturePolicy(self.scope)
        policy.permissions |= {"tool.validate"}
        bridge = ResearchBridge(workflow,store,d,admission,route,provider,policy=policy)
        result = workflow.run_engine(AgentEngine(self.state,d,bridge,policy=policy,
                    limits=EngineLimits(max_model_calls=16,max_tool_calls=16,context_results=16)),tid,admission,max_steps=24)
        self.assertEqual(result.state, "SUCCEEDED", result)
        self.assertEqual(len(seen), 11)
        self.assertTrue(all(s["domain"] == o for s in seen))
        # The local scripted peer receives the actual new tool schemas, but only
        # bounded observations and authorized training, no hidden case values.
        self.assertNotIn(b'"doc-user"', canonical_json(seen))
        self.assertNotIn(b'"frozen"', canonical_json(seen))
        self.assertEqual(len(workflow.reconcile(tid)["calls"]), len(seen))
        self.assertIsNone(self.sessions[o].head("rule", d.rule_id))


if __name__ == "__main__":
    unittest.main()
