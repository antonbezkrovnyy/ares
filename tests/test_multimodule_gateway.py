"""Real K04/K01/F03/F04/K05 Taxonomy 1.1 via localhost ONLY.

The scripted peer reads owner catalog receipts; no external LLM, no target
reconstruction, no direct definition creation, and no publication by the worker.
"""
from copy import deepcopy
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch

from jsonschema import Draft202012Validator

from ares_core.contracts import content_digest
from ares_core.engine import AgentEngine
from ares_core.engine_fixture import FixturePolicy
from ares_core.engine_types import Limits as EngineLimits
from ares_core.gateway import Limits, ModelGateway, RoutePolicy
from ares_core.llm_provider import (LEGACY_RULE_FORMATS, TAXONOMY_MULTI_FORMAT,
                                    response_schema, _materialize)
from ares_core.orchestration import LocalWorkflow
from ares_core.research_gateway import (OpenAIResearchProvider, ResearchBridge, ResearchProviderConfig,
                                        _context_metadata, research_response_schema)
from ares_core.research_material import ResearchMaterial
from ares_core.scheduler import Scheduler

import test_multimodule_research as modules
from test_research_gateway import Peer, response, KEY, MODEL

uid = modules.uid


def tool(name, **args):
    return {"action":"tool","tool_id":"taxonomy."+name,"args":args}


def observed(view, name, **args):
    for h in reversed(view["history"]):
        if (h.get("tool_id") == "taxonomy."+name and h.get("observation",{}).get("status")=="success"
                and all(h["args"].get(k)==v for k,v in args.items())):
            return h["observation"]
    return None


def decide(view, *, forged_ref=False, omit_attachment=False, wrong_binding=False):
    """No expected rule imported: the peer uses only actual visible catalog entries."""
    assert view["rule_format"] == TAXONOMY_MULTI_FORMAT and view["domain"]=="taxonomy"
    if not observed(view,"catalog_find",kind="module"):
        return tool("catalog_find",kind="module",mode="all")
    indices=observed(view,"catalog_find",kind="module")["data"]["slots"]
    if not observed(view,"catalog_get",kind="class",index=0):
        return tool("catalog_get",kind="class",index=0)
    cls=observed(view,"catalog_get",kind="class",index=0)["material"]["entry"]
    for i in indices:
        if not observed(view,"catalog_get",kind="module",index=i):
            return tool("catalog_get",kind="module",index=i)
    if not observed(view,"draft",slot=0):
        attachments=[deepcopy(observed(view,"catalog_get",kind="module",index=i)["material"]["entry"]["attachment"])
                     for i in indices]
        assert len(attachments)==2
        if forged_ref: attachments[0]["module_ref"]["digest"]="c"*64
        if omit_attachment: attachments.pop()
        if wrong_binding: attachments[0]["bindings"][0]["field"]="unknown.source.field"
        rule={"class_id":cls["class_id"],"class_version":cls["class_version"],
              "condition":cls["condition"],"core":cls["roles"],"modules":attachments}
        return {"action":"propose","tool_id":"taxonomy.draft","args":{"slot":0},"rule":rule}
    if not observed(view,"preview",slot=0):
        return tool("preview",slot=0)
    if not observed(view,"test",slot=0):
        assert observed(view,"preview",slot=0)["data"]["training_fit"]
        return tool("test",slot=0)
    assert observed(view,"test",slot=0)["data"]["passed"]
    if not observed(view,"stage",slot=0):
        return tool("stage",slot=0)
    return {"action":"finish","slot":0}


class MultiModuleGatewayTests(unittest.TestCase):
    setUp=modules.MultiModuleResearch.setUp
    bootstrap=modules.MultiModuleResearch.bootstrap
    gate=modules.MultiModuleResearch.gate
    stage_module=modules.MultiModuleResearch.stage_module
    published_modules=modules.MultiModuleResearch.published_modules
    source=modules.MultiModuleResearch.source
    create=modules.MultiModuleResearch.create

    def wire(self, callback, *, opt_in=True, override=None, tag="gw"):
        defs,pins=self.published_modules()
        expected,args=self.source(tag,defs,pins)
        domain=self.create("taxonomy",args)
        peer=Peer(lambda view:response(callback(view))); self.addCleanup(peer.close)
        self.enterContext(patch.dict(os.environ,{"ARES_K05_TEST_ONLY":KEY}))
        material=self.enterContext(ResearchMaterial(self.path/(tag+"-model.sqlite"),self.scope))
        fmt=(*LEGACY_RULE_FORMATS,TAXONOMY_MULTI_FORMAT) if opt_in else LEGACY_RULE_FORMATS
        cfg=ResearchProviderConfig(peer.endpoint,MODEL,"ARES_K05_TEST_ONLY","customer_local",
                                  "customer","USD","0","0",10,True,supported_rule_formats=fmt)
        provider=OpenAIResearchProvider(cfg,material,allowed_endpoints=(peer.endpoint,))
        scheduler=Scheduler(self.state,{"research":2})
        gateway=ModelGateway(self.state,scheduler,providers={"local":provider},
                             context_access=provider.access,platform_admin=True)
        workflow=LocalWorkflow(self.state,scheduler,gateway)
        lim=Limits(1,16,3_000_000,65_536,{"currency":"USD","amount":"1"})
        for dim,key in (("provider","local"),("tenant",self.scope["tenant_id"]),("payer","customer")):
            gateway.set_limits(dim,key,lim)
        route=gateway.install_route(RoutePolicy(uid(),"taxonomy","local",MODEL,"customer_local","customer",
                                                ("synthetic",),lim,customer_authorized=True))
        task=self.state.create_task(uid(),owner_domain="taxonomy",kind=domain.task_type,operation_id=uid(),
                                    input_refs=domain.task_inputs,goal_criteria=domain.goal_criteria)
        task=self.state.transition_task(task["task_id"],"READY",expected_revision=task["revision"],operation_id=uid())
        adm=scheduler.start(task["task_id"],uid(),expected_revision=task["revision"],
                            operation_id=uid(),ttl_seconds=300)
        material.authorize_task(adm["task_ref"],route,"taxonomy",synthetic_authorized=True)
        pol=FixturePolicy(self.scope); pol.permissions|={"tool.validate"}
        if override is not None:
            override=override(domain.proposal_context(None))
        bridge=ResearchBridge(workflow,material,domain,adm,route,provider,authoring=override,policy=pol,
                              max_input_tokens=262144,max_output_tokens=2048)
        result=workflow.run_engine(AgentEngine(self.state,domain,bridge,policy=pol,
            limits=EngineLimits(max_model_calls=16,max_tool_calls=16,context_results=16)),
            task["task_id"],adm,max_steps=16)
        return result,peer,domain,expected,workflow.reconcile(task["task_id"]),material

    def test_version_pinned_multi_mapping_via_real_loopback_and_no_publish(self):
        result,peer,domain,expected,ledger,_=self.wire(decide)
        self.assertEqual(result.state,"SUCCEEDED",result)
        self.assertEqual(domain.candidate_rule,expected)
        self.assertIsNone(self.sessions["taxonomy"].head("rule",expected["id"]))
        self.assertTrue(domain.registry_ref)
        first=json.dumps(peer.payloads[0])
        for m in expected["modules"]:
            self.assertNotIn(m["module_ref"]["digest"],first)
            self.assertNotIn(m["module_ref"]["id"],first)
        self.assertIn("ares.taxonomy/1.1.0",first)
        self.assertIn("existing independent module definitions",peer.payloads[0]["messages"][0]["content"])
        for payload in peer.payloads:
            wire=payload["response_format"]["json_schema"]
            self.assertEqual(wire["name"],"ares_research_taxonomy_v11")
            self.assertTrue(wire["strict"])
            self.assertNotIn("frozen-actor",json.dumps(payload))
            self.assertNotIn("frozen-object",json.dumps(payload))
            self.assertNotIn("module_refs",json.dumps(payload["messages"][1]))
        # Every actual module digest appears only after explicit catalog get.
        for m in expected["modules"]:
            self.assertTrue(any(m["module_ref"]["digest"] in json.dumps(p) for p in peer.payloads[1:]))
        self.assertEqual(len(ledger["calls"]),len(peer.payloads))
        self.assertTrue(all(r["state"]=="settled" for r in ledger["calls"]))

    def test_legacy_route_rejects_multi_before_f04_and_http(self):
        result,peer,domain,expected,ledger,_=self.wire(decide,opt_in=False)
        self.assertEqual((result.state,result.reason_code),("BLOCKED","schema.unsupported"))
        self.assertEqual(peer.payloads,[])
        self.assertEqual(ledger["calls"],[])
        self.assertIsNone(domain.registry_ref)
        self.assertIsNone(self.sessions["taxonomy"].head("rule",expected["id"]))

    def test_constructor_cannot_downgrade_owner_pin_before_dispatch(self):
        def downgrade(context):
            c=deepcopy(context); c.pop("module_refs"); c["rule_format"]="ares.taxonomy/1.0.0"; return c
        result,peer,domain,_,ledger,_=self.wire(decide,override=downgrade)
        self.assertEqual((result.state,result.reason_code),("BLOCKED","schema.unsupported"))
        self.assertEqual((peer.payloads,ledger["calls"]),([],[]))
        self.assertIsNone(domain.registry_ref)

    def test_forged_ref_is_settled_rejection_not_bound_or_published(self):
        def forged(view):
            if view.get("issue_code"): return {"action":"defer","reason":"missing_dependency"}
            return decide(view,forged_ref=True)
        result,peer,domain,expected,ledger,_=self.wire(forged)
        self.assertIn(result.state,("BLOCKED","WAIT_INPUT"))
        self.assertTrue(peer.payloads)
        self.assertIsNone(domain.registry_ref)
        self.assertIsNone(self.sessions["taxonomy"].head("rule",expected["id"]))
        self.assertTrue(all(r["state"]=="settled" for r in ledger["calls"]))


class VersionedSchemaTests(unittest.TestCase):
    def test_exact_legacy_schema_digests(self):
        self.assertEqual([content_digest(response_schema(d)) for d in ("parser","normalization","taxonomy")],
                         ["892e5abef3f2444cf998dd34ca64040b40a41aae1b838ce3fec8e871bb5a987b",
                          "8a095c136538fb53a0c4d3d6a26d3d2331bdd093ef04b8579faffdeae939e404",
                          "9f1ae2bfb688a074d9bb1838cc50939e8e1ce122cf7406c5d54049d858affb02"])
        self.assertEqual(response_schema("taxonomy"),response_schema("taxonomy",rule_format="ares.taxonomy/1.0.0"))
        with self.assertRaises(ValueError):
            response_schema("parser",rule_format= TAXONOMY_MULTI_FORMAT)

    def test_multi_exact_refs_no_omission_duplicate_or_fabricated_binding(self):
        from ares_core.domains import demo_rules
        from ares_core.domains.rules import ref
        n=demo_rules().to_dict()["normalizers"][0]
        defs=modules.definitions()
        ctx={"domain":"taxonomy","rule_format":TAXONOMY_MULTI_FORMAT,"rule_id":"native.mapping",
             "version":"1.0.0","upstream":n,"module_refs":[ref(d) for d in defs]}
        wire={"class_id":"document.read","class_version":"1.0.0","condition":{"field":"action","equals":"read"},
              "core":{"event_time":"event_time","action":"action","subject":"actor","object":"document"},
              "modules":[{"module_ref":ref(defs[0]),"required":True,"bindings":[{"slot":"size","field":"size_bytes"}]},
                         {"module_ref":ref(defs[1]),"required":False,"bindings":[{"slot":"amount","field":"size_bytes"},
                                                                            {"slot":"indication","field":"action"}]}]}
        def result(w): return {"decision":{"kind":"candidate","rule":w}}
        good=_materialize(ctx,result(wire))["rule"]
        self.assertEqual(good["format"],TAXONOMY_MULTI_FORMAT)
        self.assertEqual(good["normalization"],ref(n))
        self.assertEqual(good["modules"],wire["modules"])
        for mutate in (
            lambda w:w["modules"].pop(),
            lambda w:w["modules"].append(deepcopy(w["modules"][0])),
            lambda w:w["modules"].reverse(),
            lambda w:w["modules"][0]["module_ref"].update(digest="a"*64),
            lambda w:w["modules"][0]["bindings"][0].update(field="made.up"),
            lambda w:w["modules"][0].update(definition={"arbitrary":"not allowed"}),
            lambda w:w.update(module={"id":"legacy","version":"1.0.0","fields":[]}),
        ):
            bad=deepcopy(wire);mutate(bad)
            with self.assertRaises(ValueError): _materialize(ctx,result(bad))
        legacy={k:v for k,v in ctx.items() if k not in {"module_refs","rule_format"}}
        with self.assertRaises(ValueError): _materialize(legacy,result(wire))
