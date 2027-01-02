"""Separate actual module authoring route with localhost K05, real owner evidence.

No external model and no worker publication. The loopback peer derives its
hypothesis from authorized semantic teaching, not imported candidate answers.
"""
from copy import deepcopy
import json
import os
import unittest
from unittest.mock import patch

from jsonschema import Draft202012Validator

from ares_core.contracts import content_digest
from ares_core.engine import AgentEngine
from ares_core.engine_fixture import FixturePolicy
from ares_core.engine_types import Limits as EngineLimits
from ares_core.gateway import Limits, ModelGateway, RoutePolicy
from ares_core.llm_provider import (LEGACY_RULE_FORMATS, TAXONOMY_MULTI_FORMAT, TAXONOMY_MODULE_FORMAT,
                                   _materialize, response_schema)
from ares_core.orchestration import LocalWorkflow
from ares_core.research_gateway import ResearchBridge, OpenAIResearchProvider, ResearchProviderConfig
from ares_core.research_material import ResearchMaterial
from ares_core.scheduler import Scheduler

import test_module_research as author
from test_research_gateway import Peer, response, MODEL, KEY

uid = author.uid


def tool(name, **args):
    return {"action":"tool","tool_id":"taxonomy.module."+name,"args":args}


def obs(view, name, **args):
    for h in reversed(view["history"]):
        if (h.get("tool_id") == "taxonomy.module."+name and h.get("observation",{}).get("status")=="success"
                and all(h["args"].get(k)==v for k,v in args.items())):
            return h["observation"]
    return None


def propose(slot, wire, base=None):
    return {"action":"propose","tool_id":"taxonomy.module."+("draft" if base is None else "repair"),
            "args":{"slot":slot} if base is None else {"slot":slot,"base":base},"rule":wire}


def choose(view, *, tamper_slots=False):
    assert view["domain"]=="taxonomy" and view["rule_format"]==TAXONOMY_MODULE_FORMAT
    if not obs(view,"inspect"):
        return tool("inspect")
    if not obs(view,"search",mode="approved"):
        return tool("search",mode="approved")
    hits=obs(view,"search",mode="approved")["data"]["slots"]
    if hits:
        catalog=hits[0]
        if not obs(view,"read",slot=catalog):
            return tool("read",slot=catalog)
        checked=obs(view,"test",target="catalog",slot=catalog)
        if not checked:
            return tool("test",target="catalog",slot=catalog)
        assert checked["data"]["passed"]
        return {"action":"finish","target":"catalog","slot":catalog}

    material=obs(view,"inspect")["material"]
    slots=deepcopy(material["semantic_slots"])
    positive=next(t for t in material["training"] if t["expected"]["status"]=="applied")
    negative=next(t for t in material["training"] if t["expected"]["status"]=="not_applicable")
    outname,value=next(iter(positive["expected"]["fields"].items()))
    # Derive one source-independent output binding directly from actual abstract
    # teaching semantics, not native reference definitions or frozen controls.
    source_slot,=[k for k,v in positive["slots"].items() if v.get("value")==value]
    differing,=[k for k,v in positive["slots"].items() if k!=source_slot
                  and v.get("value")!=negative["slots"].get(k,{}).get("value")]
    wire={"description":"Observed measurement for the owner-defined semantic purpose.",
          "slots":slots,"fields":[{"name":outname,"slot":source_slot,"required":True,
                                  "description":"Observed measurement."}],"applicability":{"all_of":[]}}
    if tamper_slots:
        wire["slots"][0]["name"]="invented.slot"
    if not obs(view,"draft",slot=0):
        return propose(0,wire)
    if not obs(view,"preview",target="draft",slot=0,sample=1):
        return tool("preview",target="draft",slot=0,sample=1)
    first=obs(view,"test",target="draft",slot=0)
    if not first:
        return tool("test",target="draft",slot=0)
    assert not first["data"]["passed"]
    # This is a deliberately too-broad initial draft. Repair uses the actual
    # differing teaching slot and independently observed failed control, not
    # a hidden target answer or a mandated sequence for real agents.
    wire["applicability"]["all_of"]=[{"slot":differing,"op":"equals","value":positive["slots"][differing]["value"]}]
    if not obs(view,"repair",slot=1):
        return propose(1,wire,base=0)
    second=obs(view,"test",target="draft",slot=1)
    if not second:
        return tool("test",target="draft",slot=1)
    assert second["data"]["passed"]
    if not obs(view,"stage",slot=1):
        return tool("stage",slot=1)
    return {"action":"finish","target":"draft","slot":1}


class ModuleAuthoringGatewayTests(unittest.TestCase):
    setUp=author.Authoring.setUp
    bootstrap=author.Authoring.bootstrap
    args=author.Authoring.args
    create=author.Authoring.create
    normalizer=author.Authoring.normalizer
    run_script=author.Authoring.run_script
    gate=author.Authoring.gate
    make_args=author.Authoring.make_args
    domain=author.Authoring.domain
    proposal=author.Authoring.proposal
    successful_author=author.Authoring.successful_author
    call=author.Authoring.call
    bind=author.Authoring.bind
    finish=author.Authoring.finish
    publish=author.Authoring.publish

    def wire(self,d,callback,*,formats=None,override=None,feedback=False):
        peer=Peer(lambda view:response(callback(view)));self.addCleanup(peer.close)
        self.enterContext(patch.dict(os.environ,{"ARES_K05_TEST_ONLY":KEY}))
        material=self.enterContext(ResearchMaterial(self.path/(d.rule_id+"-model.sqlite"),self.scope))
        formats=(*LEGACY_RULE_FORMATS,TAXONOMY_MODULE_FORMAT) if formats is None else formats
        config=ResearchProviderConfig(peer.endpoint,MODEL,"ARES_K05_TEST_ONLY","customer_local",
                                     "customer","USD","0","0",10,True,supported_rule_formats=formats)
        provider=OpenAIResearchProvider(config,material,allowed_endpoints=(peer.endpoint,))
        scheduler=Scheduler(self.state,{"research":2})
        gateway=ModelGateway(self.state,scheduler,providers={"local":provider},
                             context_access=provider.access,platform_admin=True)
        workflow=LocalWorkflow(self.state,scheduler,gateway)
        lim=Limits(1,16,3_000_000,65_536,{"currency":"USD","amount":"1"})
        for dim,key in (("provider","local"),("tenant",self.scope["tenant_id"]),("payer","customer")):
            gateway.set_limits(dim,key,lim)
        route=gateway.install_route(RoutePolicy(uid(),"taxonomy","local",MODEL,"customer_local","customer",
                                               ("synthetic",),lim,customer_authorized=True))
        t=self.state.create_task(uid(),owner_domain="taxonomy",kind=d.task_type,operation_id=uid(),
                                 input_refs=d.task_inputs,goal_criteria=d.goal_criteria)
        t=self.state.transition_task(t["task_id"],"READY",expected_revision=t["revision"],operation_id=uid())
        a=scheduler.start(t["task_id"],uid(),expected_revision=t["revision"],operation_id=uid(),ttl_seconds=300)
        material.authorize_task(a["task_ref"],route,"taxonomy",synthetic_authorized=True)
        policy=FixturePolicy(self.scope);policy.permissions|={"tool.validate"}
        if feedback:policy.permissions|={"taxonomy.feedback.read","taxonomy.feedback.write"}
        authoring=override(d.proposal_context(None)) if override else None
        bridge=ResearchBridge(workflow,material,d,a,route,provider,authoring=authoring,policy=policy,
                              max_input_tokens=262144,max_output_tokens=2048)
        r=workflow.run_engine(AgentEngine(self.state,d,bridge,policy=policy,
                              limits=EngineLimits(max_model_calls=16,max_tool_calls=16,context_results=16)),
                              t["task_id"],a,max_steps=16)
        return r,peer,t["task_id"],workflow.reconcile(t["task_id"])

    def test_actual_module_authoring_failed_control_repair_stage_only(self):
        up=self.normalizer()
        args=self.make_args(up)
        domain=self.domain(args)
        result,peer,tid,ledger=self.wire(domain,choose)
        self.assertEqual(result.state,"SUCCEEDED",result)
        self.assertIsNone(domain.candidate_for_slot(tid,0,target="draft"))
        pinned=domain.candidate_for_slot(tid,1,target="draft")
        self.assertIsNotNone(pinned)
        rec=self.sessions["taxonomy"].read_candidate(self.sessions["taxonomy"].resolve_version(pinned))
        rule=rec["content"]
        expected=self.proposal(args)
        # Descriptions are authored by the peer, not an imported answer. The
        # semantic contract and exact identity match the owner's independent goal.
        for key in ("format","id","version","slots","applicability"):
            self.assertEqual(rule[key],expected[key])
        self.assertEqual({k:v for k,v in rule["fields"][0].items() if k!="description"},
                         {k:v for k,v in expected["fields"][0].items() if k!="description"})
        self.assertIsNone(self.sessions["taxonomy"].head("dictionary",domain.rule_id))
        self.assertEqual(len(peer.payloads),len(ledger["calls"]))
        self.assertTrue(all(x["state"]=="settled" for x in ledger["calls"]))
        first=json.dumps(peer.payloads[0]["messages"][1])
        self.assertNotIn("semantic_slots",first)
        for payload in peer.payloads:
            view=json.loads(payload["messages"][1]["content"])
            self.assertEqual(view["rule_format"],TAXONOMY_MODULE_FORMAT)
            self.assertTrue(all(t["name"].startswith("taxonomy.module.") or t["name"] in {"taxonomy.report_feedback", "taxonomy.list_open_feedback", "taxonomy.get_feedback"} for t in view["tools"]))
            self.assertEqual(payload["response_format"]["json_schema"]["name"],"ares_research_taxonomy_module_v10")
            self.assertNotIn("teach-user",json.dumps(payload))
            self.assertNotIn("size_bytes",json.dumps(payload))
            self.assertNotIn("2048",json.dumps(view))
        self.assertTrue(any("semantic_slots" in json.dumps(p["messages"][1]) for p in peer.payloads[1:]))

    def test_legacy_and_multimodule_mapping_route_cannot_author_module(self):
        up=self.normalizer();domain=self.domain(self.make_args(up))
        r,peer,_,ledger=self.wire(domain,choose,formats=(*LEGACY_RULE_FORMATS,TAXONOMY_MULTI_FORMAT))
        self.assertEqual((r.state,r.reason_code),("BLOCKED","schema.unsupported"))
        self.assertEqual((peer.payloads,ledger["calls"]),([],[]))

    def test_model_grant_alone_never_overrides_local_only_module_material(self):
        up=self.normalizer();domain=self.domain(self.make_args(up,synthetic=False))
        r,peer,_,ledger=self.wire(domain,choose)
        self.assertEqual((r.state,r.reason_code),("BLOCKED","policy.denied"))
        self.assertEqual((peer.payloads,ledger["calls"]),([],[]))

    def test_override_semantic_slots_denied_before_dispatch(self):
        up=self.normalizer();domain=self.domain(self.make_args(up))
        def override(context):
            value=deepcopy(context);value["semantic_slots"][0]["name"]="invented.slot";return value
        r,peer,_,ledger=self.wire(domain,choose,override=override)
        self.assertEqual((r.state,r.reason_code),("BLOCKED","schema.unsupported"))
        self.assertEqual((peer.payloads,ledger["calls"]),([],[]))

    def test_invented_semantic_slot_is_known_invalid_not_a_definition(self):
        up=self.normalizer();domain=self.domain(self.make_args(up))
        def invalid(view):
            if view.get("issue_code"):return {"action":"defer","reason":"insufficient_information"}
            return choose(view,tamper_slots=True)
        r,peer,tid,ledger=self.wire(domain,invalid)
        self.assertIn(r.state,("BLOCKED","WAIT_INPUT"))
        self.assertTrue(peer.payloads)
        self.assertTrue(all(row["state"]=="settled" for row in ledger["calls"]))
        self.assertIsNone(domain.candidate_for_slot(tid,0,target="draft"))
        self.assertIsNone(self.sessions["taxonomy"].head("dictionary",domain.rule_id))

    def test_real_reuse_catalog_finish_no_duplicate_definition(self):
        up=self.normalizer()
        _,_,_,_,pin=self.successful_author(up)
        alias=self.domain(self.make_args(up,target="module.reuse-loopback",reuse=[pin],export=[pin]))
        result,peer,tid,ledger=self.wire(alias,choose)
        self.assertEqual(result.state,"SUCCEEDED",result)
        self.assertIsNotNone(alias.candidate_for_slot(tid,0,target="catalog"))
        self.assertIsNone(alias.candidate_for_slot(tid,0,target="draft"))
        self.assertIsNone(self.sessions["taxonomy"].head("dictionary",alias.rule_id))
        self.assertTrue(all(x["state"]=="settled" for x in ledger["calls"]))


class SeparateModuleWireTests(unittest.TestCase):
    def test_previous_mapping_and_legacy_schemas_identical_module_separate(self):
        self.assertEqual(content_digest(response_schema("taxonomy",rule_format=TAXONOMY_MULTI_FORMAT)),
                         "1d0542da2b46a18572d9a32ddd1333be3e3ecc9fe013e28e8123aae3af637204")
        self.assertEqual(content_digest(response_schema("taxonomy")),
                         "9f1ae2bfb688a074d9bb1838cc50939e8e1ce122cf7406c5d54049d858affb02")
        slots=[{"name":"count","type":"integer","unit":None}]
        c={"domain":"taxonomy","rule_id":"module.native","version":"1.0.0","upstream":None,
           "rule_format":TAXONOMY_MODULE_FORMAT,"semantic_slots":slots}
        wire={"description":"Count measured in source-independent units.","slots":slots,
              "fields":[{"name":"value","slot":"count","required":True,"description":"Value."}],
              "applicability":{"all_of":[{"slot":"count","op":"equals","value":0}]}}
        def submit(w):return {"decision":{"kind":"candidate","rule":w}}
        native=_materialize(c,submit(wire))["rule"]
        self.assertEqual(native["format"],TAXONOMY_MODULE_FORMAT)
        self.assertEqual(native["id"],c["rule_id"])
        self.assertNotIn("normalization",native)
        for mutate in (lambda w:w.update(class_id="document.read"),lambda w:w.update(source="customer-source"),
                       lambda w:w.update(modules=[]),lambda w:w["slots"][0].update(unit="bytes"),
                       lambda w:w["applicability"]["all_of"][0].update(value=True),
                       lambda w:w["fields"][0].update(slot="nonexistent")):
            bad=deepcopy(wire);mutate(bad)
            with self.assertRaises(ValueError):_materialize(c,submit(bad))
        self.assertFalse(Draft202012Validator(response_schema("taxonomy",rule_format=TAXONOMY_MULTI_FORMAT)).is_valid(submit(wire)))
