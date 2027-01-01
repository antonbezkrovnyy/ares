"""Actual localhost K05/F04/F03 typed protected proposal, no real LLM."""
import json,os,unittest
from unittest.mock import patch
from jsonschema import Draft202012Validator
from ares_core.engine import AgentEngine
from ares_core.engine_fixture import FixturePolicy
from ares_core.engine_types import Limits as EngineLimits
from ares_core.gateway import Limits,ModelGateway,RoutePolicy
from ares_core.orchestration import LocalWorkflow
from ares_core.research_gateway import OpenAIResearchProvider,ResearchProviderConfig,ResearchBridge
from ares_core.research_material import ResearchMaterial
from ares_core.research_trace import _turn
from ares_core.scheduler import Scheduler
from ares_core.domains.rules import DomainError
import test_downstream_research as support
from test_research_gateway import Peer,response,KEY,MODEL,uid
class NeighborGatewayTests(unittest.TestCase):
    def setUp(self):
        self.f=support.Research();self.f.setUp();self.addCleanup(self.f.doCleanups)
        self.enterContext(patch.dict(os.environ,{"ARES_K05_TEST_ONLY":KEY}))
    def run_case(self,owner,cap,*,plain=False,withdraw=False):
        f=self.f;up=f.p_ref if owner=="normalization" else f.normalizer()
        dom=f.create(owner,f.args(owner,up=up,override={"typed_requirements":True}))
        action={"action":"propose_requirement","tool_id":owner+".propose_requirement","args":{"slot":0},"requested":cap}
        def answer(view):
            h=view["history"]
            if not h:return response({"action":"tool","tool_id":owner+".inspect","args":{}})
            if len(h)==1:return response({"action":"tool","tool_id":action["tool_id"],"args":{"slot":0}} if plain else action)
            if withdraw and h[-1].get("observation",{}).get("data",{}).get("proposed") is True:
                return response({"action":"tool","tool_id":owner+".withdraw_requirement","args":{"slot":0}})
            return response({"action":"defer","reason":"missing_dependency"})
        peer=Peer(answer);self.addCleanup(peer.close)
        material=self.enterContext(ResearchMaterial(f.path/"neighbor-model.sqlite",f.scope))
        cfg=ResearchProviderConfig(peer.endpoint,MODEL,"ARES_K05_TEST_ONLY","customer_local","customer","USD","0","0",10,True)
        provider=OpenAIResearchProvider(cfg,material,allowed_endpoints=(peer.endpoint,))
        sch=Scheduler(f.state,{"research":2});gw=ModelGateway(f.state,sch,providers={"local":provider},context_access=provider.access,platform_admin=True)
        wf=LocalWorkflow(f.state,sch,gw);limit=Limits(1,16,3_000_000,65536,{"currency":"USD","amount":"1"})
        for dim,key in (("provider","local"),("tenant",f.scope["tenant_id"]),("payer","customer")):gw.set_limits(dim,key,limit)
        route=gw.install_route(RoutePolicy(uid(),owner,"local",MODEL,"customer_local","customer",("synthetic",),limit,customer_authorized=True))
        task=f.state.create_task(uid(),owner_domain=owner,kind=dom.task_type,operation_id=uid(),input_refs=dom.task_inputs,goal_criteria=dom.goal_criteria)
        task=f.state.transition_task(task["task_id"],"READY",expected_revision=task["revision"],operation_id=uid())
        adm=sch.start(task["task_id"],uid(),expected_revision=task["revision"],operation_id=uid(),ttl_seconds=300)
        material.authorize_task(adm["task_ref"],route,owner,synthetic_authorized=True)
        pol=FixturePolicy(f.scope);pol.permissions|={"tool.validate"}
        bridge=ResearchBridge(wf,material,dom,adm,route,provider,policy=pol,max_input_tokens=262144,max_output_tokens=2048)
        result=wf.run_engine(AgentEngine(f.state,dom,bridge,policy=pol,limits=EngineLimits(max_model_calls=8,max_tool_calls=8,context_results=8)),
                             task["task_id"],adm,max_steps=8)
        self.assertEqual(result.state,"WAIT_INPUT");self.assertFalse(f.state.list_requirements(task["task_id"]))
        self.assertTrue(all(c["state"]=="settled" for c in wf.reconcile(task["task_id"])["calls"]))
        return result,peer,dom,task,action
    def test_normalization_proposal_withdrawal(self):
        cap=[{"kind":"extraction.capture","field":"novel_session_id","required":False}]
        r,peer,d,t,action=self.run_case("normalization",cap,withdraw=True)
        self.assertEqual((len(peer.views),r.tool_calls),(4,3))
        schema=peer.payloads[1]["response_format"]["json_schema"]["schema"]
        self.assertTrue(Draft202012Validator(schema).is_valid({"decision":action}))
        self.assertFalse(Draft202012Validator(schema).is_valid({"decision":{"action":"tool","tool_id":action["tool_id"],"args":{"slot":0}}}))
        ref=next(x for x in self.f.state.get_checkpoint(t["task_id"])["checkpoint"]["evidence_refs"] if x["entity"]["kind"]=="requirement_proposal")
        with self.assertRaisesRegex(DomainError,"research.proposal_withdrawn"):d.read_neighbor_proposal(t["task_id"],ref)
        self.assertNotIn("novel_session_id",json.dumps(peer.payloads))
        self.assertNotIn("novel_session_id",json.dumps(_turn("normalization",{"decision":action,"state":"settled","receipt":"success","summary":{"slot":0,"count":1,"proposed":True}},1)))
    def test_taxonomy_proposal_actual_owner_readback(self):
        cap=[{"kind":"semantic.field","field":"region_hint","type":"string","unit":None,"required":True,"canonical":None}]
        r,peer,d,t,_=self.run_case("taxonomy",cap);self.assertEqual(r.tool_calls,2)
        ref=next(x for x in self.f.state.get_checkpoint(t["task_id"])["checkpoint"]["evidence_refs"] if x["entity"]["kind"]=="requirement_proposal")
        self.assertEqual(d.read_neighbor_proposal(t["task_id"],ref)["requested"],cap);self.assertIsNone(d.registry_ref)
    def test_plain_unbound_and_known_local_refusal(self):
        # Each case creates fresh isolated owner state because proposal task
        # paths are bound; plain action does not become a tool invocation.
        cap=[{"kind":"extraction.capture","field":"bytes","required":True}]
        r,p,d,t,a=self.run_case("normalization",cap)
        self.assertEqual(r.tool_calls,1)
        self.assertEqual(p.views[-1]["history"][-1]["local_rejection"],"neighbor.proposal_rejected")
        row=_turn("normalization",{"decision":a,"state":"settled","receipt":"not_applicable","local_rejection":"neighbor.proposal_rejected"},1)
        self.assertEqual(row["local_rejection"],"neighbor.proposal_rejected");self.assertNotIn("invocation_id",row)
