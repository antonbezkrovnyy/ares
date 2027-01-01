"""Scoped Parser asset K05/F04 actual HTTP loopback; never external."""
import copy,json,os,unittest
from unittest.mock import patch
from ares_core.domains.rules import ref
from ares_core.domains.parser_graph import COMPONENT_FORMAT,GRAPH_FORMAT
from ares_core.engine import AgentEngine
from ares_core.engine_fixture import FixturePolicy
from ares_core.engine_types import Limits as EngineLimits
from ares_core.gateway import Limits,ModelGateway,RoutePolicy
from ares_core.llm_provider import LEGACY_RULE_FORMATS,ProposalError,response_schema
from ares_core.orchestration import LocalWorkflow
from ares_core.research_gateway import ResearchBridge,OpenAIResearchProvider,ResearchProviderConfig
from ares_core.research_material import ResearchMaterial
from ares_core.scheduler import Scheduler
from ares_core.parser_asset_wire import materialize,native_to_wire
from ares_core.parser_graph_knowledge import limits_dict
import test_parser_component_research as components
import test_parser_graph_research as graph
from test_research_gateway import Peer,response,MODEL,KEY

def obs(view,prefix,name,**args):
    for h in reversed(view["history"]):
        if h.get("tool_id")==prefix+"."+name and h.get("observation",{}).get("status")=="success" and all(
                h["args"].get(k)==v for k,v in args.items()):return h["observation"]
    return None
def tool(prefix,name,**args):return {"action":"tool","tool_id":prefix+"."+name,"args":args}
def proposal(prefix,wire,slot=0,base=None):
    return {"action":"propose","tool_id":prefix+(".draft" if base is None else ".repair"),
            "args":{"slot":slot} if base is None else {"slot":slot,"base":base},"rule":wire}

def component_peer(view):
    p="parser.component";assert view["rule_format"]==COMPONENT_FORMAT
    if not obs(view,p,"inspect"):return tool(p,"inspect")
    if not obs(view,p,"search",mode="approved"):return tool(p,"search",mode="approved")
    material=obs(view,p,"inspect")["material"]
    assert material["target_kind"]=="atom" and material["training"][0]["raw"].isdigit()
    broad={"description":"Observed reusable lexical measurement","matcher":{"kind":"token"}}
    if not obs(view,p,"draft",slot=0):return proposal(p,broad)
    first=obs(view,p,"test",target="draft",slot=0)
    if not first:return tool(p,"test",target="draft",slot=0)
    assert not first["data"]["passed"]
    repaired={**broad,"matcher":{"kind":"uint"}}
    if not obs(view,p,"repair",slot=1):return proposal(p,repaired,1,0)
    check=obs(view,p,"test",target="draft",slot=1)
    if not check:return tool(p,"test",target="draft",slot=1)
    assert check["data"]["passed"]
    if not obs(view,p,"stage",slot=1):return tool(p,"stage",slot=1)
    return {"action":"finish","target":"draft","slot":1}

def graph_peer(view,*,invent=False):
    p="parser.graph";assert view["rule_format"]==GRAPH_FORMAT
    if view.get("issue_code"):return {"action":"defer","reason":"insufficient_information"}
    if not obs(view,p,"inspect"):return tool(p,"inspect")
    if not obs(view,p,"search",mode="children"):return tool(p,"search",mode="children")
    hits=obs(view,p,"search",mode="children")["material"]["hits"]
    frame=next(x for x in hits if x["ref"]["id"]=="invoice.frame");slot=frame["slot"]
    if not obs(view,p,"read",target="child",slot=slot):return tool(p,"read",target="child",slot=slot)
    definition=obs(view,p,"read",target="child",slot=slot)["material"]["definition"]
    teaching=obs(view,p,"inspect")["material"]["training"][0];exact=ref(definition)
    if invent:exact["digest"]="f"*64
    doc=json.loads(teaching["raw"][3:]);captures=teaching["expected"]["captures"]
    columns=[k for k,v in sorted(captures.items(),key=lambda x:doc["data"].split(",").index(x[1]["value"]))]
    body={"captures":[{"name":k,"key":k,"required":True} for k in captures],
          "graph":{"layers":[{"id":"frame","source":{"kind":"raw"},"operation":{"kind":"component","component_ref":exact}},
             {"id":"json","source":{"kind":"layer","layer":"frame","pointer":"/payload"},"operation":{"kind":"json","root":"object"}},
             {"id":"csv","source":{"kind":"layer","layer":"json","pointer":"/data"},
              "operation":{"kind":"csv","delimiter":",","quote":"\"","columns":columns}}],
             "exports":[{"key":k,"layer":"csv","pointer":"/"+k} for k in sorted(captures)],
             "selectors":[{"layer":"json","pointer":"/family","value":doc["family"]}],"unmapped":"allow"}}
    if not obs(view,p,"draft",slot=0):return proposal(p,body)
    check=obs(view,p,"test",target="draft",slot=0)
    if not check:return tool(p,"test",target="draft",slot=0)
    assert check["data"]["passed"]
    if not obs(view,p,"stage",slot=0):return tool(p,"stage",slot=0)
    return {"action":"finish","target":"draft","slot":0}

class GatewayHarness:
    def wire(self,d,callback,formats=None,override=None):
        peer=Peer(lambda view:response(callback(view)));self.addCleanup(peer.close)
        self.enterContext(patch.dict(os.environ,{"ARES_K05_TEST_ONLY":KEY}))
        private=self.enterContext(ResearchMaterial(self.path/(d.rule_id+"-model.sqlite"),self.scope))
        formats=(*LEGACY_RULE_FORMATS,d.rule_format) if formats is None else formats
        config=ResearchProviderConfig(peer.endpoint,MODEL,"ARES_K05_TEST_ONLY","customer_local","customer","USD","0","0",10,True,supported_rule_formats=formats)
        provider=OpenAIResearchProvider(config,private,allowed_endpoints=(peer.endpoint,))
        scheduler=Scheduler(self.state,{"research":2})
        gateway=ModelGateway(self.state,scheduler,providers={"local":provider},context_access=provider.access,platform_admin=True)
        workflow=LocalWorkflow(self.state,scheduler,gateway)
        lim=Limits(1,16,3_000_000,65_536,{"currency":"USD","amount":"1"})
        for dim,key in (("provider","local"),("tenant",self.scope["tenant_id"]),("payer","customer")):gateway.set_limits(dim,key,lim)
        route=gateway.install_route(RoutePolicy(components.uid(),"parser","local",MODEL,"customer_local","customer",("synthetic",),lim,customer_authorized=True))
        t=self.state.create_task(components.uid(),owner_domain="parser",kind=d.task_type,operation_id=components.uid(),input_refs=d.task_inputs,goal_criteria=d.goal_criteria)
        t=self.state.transition_task(t["task_id"],"READY",expected_revision=t["revision"],operation_id=components.uid())
        a=scheduler.start(t["task_id"],components.uid(),expected_revision=t["revision"],operation_id=components.uid(),ttl_seconds=300)
        private.authorize_task(a["task_ref"],route,"parser",synthetic_authorized=True)
        policy=FixturePolicy(self.scope);policy.permissions|={"tool.validate"}
        authoring=override(d.proposal_context(None)) if override else None
        bridge=ResearchBridge(workflow,private,d,a,route,provider,authoring=authoring,policy=policy,max_input_tokens=262144,max_output_tokens=2048)
        r=workflow.run_engine(AgentEngine(self.state,d,bridge,policy=policy,limits=EngineLimits(max_model_calls=16,max_tool_calls=16,context_results=16)),t["task_id"],a,max_steps=16)
        return r,peer,t["task_id"],workflow.reconcile(t["task_id"])

class ComponentGatewayTests(GatewayHarness,unittest.TestCase):
    setUp=components.ComponentResearchTests.setUp;gate=components.ComponentResearchTests.gate
    document=components.ComponentResearchTests.document;args=components.ComponentResearchTests.args;domain=components.ComponentResearchTests.domain
    def test_actual_component_failed_control_repair_only_stage(self):
        d=self.domain(self.args());r,peer,tid,ledger=self.wire(d,component_peer)
        self.assertEqual(r.state,"SUCCEEDED",r);self.assertIsNone(d.candidate_for_slot(tid,0));self.assertIsNotNone(d.candidate_for_slot(tid,1))
        self.assertIsNone(self.writer.head("component",d.rule_id));self.assertTrue(all(x["state"]=="settled" for x in ledger["calls"]))
        self.assertEqual(len(peer.payloads),len(ledger["calls"]))
        for payload in peer.payloads:
            view=json.loads(payload["messages"][1]["content"]);self.assertEqual(view["rule_format"],COMPONENT_FORMAT)
            self.assertTrue(all(t["name"].startswith("parser.component.") for t in view["tools"]))
            self.assertNotIn("HELD_OUT_ONLY",json.dumps(payload));self.assertNotIn("294",json.dumps(view))
    def test_unsupported_route_before_dispatch(self):
        d=self.domain(self.args());r,peer,_,ledger=self.wire(d,component_peer,formats=LEGACY_RULE_FORMATS)
        self.assertEqual((r.state,r.reason_code),("BLOCKED","schema.unsupported"));self.assertEqual((peer.payloads,ledger["calls"]),([],[]))
    def test_synthetic_auth_before_dispatch(self):
        args=self.args("local.only");args["synthetic_authorized"]=False;d=self.domain(args)
        r,peer,_,ledger=self.wire(d,component_peer)
        self.assertEqual((r.state,r.reason_code),("BLOCKED","policy.denied"));self.assertEqual((peer.payloads,ledger["calls"]),([],[]))
    def test_owner_limit_override_denied_before_dispatch(self):
        d=self.domain(self.args())
        def override(value):value["graph_limits"]["max_work"]+=1;return value
        r,peer,_,ledger=self.wire(d,component_peer,override=override)
        self.assertEqual((r.state,r.reason_code),("BLOCKED","schema.unsupported"));self.assertEqual((peer.payloads,ledger["calls"]),([],[]))

class GraphGatewayTests(GatewayHarness,unittest.TestCase):
    setUp=graph.GraphResearchTests.setUp;gate=graph.GraphResearchTests.gate;run_script=graph.GraphResearchTests.run_script
    approve=graph.GraphResearchTests.approve;component=graph.GraphResearchTests.component;components=graph.GraphResearchTests.components
    args=graph.GraphResearchTests.args;domain=graph.GraphResearchTests.domain
    def test_actual_graph_from_exact_discovered_component(self):
        children=self.components();d=self.domain(self.args("invoice.graph","invoice",children));r,peer,tid,ledger=self.wire(d,graph_peer)
        self.assertEqual(r.state,"SUCCEEDED",r);pin=self.writer.resolve_version(d.candidate_for_slot(tid,0))
        body=self.writer.read_candidate(pin)["content"];self.assertEqual(body["execution_limits"],limits_dict(graph.LIMITS))
        self.assertEqual(self.writer.read_candidate(pin)["dependencies"],[children[-1]])
        self.assertIsNone(self.writer.head("rule",d.rule_id));self.assertTrue(all(x["state"]=="settled" for x in ledger["calls"]))
        for payload in peer.payloads:
            view=json.loads(payload["messages"][1]["content"]);self.assertEqual(view["rule_format"],GRAPH_FORMAT)
            self.assertNotIn("HELDOUT_ITEM_741",json.dumps(payload));self.assertTrue(all(t["name"].startswith("parser.graph.") for t in view["tools"]))
    def test_invented_reference_settled_invalid_no_candidate(self):
        children=self.components();d=self.domain(self.args("invoice.graph","invoice",children));r,peer,tid,ledger=self.wire(d,lambda v:graph_peer(v,invent=True))
        self.assertIn(r.state,("BLOCKED","WAIT_INPUT"));self.assertTrue(all(x["state"]=="settled" for x in ledger["calls"]))
        self.assertTrue(peer.payloads);self.assertIsNone(d.candidate_for_slot(tid,0))

class WireTests(unittest.TestCase):
    def test_regular_ast_roundtrip_no_arbitrary_or_reused_nodes(self):
        c={"domain":"parser","rule_id":"atom.regular","version":"1.0.0","upstream":None,"rule_format":COMPONENT_FORMAT,
           "component_kind":"atom","graph_limits":limits_dict(components.LIMITS),"component_refs":[]}
        body={"description":"Bounded regular lexical atom","matcher":{"kind":"regular","nodes":[
            {"op":"class","ranges":[{"lo":48,"hi":57}]},{"op":"literal","value":"x"},{"op":"seq","items":[1,0]}]}}
        native=materialize(c,body);self.assertEqual(materialize(c,native_to_wire(c,native)),native)
        for mutate in (lambda b:b["matcher"]["nodes"][-1].update(items=[0,0]),lambda b:b["matcher"]["nodes"][-1].update(items=[0,2]),
                       lambda b:b["matcher"].update(expression="unsafe regex"),lambda b:b.update(id="foreign")):
            bad=copy.deepcopy(body);mutate(bad)
            with self.assertRaises(ValueError):materialize(c,bad)
        for fmt in (COMPONENT_FORMAT,GRAPH_FORMAT):
            with self.assertRaises(ProposalError):response_schema("parser",rule_format=fmt)
