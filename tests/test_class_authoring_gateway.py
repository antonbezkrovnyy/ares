"""Actual F03/F04/localhost class route; no live model or direct publication."""
from copy import deepcopy
import json,unittest
from ares_core.class_research import ClassResearchDomain,publish_class_terminal
from ares_core.semantic_class import CLASS_FORMAT,class_id
from ares_core.llm_provider import LEGACY_RULE_FORMATS,TAXONOMY_MODULE_FORMAT,TAXONOMY_CLASS_FORMAT,response_schema,_materialize
from ares_core.contracts import content_digest
from ares_core.domains.rules import DomainError
import test_semantic_class as semantic
import test_multimodule_research as multi
import test_module_authoring_gateway as support
uid=semantic.uid

def obs(view,name,**kwargs):
    for h in reversed(view["history"]):
        if h.get("tool_id")=="taxonomy.class."+name and h.get("observation",{}).get("status")=="success" and all(h["args"].get(k)==v for k,v in kwargs.items()):
            return h["observation"]
    return None
def tool(name,**args):return {"action":"tool","tool_id":"taxonomy.class."+name,"args":args}
def proposal(wire,slot,base=None):
    return {"action":"propose","tool_id":"taxonomy.class."+("draft" if base is None else "repair"),
        "args":{"slot":slot} if base is None else {"slot":slot,"base":base},"rule":wire}
def choose(view):
    assert view["rule_format"]==CLASS_FORMAT
    if not obs(view,"inspect"):return tool("inspect")
    if not obs(view,"search",mode="approved"):return tool("search",mode="approved")
    material=obs(view,"inspect")["material"]
    p=next(x for x in material["training"] if x["expected"]["status"]=="matched")
    wire={"description":"Source-independent document access class","aliases":[p["alias"]],"actions":[p["action"]],
          "module_relations":p["expected"]["module_relations"]}
    if not obs(view,"draft",slot=0):
        bad=deepcopy(wire);bad["actions"]=sorted([p["action"],"list"]);return proposal(bad,0)
    if not obs(view,"preview",target="draft",slot=0,sample=1):return tool("preview",target="draft",slot=0,sample=1)
    t=obs(view,"test",target="draft",slot=0)
    if not t:return tool("test",target="draft",slot=0)
    assert not t["data"]["passed"]
    if not obs(view,"repair",slot=1):return proposal(wire,1,0)
    t=obs(view,"test",target="draft",slot=1)
    if not t:return tool("test",target="draft",slot=1)
    assert t["data"]["passed"]
    if not obs(view,"stage",slot=1):return tool("stage",slot=1)
    return {"action":"finish","target":"draft","slot":1}

class ClassGateway(unittest.TestCase):
    setUp=semantic.SemanticClass.setUp;bootstrap=semantic.SemanticClass.bootstrap
    create=semantic.SemanticClass.create;run_script=semantic.SemanticClass.run_script
    stage_module=semantic.SemanticClass.stage_module;published_modules=semantic.SemanticClass.published_modules
    definition=semantic.SemanticClass.definition;controls=semantic.SemanticClass.controls
    gate=semantic.SemanticClass.gate;wire=support.ModuleAuthoringGatewayTests.wire
    def domain(self,*,allow=True):
        ds,pins=self.published_modules();d=self.definition(ds)
        _,args=multi.MultiModuleResearch.source(self,"teaching",ds,pins)
        teaching=[{"upstream":args["training"][0],"alias":d["aliases"][0],"action_field":"teaching.op",
                    "expected":{"status":"matched","class_id":d["id"],"module_relations":d["module_relations"]}},
                   {"upstream":args["frozen"][-1]["upstream"],"alias":d["id"],"action_field":"teaching.op",
                    "expected":{"status":"not_match"}}]
        cfg=dict(class_id=d["id"],class_version=d["version"],purpose=d["description"],module_release_refs=pins,
                 training=teaching,controls=self.controls(d),state_path=self.path/"class-research.sqlite",synthetic_authorized=allow)
        dom=ClassResearchDomain(self.sessions["taxonomy"],**cfg);self.addCleanup(dom.close)
        return dom,cfg,d
    def test_actual_class_repair_stage_and_owner_publication_reuse(self):
        d,cfg,native=self.domain();r,peer,tid,ledger=self.wire(d,choose,formats=(*LEGACY_RULE_FORMATS,CLASS_FORMAT))
        self.assertEqual(r.state,"SUCCEEDED",r);self.assertIsNone(d.candidate_for_slot(tid,0,target="draft"))
        self.assertIsNone(self.sessions["taxonomy"].head("dictionary",class_id(d.rule_id)))
        self.assertEqual(len(peer.payloads),len(ledger["calls"]));self.assertTrue(all(x["state"]=="settled" for x in ledger["calls"]))
        for payload in peer.payloads:
            view=json.loads(payload["messages"][1]["content"])
            self.assertTrue(all(t["name"].startswith("taxonomy.class.") or t["name"] in {"taxonomy.report_feedback", "taxonomy.list_open_feedback", "taxonomy.get_feedback"} for t in view["tools"]))
            self.assertEqual(payload["response_format"]["json_schema"]["name"],"ares_research_taxonomy_class_v10")
            self.assertNotIn("teaching-actor",json.dumps(view));self.assertNotIn("teaching.op",json.dumps(view))
        with self.assertRaisesRegex(DomainError,"class.publish_denied"):
            publish_class_terminal(self.state,d,self.sessions["taxonomy"],self.publishers["taxonomy"],tid,authorize=lambda *a:False)
        self.trusted.append(d.controls_ref)
        pin=publish_class_terminal(self.state,d,self.sessions["taxonomy"],self.publishers["taxonomy"],tid,authorize=lambda *a:True)
        self.assertEqual(pin,publish_class_terminal(self.state,d,self.sessions["taxonomy"],self.publishers["taxonomy"],tid,authorize=lambda *a:True))
        found=self.sessions["taxonomy"].read(pin["registry_ref"])["content"]
        self.assertEqual(found["aliases"],native["aliases"]);self.assertEqual(found["module_relations"],native["module_relations"])
        reopened=ClassResearchDomain(self.sessions["taxonomy"],**cfg,catalog_snapshot=self.sessions["taxonomy"].snapshot());self.addCleanup(reopened.close)
        result,task,_=self.run_script(reopened,[])
        self.assertEqual((result.state,result.model_calls,result.tool_calls),("SUCCEEDED",0,0))
    def test_wrong_route_and_material_denied_before_dispatch(self):
        d,_,_=self.domain()
        r,peer,_,ledger=self.wire(d,choose,formats=(*LEGACY_RULE_FORMATS,TAXONOMY_MODULE_FORMAT))
        self.assertEqual((r.state,r.reason_code),("BLOCKED","schema.unsupported"));self.assertEqual((peer.payloads,ledger["calls"]),([],[]))
    def test_local_only_class_denied(self):
        d,_,_=self.domain(allow=False)
        r,peer,_,ledger=self.wire(d,choose,formats=(*LEGACY_RULE_FORMATS,CLASS_FORMAT))
        self.assertEqual((r.state,r.reason_code),("BLOCKED","policy.denied"));self.assertEqual((peer.payloads,ledger["calls"]),([],[]))
    def test_wire_exact_module_pins_and_legacy_hash(self):
        d,_,_=self.domain();ctx=d.proposal_context(None);m=ctx["module_refs"]
        wire={"description":"Independent definition","aliases":["document.access"],"actions":["read"],
              "module_relations":[{"module_ref":r,"required":True} for r in m]}
        native=_materialize(ctx,{"decision":{"kind":"candidate","rule":wire}})["rule"]
        self.assertEqual(native["format"],TAXONOMY_CLASS_FORMAT);self.assertNotIn("normalization",native)
        for mutate in (lambda w:w["module_relations"].pop(),lambda w:w["module_relations"][0]["module_ref"].update(digest="0"*64),lambda w:w.update(source="wrong")):
            bad=deepcopy(wire);mutate(bad)
            with self.assertRaises(ValueError):_materialize(ctx,{"decision":{"kind":"candidate","rule":bad}})
        self.assertEqual(content_digest(response_schema("taxonomy")),"9f1ae2bfb688a074d9bb1838cc50939e8e1ce122cf7406c5d54049d858affb02")
