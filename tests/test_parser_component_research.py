"""Actual isolated F03 component research and independent K01 publication."""
import copy,tempfile,unittest
from pathlib import Path
from uuid import uuid4
from ares_core.contracts import canonical_json
from ares_core.domains.examples import demo_scope
from ares_core.domains.rules import ref,DomainError
from ares_core.domains.parser_graph import COMPONENT_FORMAT,GraphLimits
from ares_core.engine_types import Decision,ToolCall
from ares_core.knowledge_registry import KnowledgeRegistry,KnowledgeError
from ares_core.parser_component_controls import CONTROLS_FORMAT,TEACHING_FORMAT,component_publication_gate,run_component
from ares_core.parser_component_research import ComponentResearchDomain,publish_component_terminal
from ares_core.parser_graph_knowledge import limits_dict,GraphKnowledgeError
from ares_core.state import SQLiteStateStore
import test_downstream_research as support

def uid():return str(uuid4())
LIMITS=GraphLimits(512,16,6,16,64,4096,128,50000,128,20000)

def atom(rid="measure.uint",kind="uint"):
    return {"format":COMPONENT_FORMAT,"id":rid,"version":"1.0.0","description":"Unsigned measurement token",
            "kind":"atom","matcher":{"kind":kind}}

def case(ident,raw,expected,category=None,spans=()):
    return {"id":ident,"raw":raw,"expected":{"outcome":"matched" if expected is not None else "unknown_format",
        "present":expected is not None,"value":expected,"residual":"" if expected is not None else raw,
        "spans":list(spans)},**({"category":category} if category else {})}

class ComponentResearchTests(unittest.TestCase):
    run_script=support.Research.run_script
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.path,self.scope=Path(tmp.name),demo_scope()
        self.db=SQLiteStateStore(str(self.path/"state.sqlite"));self.addCleanup(self.db.close)
        self.state=self.db.session(self.scope,uid(),roles=("owner",));self.trusted_controls,self.trusted_teaching,self.contexts=[],[],[]
        self.registry=KnowledgeRegistry(self.path/"knowledge.sqlite",gate=self.gate);self.addCleanup(self.registry.close)
        self.writer=self.registry.session(self.scope,uid(),roles=("researcher",),domain="parser")
        self.publisher=self.registry.session(self.scope,uid(),roles=("publisher",),domain="parser")

    def gate(self,ctx):
        self.contexts.append(ctx)
        return component_publication_gate(ctx,trusted_controls=self.trusted_controls,trusted_teaching=self.trusted_teaching)

    def document(self,fmt,target,rows):
        return {"format":fmt,"scope":self.scope,"target":target,"limits":limits_dict(LIMITS),"cases":rows}

    def args(self,rid="measure.uint",*,reuse=(),children=(),exports=(),kind="atom",teaching=None,controls=None):
        target={"id":rid,"version":"1.0.0","kind":kind}
        return dict(component_id=rid,component_version="1.0.0",component_kind=kind,
            purpose="Unsigned scalar measurement token",limits=LIMITS,state_path=self.path/"component.sqlite",
            training=self.document(TEACHING_FORMAT,target,teaching or [case("train","13","13")]),
            controls=self.document(CONTROLS_FORMAT,target,controls or [
                case("positive","294","294","positive"),case("negative","HELD_OUT_ONLY",None,"negative"),
                case("boundary","0","0","boundary")]),child_refs=children,reuse_refs=reuse,
            model_catalog_refs=exports,synthetic_authorized=True)

    def domain(self,args):
        d=ComponentResearchDomain(self.writer,**args);self.addCleanup(d.close);return d
    def tool(self,name,**args):return Decision.tools(ToolCall("parser.component."+name,args))
    def proposal(self,d,native,slot=0,base=None):
        def action(ctx):
            d.bind_proposal(ctx.task_id,ctx.step_id,slot,native)
            return self.tool("draft",slot=slot) if base is None else self.tool("repair",slot=slot,base=base)
        return action
    def finish(self,d,slot=0,target="draft"):
        return lambda ctx:Decision.finish(d.candidate_for_slot(ctx.task_id,slot,target=target))
    def approve(self,d):
        self.trusted_controls.append(d.controls_ref);self.trusted_teaching.append(d.teaching_ref)
    def publish(self,d,t,approve=True):
        return publish_component_terminal(self.state,d,self.writer,self.publisher,t["task_id"],
            authorize=lambda *args:approve,expected_head=d.expected_head)
    def author(self,native,args):
        d=self.domain(args);self.approve(d)
        r,t,g=self.run_script(d,[self.tool("inspect"),self.tool("search",mode="approved"),
            self.proposal(d,native),self.tool("test",slot=0,target="draft"),self.tool("stage",slot=0),self.finish(d)])
        self.assertEqual(r.state,"SUCCEEDED",r);self.assertIsNone(self.writer.head("component",native["id"]))
        return d,t,g,self.publish(d,t)["registry_ref"]

    def test_failed_draft_repair_publish_and_deterministic_reuse(self):
        args=self.args();d=self.domain(args);self.approve(d)
        r,t,g=self.run_script(d,[self.tool("inspect"),self.tool("search",mode="approved"),
          self.proposal(d,atom(kind="token")),self.tool("preview",slot=0,target="draft",sample=0),
          self.tool("test",slot=0,target="draft"),self.tool("stage",slot=0),
          self.proposal(d,atom(),slot=1,base=0),self.tool("test",slot=1,target="draft"),
          self.tool("stage",slot=1),self.finish(d,1)])
        self.assertEqual(r.state,"SUCCEEDED",r);self.assertIsNone(d.candidate_for_slot(t["task_id"],0))
        self.assertIsNone(self.writer.head("component",d.rule_id))
        failed=[x for c in g.contexts for x in c.results if "result_ref" not in x]
        self.assertTrue(any(x["tool_id"]=="parser.component.stage" for x in failed))
        summaries=[[x["tool_id"],d.model_summary(t["task_id"],x["result_ref"]),d.model_material(t["task_id"],x["result_ref"])]
                   for c in g.contexts for x in c.results if "result_ref" in x]
        self.assertIn(False,[x[1]["passed"] for x in summaries if x[0]=="parser.component.test"])
        self.assertNotIn(b"HELD_OUT_ONLY",canonical_json(summaries));self.assertNotIn(b"294",canonical_json(summaries))
        with self.assertRaisesRegex(DomainError,"publish_denied"):self.publish(d,t,False)
        release=self.publish(d,t);self.assertEqual(self.publish(d,t),release)
        self.assertFalse(component_publication_gate(self.contexts[-1],trusted_controls=[],trusted_teaching=self.trusted_teaching)["passed"])
        d2=self.domain(args);r,t2,_=self.run_script(d2,[])
        self.assertEqual((r.state,r.model_calls,r.tool_calls),("SUCCEEDED",0,0));self.assertTrue(self.publish(d2,t2)["reused"])
        d3=self.domain(self.args("measure.alias",reuse=[release["registry_ref"]],exports=[release["registry_ref"]]))
        r,t3,_=self.run_script(d3,[self.tool("search",mode="approved"),self.tool("read",target="catalog",slot=0),
                    self.tool("test",slot=0,target="catalog"),self.finish(d3,0,"catalog")])
        self.assertEqual(r.state,"SUCCEEDED",r);self.assertTrue(self.publish(d3,t3)["reused"])
        self.assertIsNone(self.writer.head("component","measure.alias"))

    def test_composite_exact_child_spans_and_unapproved_dependency(self):
        _,_,_,pin=self.author(atom(),self.args());native=atom()
        root={"format":COMPONENT_FORMAT,"id":"measurement.packet","version":"1.0.0","description":"Complete packet token",
              "kind":"composite","expression":{"kind":"sequence","parts":[{"id":"n","component_ref":ref(native),"take":{"kind":"rest"}}]}}
        def m(ident,raw,n,category=None):
            return case(ident,raw,{"n":str(n)},category,[{"component_ref":ref(native),"byte_start":0,"byte_length":len(raw.encode())}])
        args=self.args("measurement.packet",kind="composite",children=[pin],exports=[pin],
            teaching=[m("train","21",21)],controls=[m("positive","904",904,"positive"),case("negative","not-number",None,"negative"),m("boundary","0",0,"boundary")])
        got=run_component(root,"21",records=[self.writer.read(pin)],scope=self.scope,limits=LIMITS)["projection"]
        self.assertEqual(got,args["training"]["cases"][0]["expected"])
        d=self.domain(args);altered=copy.deepcopy(root);altered["expression"]["parts"][0]["component_ref"]["digest"]="f"*64
        with self.assertRaises(GraphKnowledgeError):d._candidate(altered)
        _,_,_,release=self.author(root,args);self.assertEqual(self.writer.read(release)["dependencies"],[pin])
        context=copy.deepcopy(self.contexts[-1]);context["dependency_closure"]=[];self.assertFalse(self.gate(context)["passed"])
        context=copy.deepcopy(self.contexts[-1]);context["candidate"]["dependencies"]=[];self.assertFalse(self.gate(context)["passed"])

    def test_overlap_and_duplicate_control_denial(self):
        args=self.args();args["training"]["cases"][0]=case("train","294","294")
        with self.assertRaisesRegex(GraphKnowledgeError,"training_overlap"):self.domain(args)
        args=self.args();duplicate=copy.deepcopy(args["controls"]["cases"][0]);duplicate.update(id="new-boundary",category="boundary");args["controls"]["cases"].append(duplicate)
        with self.assertRaisesRegex(GraphKnowledgeError,"overlap"):self.domain(args)

    def test_independent_evidence_deny(self):
        d=self.domain(self.args());r,t,_=self.run_script(d,[self.proposal(d,atom()),
            self.tool("test",slot=0,target="draft"),self.tool("stage",slot=0),self.finish(d)])
        self.assertEqual(r.state,"SUCCEEDED",r)
        with self.assertRaisesRegex(KnowledgeError,"gate_rejected"):self.publish(d,t)

    def test_wrong_scope_body_disclosure_and_foreign_task(self):
        _,_,_,pin=self.author(atom(),self.args());off=copy.deepcopy(pin);off["scope"]["tenant_id"]=uid()
        with self.assertRaises((DomainError,KnowledgeError,ValueError)):self.domain(self.args("measure.alias",reuse=[off]))
        d=self.domain(self.args("measure.alias",reuse=[pin]))
        r,t,g=self.run_script(d,[self.tool("search",mode="approved"),self.tool("read",target="catalog",slot=0),
                                 self.tool("test",slot=0,target="catalog"),self.finish(d,0,"catalog")])
        self.assertEqual(r.state,"SUCCEEDED",r)
        rr=next(x["result_ref"] for c in g.contexts for x in c.results if x["tool_id"]=="parser.component.read")
        self.assertIsNone(d.model_material(t["task_id"],rr));self.assertEqual(d.model_summary(t["task_id"],rr),{"found":True,"disclosed":False})
        with self.assertRaises(DomainError):d.model_material(uid(),rr)

    def test_reuse_first_refuses_duplicate_asset(self):
        _,_,_,pin=self.author(atom(),self.args());d=self.domain(self.args("measure.alias",reuse=[pin],exports=[pin]))
        r,t,g=self.run_script(d,[self.tool("search",mode="approved"),self.proposal(d,atom("measure.alias")),
            self.tool("test",slot=0,target="draft"),self.tool("stage",slot=0),self.tool("test",slot=0,target="catalog"),
            self.finish(d,0,"catalog")])
        self.assertEqual(r.state,"SUCCEEDED",r);self.assertIsNone(d.candidate_for_slot(t["task_id"],0))
        self.assertIsNone(self.writer.head("component","measure.alias"))
