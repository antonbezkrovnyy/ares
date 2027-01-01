"""Actual scoped source graph research, mixed-codec peers and independent K01 gate."""
import copy,tempfile,unittest
from pathlib import Path
from uuid import uuid4
from ares_core.contracts import canonical_json
from ares_core.domains.examples import demo_scope
from ares_core.domains.rules import ref
from ares_core.domains.parser_graph import COMPONENT_FORMAT,GRAPH_FORMAT,GraphLimits
from ares_core.engine_types import Decision,ToolCall
from ares_core.knowledge_registry import KnowledgeRegistry,KnowledgeError
from ares_core.parser_controls import parser_publication_gate,run_parser,ParserResearchError
from ares_core.parser_component_controls import component_publication_gate,TEACHING_FORMAT as COMPONENT_TEACHING,CONTROLS_FORMAT as COMPONENT_CONTROLS
from ares_core.parser_component_research import ComponentResearchDomain,publish_component_terminal
from ares_core.parser_graph_controls import CONTROLS_FORMAT,TEACHING_FORMAT,graph_publication_gate
from ares_core.parser_graph_knowledge import limits_dict
from ares_core.parser_graph_research import GraphParserResearchDomain,publish_graph_terminal
from ares_core.state import SQLiteStateStore
import test_downstream_research as support
import test_parser_component_research as component

def uid():return str(uuid4())
LIMITS=GraphLimits(512,16,6,16,128,8192,128,50000,128,20000)
SCAN={"max_candidates":12,"max_total_work":500000};SOURCE="synthetic.invoice"

def definition(rid,kind,body):
    return {"format":COMPONENT_FORMAT,"id":rid,"version":"1.0.0","description":"Synthetic reusable "+rid,"kind":kind,**body}
PREFIX=definition("invoice.prefix","literal",{"values":["IN#","IN:","IN|"]})
TEXT=definition("invoice.text","atom",{"matcher":{"kind":"text"}})
FRAME=definition("invoice.frame","composite",{"expression":{"kind":"sequence","parts":[
    {"id":"prefix","component_ref":ref(PREFIX),"take":{"kind":"literal"}},
    {"id":"payload","component_ref":ref(TEXT),"take":{"kind":"rest"}}]}})

def raw(family,values,prefix="IN:"):return prefix+'{"family":"'+family+'","data":"'+values+'"}'
def rule(rid,family="invoice"):
    layers=[{"id":"frame","source":{"kind":"raw"},"operation":{"kind":"component","component_ref":ref(FRAME)}},
            {"id":"json","source":{"kind":"layer","layer":"frame","pointer":"/payload"},"operation":{"kind":"json","root":"object"}},
            {"id":"csv","source":{"kind":"layer","layer":"json","pointer":"/data"},"operation":{"kind":"csv","delimiter":",","quote":"\"","columns":["item","count"]}}]
    return {"format":GRAPH_FORMAT,"id":rid,"version":"1.0.0","source":SOURCE,"capture_schema":"1.0.0",
            "codec":"component-graph","max_bytes":LIMITS.max_input_bytes,"execution_limits":limits_dict(LIMITS),
            "discriminators":{},"captures":[{"name":"item","key":"item","required":True},{"name":"count","key":"count","required":True}],
            "graph":{"layers":layers,"exports":[{"key":"count","layer":"csv","pointer":"/count"},
                {"key":"item","layer":"csv","pointer":"/item"}],
                "selectors":[{"layer":"json","pointer":"/family","value":family}],"unmapped":"allow"}}

def graph_case(ident,record,values=None,category=None,negative="unknown_format"):
    captures=None if values is None else {k:{"state":"present","path":"graph:csv/"+k,"value":v}
                                      for k,v in zip(("item","count"),values)}
    return {"id":ident,"raw":record,"expected":{"outcome":negative if values is None else "unique_match",
            "captures":captures,"residual":record if values is None else ""},**({"category":category} if category else {})}

class GraphResearchTests(unittest.TestCase):
    run_script=support.Research.run_script
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.path,self.scope=Path(tmp.name),demo_scope()
        self.db=SQLiteStateStore(str(self.path/"state.sqlite"));self.addCleanup(self.db.close)
        self.state=self.db.session(self.scope,uid(),roles=("owner",));self.trusted_controls,self.trusted_teaching,self.contexts=[],[],[]
        self.k=KnowledgeRegistry(self.path/"knowledge.sqlite",gate=self.gate);self.addCleanup(self.k.close)
        self.writer=self.k.session(self.scope,uid(),roles=("researcher",),domain="parser")
        self.publisher=self.k.session(self.scope,uid(),roles=("publisher",),domain="parser")
    def gate(self,context):
        self.contexts.append(context);fmt=context["candidate"]["content"]["format"]
        if fmt==COMPONENT_FORMAT:return component_publication_gate(context,trusted_controls=self.trusted_controls,trusted_teaching=self.trusted_teaching)
        if fmt==GRAPH_FORMAT:return graph_publication_gate(context,trusted_controls=self.trusted_controls,trusted_teaching=self.trusted_teaching)
        return parser_publication_gate(context,trusted_controls=self.trusted_controls)
    def approve(self,d):
        self.trusted_controls.append(d.controls_ref);self.trusted_teaching.append(d.teaching_ref)
    def component(self,native,train,tests,children=()):
        target={"id":native["id"],"version":native["version"],"kind":native["kind"]}
        def doc(fmt,rows):return {"format":fmt,"scope":self.scope,"target":target,"limits":limits_dict(LIMITS),"cases":rows}
        d=ComponentResearchDomain(self.writer,component_id=native["id"],component_version=native["version"],component_kind=native["kind"],
            purpose="Reusable invoice framing",limits=LIMITS,training=doc(COMPONENT_TEACHING,train),controls=doc(COMPONENT_CONTROLS,tests),
            state_path=self.path/"local.sqlite",child_refs=children)
        self.addCleanup(d.close);self.approve(d)
        def draft(ctx):
            d.bind_proposal(ctx.task_id,ctx.step_id,0,native);return Decision.tools(ToolCall("parser.component.draft",{"slot":0}))
        r,t,_=self.run_script(d,[draft,Decision.tools(ToolCall("parser.component.test",{"target":"draft","slot":0})),
            Decision.tools(ToolCall("parser.component.stage",{"slot":0})),lambda ctx:Decision.finish(d.candidate_for_slot(ctx.task_id,0))])
        self.assertEqual(r.state,"SUCCEEDED",r)
        return publish_component_terminal(self.state,d,self.writer,self.publisher,t["task_id"],authorize=lambda *x:True)["registry_ref"]
    def components(self):
        c=component.case
        pre=self.component(PREFIX,[c("train","IN|","IN|")],[c("positive","IN:","IN:","positive"),
            c("negative","OUT",None,"negative"),c("boundary","IN#","IN#","boundary")])
        text=self.component(TEXT,[c("train","abc","abc")],[c("positive","payload","payload","positive"),
            c("negative","",None,"negative"),c("boundary","x","x","boundary")])
        def frame(name,prefix,payload,cat=None):
            return c(name,prefix+payload,{"prefix":prefix,"payload":payload},cat,[
                {"component_ref":ref(PREFIX),"byte_start":0,"byte_length":3},
                {"component_ref":ref(TEXT),"byte_start":3,"byte_length":len(payload.encode())}])
        root=self.component(FRAME,[frame("train","IN:","teacher")],[frame("positive","IN|","sample","positive"),
            c("negative","OUT:x",None,"negative"),frame("boundary","IN#","y","boundary")],[pre,text])
        return [pre,text,root]
    def args(self,rid,family,children,*,peers=(),historical=(),reuse=(),negative_family="never"):
        target={"id":rid,"version":"1.0.0","source":SOURCE,"capture_schema":"1.0.0"}
        def doc(fmt,rows):return {"format":fmt,"scope":self.scope,"target":target,"scan_policy":SCAN,"cases":rows}
        return dict(rule_id=rid,rule_version="1.0.0",source=SOURCE,purpose="Invoice source graph",limits=LIMITS,scan=SCAN,
            state_path=self.path/"local.sqlite",child_refs=children,peer_refs=peers,peer_component_refs=historical,reuse_refs=reuse,
            model_catalog_refs=children,synthetic_authorized=True,training=doc(TEACHING_FORMAT,[graph_case("train",raw(family,"demo,14"),["demo","14"])]),
            controls=doc(CONTROLS_FORMAT,[graph_case("positive",raw(family,"HELDOUT_ITEM_741,91"),["HELDOUT_ITEM_741","91"],"positive"),
                graph_case("negative",raw(negative_family,"never,10"),None,"negative"),graph_case("boundary",raw(family,"z,0","IN#"),["z","0"],"boundary")]))
    def domain(self,args):
        d=GraphParserResearchDomain(self.writer,**args);self.addCleanup(d.close);return d
    def tool(self,name,**args):return Decision.tools(ToolCall("parser.graph."+name,args))
    def draft(self,d,native,slot=0,base=None):
        def action(ctx):
            d.bind_proposal(ctx.task_id,ctx.step_id,slot,native)
            return self.tool("draft",slot=slot) if base is None else self.tool("repair",slot=slot,base=base)
        return action
    def finish(self,d,slot=0,target="draft"):return lambda ctx:Decision.finish(d.candidate_for_slot(ctx.task_id,slot,target=target))
    def publish(self,d,t):return publish_graph_terminal(self.state,d,self.writer,self.publisher,t["task_id"],authorize=lambda *x:True,expected_head=d.expected_head)
    def author(self,d,native):
        self.approve(d);r,t,g=self.run_script(d,[self.tool("inspect"),self.tool("search",mode="children"),self.draft(d,native),
            self.tool("preview",target="draft",slot=0,sample=0),self.tool("test",target="draft",slot=0),
            self.tool("stage",slot=0),self.finish(d)])
        self.assertEqual(r.state,"SUCCEEDED",r);return t,g

    def test_actual_graph_repair_stage_publish_reuse_and_peer_closure(self):
        children=self.components();args=self.args("invoice.graph","invoice",children);d=self.domain(args);self.approve(d)
        r,t,g=self.run_script(d,[self.tool("inspect"),self.tool("search",mode="children"),self.tool("read",target="child",slot=0),
            self.draft(d,rule("invoice.graph","wrong")),self.tool("preview",target="draft",slot=0,sample=0),self.tool("test",target="draft",slot=0),
            self.draft(d,rule("invoice.graph"),1,0),self.tool("preview",target="draft",slot=1,sample=0),self.tool("test",target="draft",slot=1),
            self.tool("stage",slot=1),self.finish(d,1)])
        self.assertEqual(r.state,"SUCCEEDED",r);self.assertIsNone(self.writer.head("rule","invoice.graph"))
        seen=[d.model_material(t["task_id"],x["result_ref"]) for c in g.contexts for x in c.results if "result_ref" in x]
        self.assertNotIn(b"HELDOUT_ITEM_741",canonical_json(seen));self.assertIn(b"candidate_traces",canonical_json(seen))
        release=self.publish(d,t)["registry_ref"];self.assertEqual(self.writer.read(release)["dependencies"],[children[-1]])
        self.assertEqual(self.publish(d,t)["registry_ref"],release)
        d2=self.domain(args);r,_,_=self.run_script(d2,[]);self.assertEqual((r.state,r.model_calls,r.tool_calls),("SUCCEEDED",0,0))
        peer=self.domain(self.args("invoice.other","other",children,peers=[release]));t2,_=self.author(peer,rule("invoice.other","other"));self.publish(peer,t2)
        ctx=self.contexts[-1];self.assertEqual(set(r["ref"]["id"] for r in ctx["related_dependency_closure"]),{"invoice.frame","invoice.prefix","invoice.text"})
        self.assertTrue(self.gate(ctx)["passed"])
        broken=copy.deepcopy(ctx);broken["related_dependency_closure"].pop();self.assertFalse(self.gate(broken)["passed"])
        broken=copy.deepcopy(ctx);broken["related_dependency_closure"][0]["content"]["description"]="tampered";self.assertFalse(self.gate(broken)["passed"])

    def test_independent_gate_rejects_unseen_overlap_and_wrong_direct_deps(self):
        children=self.components();d=self.domain(self.args("invoice.graph","invoice",children));t,_=self.author(d,rule("invoice.graph"));self.publish(d,t)
        omitted=self.domain(self.args("invoice.overlap","invoice",children));t2,_=self.author(omitted,rule("invoice.overlap"))
        with self.assertRaisesRegex(KnowledgeError,"gate_rejected"):self.publish(omitted,t2)
        self.assertIsNone(self.writer.head("rule","invoice.overlap"))
        with self.assertRaisesRegex(KnowledgeError,"knowledge.graph_dependency"):
            self.writer.stage(kind="rule",id="invoice.bad",version="1.0.0",title="Wrong edges",description="Synthetic validation only",
                tags=[],content=rule("invoice.bad"),dependencies=children,evidence=[omitted.controls_ref],operation_id=uid())

    def test_mixed_legacy_peer_and_stale_candidate_dependency(self):
        legacy={"format":"ares.parser/1.0.0","id":"invoice.legacy","version":"1.0.0","source":SOURCE,"capture_schema":"1.0.0",
            "codec":"json-object","max_bytes":512,"discriminators":{"family":"legacy"},"captures":[{"name":"item","key":"item","required":True}]}
        old=[]
        for ident,category,record,value in [("positive","positive",'{"family":"legacy","item":"alpha"}',"alpha"),
                    ("negative","negative",'{"family":"unused","item":"beta"}',None),("boundary","boundary",'{"family":"legacy","item":"z"}',"z")]:
            old.append({"id":ident,"category":category,"raw":record,"expected":{"outcome":"unknown_format" if value is None else "unique_match",
                "captures":None if value is None else {"item":{"state":"present","path":"/item","value":value}},"residual":record if value is None else ""}})
        proof=self.writer.record_evidence(uid(),kind="controls",content={"target":legacy["id"],"cases":old},operation_id=uid());self.trusted_controls.append(proof)
        pin=self.writer.stage(kind="rule",id=legacy["id"],version=legacy["version"],title="Legacy invoice",description="Independent synthetic legacy rule",
            tags=[],content=legacy,evidence=[proof],operation_id=uid());self.publisher.publish(pin,expected_head=None,operation_id=uid())
        self.assertNotIn("related_dependency_closure",self.contexts[-1])
        children=self.components();d=self.domain(self.args("invoice.graph","invoice",children,peers=[pin]));t,_=self.author(d,rule("invoice.graph"))
        staged=d._session.resolve_version(d.candidate_for_slot(t["task_id"],0))
        old_record=self.writer.read(children[-1]);new=copy.deepcopy(FRAME);new["version"]="1.1.0";docs=[]
        for evidence in old_record["evidence"]:
            body=self.writer.read_evidence(evidence)["content"];body["target"]["version"]="1.1.0"
            ep=self.writer.record_evidence(uid(),kind=evidence["kind"],content=body,operation_id=uid());docs.append(ep)
            (self.trusted_controls if ep["kind"]=="controls" else self.trusted_teaching).append(ep)
        root=self.writer.stage(kind="component",id=new["id"],version=new["version"],title="New framing",description="Independently replayed behavior",
            tags=[],content=new,dependencies=old_record["dependencies"],evidence=docs,operation_id=uid())
        self.publisher.publish(root,expected_head=children[-1],operation_id=uid())
        with self.assertRaisesRegex(KnowledgeError,"knowledge.dependency_stale"):self.publisher.publish(staged,expected_head=None,operation_id=uid())
        renewed=self.domain(self.args("invoice.graph","invoice",children[:-1]+[root],peers=[pin]));native=rule("invoice.graph")
        native["graph"]["layers"][0]["operation"]["component_ref"]=ref(new);t2,_=self.author(renewed,native);self.publish(renewed,t2)
        self.assertTrue(self.gate(self.contexts[-1])["passed"])

    def test_legacy_research_cannot_bind_sealed_graph_even_without_components(self):
        native=rule("invoice.no-components");native["graph"]={"layers":[{"id":"json","source":{"kind":"raw"},"operation":{"kind":"json","root":"object"}}],
            "exports":[{"key":"count","layer":"json","pointer":"/count"},{"key":"item","layer":"json","pointer":"/item"}],"selectors":[],"unmapped":"allow"}
        from ares_core.domains.rules import parser_shape
        parser_shape(native)
        with self.assertRaisesRegex(ParserResearchError,"parser.invalid_rule"):run_parser(native,'{"item":"x","count":1}',source=SOURCE)
