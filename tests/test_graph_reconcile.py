"""Real graph K01/F03/K06/F07 owner-gated local loop; no live provider."""
from copy import deepcopy
import hashlib,json,os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase,skipUnless
from uuid import uuid4
from ares_core.contracts import canonical_json,content_digest
from ares_core.domains import baseline_rules,baseline_examples
from ares_core.domains.rules import ref,RuleSet
from ares_core.domains.pipeline import parse,normalize
from ares_core.domains.parser_graph import COMPONENT_FORMAT,parser_graph_limits
from ares_core.parser_component_controls import CONTROLS_FORMAT as CC,TEACHING_FORMAT as CT
from ares_core.parser_graph_controls import CONTROLS_FORMAT as GC,TEACHING_FORMAT as GT
from ares_core.parser_graph_knowledge import resolve_graph_release,limits_dict
from ares_core.parser_graph_research import GraphParserResearchDomain
from ares_core.downstream_research import DownstreamResearchDomain,document_catalog,document_plan
from ares_core.knowledge_pilot import _parser_suite
from ares_core.engine import AgentEngine
from ares_core.engine_fixture import FixturePolicy,ScriptedGateway
from ares_core.engine_types import Decision,ToolCall,Limits
from ares_core.f07_pilot import runtime_binary
from ares_core.research_reconcile import TaskPlan,admit_releases,ReconcileError
from ares_core.runtime_stand import RuntimeStand
from ares_core.stand_research import StandResearch
from test_graph_native_ir import fixture
from test_parser_component_research import case as component_case

def uid():return str(uuid4())
def approved(doc):
    b=canonical_json(doc);return b,hashlib.sha256(b).hexdigest()

def wire(user="control-user",obj="control-object",size="31",action="read",family="invoice",prefix="IN:"):
    return prefix+json.dumps({"family":family,"timestamp":"2026-03-10T11:15:00+01:00","op":action,
                             "data":user+","+obj+","+size},separators=(",",":"))

def captures(user,obj,size,action="read"):
    values={"timestamp":"2026-03-10T11:15:00+01:00","user":user,"object":obj,"bytes":size,"op":action}
    return {k:{"state":"present","path":"graph:"+("json" if k in ("timestamp","op") else "csv")+"/"+k,"value":v}
            for k,v in values.items()}

def graph_case(id,raw,expected,category=None):
    return {"id":id,"raw":raw,"expected":{"outcome":"unique_match" if expected is not None else "unknown_format",
                "captures":expected,"residual":"" if expected is not None else raw},
            **({"category":category} if category else {})}

def normalized(user,obj,size,action):
    fields={"event_time":("2026-03-10T10:15:00Z","timestamp",None,"timestamp","utc-timestamp"),
            "actor":(user,"string",None,"user","nonempty-string"),"action":(action,"string",None,"op","enum"),
            "document":(obj,"string",None,"object","nonempty-string"),"size_bytes":(int(size),"integer","bytes","bytes","uint-bytes")}
    return {"outcome":"normalized","diagnostics":[],"fields":{k:dict(zip(("value","type","unit","capture","operation"),v)) for k,v in fields.items()}}

def classified(user,obj,size):
    return {"outcome":"classified","diagnostics":[],"class_version":"1.0.0",
            "core":{"class":"document.read","event_time":"2026-03-10T10:15:00Z","action":"read","subject":user,"object":obj},
            "module":{"id":"document","version":"1.0.0","fields":{"size":int(size)}},
            "sources":{"core.class":"op","core.action":"op","core.event_time":"timestamp","core.subject":"user","core.object":"object","module.size":"bytes"}}

class View:
    def __init__(self,p,defs,n=None):
        self.doc={"parsers":[p],"parser_components":defs,"normalizers":[n] if n else [],"taxonomies":[]}
    def to_dict(self):return deepcopy(self.doc)

class NoGate:
    def __init__(self,prior=None):self.prior=prior;self.calls=0
    def rules(self,pin):return deepcopy(self.prior)
    def admit(self,*a,**kw):self.calls+=1;raise AssertionError("invalid graph closure reached gate")

@skipUnless(runtime_binary(os.getenv("ARES_GRAPH_RUNTIME_BIN")),"actual graph Rust executable required")
class GraphReconcileTests(TestCase):
    def setup_stand(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup)
        data,suite=fixture()
        self.p,self.n,self.t=(data[grp][-1] for grp in ("parsers","normalizers","taxonomies"))
        self.source=self.p["source"];self.defs=data["parser_components"]
        stand=RuntimeStand.create(Path(tmp.name)/"stand",self.source,demo_profile=True,
                                  runtime_binary=runtime_binary(os.getenv("ARES_GRAPH_RUNTIME_BIN")))
        self.addCleanup(stand.close);self.stand=stand
        svc=StandResearch(stand);self.addCleanup(svc.registry.close);self.svc=svc
        self.scope=stand.scope
        old=baseline_rules().to_dict()
        old["parsers"][0]["source"]=self.source
        old["normalizers"][0]["parser"]=ref(old["parsers"][0])
        old["taxonomies"][0]["normalization"]=ref(old["normalizers"][0])
        old_rows=[{**x,"scope":self.scope,"source":self.source} for x in baseline_examples()]
        self.examples=old_rows+[{**x,"scope":self.scope,"source":self.source} for x in suite if x["id"].startswith("graph-")]
        base=stand.admit_native(RuleSet.from_dict(old),old_rows)
        self.base=stand.activate_native(base["bundle_id"],None,uid())
        old_parser=old["parsers"][0]
        writer=svc._actor("parser","researcher");pub=svc._actor("parser","publisher")
        doc={"target":old_parser["id"],"cases":_parser_suite(kv=True)}
        evidence=writer.record_evidence(uid(),kind="controls",content=doc,operation_id=uid())
        svc._trust(evidence,"owner_controls")
        pin=writer.stage(kind="rule",id=old_parser["id"],version=old_parser["version"],
                         title="Legacy baseline",description="Independent fixture",tags=[],content=old_parser,
                         dependencies=[],evidence=[evidence],operation_id=uid())
        self.old_parser=pub.publish(pin,expected_head=None,operation_id=uid())
        self.limits=parser_graph_limits(self.p)
        return stand,svc
    def publish_components(self):
        defs={d["id"]:d for d in self.defs};pins={}
        cases={
            "prefix":([component_case("train","IN|","IN|")],[component_case("positive","IN:","IN:","positive"),
                      component_case("negative","OUT",None,"negative"),component_case("boundary","IN#","IN#","boundary")]),
            "payload":([component_case("train","training","training")],[component_case("positive","sample","sample","positive"),
                        component_case("negative","",None,"negative"),component_case("boundary","x","x","boundary")]),
        }
        def frame(id,prefix,payload,category=None):
            spans=[{"component_ref":ref(defs["prefix"]),"byte_start":0,"byte_length":3},
                   {"component_ref":ref(defs["payload"]),"byte_start":3,"byte_length":len(payload.encode())}]
            return component_case(id,prefix+payload,{"prefix":prefix,"payload":payload},category,spans)
        cases["frame"]=([frame("train","IN:","teacher")],[frame("positive","IN|","sample","positive"),
            component_case("negative","OUT:x",None,"negative"),frame("boundary","IN#","x","boundary")])
        for id in ("prefix","payload","frame"):
            d=defs[id];train,test=cases[id];target={k:d[k] for k in ("id","version","kind")}
            def doc(fmt,rows):return {"format":fmt,"scope":self.scope,"target":target,"limits":limits_dict(self.limits),"cases":rows}
            body={"scope":self.scope,"source":self.source,"operator_id":self.stand.operator_id,"asset":d,
                  "dependencies":[pins[x] for x in ("prefix","payload")] if id=="frame" else [],
                  "teaching":doc(CT,train),"controls":doc(CC,test)}
            result=self.svc.publish_parser_component(*approved(body));pin=result["published"]
            self.assertFalse(result["activated"]);self.assertNotEqual(pin["digest"],ref(d)["digest"])
            self.assertEqual(self.svc.publish_parser_component(*approved(body))["published"],pin)
            self.assertTrue(self.svc.reader.release_receipt(pin)["passed"])
            pins[id]=pin
        return pins
    def run_task(self,domain,steps):
        state=self.stand.session
        task=self.stand.reconciler.related_task(self.feedback["entity"]["id"],domain.descriptor.domain_id,TaskPlan.for_domain(domain))
        tid=task["task_id"];task=state.transition_task(tid,"READY",expected_revision=task["revision"],operation_id=uid())
        attempt=uid();task=state.start_attempt(tid,attempt,expected_revision=task["revision"],operation_id=uid())
        policy=FixturePolicy(self.scope);policy.permissions|={"tool.validate"}
        engine=AgentEngine(state,domain,ScriptedGateway(steps),policy=policy,limits=Limits(max_model_calls=16,max_tool_calls=32))
        result=engine.run(tid,attempt,task["current_epoch"],max_steps=32)
        self.assertEqual(result.state,"SUCCEEDED",result)
        return tid
    def graph_task(self,pins,raw):
        target={k:self.p[k] for k in ("id","version","source","capture_schema")}
        scan={"max_candidates":8,"max_total_work":500000}
        def doc(fmt,rows):return {"format":fmt,"scope":self.scope,"target":target,"scan_policy":scan,"cases":rows}
        train=doc(GT,[graph_case("teaching",raw,captures("teach-user","teach-object","47"))])
        control=doc(GC,[graph_case("positive",wire("independent","checked","63"),captures("independent","checked","63"),"positive"),
                       graph_case("boundary",wire("z","b","0",prefix="IN#"),captures("z","b","0"),"boundary"),
                       graph_case("negative",wire(family="other"),None,"negative")])
        domain=GraphParserResearchDomain(self.svc._actor("parser","researcher"),rule_id=self.p["id"],
            rule_version=self.p["version"],source=self.source,purpose="Synthetic source owner graph",
            limits=self.limits,scan=scan,training=train,controls=control,state_path=self.stand.root/"research"/"graph-local.db",
            child_refs=list(pins.values()),peer_refs=[self.old_parser],synthetic_authorized=True,model_catalog_refs=list(pins.values()))
        self.addCleanup(domain.close)
        def tool(name,**args):return Decision.tools(ToolCall("parser.graph."+name,args))
        def draft(ctx):
            domain.bind_proposal(ctx.task_id,ctx.step_id,0,self.p);return tool("draft",slot=0)
        tid=self.run_task(domain,[tool("inspect"),tool("search",mode="children"),draft,
            tool("preview",target="draft",slot=0,sample=0),tool("test",target="draft",slot=0),tool("stage",slot=0),
            lambda ctx:Decision.finish(domain.candidate_for_slot(ctx.task_id,0))])
        with self.assertRaisesRegex(ReconcileError,"feedback.graph_terminal_owner_required"):
            self.stand.reconciler.publish_terminal(tid,self.svc._actor("parser","researcher"),
                                                   self.svc._actor("parser","publisher"))
        with self.assertRaises(Exception):
            self.svc.publish_graph_task(domain,tid,authorize=lambda *_:False,
                approved_controls_digest=content_digest(control),approved_teaching_digest=content_digest(train))
        self.assertIsNone(self.svc.reader.head("rule",self.p["id"],domain="parser"))
        result=self.svc.publish_graph_task(domain,tid,authorize=lambda *_:True,
             approved_controls_digest=content_digest(control),approved_teaching_digest=content_digest(train))
        self.assertEqual(self.svc.reader.read(result["registry_ref"])["dependencies"],[pins["frame"]])
        return result["registry_ref"]
    def downstream(self,owner,up):
        assets=[{k:v for k,v in a.items() if k!="domain"} for a in document_catalog() if a["domain"]==owner]
        catalog=self.svc.publish_catalog(*approved({"scope":self.scope,"source":self.source,"operator_id":self.stand.operator_id,
                    "owner":owner,"catalog":assets}))["published"]
        view=View(self.p,self.defs,self.svc.reader.read(up)["content"] if owner=="taxonomy" else None)
        def observed(user,obj,size,action="read"):
            parsed=parse(view,wire(user,obj,size,action),self.source)
            stage=parsed if owner=="normalization" else normalize(view,parsed)
            self.assertEqual(stage["outcome"],"unique_match" if owner=="normalization" else "normalized")
            return {"scope":self.scope,"observation_id":uid(),"upstream_ref":up,"stage":stage}
        training=[observed("owner-teach","owner-training","19")]
        rows=[]
        for id,cat,user,obj,size,action in [("p","positive","owner-validation","case-p","91","read"),
              ("b","boundary","boundary-user","case-b","0","read"),
              ("n","negative","negative-user","case-n","bad" if owner=="normalization" else "7",
               "read" if owner=="normalization" else "list")]:
            got=observed(user,obj,size,action)
            expected=(normalized(user,obj,size,action) if owner=="normalization" else classified(user,obj,size)) if cat!="negative" else {
                "outcome":owner+"_error","diagnostics":["normalization.size_bytes.invalid" if owner=="normalization" else "taxonomy.no_class"]}
            rows.append({"id":id,"category":cat,"upstream":got,"expected":expected})
        writer=self.svc._actor(owner,"researcher");pub=self.svc._actor(owner,"publisher")
        rule=self.n if owner=="normalization" else self.t
        domain=DownstreamResearchDomain(writer,owner=owner,rule_id=rule["id"],upstream_ref=up,catalog_refs=catalog,
             training=training,frozen=rows,state_path=self.stand.root/"research"/(owner+"-graph.db"),allow_model_material=True)
        self.addCleanup(domain.close);self.svc._trust(domain.controls_ref,"owner_controls")
        tid=self.run_task(domain,document_plan(domain))
        pin=self.stand.reconciler.publish_terminal(tid,writer,pub)
        self.assertEqual(self.svc.reader.read(pin)["content"],rule)
        return pin
    def test_real_scoped_graph_loop_with_exact_components_and_replay(self):
        stand,svc=self.setup_stand()
        raw=wire("teach-user","teach-object","47")
        intake=stand.ingest(uid(),0,raw);self.assertEqual(intake["outcome"],"unknown_format")
        signal,=stand.reconciler.collect(self.source);self.feedback=signal["feedback_ref"]
        self.assertEqual(signal["status"],"awaiting_plan")
        retained=stand.reconciler.read_input(intake["observation_id"],1,authorize_material=lambda f:f["feedback_ref"]==self.feedback)
        self.assertEqual(retained,raw)
        pins=self.publish_components();pr=self.graph_task(pins,retained)
        nr=self.downstream("normalization",pr);tr=self.downstream("taxonomy",nr)
        rule_refs=[pr,nr,tr]
        # Every failure uses actual published records except the explicitly
        # simulated corrupted/stale read, and must not get to a gate.
        reader=svc.reader;root=pins["frame"];leaf=pins["prefix"]
        class Tampered:
            scope=self.scope
            def __init__(inner,what):inner.what=what
            def head(inner,kind,id,*,domain):
                r=reader.head(kind,id,domain=domain)
                return {**r,"digest":"0"*64} if inner.what=="stale" and r==leaf else r
            def read(inner,pin):
                r=reader.read(pin)
                if pin==pr:
                    if inner.what=="missing":r["dependencies"]=[]
                    elif inner.what=="foreign":r["dependencies"]=[{**root,"scope":{**self.scope,"tenant_id":uid()}}]
                    elif inner.what=="native":
                        r["content"]["graph"]["layers"][0]["operation"]["component_ref"]["digest"]=root["digest"]
                if pin==root and inner.what=="bad-child":
                    r["dependencies"]=[]
                return r
        for fault,reason in (("missing","release.graph_dependency"),("foreign","release.scope"),
                             ("native","release.graph_dependency"),("bad-child","release.graph_dependency"),
                             ("stale","release.stale_dependency")):
            sink=NoGate()
            with self.subTest(fault=fault),self.assertRaisesRegex(ReconcileError,reason):
                admit_releases(Tampered(fault),sink,self.scope,self.source,rule_refs,
                              suite_digest="0"*64,previous_pin=None)
            self.assertEqual(sink.calls,0)
        assembled=stand.admit_knowledge(reader,rule_refs,self.examples,previous_pin=self.base)
        self.assertEqual(stand.active_pin(),self.base)
        self.assertTrue(all(pin in assembled["closure"] for pin in pins.values()))
        self.assertEqual(stand.bundles.rules(assembled["pin"])["parser_components"],self.defs)
        # A retained native graph must not be inherited without its exact K01
        # graph rule release and transitive components selected again.
        sink=NoGate(stand.bundles.rules(assembled["pin"]))
        with self.assertRaisesRegex(ReconcileError,"release.graph_parser_not_selected"):
            admit_releases(reader,sink,self.scope,self.source,[self.old_parser],suite_digest="0"*64,previous_pin=assembled["pin"])
        self.assertEqual(sink.calls,0)
        active=stand.activate_knowledge(reader,assembled["pin"],expected_bundle_id=self.base["bundle_id"],operation_id=uid())
        replay_id=uid()
        result=stand.replay(intake["observation_id"],1,pin=active,operation_id=replay_id)
        self.assertEqual(result["outcome"],"complete");self.assertEqual(result["attempt"],2)
        readback=stand.replay(intake["observation_id"],1,pin=active,operation_id=replay_id)
        self.assertEqual({k:readback[k] for k in ("observation_id","attempt","outcome","pin")},
                         {k:result[k] for k in ("observation_id","attempt","outcome","pin")})
        self.assertEqual(stand.observation(intake["observation_id"])["attempt"],2)
        self.assertEqual(stand.reconciler.lookup(intake["observation_id"],1)["status"],"resolved")
        known=stand.ingest(uid(),0,wire("new-user","new-object","101"))
        self.assertEqual(known["outcome"],"complete")
        versions=stand.flow.interpretation_versions(self.scope,known["observation_id"],known["attempt"])
        self.assertEqual(versions,{"parser":ref(self.p),"normalization":ref(self.n),"taxonomy":ref(self.t)})
        self.assertEqual(stand.reconciler.collect(self.source),[])

    def test_explicit_componentless_graph_import_and_empty_native_closure(self):
        stand,svc=self.setup_stand()
        graph=deepcopy(self.p);graph["id"]="graph.direct"
        graph["graph"]={"layers":[{"id":"json","source":{"kind":"raw"},"operation":{"kind":"json","root":"object"}}],
            "exports":[{"key":c["key"],"layer":"json","pointer":"/"+c["key"]} for c in sorted(graph["captures"],key=lambda c:c["key"])],
            "selectors":[{"layer":"json","pointer":"/family","value":"direct"}],"unmapped":"allow"}
        target={k:graph[k] for k in ("id","version","source","capture_schema")}
        scan={"max_candidates":8,"max_total_work":500000}
        def item(id,cat,size,user,family="direct"):
            values={"timestamp":"2026-03-10T11:15:00+01:00","op":"read","object":"direct-object","user":user,"bytes":size}
            raw=json.dumps({"family":family,**values},separators=(",",":"))
            expected={k:{"state":"present","path":"graph:json/"+k,"value":v} for k,v in values.items()} if family=="direct" else None
            return graph_case(id,raw,expected,cat)
        def doc(fmt,rows):return {"format":fmt,"scope":self.scope,"target":target,"scan_policy":scan,"cases":rows}
        body={"scope":self.scope,"source":self.source,"operator_id":stand.operator_id,"asset":graph,"dependencies":[],
              "teaching":doc(GT,[item("train",None,"17","train")]),
              "controls":doc(GC,[item("positive","positive","99","control"),
                  item("boundary","boundary","0","boundary"),item("negative","negative","8","other","different")])}
        pin=svc.publish_parser_graph(*approved(body))["published"]
        self.assertEqual(svc.publish_parser_graph(*approved(body))["published"],pin)
        self.assertTrue(svc.reader.release_receipt(pin)["passed"])
        record=svc.reader.read(pin)
        self.assertEqual(resolve_graph_release(record,svc.reader.read,scope=self.scope),([],[]))
        # This case checks K06 assembly shape before gate invocation, not
        # admission: there is deliberately no compatible descendant yet.
        class GateReached(Exception):pass
        class Probe(NoGate):
            def admit(inner,scope,source,rules,*_):
                inner.calls+=1
                self.assertEqual(rules.to_dict()["parser_components"],[])
                raise GateReached()
        sink=Probe(stand.bundles.rules(self.base))
        with self.assertRaises(GateReached):
            admit_releases(svc.reader,sink,self.scope,self.source,[pin],suite_digest="0"*64,previous_pin=self.base)
        self.assertEqual(sink.calls,1)
        self.assertEqual(stand.active_pin(),self.base)
