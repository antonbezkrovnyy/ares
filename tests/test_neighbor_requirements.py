"""Real F02/K06 scoped tasks, exact K01 gate, F05 evidence and CAS races."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
import unittest
from uuid import uuid4
from ares_core.contracts import digest_bytes
from ares_core.domains import SOURCE,demo_scope,demo_rules,RuleSet
from ares_core.domains.rules import ref
from ares_core.domains.pipeline import evaluate,normalize,parse
from ares_core.engine_fixture import fixture_ref
from ares_core.gateway import ModelGateway
from ares_core.knowledge_pilot import _PilotGate,_parser_suite,_wire,_row,_captures,_StageView
from ares_core.knowledge_registry import KnowledgeRegistry,to_version_ref
from ares_core.neighbor_requirements import NeighborRequirements,NeighborError,capabilities,deficits
from ares_core.orchestration import LocalWorkflow
from ares_core.parser_controls import run_parser
from ares_core.research_reconcile import ResearchReconciler,TaskPlan,ReconcileError
from ares_core.runtime_flow import RuntimeFlow,FlowPolicy
from ares_core.scheduler import Scheduler
from ares_core.state import SQLiteStateStore,StateError
def uid():return str(uuid4())

class NeighborTests(unittest.TestCase):
    def setUp(self):
        t=TemporaryDirectory();self.addCleanup(t.cleanup);self.root=Path(t.name);self.scope=demo_scope()
        self.gate=_PilotGate();self.registry=KnowledgeRegistry(self.root/"knowledge",gate=self.gate);self.addCleanup(self.registry.close)
        self.writer=self.registry.session(self.scope,uid(),roles=("researcher",),domain="parser")
        self.pub=self.registry.session(self.scope,uid(),roles=("publisher",),domain="parser")
        self.p=demo_rules().to_dict()["parsers"][0];self.p["discriminators"]={"family":"archive-read"}
        self.old=[r for r in _parser_suite() if r["id"]!="missing-optional"];self.base=self.publish(self.p,self.old)
        self.store=SQLiteStateStore(self.root/"state");self.addCleanup(self.store.close);self.s=self.store.session(self.scope,uid())
        self.norm=self.store.session(self.scope,uid(),roles=("domain",),domain="normalization")
        self.parser=self.store.session(self.scope,uid(),roles=("domain",),domain="parser")
        self.tax=self.store.session(self.scope,uid(),roles=("domain",),domain="taxonomy")
        d=demo_rules().to_dict();d["parsers"]=[self.p];d["normalizers"][0]["parser"]=ref(self.p);d["taxonomies"][0]["normalization"]=ref(d["normalizers"][0])
        rules=RuleSet.from_dict(d)
        self.flow=RuntimeFlow(self.root/"flow",self.root/"events",
            lambda s,q:{"scope":s,"source_id":q,"bundle_id":"1"*64,"artifact_digest":"2"*64},
            lambda _,raw,sc,source,obs:evaluate(rules,raw,sc,source,obs),policy=FlowPolicy(ttl_seconds=120))
        self.addCleanup(self.flow.close);self.recon=ResearchReconciler(self.s,self.flow)
        sch=Scheduler(self.s,{"research":1});self.wf=LocalWorkflow(self.s,sch,ModelGateway(self.s,sch))
        self.service=NeighborRequirements(self.recon,self.wf)
    def publish(self,rule,cases,prev=None):
        proof=self.writer.record_evidence(uid(),kind="controls",content={"target":rule["id"],"cases":cases},operation_id=uid());self.gate.trusted.append(proof)
        stage=self.writer.stage(kind="rule",id=rule["id"],version=rule["version"],title=rule["id"],description="Owner fixture",tags=[],content=rule,evidence=[proof],operation_id=uid())
        return self.pub.publish(stage,expected_head=prev,operation_id=uid())
    def pair(self,novel=True):
        row=_row(op="list",user="owner-observed",bytes="841")
        if novel:row["session_id"]="independent-session"
        self.raw=_wire(row);self.obs=self.flow.ingest(self.scope,SOURCE,uid(),0,self.raw);self.assertNotEqual(self.obs["outcome"],"complete")
        [sig]=self.recon.collect(SOURCE);self.sig=sig["feedback_ref"];fid=self.sig["entity"]["id"]
        self.expected={"session_id":"independent-session"} if novel else {"user":"owner-observed"}
        self.ev=fixture_ref(self.scope,"example_suite",17,{"origin":self.sig,"sha":digest_bytes(self.raw.encode()),"expected":self.expected})
        self.child=self.recon.related_task(fid,"parser",TaskPlan("research_parser",(self.ev,),{"owner":"parser"}))
        self.parent=self.recon.related_task(fid,"normalization",TaskPlan("research_rule",(to_version_ref(self.base,published=True),self.ev),{"owner":"normalization"}))
        self.parent=self.s.transition_task(self.parent["task_id"],"READY",expected_revision=self.parent["revision"],operation_id=uid())
        self.cap=[{"kind":"extraction.capture","field":"session_id" if novel else "user","required":not novel}]
    def evidence(self,parent,child,query,baseline):
        raw=self.recon.read_input(self.obs["observation_id"],1,authorize_material=lambda _:True)
        self.assertEqual(raw,self.raw);self.assertEqual(query["origin_ref"],self.sig)
        self.assertTrue(all(json.loads(raw).get(k)==v for k,v in self.expected.items()))
        observed=run_parser(baseline["content"],raw,source=SOURCE)
        if "session_id" in self.expected:self.assertNotIn("session_id",observed.get("captures") or {})
        else:self.assertEqual(observed["captures"]["user"]["value"],self.expected["user"])
        return bool(deficits("normalization",query["capabilities"],baseline["content"]))
    def submit(self,op=None,**kw):
        args=dict(baseline_ref=self.base,requested=self.cap,evidence_refs=[self.ev],expected_parent_revision=self.parent["revision"],
                  operation_id=op or uid(),validate_evidence=self.evidence);args.update(kw)
        return self.service.submit(self.norm,self.parent["task_id"],self.child["task_id"],self.writer,**args)
    def accept(self,req,op=None):
        return self.service.accept(self.parser,req["requirement_id"],self.writer,expected_revision=req["revision"],operation_id=op or uid(),
            validate_plan=lambda child,q,base:self.ev in child["input_refs"] and self.evidence(self.parent,child,q,base))
    def test_novel_cancel_idempotence_and_legacy_cannot_close(self):
        self.pair();op=uid();req=self.submit(op);rid=req["requirement_id"]
        self.assertEqual(self.submit(op),req);self.assertEqual(self.submit()["requirement_id"],rid)
        self.assertEqual(self.s.get_task(self.parent["task_id"])["state"],"WAIT_DEPENDENCY")
        with self.assertRaisesRegex(NeighborError,"operation_conflict"):self.submit(op,requested=[{"kind":"extraction.capture","field":"other","required":False}])
        with self.assertRaisesRegex(ReconcileError,"unowned_requirement"):self.recon.close_neighbor(self.wf,rid,self.writer,parent_recheck=lambda *_:True)
        with self.assertRaises(StateError):self.service.cancel(self.parser,rid,expected_revision=1,operation_id=uid())
        cancelop=uid();cancel=self.service.cancel(self.norm,rid,expected_revision=1,operation_id=cancelop)
        self.assertEqual(cancel["state"],"CANCELLED");self.assertEqual(self.service.cancel(self.norm,rid,expected_revision=1,operation_id=cancelop),cancel)
        self.assertEqual(self.submit(op),req)
        parent=self.s.get_task(self.parent["task_id"])
        result=self.service.recheck_parent(self.norm,rid,self.writer,expected_parent_revision=parent["revision"],operation_id=uid(),parent_recheck=None)
        self.assertEqual(result["state"],"BLOCKED");self.assertEqual(self.s.get_task(self.child["task_id"])["state"],"REQUESTED")
        self.assertNotIn(b"independent-session",(self.root/"state").read_bytes())
    def test_missing_evidence_stale_and_nonadjacent(self):
        self.pair()
        for kwargs,reason in (({"evidence_refs":[]},"evidence_required"),({"evidence_refs":[fixture_ref(self.scope,"example_suite",19,{})]},"evidence_unbound"),
             ({"validate_evidence":lambda *_:False},"evidence_unverified"),({"requested":[{"kind":"extraction.capture","field":"bytes","required":True}]},"not_deficient")):
            with self.assertRaisesRegex(NeighborError,reason):self.submit(**kwargs)
        self.publish({**self.p,"version":"1.1.0"},self.old,self.base)
        with self.assertRaisesRegex(ReconcileError,"stale_dependency"):self.submit()
        self.assertEqual(self.s.list_requirements(self.parent["task_id"]),[])
        sem=[{"kind":"semantic.field","field":"action","type":"string","unit":None,"required":True,"canonical":"deny"}]
        self.assertTrue(deficits("taxonomy",sem,demo_rules().to_dict()["normalizers"][0]))
        tax=self.recon.related_task(self.sig["entity"]["id"],"taxonomy",TaskPlan("research_rule",(to_version_ref(self.base,published=True),self.ev),{"owner":"taxonomy"}))
        tax=self.s.transition_task(tax["task_id"],"READY",expected_revision=tax["revision"],operation_id=uid())
        with self.assertRaisesRegex(NeighborError,"not_adjacent"):
            self.service.submit(self.tax,tax["task_id"],self.child["task_id"],self.writer,baseline_ref=self.base,requested=sem,
                evidence_refs=[self.ev],expected_parent_revision=tax["revision"],operation_id=uid(),validate_evidence=lambda *_:True)
    def test_actual_f02_accept_cancel_race(self):
        self.pair();req=self.submit();rid=req["requirement_id"];barrier=Barrier(2)
        base=self.writer.read(self.base);self.assertTrue(self.evidence(self.parent,self.child,req["typed_query"],base))
        def compete(name):
            barrier.wait()
            try:
                if name=="accept":return self.service.accept(self.parser,rid,self.writer,expected_revision=1,operation_id=uid(),
                    validate_plan=lambda child,q,rec:self.ev in child["input_refs"] and q==req["typed_query"] and rec==base)["state"]
                return self.service.cancel(self.norm,rid,expected_revision=1,operation_id=uid())["state"]
            except (NeighborError,StateError):return "lost"
        with ThreadPoolExecutor(max_workers=2) as pool:states=list(pool.map(compete,("accept","cancel")))
        self.assertEqual(states.count("lost"),1);self.assertEqual(self.s.get_requirement(rid)["revision"],2)
    def test_actual_compatible_k01_release_and_both_owner_rechecks(self):
        self.pair(False);req=self.submit();rid=req["requirement_id"]
        with self.assertRaisesRegex(NeighborError,"not_accepted"):self.service.fulfill(self.parser,rid,self.writer,expected_revision=1,operation_id=uid(),validate_result=lambda *_:True)
        acc=self.accept(req);self.assertEqual(acc["state"],"ACCEPTED")
        with self.assertRaises(StateError):self.service.cancel(self.norm,rid,expected_revision=acc["revision"],operation_id=uid())
        with self.assertRaisesRegex(NeighborError,"release_missing"):
            self.service.fulfill(self.parser,rid,self.writer,expected_revision=acc["revision"],operation_id=uid(),validate_result=lambda *_:True)
        new=deepcopy(self.p);new["version"]="1.1.0";next(f for f in new["captures"] if f["name"]=="user")["required"]=True
        rows=[("positive","positive",_row(user="new-owner",bytes="42")),("boundary","boundary",_row(user="new-boundary",bytes="0"))]
        suite=[{"id":i,"category":c,"raw":_wire(r),"expected":{"outcome":"unique_match","captures":_captures(r,"/"),"residual":""}} for i,c,r in rows]
        missing={k:v for k,v in rows[0][2].items() if k!="user"};raw=_wire(missing)
        suite.append({"id":"required","category":"negative","raw":raw,"expected":{"outcome":"unknown_format","captures":None,"residual":raw}})
        rel=self.publish(new,suite,self.base);candidate=to_version_ref(rel,published=True)
        child=self.s.get_task(self.child["task_id"]);child=self.s.transition_task(child["task_id"],"READY",expected_revision=child["revision"],operation_id=uid())
        child=self.s.start_attempt(child["task_id"],uid(),expected_revision=child["revision"],operation_id=uid())
        for state in ("VALIDATING","VALIDATED","SUCCEEDED"):
            args={"evidence_refs":[self.ev]} if state!="VALIDATING" else {}
            if state=="SUCCEEDED":args["result_refs"]=[candidate]
            child=self.s.transition_task(child["task_id"],state,epoch=child["current_epoch"],expected_revision=child["revision"],operation_id=uid(),**args)
        self.recon.bind_publication(child["task_id"],self.writer,rel,read_validated_rule=lambda tid,c:new if c==candidate else {})
        with self.assertRaisesRegex(NeighborError,"target_recheck_failed"):
            self.service.fulfill(self.parser,rid,self.writer,expected_revision=acc["revision"],operation_id=uid(),validate_result=lambda *_:False)
        def replay(q,rec,ev):
            r=run_parser(rec["content"],self.raw,source=SOURCE);return q["origin_ref"]==self.sig and ev==[self.ev] and r["outcome"]=="unique_match" and r["captures"]["user"]["value"]=="owner-observed"
        sat=self.service.fulfill(self.parser,rid,self.writer,expected_revision=acc["revision"],operation_id=uid(),validate_result=replay)
        self.assertEqual(sat["state"],"SATISFIED");parent=self.s.get_task(self.parent["task_id"]);self.assertEqual(parent["state"],"WAIT_DEPENDENCY")
        wake=self.service.recheck_parent(self.norm,rid,self.writer,expected_parent_revision=parent["revision"],operation_id=uid(),parent_recheck=lambda t,q,r,e:replay(q,r,e))
        self.assertEqual(wake["state"],"READY");self.assertIsNone(self.recon.lookup(self.obs["observation_id"],1)["resolution"])
