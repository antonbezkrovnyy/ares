"""K16 real F02 task enqueue/resume with independent domain exact plan."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4
from ares_core.domains import demo_scope
from ares_core.knowledge_registry import KnowledgeRegistry
from ares_core.knowledge_maintenance import KnowledgeMaintenance,MaintenanceError
from ares_core.knowledge_maintenance_worker import DreamDispatcher,DreamReviewWorker,authorize_review_schedule,revoke_review_schedule,bind_dream_dispatch
from ares_core.parser_research import ParserResearchDomain
from ares_core.state import SQLiteStateStore
from test_parser_research import cases,SOURCE,RID,TRAIN,rule
from test_knowledge_maintenance import verdict

def uid():return str(uuid4())
def version(sc,k):return {"entity":{"scope":sc,"kind":k,"id":uid()},"revision":1,"content_digest":"f"*64}

class Worker(TestCase):
    def setUp(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup);self.root=Path(tmp.name);self.scope=demo_scope()
        self.k=KnowledgeRegistry(self.root/"k.db",gate=verdict);self.addCleanup(self.k.close)
        self.m=KnowledgeMaintenance(self.k,self.root/"m.db",policy=lambda *_:True);self.addCleanup(self.m.close)
        self.owner=self.m.session(self.scope,"owner",roles=("owner",),domain="parser")
        self.worker=self.m.session(self.scope,"worker",roles=("researcher",),domain="parser")
        self.writer=self.k.session(self.scope,"owner",roles=("owner",),domain="parser")
        self.f02=SQLiteStateStore(self.root/"f02.db");self.addCleanup(self.f02.close);self.state=self.f02.session(self.scope,uid(),roles=("control",))
    def asset(self,id_):
        r=self.writer.stage(kind="component",id=id_,version="1.0.0",title="Component",description="synthetic",tags=[],content={"op":"split"},operation_id="stage."+id_)
        return self.writer.publish(r,operation_id="publish."+id_)
    def setup_intent(self):
        for id_ in (RID,RID+".peer"):
            doc={**rule(),"id":id_};proof=self.writer.record_evidence("controls."+id_,kind="controls",content={"fixture":True},operation_id="freeze."+id_)
            r=self.writer.stage(kind="rule",id=id_,version=doc["version"],title="Parser",description="Synthetic gate fixture",tags=[],content=doc,evidence=[proof],operation_id="stage."+id_)
            self.writer.publish(r,operation_id="publish."+id_)
        sc=self.owner.read_scan(self.owner.scan(operation_id="scan"))
        f,=[r for r in sc["findings"] if self.owner.read_finding(r)["finding"]["finding"]=="duplicate_structure_candidate"]
        review=self.owner.review_finding(f,decision="investigate",expected_revision=0,operation_id="review")
        rec=self.owner.recommend_research(f,review_digest=review["digest"],operation_id="recommend")
        d=ParserResearchDomain(self.scope,source=SOURCE,rule_id=RID,version="1.0.1",training=[TRAIN],controls=cases(),catalog=self.writer,synthetic_authorized=True)
        self.addCleanup(d.close);self.domain=d
        self.policy=version(self.scope,"policy");self.budget=version(self.scope,"budget")
        i=bind_dream_dispatch(self.owner,rec,d,policy_ref=self.policy,budget_ref=self.budget,priority_class="maintenance",worker_principal="worker",state_principal=self.state.principal)
        return i,f,d
    def fail_code(self,c,fn,*a,**kw):
        with self.assertRaises(MaintenanceError) as e:fn(*a,**kw)
        self.assertEqual(str(e.exception),c)
    def test_actual_f02_and_no_duplicate(self):
        i,f,d=self.setup_intent();w=DreamDispatcher(self.worker,self.state);a=w.step(i,d);self.assertEqual(a,w.step(i,d))
        tid=a["task_ref"]["entity"]["id"];self.assertTrue(d._bound(self.state.get_task(tid)))
        self.assertEqual(w.binding_for_task(i,tid,d)["task_ref"],a["task_ref"])
        self.assertEqual(len([r for r in self.state.list_outbox() if r["event_type"]=="task.requested"]),1)
        self.assertFalse(a["model_dispatched"])
    def test_commit_before_sidecar_receipt_revocation(self):
        i,f,d=self.setup_intent();w=DreamDispatcher(self.worker,self.state);original=self.worker._put
        def crash(db,k,b):
            if k=="dream_dispatch_receipt":raise RuntimeError("lost")
            return original(db,k,b)
        with patch.object(self.worker,"_put",side_effect=crash):
            with self.assertRaises(RuntimeError):w.step(i,d)
        self.owner.review_finding(f,decision="dismiss",expected_revision=1,operation_id="dismiss")
        with patch.object(self.state,"create_task",side_effect=AssertionError("duplicate")):
            r=w.step(i,d)
        self.assertFalse(r["recommendation_current"]);self.fail_code("maintenance.stale_inventory",w.binding_for_task,i,r["task_ref"]["entity"]["id"],d)
    def test_stale_before_dispatch(self):
        i,_,d=self.setup_intent();self.asset("new");self.fail_code("maintenance.stale_inventory",DreamDispatcher(self.worker,self.state).step,i,d)
        self.assertEqual(self.state.list_outbox(),[])
    def test_scheduled_review_crash_and_baseline(self):
        self.asset("one")
        r=authorize_review_schedule(self.owner,worker_principal="worker",min_new_releases=1,max_age_seconds=3600,max_releases=32,operation_id="schedule")
        w=DreamReviewWorker(self.worker)
        with patch.object(self.worker,"scan",side_effect=RuntimeError("crash")):
            with self.assertRaises(RuntimeError):w.tick(r,tick_id="one")
        a=w.tick(r,tick_id="resume");self.assertTrue(a["baseline_advanced"]);self.assertEqual(w.tick(r,tick_id="one"),a)
        self.assertEqual(w.tick(r,tick_id="notdue")["status"],"not_due")
        self.asset("two");self.assertTrue(w.tick(r,tick_id="next")["baseline_advanced"])
        rev=w.status(r)["decision"]["revision"];revoke_review_schedule(self.owner,r,expected_revision=rev,operation_id="revoke")
        self.fail_code("maintenance.denied",w.tick,r,tick_id="revoked")
