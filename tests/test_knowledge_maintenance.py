"""K15 reconstructed actual local K01 and private sidecar tests."""
import copy
from datetime import datetime,timedelta,timezone
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4
from ares_core.domains import demo_scope,baseline_rules
from ares_core.knowledge_registry import KnowledgeRegistry,KnowledgeSession,KnowledgeError
from ares_core.knowledge_maintenance import KnowledgeMaintenance,MaintenanceError

def verdict(_):return dict(passed=True,validator="test-owner/1",policy="test/1",checks=dict(positive=True,negative=True,boundary=True,regression=True))

class Maintenance(TestCase):
    def setUp(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup);self.base=Path(tmp.name)
        self.scope=demo_scope();self.other={**self.scope,"tenant_id":str(uuid4())}
        self.k_policy=lambda *_:True;self.a_policy=lambda *_:True
        self.k=KnowledgeRegistry(self.base/"registry.db",gate=verdict,policy=lambda *a:self.k_policy(*a));self.addCleanup(self.k.close)
        self.now=datetime(2027,1,1,tzinfo=timezone.utc);self.m=self.open()
        self.owner=self.advisory();self.writer=self.session();self.researcher=self.advisory("researcher","researcher")
    def open(self):
        m=KnowledgeMaintenance(self.k,self.base/"advisory.db",policy=lambda *a:self.a_policy(*a),now=lambda:self.now);self.addCleanup(m.close);return m
    def advisory(self,role="owner",actor="owner",domain="parser",scope=None,store=None):
        return (store or self.m).session(scope or self.scope,actor,roles=(role,),domain=domain)
    def session(self,domain="parser",scope=None):return self.k.session(scope or self.scope,"owner",roles=("owner",),domain=domain)
    def asset(self,id,version="1.0.0",body=None,dependencies=(),expected=None,domain="parser",scope=None):
        w=self.session(domain,scope);op=id+"."+version
        r=w.stage(kind="component",id=id,version=version,title="Component",description="Synthetic",tags=[],content=body or {"operation":"split"},dependencies=dependencies,operation_id="stage."+op)
        return w.publish(r,expected_head=expected,operation_id="publish."+op)
    def evidence(self,id="source",scope=None,domain="parser"):
        return self.session(domain,scope).record_evidence(id,kind="research",content={"protected_raw":"PRIVATE_RAW_MARKER"},operation_id="freeze."+id)
    def err(self,code,fn,*a,**kw):
        with self.assertRaises(MaintenanceError) as e:fn(*a,**kw)
        self.assertEqual(str(e.exception),code)
    def findings(self,s,scan):return [(r,s.read_finding(r)["finding"]) for r in s.read_scan(scan)["findings"]]
    def duplicate(self):
        self.asset("alpha");self.asset("beta");scan=self.researcher.scan(operation_id="scan")
        r,=[r for r,d in self.findings(self.researcher,scan) if d["finding"]=="duplicate_structure_candidate"];return scan,r
    def summary(self,releases=None,source=None,op="summary"):
        return self.researcher.propose_summary(title="Capture contract",lesson="Prefer exact pin",limitations=["Recheck independent controls"],tags=["capture"],outcome="verified" if releases else "blocked",
                    research_refs=[source or self.evidence()],release_refs=releases or [],audience=["researcher"],operation_id=op)
    def approve(self,r):return self.owner.review_summary(r,decision="approve",safe_for_reuse=True,expected_revision=0,operation_id="approve")
    def test_advisory_and_stale_pins(self):
        old=self.asset("old",body={"op":"old"});consumer=self.asset("consumer",dependencies=[old],domain="normalization")
        new=self.asset("old","1.0.1",body={"op":"new"},expected=old)
        self.asset("alpha");self.asset("beta");self.asset("foreign",scope=self.other)
        scan=self.owner.scan(operation_id="scan");f=self.findings(self.owner,scan)
        self.assertEqual(sum(x["finding"]=="duplicate_structure_candidate" for _,x in f),1)
        for _,x in f:
            if x["finding"]=="no_visible_registry_consumers":self.assertEqual(x["evidence"]["runtime_usage"],"unknown")
        n=self.advisory(domain="normalization")
        stale,=[x for _,x in self.findings(n,n.scan(operation_id="scan-n")) if x["finding"]=="stale_dependency_pin"]
        self.assertEqual(stale["evidence"],{"pinned":old,"visible_head":new});self.assertIn(consumer,stale["refs"])
    def test_owner_apply_and_stale(self):
        sc,r=self.duplicate();self.assertEqual(sc,self.researcher.scan(operation_id="scan"))
        self.err("maintenance.denied",self.researcher.review_finding,r,decision="investigate",expected_revision=0,operation_id="review")
        review=self.owner.review_finding(r,decision="investigate",expected_revision=0,operation_id="review")
        self.err("maintenance.review_conflict",self.owner.review_finding,r,decision="dismiss",expected_revision=0,operation_id="other")
        rec=self.owner.recommend_research(r,review_digest=review["digest"],operation_id="apply")
        d=self.owner.read_recommendation(rec);self.assertTrue(d["review_and_inventory_current"])
        self.assertFalse(d["recommendation"]["task_dispatched"]);self.assertFalse(d["recommendation"]["publication_authority"])
        reopened=self.advisory(store=self.open());self.assertEqual(reopened.recommend_research(r,review_digest=review["digest"],operation_id="apply"),rec)
        self.asset("new");self.err("maintenance.stale_inventory",self.owner.recommend_research,r,review_digest=review["digest"],operation_id="stale")
    def test_due_bounds_and_concurrency(self):
        self.asset("a");self.asset("b");p=self.owner.scan(operation_id="partial",max_releases=1)
        self.assertEqual(self.owner.read_scan(p)["findings"],[])
        self.assertTrue(self.owner.review_due(p,min_new_releases=1,max_age_seconds=60)["due"])
        sc=self.owner.scan(operation_id="full")
        self.assertFalse(self.owner.review_due(sc,min_new_releases=1,max_age_seconds=60)["due"])
        self.now+=timedelta(seconds=61);self.assertTrue(self.owner.review_due(sc,min_new_releases=1,max_age_seconds=60)["due"])
        r,=[r for r,x in self.findings(self.owner,sc) if x["finding"]=="duplicate_structure_candidate"]
        other=self.advisory(actor="other-owner",store=self.open())
        def review(s):
            try:return s.review_finding(r,decision="investigate",expected_revision=0,operation_id="r."+s._actor)
            except MaintenanceError as e:return str(e)
        with ThreadPoolExecutor(max_workers=2) as ex:res=list(ex.map(review,[self.owner,other]))
        self.assertIn("maintenance.review_conflict",res)
    def test_scope_and_policy(self):
        sc,r=self.duplicate();self.err("maintenance.denied",self.advisory(scope=self.other).read_finding,r)
        self.a_policy=lambda p,a,r:a!="finding.read";self.err("maintenance.denied",self.owner.read_scan,sc)
        self.a_policy=lambda *_:True;self.k_policy=lambda p,a,r:not r or r.get("id")!="alpha"
        self.err("maintenance.reference_unavailable",self.owner.read_finding,r)
    def test_summary_no_raw_approval_revoke_exact_current_acl(self):
        v=self.asset("release");source=self.evidence();r=self.summary([v],source)
        self.assertEqual(self.researcher.search_summaries("capture")["hits"],[])
        self.err("maintenance.denied",self.researcher.review_summary,r,decision="approve",safe_for_reuse=True,expected_revision=0,operation_id="approve")
        with patch.object(KnowledgeSession,"read_evidence",side_effect=AssertionError("raw content")):
            self.approve(r);hit,=self.researcher.search_summaries("capture")["hits"]
            self.assertEqual(hit["ref"],r);self.assertNotIn("PRIVATE_RAW_MARKER",str(self.researcher.read_summary(r)))
            self.assertEqual(self.advisory("researcher","other").search_summaries("capture")["hits"],[])
            self.asset("release","1.0.1",expected=v);self.assertEqual(self.researcher.search_summaries("capture")["hits"],[])
            self.assertEqual(self.researcher.search_summaries("capture",include_historical=True)["hits"][0]["release_currentness"],"historical")
            self.owner.review_summary(r,decision="revoke",safe_for_reuse=False,expected_revision=1,operation_id="revoke")
            self.err("maintenance.not_found",self.researcher.read_summary,r)
        self.assertEqual(self.writer.evidence_metadata(source),{"ref":source})
        with self.assertRaises(KnowledgeError):self.writer.evidence_metadata({**source,"digest":"0"*64})
    def test_material_and_report_limits(self):
        for i in range(12):self.asset("c"+str(i))
        with patch("ares_core.knowledge_maintenance._MAX_MATERIAL_BYTES",1):
            r=self.owner.read_scan(self.owner.scan(operation_id="small"))
        self.assertEqual(r["reason"],"maintenance.material_limit")
        with patch("ares_core.knowledge_maintenance._MAX_DOC",2000):
            r=self.owner.read_scan(self.owner.scan(operation_id="report"))
        self.assertEqual(r["reason"],"maintenance.report_limit");self.assertEqual(r["findings"],[])
    def test_store_unsafe(self):
        with self.assertRaises(MaintenanceError):KnowledgeMaintenance(self.k,self.base/"registry.db",policy=lambda *_:True)
        alias=self.base/"alias";alias.symlink_to(self.base/"advisory.db")
        self.err("maintenance.storage_unsafe",KnowledgeMaintenance,self.k,alias,policy=lambda *_:True)
