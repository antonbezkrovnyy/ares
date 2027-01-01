"""Real Rust fixture ingress, three K18 scripted owners, process-style reopen."""
import asyncio
from contextlib import contextmanager
from copy import deepcopy
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless
from uuid import uuid4

from ares_core._f04 import timestamp
from ares_core.contracts import load_json
from ares_core.coordinated_research import CoordinationJournal, ResearchCoordinator, StageLimits, DOMAINS
from ares_core.domains import SOURCE, demo_rules
from ares_core.downstream_research import document_catalog, document_cases
from ares_core.f07_pilot import runtime_binary
from ares_core.gateway import ModelGateway, RoutePolicy, Limits
from ares_core.knowledge_pilot import _row, _captures, _StageView, _producer, _TeachingTarget, _PublicDescriptor
from ares_core.orchestration import LocalWorkflow
from ares_core.research_gateway import ResearchScriptProvider
from ares_core.research_material import ResearchMaterial
from ares_core.runtime_stand import RuntimeStand
from ares_core.scheduler import Scheduler
from ares_core.stand_research import StandResearch, StandResearchError
from ares_core.stand_worker import WorkerJournal, WorkerError
from ares_core.stand_k18_plans import FORMAT, StandK18Plans, StandK18Error
from test_stand_research import prepare, wire, peer, route
from test_stand_worker import route_body
import time


def uid(): return str(uuid4())


@skipUnless(runtime_binary(), "actual Rust binary required")
class StandK18Tests(TestCase):
    def setUp(self):
        tmp=TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)/"stand"; self.binary=runtime_binary()
        self.routes=None; self.calls=[]
        self.names={"parser":"operator.archive.parser", "normalization":"operator.archive.normalization", "taxonomy":"operator.archive.taxonomy"}
        self.total=Limits(1,36,3_000_000,60_000,{"currency":"USD","amount":"0"})
        with RuntimeStand.create(self.root,SOURCE,demo_profile=True,runtime_binary=self.binary) as stand, StandResearch(stand) as svc:
            self.initial,self.unknown,self.raw,self.old,self.plan=prepare(stand,svc,ingress_class="synthetic_fixture")
        self.stand_cid=self.initial["case_id"]
        self.plan_sha=self.plan[1]; self.suite_sha=self.plan[3]

    def decide(self,view):
        n=view["domain"]
        if n!="parser":
            return _producer(_TeachingTarget(_PublicDescriptor(n),self.names[n],"1.0.0"), self.calls)(view)
        self.calls.append((view["task_id"],n)); h=view["history"]
        # Finite local fixture script, obtains actual teaching row via probe;
        # does not inspect the owner's adaptive, blind or F07 controls.
        if not h: return {"action":"tool","tool_id":"parser.probe","args":{"sample":0}}
        if len(h)==1:
            observed=load_json(h[0]["observation"]["material"]["sample"])
            p=demo_rules().to_dict()["parsers"][0]; p["id"]=self.names[n]
            p["discriminators"]={"family":observed["family"]}
            p["captures"]=[{"name":k,"key":k,"required":k!="user"} for k in observed if k!="family"]
            return {"action":"propose","tool_id":"parser.draft","args":{"slot":0},"rule":p}
        if len(h)==2: return {"action":"tool","tool_id":"parser.evaluate","args":{"target":"draft","slot":0}}
        return {"action":"finish","slot":0}

    @contextmanager
    def open(self):
        with RuntimeStand.open(self.root,runtime_binary=self.binary) as stand, StandResearch(stand) as svc, ResearchMaterial(svc.root/"k18-material.db",stand.scope) as material:
            scheduler=Scheduler(stand.session,{"research":1})
            provider=ResearchScriptProvider(material,self.decide)
            gateway=ModelGateway(stand.session,scheduler,providers={"k18-script":provider},context_access=provider.access,platform_admin=True)
            if self.routes is None:
                for dim,key in (("provider","k18-script"),("tenant",stand.scope["tenant_id"]),("payer","ares")):
                    gateway.set_limits(dim,key,self.total)
                local=Limits(1,12,1_000_000,20_000,{"currency":"USD","amount":"0"})
                self.routes={n:gateway.install_route(RoutePolicy(uid(),n,"k18-script",provider.config.model,
                    provider.config.route_kind,provider.config.payer,("synthetic",),local)) for n in DOMAINS}
            journal=CoordinationJournal(svc.root/"k18.db")
            try:
                co=ResearchCoordinator(journal,stand.reconciler,LocalWorkflow(stand.session,scheduler,gateway),
                    material,svc.reader,provider,authorize_case=lambda c:c["feedback_ref"]==self.initial["feedback"]["feedback_ref"],
                    authorize_stage=lambda c,s:s["domain"] in DOMAINS,authorize_release=lambda c,s,r:True)
                if not hasattr(self,"cid"):
                    self.cid=co.create_case(self.initial["feedback"]["feedback_ref"],case_limits=self.total,route_refs=self.routes,
                        stage_limits={n:StageLimits(12,16,65536,2048,16,1) for n in DOMAINS},
                        deadline=timestamp(gateway.clock()+timedelta(seconds=420)),synthetic_authorized=True)
                yield stand,svc,co,StandK18Plans(svc,co)
            finally: journal.close()

    def bind(self,host): return host.bind_parser(self.cid,self.stand_cid,plan_sha256=self.plan_sha,suite_sha256=self.suite_sha,authorize=True)

    def drive(self,host,n):
        for _ in range(12):
            result=host.tick(self.cid,n)
            if result["stages"][n]["phase"]=="awaiting_owner_release": return result
            self.assertIn(result["stages"][n]["task_state"],("READY","RUNNING","VALIDATING","VALIDATED"),result)
        self.fail("unexpected tick ceiling")

    def finish(self,stand,host,n,st):
        tid=st["stages"][n]["task_id"]; task=stand.session.get_task(tid)
        args={"candidate_ref":task["result_refs"][0],"evidence_refs":task["evidence_refs"],"authorize":True}
        wrong=deepcopy(args); wrong["candidate_ref"]["content_digest"]="0"*64
        with self.assertRaisesRegex(StandK18Error,"terminal_mismatch"): host.publish_terminal(self.cid,n,**wrong)
        result=host.publish_terminal(self.cid,n,**args)
        self.assertEqual(host.co.status(self.cid)["stages"][n]["phase"],"awaiting_owner_release")
        r=result["release_ref"]
        self.assertEqual(host.publish_terminal(self.cid,n,**args),result)
        self.assertEqual(host.accept_release(self.cid,n,r)["stages"][n]["phase"],"release_accepted")
        self.assertEqual(host.accept_release(self.cid,n,r)["stages"][n]["phase"],"release_accepted")
        return r

    def owner_doc(self,stand,svc,n,up,p,norm=None):
        catalog=[{k:v for k,v in a.items() if k!="domain"} for a in document_catalog() if a["domain"]==n]
        catalog_refs=svc.publish_catalog(*wire({"scope":stand.scope,"source":stand.source,"operator_id":stand.operator_id,"owner":n,"catalog":catalog}))["published"]
        training,frozen=document_cases(n,svc.reader.read(up),_StageView(p,norm).observe)
        if n=="normalization":
            expectation={"outcome":"unique_match","captures":_captures(_row(user="stand-teaching",bytes="711"),"/")}
            caps=[{"kind":"extraction.capture","field":"bytes","required":True}]
        else:
            expectation={"outcome":"normalized","values":{
                "event_time":{"type":"timestamp","unit":None,"value":"2026-09-11T10:00:00Z"},
                "actor":{"type":"string","unit":None,"value":"stand-teaching"},
                "action":{"type":"string","unit":None,"value":"read"},
                "document":{"type":"string","unit":None,"value":"doc-12"},
                "size_bytes":{"type":"integer","unit":"bytes","value":711}}}
            caps=[{"kind":"semantic.field","field":"size_bytes","type":"integer","unit":"bytes","required":True,"canonical":None}]
        return {"format":FORMAT,"scope":stand.scope,"source":stand.source,"operator_id":stand.operator_id,
                "stand_case_id":self.stand_cid,"coordination_case_id":self.cid,"owner":n,"rule_id":self.names[n],
                "version":"1.0.0","upstream_ref":up,"catalog_refs":catalog_refs,"training":training,"frozen":frozen,
                "required_capabilities":caps,"upstream_expected":expectation}

    def test_reconstruct_all_three_owners_explicitly_gate_rust_and_reuse(self):
        with self.open() as (s,svc,co,h):
            st=self.bind(h); self.assertEqual(st["stages"]["parser"]["task_id"],self.initial["task_id"])
            self.assertEqual(self.bind(h),st); self.assertEqual(self.calls,[])
            with self.assertRaisesRegex(StandResearchError,"coordinated_case_reserved"):
                asyncio.run(svc.run(self.stand_cid,None,authorize_route=True))
            with peer() as server:
                with self.assertRaisesRegex(WorkerError,"case_not_eligible"):
                    WorkerJournal(s).approve(svc,self.stand_cid,*route_body(server),int(time.time())+1000,uid(),
                                             authorize_loopback=True,now=int(time.time()))
                self.assertEqual(server.calls,[])
        with self.open() as (s,svc,co,h):
            st=self.drive(h,"parser"); self.assertEqual(s.active_pin(),self.old)
            pr=self.finish(s,h,"parser",st); self.assertEqual(len(self.calls),4)
            p=svc.reader.read(pr)["content"]
            doc=self.owner_doc(s,svc,"normalization",pr,p)
            bad=deepcopy(doc);bad["upstream_expected"]["captures"]["bytes"]["value"]="wrong"
            with self.assertRaisesRegex(StandK18Error,"criterion_failed"):
                h.approve_downstream(self.cid,*wire(bad),authorize=True)
            st=h.approve_downstream(self.cid,*wire(doc),authorize=True)
            self.assertEqual(s.session.get_requirement(st["stages"]["normalization"]["requirement_id"])["state"],"SATISFIED")
            conflict=deepcopy(doc); conflict["rule_id"]="different"
            with self.assertRaisesRegex(StandK18Error,"plan_conflict"):
                h.approve_downstream(self.cid,*wire(conflict),authorize=True)
        with self.open() as (s,svc,co,h):
            st=self.drive(h,"normalization"); nr=self.finish(s,h,"normalization",st)
            norm=svc.reader.read(nr)["content"]
            doc=self.owner_doc(s,svc,"taxonomy",nr,p,norm)
            st=h.approve_downstream(self.cid,*wire(doc),authorize=True)
            self.assertEqual(s.session.get_requirement(st["stages"]["taxonomy"]["requirement_id"])["state"],"SATISFIED")
        with self.open() as (s,svc,co,h):
            st=self.drive(h,"taxonomy"); tr=self.finish(s,h,"taxonomy",st)
            final=co.status(self.cid); self.assertEqual(final["status"],"owner_releases_bound")
            self.assertEqual(final["accounting"]["settled"],len(self.calls)); self.assertEqual(final["external_model_calls"],0)
            self.assertEqual(s.active_pin(),self.old)
            self.assertEqual(s.observation(self.unknown["observation_id"])["outcome"],"unknown_format")
            with self.assertRaisesRegex(StandResearchError,"coordinated_case_reserved"):svc.assemble(self.stand_cid,[pr,nr,tr])
            new=h.assemble(self.cid,[pr,nr,tr],authorize=True)["bundle"]["pin"]
            self.assertEqual(s.active_pin(),self.old)
            svc.activate(self.stand_cid,self.old["bundle_id"],uid())
            out=svc.replay(self.stand_cid,new["bundle_id"],uid())
            self.assertEqual((out["attempt"],out["outcome"]),(2,"complete"))
            calls=len(self.calls)
            self.assertEqual(s.ingest(uid(),0,self.raw)["outcome"],"complete")
            self.assertEqual(len(self.calls),calls)
        with self.open() as (s,svc,co,h):
            calls=len(self.calls)
            self.assertEqual(h.tick(self.cid,"taxonomy")["status"],"owner_releases_bound")
            self.assertEqual(len(self.calls),calls)
            self.assertEqual(s.active_pin(),new)


    def test_uncertain_activity_reopened_plan_does_not_redispatch(self):
        class Lost(BaseException):pass
        with self.open() as (s,svc,co,h):
            self.bind(h)
            original=co.provider.decide
            def lose(view):
                original(view)
                raise Lost()
            co.provider.decide=lose
            with self.assertRaises(Lost):
                h.tick(self.cid,"parser")
            self.assertEqual(co.status(self.cid)["stages"]["parser"]["phase"],"uncertain_activity")
            self.assertEqual(len(self.calls),1)
        with self.open() as (s,svc,co,h):
            status=h.tick(self.cid,"parser")
            self.assertEqual(status["stages"]["parser"]["phase"],"uncertain_activity")
            self.assertEqual(len(self.calls),1)
            self.assertEqual(s.active_pin(),self.old)
            with self.assertRaisesRegex(StandK18Error,"terminal_required"):
                h.publish_terminal(self.cid,"parser",candidate_ref={},evidence_refs=[],authorize=True)
