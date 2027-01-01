"""K18 actual F02/F03/F04/K06 ActivityBackend, three owners and K01 gates.
A finite local script, not a model. Initial failure uses real F05 fixture.
No Rust bundle activation claimed or performed.
"""
from copy import deepcopy
from datetime import datetime,timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4
from ares_core._f04 import timestamp
from ares_core.contracts import content_digest,load_json
from ares_core.coordinated_research import CoordinationJournal,ResearchCoordinator,CoordinationError,StageLimits,DOMAINS
from ares_core.domains import baseline_rules,demo_scope
from ares_core.domains.pipeline import parse
from ares_core.downstream_examples import document_cases
from ares_core.downstream_research import DownstreamResearchDomain
from ares_core.gateway import ModelGateway,RoutePolicy,Limits
from ares_core.knowledge_pilot import (_PilotGate,_parser_controls,_parser_suite,_publish_parser,_StageView,_producer,
                                    _TeachingTarget,_PublicDescriptor,_row,_wire,_captures,_RULE,_TAG,_KEYS,SOURCE)
from ares_core.knowledge_registry import KnowledgeRegistry
from ares_core.orchestration import LocalWorkflow
from ares_core.parser_research import ParserResearchDomain
from ares_core.research_gateway import ResearchScriptProvider
from ares_core.research_material import ResearchMaterial
from ares_core.research_reconcile import ResearchReconciler
from ares_core.runtime_flow import RuntimeFlow
from ares_core.scheduler import Scheduler
from ares_core.state import SQLiteStateStore

# Test-only case headroom for the same finite scripted three-owner fixture.
# Under concurrent local load Parser+Normalization alone measured 73.27s;
# a prior 120s fixture reached WAIT_RESOURCE at Taxonomy. Preserve all actual
# F03/F04 call, tool and token limits, and never extend a production case.
TEST_CASE_SECONDS=600

def uid():return str(uuid4())

class Coordinated(TestCase):
    def setUp(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup);self.root=Path(tmp.name);self.scope=demo_scope();self.gate=_PilotGate()
        self.k=KnowledgeRegistry(self.root/"registry.db",gate=self.gate);self.addCleanup(self.k.close)
        self.w={n:self.k.session(self.scope,"writer."+n,roles=("researcher",),domain=n) for n in DOMAINS}
        self.p={n:self.k.session(self.scope,"publisher."+n,roles=("publisher",),domain=n) for n in DOMAINS}
        self.o={n:self.k.session(self.scope,"owner."+n,roles=("owner",),domain=n) for n in DOMAINS}
        self.reader=self.k.session(self.scope,"auditor",roles=("auditor",))
        self.baseline=baseline_rules();self.rule0=self.baseline.to_dict()["parsers"][0]
        proof=_parser_controls(self.w["parser"],self.gate,self.rule0["id"],_parser_suite(kv=True))
        self.p0=_publish_parser(self.w["parser"],self.p["parser"],self.rule0,proof)
        self.semantic={n:[] for n in DOMAINS}
        for item in self.gate.assets:
            item=deepcopy(item);n=item.pop("domain");ref=self.w[n].stage(**item,operation_id="stage."+item["id"])
            self.semantic[n].append(self.p[n].publish(ref,operation_id="publish."+item["id"]))
        pin={"scope":self.scope,"source_id":SOURCE,"bundle_id":content_digest({"baseline":self.baseline.to_dict()}),
             "artifact_digest":content_digest(self.baseline.to_dict())}
        def evaluate(_,raw,scope,source,obs):
            r=parse(self.baseline,raw,source);return {"outcome":r["outcome"],"event":None,"diagnostics":r["diagnostics"],"matched_parsers":r.get("matches",[])}
        self.flow=RuntimeFlow(self.root/"flow.db",self.root/"events",lambda sc,s:pin,evaluate);self.addCleanup(self.flow.close)
        self.f02=SQLiteStateStore(self.root/"f02.db");self.addCleanup(self.f02.close);self.ctrl=self.f02.session(self.scope,uid(),roles=("owner",))
        self.k06=ResearchReconciler(self.ctrl,self.flow);self.material=ResearchMaterial(self.root/"material.db",self.scope);self.addCleanup(self.material.close)
        self.scheduler=Scheduler(self.ctrl,{"research":1});self.scripted=[];self.deciders={}
        self.provider=ResearchScriptProvider(self.material,lambda v:self.deciders[v["domain"]](v))
        self.gw=ModelGateway(self.ctrl,self.scheduler,providers={"local-script":self.provider},context_access=self.provider.access,platform_admin=True)
        self.total=Limits(1,36,3_000_000,60_000,{"currency":"USD","amount":"0"})
        for dim,key in (("provider","local-script"),("tenant",self.scope["tenant_id"]),("payer","ares")):self.gw.set_limits(dim,key,self.total)
        local=Limits(1,12,1_000_000,20_000,{"currency":"USD","amount":"0"})
        self.route={n:self.gw.install_route(RoutePolicy(uid(),n,"local-script",self.provider.config.model,self.provider.config.route_kind,self.provider.config.payer,("synthetic",),local)) for n in DOMAINS}
        self.wf=LocalWorkflow(self.ctrl,self.scheduler,self.gw);self.raw=_wire(_row());self.initial=self.flow.ingest(self.scope,SOURCE,uid(),0,self.raw)
        self.assertEqual(self.initial["outcome"],"unknown_format");signal,=self.k06.collect(SOURCE);self.feedback=signal["feedback_ref"]
        self.j=CoordinationJournal(self.root/"coord.db");self.addCleanup(self.j.close);self.refuse=set();self.release_allowed=True;self.co=self.open()
        self.cid=self.co.create_case(self.feedback,case_limits=self.total,route_refs=self.route,stage_limits={n:StageLimits(12,16,65536,2048,16,1) for n in DOMAINS},
            deadline=timestamp(self.gw.clock()+timedelta(seconds=TEST_CASE_SECONDS)),synthetic_authorized=True)
        self.p_cases=_parser_suite();self.p_proof=_parser_controls(self.w["parser"],self.gate,_RULE,self.p_cases)
    def open(self,j=None):
        return ResearchCoordinator(j or self.j,self.k06,self.wf,self.material,self.reader,self.provider,authorize_case=lambda c:True,
                      authorize_stage=lambda c,s:s["domain"] not in self.refuse,authorize_release=lambda c,s,r:self.release_allowed)
    def parser(self):
        sample=self.k06.read_input(self.initial["observation_id"],1,authorize_material=lambda f:f["feedback_ref"]==self.feedback)
        d=ParserResearchDomain(self.scope,source=SOURCE,rule_id=_RULE,training=[sample],controls=self.p_cases,catalog=self.w["parser"],
              competing_rules=[self.rule0],store_path=self.root/"parser.db",search_tags=[_TAG],synthetic_authorized=True,model_catalog_refs=[self.p0],
              owner_contract={"discriminator":"family","optional":["user"]});self.addCleanup(d.close)
        self.deciders["parser"]=_producer(_TeachingTarget(_PublicDescriptor("parser"),_RULE,"1.0.0"),self.scripted);return d
    def downstream(self,n,up,p_rule,n_rule=None):
        rec=self.reader.read(up);view=_StageView(p_rule,n_rule);training,frozen=document_cases(n,rec,view.observe)
        d=DownstreamResearchDomain(self.w[n],owner=n,rule_id="archive.access."+n,upstream_ref=up,catalog_refs=self.semantic[n],
                  training=training,frozen=frozen,state_path=self.root/(n+".db"),allow_model_material=True);self.addCleanup(d.close)
        self.gate.trusted.append(d.controls_ref)
        self.deciders[n]=_producer(_TeachingTarget(_PublicDescriptor(n),d.rule_id,"1.0.0"),self.scripted);return d
    def prepare(self,n,d,p_rule=None,*,bad=False):
        if n=="parser":return self.co.prepare_stage(self.cid,n,self.o[n],d)
        caps=([{"kind":"extraction.capture","field":"bytes","required":True},{"kind":"extraction.capture","field":"timestamp","required":True}]
              if n=="normalization" else [{"kind":"semantic.field","field":"size_bytes","type":"integer","unit":"bytes","required":True,"canonical":None},
                                         {"kind":"semantic.field","field":"action","type":"string","unit":None,"required":True,"canonical":"read"}])
        if bad:caps[0]["field"]="not_observed"
        def check(task,criterion,actual):
            raw=self.k06.read_input(self.initial["observation_id"],1,authorize_material=lambda x:x["feedback_ref"]==self.feedback);obj=load_json(raw)
            if n=="normalization":
                seen=_StageView(actual["content"]).observe(obj);return seen["outcome"]=="unique_match" and seen["captures"]==_captures(obj,"/")
            seen=_StageView(p_rule,actual["content"]).observe(obj)
            return seen["outcome"]=="normalized" and seen["values"]["size_bytes"]["value"]==2048 and seen["values"]["size_bytes"]["unit"]=="bytes" and seen["values"]["action"]["value"]=="read"
        return self.co.prepare_stage(self.cid,n,self.o[n],d,required_capabilities=caps,criterion_ref=d.task_inputs[-1],parent_recheck=check)
    def drive(self,n,d):
        for _ in range(12):
            r=self.co.step(self.cid,n,d)
            if r["stages"][n]["task_state"] not in ("READY","RUNNING","VALIDATING","VALIDATED"):return r
        self.fail("tick ceiling exceeded")
    def err(self,code,fn,*a,**kw):
        with self.assertRaises(CoordinationError) as e:fn(*a,**kw)
        self.assertEqual(str(e.exception),"coordination."+code)
    def assert_awaiting_owner_release(self,result,name):
        stage=result["stages"][name];task=self.ctrl.get_task(stage["task_id"])
        remaining=(datetime.fromisoformat(result["deadline"].replace("Z","+00:00"))-self.gw.clock()).total_seconds()
        self.assertEqual(stage["phase"],"awaiting_owner_release",
            f"owner={name} state={task['state']} reason={task.get('reason_code')} "
            f"settled={result['accounting']['settled']} case_remaining_ms={int(remaining*1000)}")
    def test_real_three_owner_chain(self):
        p=self.parser();r=self.prepare("parser",p);tid=r["stages"]["parser"]["task_id"]
        j=CoordinationJournal(self.root/"coord.db");self.addCleanup(j.close);self.co=self.open(j)
        self.assertEqual(self.prepare("parser",p)["stages"]["parser"]["task_id"],tid)
        out=self.drive("parser",p);self.assert_awaiting_owner_release(out,"parser")
        self.assertIsNone(self.reader.head("rule",_RULE,domain="parser"))
        p_rule=p.rule_for_candidate(tid,self.ctrl.get_task(tid)["result_refs"][0]);p_ref=_publish_parser(self.w["parser"],self.p["parser"],p_rule,self.p_proof)
        self.release_allowed=False;self.err("release_denied",self.co.accept_release,self.cid,"parser",self.o["parser"],p_ref,p)
        self.release_allowed=True;self.co.accept_release(self.cid,"parser",self.o["parser"],p_ref,p)
        n=self.downstream("normalization",p_ref,p_rule)
        self.err("typed_requirement_needed",self.prepare,"normalization",n,p_rule,bad=True)
        self.refuse.add("normalization");self.err("stage_denied",self.prepare,"normalization",n,p_rule);self.refuse.clear()
        # Lost coordinator between READY and creating durable dependency cannot
        # execute a downstream task even if a caller sees the READY state.
        with patch.object(self.k06,"require_neighbor",side_effect=RuntimeError("lost")):
            with self.assertRaises(RuntimeError):self.prepare("normalization",n,p_rule)
        self.err("requester_recheck_required",self.co.step,self.cid,"normalization",n)
        self.assertEqual(len({name for _,name in self.scripted}),1)
        r=self.prepare("normalization",n,p_rule);self.assertEqual(self.ctrl.get_requirement(r["stages"]["normalization"]["requirement_id"])["state"],"SATISFIED")
        r=self.drive("normalization",n);ntid=r["stages"]["normalization"]["task_id"]
        self.assert_awaiting_owner_release(r,"normalization")
        nref=self.k06.publish_terminal(ntid,self.w["normalization"],self.p["normalization"]);self.co.accept_release(self.cid,"normalization",self.o["normalization"],nref,n)
        t=self.downstream("taxonomy",nref,p_rule,self.reader.read(nref)["content"]);self.prepare("taxonomy",t,p_rule)
        r=self.drive("taxonomy",t);ttid=r["stages"]["taxonomy"]["task_id"]
        self.assert_awaiting_owner_release(r,"taxonomy");self.assertEqual(r["status"],"coordination_incomplete")
        tref=self.k06.publish_terminal(ttid,self.w["taxonomy"],self.p["taxonomy"]);final=self.co.accept_release(self.cid,"taxonomy",self.o["taxonomy"],tref,t)
        self.assertEqual(final["status"],"owner_releases_bound");self.assertEqual([x["task_state"] for x in final["stages"].values()],["SUCCEEDED"]*3)
        self.assertEqual(len({s["worker_id"] for s in final["stages"].values()}),3);self.assertEqual(final["accounting"]["settled"],len(self.scripted))
        self.assertEqual(final["accounting"]["confirmed_cost_so_far"],"0");self.assertFalse(final["activation_authority"])
        self.assertEqual(self.co.accept_release(self.cid,"taxonomy",self.o["taxonomy"],tref,t),final);self.assertEqual(self.co.step(self.cid,"taxonomy",t),final)
        with self.ctrl.atomic() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM k06_work").fetchone()[0],3)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM f04_admission").fetchone()[0],3)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM k06_assemblies").fetchone()[0],0)
    def test_uncertain_claim_no_retry(self):
        p=self.parser();self.prepare("parser",p);original=self.provider.decide
        class Lost(BaseException):pass
        def die(view):original(view);raise Lost()
        self.provider.decide=die
        with self.assertRaises(Lost):self.co.step(self.cid,"parser",p)
        self.provider.decide=original;r=self.co.status(self.cid);self.assertEqual(r["stages"]["parser"]["phase"],"uncertain_activity");self.assertIsNone(r["accounting"]["confirmed_cost_so_far"])
        calls=len(self.scripted);j=CoordinationJournal(self.root/"coord.db");self.addCleanup(j.close);self.co=self.open(j)
        self.assertEqual(self.co.step(self.cid,"parser",p)["stages"]["parser"]["phase"],"uncertain_activity");self.assertEqual(len(self.scripted),calls)
        self.assertEqual(r["stages"]["normalization"]["phase"],"not_approved")
    def test_refusal(self):
        p=self.parser();self.refuse.add("parser");self.err("stage_denied",self.prepare,"parser",p);self.refuse.clear()
        self.prepare("parser",p);self.refuse.add("parser");self.err("stage_denied",self.co.step,self.cid,"parser",p)
        self.assertEqual(self.scripted,[])

    def test_exact_reuse_and_case_caps(self):
        self.err("budget",self.co.create_case,self.feedback,case_limits=Limits(1,1,1,1,{"currency":"USD","amount":"0"}),
                 route_refs=self.route,stage_limits={n:StageLimits(12,16,65536,2048,16,1) for n in DOMAINS},
                 deadline=timestamp(self.gw.clock()+timedelta(seconds=120)),synthetic_authorized=True)
        doc={"format":"ares.parser/1.0.0","id":_RULE,"version":"1.0.0","source":SOURCE,
             "capture_schema":"1.0.0","codec":"json-object","discriminators":{"family":_row()["family"]},"max_bytes":4096,
             "captures":[{"name":k,"key":k,"required":k!="user"} for k in _KEYS]}
        ref=_publish_parser(self.w["parser"],self.p["parser"],doc,self.p_proof)
        p=self.parser();self.prepare("parser",p);out=self.drive("parser",p)
        self.assertEqual(out["stages"]["parser"]["phase"],"awaiting_owner_release")
        self.assertEqual(out["accounting"]["ledger_rows"],0);self.assertEqual(self.scripted,[])
        # Reuse still needs explicit acceptance of the already published exact rule.
        self.assertEqual(self.co.accept_release(self.cid,"parser",self.o["parser"],ref,p)["stages"]["parser"]["phase"],"release_accepted")

    def test_lost_marker_after_terminal_success(self):
        p=self.parser();self.prepare("parser",p)
        # Inject only the loss of ActivityBackend's completion marker after
        # native owner F03 has written a successful terminal result.
        from ares_core import temporal_adapter
        orig=temporal_adapter.record_receipt
        class Lost(BaseException):pass
        def crash(db,key,kind,op,body,receipt):
            if kind=="temporal.tick" and self.ctrl.get_task(body["task"])["state"]=="SUCCEEDED":raise Lost()
            return orig(db,key,kind,op,body,receipt)
        with patch.object(temporal_adapter,"record_receipt",side_effect=crash):
            with self.assertRaises(Lost):self.drive("parser",p)
        out=self.co.status(self.cid)
        self.assertEqual(out["stages"]["parser"]["task_state"],"SUCCEEDED")
        self.assertEqual(out["stages"]["parser"]["phase"],"uncertain_activity")
        self.assertIsNone(out["accounting"]["confirmed_cost_so_far"])
        tid=out["stages"]["parser"]["task_id"];doc=p.rule_for_candidate(tid,self.ctrl.get_task(tid)["result_refs"][0])
        ref=_publish_parser(self.w["parser"],self.p["parser"],doc,self.p_proof)
        self.err("accounting",self.co.accept_release,self.cid,"parser",self.o["parser"],ref,p)
