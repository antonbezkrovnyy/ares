"""Owner-operated local K18 coordination CLI: exact admission, bounded ticks.

No route discovery, external model access, implicit publication, activation
or replay. This host reconstructs the actual F02/F03/F04/K01/K06 ports from
explicit, private owner approval over an existing synthetic stand case.
"""
import argparse
from contextlib import ExitStack
from dataclasses import asdict
import re
from pathlib import Path
from threading import Event
import signal


from ._f04 import check_time, ControlError
from .contracts import content_digest, load_json, validate_id
from .coordinated_http import approve_loopback_transport, reopen_loopback_transport, CoordinatedHTTPError
from .coordinated_research import (CoordinationJournal, ResearchCoordinator, StageLimits,
                                   DOMAINS, _id, _sum_caps, CoordinationError)
from .gateway import Limits, ModelGateway, RoutePolicy, _limits as _gateway_limits
from .orchestration import LocalWorkflow
from .research_material import ResearchMaterial
from .runtime_stand import RuntimeStand, StandError, _private_dir
from .scheduler import Scheduler
from .stand_k18_plans import StandK18Plans, StandK18Error
from .stand_research import StandResearch, StandResearchError, _document, _json, _read_private, _sha
from .stand_worker import _daemon_lock, _identity, _stand_identity, WorkerError

FORMAT="ares.stand.coordination.admission/1.0.0"
_FIELDS=set("format scope source operator_id stand_case_id route_sha256 plan_sha256 suite_sha256 approval_deadline case_deadline case_limits shared_limits owners".split())


class StandCoordinationError(ValueError):
    pass


def _need(ok,code):
    if not ok:raise StandCoordinationError("stand_coordination."+code)


def _limits(doc, *, shared=False):
    _need(type(doc) is dict and set(doc)=={"max_concurrent","max_calls","max_input_tokens","max_output_tokens","max_cost"},"limits")
    try:
        result=Limits(**doc);_gateway_limits(result)
        if not shared:_sum_caps([doc],doc)
        return result
    except (TypeError,ValueError):raise StandCoordinationError("stand_coordination.limits") from None


def _policy_id(cid,n):return _id("stand-route",{"case_id":cid,"domain":n})


def _validate(svc,doc):
    _need(type(doc) is dict and set(doc)==_FIELDS and doc["format"]==FORMAT and doc["scope"]==svc.scope and
          doc["source"]==svc.stand.source and doc["operator_id"]==svc.stand.operator_id,"admission_binding")
    c=svc._case(doc["stand_case_id"])
    _need(c["plan_sha256"]==doc["plan_sha256"] and c["suite_sha256"]==doc["suite_sha256"] and
          c["model_material"] is True and c["run"] is None,"admission_binding")
    coid=_id("case",c["feedback"]["feedback_ref"])
    _need(c.get("k18_case_id") in (None,coid),"case_reserved")
    check_time(doc["case_deadline"]);check_time(doc["approval_deadline"])
    _need(doc["case_deadline"]<=doc["approval_deadline"],"deadline")
    total=_limits(doc["case_limits"]);shared=doc["shared_limits"];owners=doc["owners"]
    _need(type(shared) is dict and set(shared)=={"provider","tenant","payer"} and
          type(owners) is dict and set(owners)==set(DOMAINS),"admission_shape")
    for x in shared.values():
        _limits(x,shared=True)
        # K18 is sequential; installation-wide shared limits may allow more
        # concurrency. Do not overwrite them or require a smaller cap.
        _sum_caps([doc["case_limits"]],{**x,"max_concurrent":1})
        _need(x["max_concurrent"]>=doc["case_limits"]["max_concurrent"],"shared_budget")
    for n,v in owners.items():
        _need(type(v) is dict and set(v)=={"route_limits","stage_limits"},"stage_shape")
        cap=_limits(v["route_limits"])
        stage=StageLimits(**v["stage_limits"])
        _need(stage.model_calls<=cap.max_calls,"stage_budget")
    _sum_caps([owners[n]["route_limits"] for n in DOMAINS],doc["case_limits"])
    return c,coid,total


def _schema(svc):
    with svc.stand.session.atomic() as db:
        db.execute("""CREATE TABLE IF NOT EXISTS stand_coordination_admissions(
          scope TEXT NOT NULL, case_id TEXT NOT NULL, stand_case_id TEXT NOT NULL,
          document TEXT NOT NULL, document_sha256 TEXT NOT NULL, digest TEXT NOT NULL,
          route_refs TEXT, route_refs_digest TEXT, PRIMARY KEY(scope,case_id), UNIQUE(scope,stand_case_id))""")


def _row(svc,cid):
    with svc.stand.session.atomic() as db:
        r=db.execute("SELECT * FROM stand_coordination_admissions WHERE scope=? AND case_id=?",
                     (svc.key,validate_id(cid))).fetchone()
    _need(r is not None,"admission_required")
    doc=load_json(r["document"])
    _need(_json(doc)==r["document"] and content_digest(doc)==r["digest"],"admission_corrupt")
    c,actual,total=_validate(svc,doc)
    _need(actual==cid and c["case_id"]==r["stand_case_id"],"admission_binding")
    route_refs=load_json(r["route_refs"]) if r["route_refs"] else None
    _need((route_refs is None and r["route_refs_digest"] is None) or
          (type(route_refs) is dict and set(route_refs)==set(DOMAINS) and
           content_digest(route_refs)==r["route_refs_digest"]),"admission_corrupt")
    return doc,r["document_sha256"],route_refs


class StandCoordinationHost:
    """Actual scoped K18 host; one already authorized private case per instance."""
    def __init__(self,svc,cid,*,provision=False):
        _need(type(svc) is StandResearch and svc.stand._lock_fd is not None,"stand")
        self.svc=svc;self.cid=validate_id(cid);self.stack=ExitStack();self.release_approval=None
        self.doc,self.sha,self.route_refs=_row(svc,cid)
        _need(provision or self.route_refs is not None,"provisioning_incomplete")
        try:
            self.material=self.stack.enter_context(ResearchMaterial(svc.root/"coordination-turns.db",svc.scope))
            self.provider=reopen_loopback_transport(svc,self.material,self.doc["stand_case_id"])
            _need(self.provider.binding["route_digest"]==svc._case(self.doc["stand_case_id"])["k18_http_approval"]["route_digest"],"transport")
            self.scheduler=Scheduler(svc.stand.session,{"research":1})
            self.resource="stand-k18-"+cid
            self.gateway=ModelGateway(svc.stand.session,self.scheduler,providers={self.resource:self.provider},
                context_access=self.provider.access,platform_admin=True)
            if provision:self._provision()
            journal=CoordinationJournal(svc.root/"coordination.db");self.stack.callback(journal.close)
            self.co=ResearchCoordinator(journal,svc.stand.reconciler,LocalWorkflow(svc.stand.session,self.scheduler,self.gateway),
                self.material,svc.reader,self.provider,authorize_case=self._case_authorized,
                authorize_stage=self._stage_authorized,authorize_release=self._release_authorized)
            self.plans=StandK18Plans(svc,self.co)
        except BaseException:self.stack.close();raise

    def __enter__(self):return self
    def __exit__(self,*_):self.stack.close()

    def _case_authorized(self,c):
        with self.svc.stand.session.atomic() as db:
            row=db.execute("SELECT digest,document_sha256,route_refs_digest FROM stand_coordination_admissions WHERE scope=? AND case_id=?",
                           (self.svc.key,self.cid)).fetchone()
        pinned=(row is not None and tuple(row)==(content_digest(self.doc),self.sha,content_digest(self.route_refs)))
        return (pinned and c["case_id"]==self.cid and c["scope"]==self.doc["scope"] and c["source"]==self.doc["source"] and
                c["deadline"]==self.doc["case_deadline"] and c["case_limits"]==self.doc["case_limits"] and
                all(c["routes"][n]["ref"]==self.route_refs[n] and c["stage_limits"][n]==self.doc["owners"][n]["stage_limits"]
                    for n in DOMAINS))

    def _stage_authorized(self,c,s):
        if not self._case_authorized(c) or s["domain"] not in DOMAINS:return False
        n=s["domain"]
        owner=self.svc._actor(n,"owner")
        if s["owner"]!={"scope":owner.scope,"domain":n,"principal_id":owner._actor,"roles":sorted(owner._roles)}:return False
        actual=self.svc._case(self.doc["stand_case_id"])
        if actual.get("k18_case_id")!=self.cid:return False
        if n=="parser":return actual["plan_sha256"]==self.doc["plan_sha256"]
        with self.svc.stand.session.atomic() as db:
            row=db.execute("SELECT sha256 FROM stand_k18_owner_plans WHERE scope=? AND case_id=? AND owner=?",
                           (self.svc.key,self.cid,n)).fetchone()
        # Existing exact private plan approval, not just a matching owner
        # string. The K18 port separately rechecks the reconstructed domain.
        return row is not None and _sha(_read_private(self.plans._file(self.cid,n)))==row[0]

    def _release_authorized(self,c,s,a):
        return self._stage_authorized(c,s) and self.release_approval==(s["domain"],a["release_ref"])

    def _provision(self):
        """Idempotent create/readback only. Never reset shared F04 caps."""
        svc=self.svc;d=self.doc;g=self.gateway;scope=svc.scope
        pairs={"provider":self.resource,"tenant":scope["tenant_id"],"payer":"customer"}
        for dim,key in pairs.items():
            cap=d["shared_limits"][dim]
            with svc.stand.session.atomic() as db:
                r=db.execute("SELECT revision,body FROM f04_limit WHERE installation=? AND dimension=? AND bucket=?",
                             (g.installation,dim,g._bucket(dim,key))).fetchone()
            if r is None:g.set_limits(dim,key,_limits(cap,shared=True))
            else:_need(load_json(r[1])==cap,"shared_limit_conflict")
        refs={}
        for n in DOMAINS:
            p=RoutePolicy(_policy_id(self.cid,n),n,self.resource,self.provider.config.model,self.provider.config.route_kind,
                          self.provider.config.payer,("synthetic",),_limits(d["owners"][n]["route_limits"]),customer_authorized=True)
            expected=asdict(p);expected["allowed_categories"]=["synthetic"]
            with svc.stand.session.atomic() as db:
                row=db.execute("SELECT revision,body FROM f04_route WHERE scope=? AND id=?",(svc.key,p.policy_id)).fetchone()
            if row is None:refs[n]=g.install_route(p)
            else:
                _need(row[0]==1 and load_json(row[1])==expected,"route_conflict")
                refs[n]={"entity":{"kind":"policy","id":p.policy_id,"scope":scope},"revision":row[0]}
        _need(self.route_refs is None or self.route_refs==refs,"route_conflict")
        with svc.stand.session.atomic() as db:
            db.execute("UPDATE stand_coordination_admissions SET route_refs=?,route_refs_digest=? WHERE scope=? AND case_id=?",
                       (_json(refs),content_digest(refs),svc.key,self.cid))
        self.route_refs=refs

    @staticmethod
    def approve(svc,admission_body,admission_sha256,route_body,route_sha256,*,authorize):
        """Separate explicit admission. Only a pre-existing owner plan/fixture."""
        _need(authorize is True,"approval_required");_schema(svc)
        doc=_document(admission_body,admission_sha256);c,cid,_=_validate(svc,doc)
        _need(doc["route_sha256"]==route_sha256,"route_sha")
        svc.stand.session.authorize("coordination.admission",subject={"scope":svc.scope,"kind":"runtime_feedback","id":c["case_id"]})
        with svc.stand.session.atomic() as db:
            old=db.execute("SELECT document,document_sha256 FROM stand_coordination_admissions WHERE scope=? AND case_id=?",(svc.key,cid)).fetchone()
            if old:_need(old[0]==_json(doc) and old[1]==admission_sha256,"admission_conflict")
            else:
                worker=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='stand_worker_jobs'").fetchone()
                _need(not worker or not db.execute("SELECT 1 FROM stand_worker_jobs WHERE scope=? AND source=? AND operator_id=? AND case_id=?",
                    (svc.key,svc.stand.source,svc.stand.operator_id,c["case_id"])).fetchone(),"case_reserved")
        approve_loopback_transport(svc,c["case_id"],route_body,route_sha256,plan_sha256=doc["plan_sha256"],
            suite_sha256=doc["suite_sha256"],approval_deadline=doc["approval_deadline"],authorize_loopback=True)
        if old is None:
            with svc.stand.session.atomic() as db:
                db.execute("INSERT INTO stand_coordination_admissions VALUES(?,?,?,?,?,?,NULL,NULL)",
                    (svc.key,cid,c["case_id"],_json(doc),admission_sha256,content_digest(doc)))
        elif c.get("k18_case_id")==cid:
            # Exact lost approval ACK may be read back after task/deadline
            # advance; never recreate its route or enlarge its budget.
            _,_,refs=_row(svc,cid)
            if refs is not None:
                with StandCoordinationHost(svc,cid) as host:
                    status=host.status()
                    if status["stages"]["parser"].get("task_id")==c["task_id"]:return status
        with StandCoordinationHost(svc,cid,provision=True) as host:
            k=host.co.create_case(c["feedback"]["feedback_ref"],case_limits=_limits(doc["case_limits"]),route_refs=host.route_refs,
                stage_limits={n:StageLimits(**doc["owners"][n]["stage_limits"]) for n in DOMAINS},
                deadline=doc["case_deadline"],synthetic_authorized=True)
            _need(k==cid,"case_binding")
            host.plans.bind_parser(cid,c["case_id"],plan_sha256=doc["plan_sha256"],suite_sha256=doc["suite_sha256"],authorize=True)
            return host.status()

    def status(self):
        result=self.co.status(self.cid)
        with self.co.journal.tx() as db:c=self.co._case(db,self.cid)
        try:self.co._authorized_case(c);transport_current=True
        except (CoordinationError,CoordinatedHTTPError,StandResearchError,ControlError):transport_current=False
        result["transport_admission_current"]=transport_current
        for n,stage in result["stages"].items():
            if stage.get("task_id") and stage["task_state"]=="SUCCEEDED":
                stage["evidence_refs"]=self.svc.stand.session.get_task(stage["task_id"])["evidence_refs"]
        return {**result,"stand_case_id":self.doc["stand_case_id"],"admission_sha256":self.sha,
                "automatic_publication":False,"automatic_activation":False,"automatic_replay":False}

    def approve_stage(self,body,sha,*,authorize):
        self.plans.approve_downstream(self.cid,body,sha,authorize=authorize);return self.status()

    def tick(self,name):
        self.plans.tick(self.cid,name);return self.status()

    def publish(self,body,sha,*,authorize):
        d=_document(body,sha)
        _need(type(d) is dict and set(d)=={"case_id","owner","candidate_ref","evidence_refs"} and d["case_id"]==self.cid,"terminal_binding")
        return self.plans.publish_terminal(self.cid,d["owner"],candidate_ref=d["candidate_ref"],evidence_refs=d["evidence_refs"],authorize=authorize)

    def accept(self,body,sha,*,authorize):
        d=_document(body,sha)
        _need(authorize is True and type(d) is dict and set(d)=={"case_id","owner","release_ref"} and d["case_id"]==self.cid,"release_approval")
        self.release_approval=(d["owner"],d["release_ref"])
        try:self.plans.accept_release(self.cid,*self.release_approval)
        finally:self.release_approval=None
        return self.status()

    def assemble(self,body,sha,*,authorize):
        d=_document(body,sha)
        _need(type(d) is dict and set(d)=={"case_id","releases"} and d["case_id"]==self.cid,"assembly_binding")
        return self.plans.assemble(self.cid,d["releases"],authorize=authorize)


def run_approved(root,cid,*,runtime,max_ticks,poll_seconds,authorize,stop=None):
    """One admitted case only; stop at owner gate or unresolved actual effect."""
    _need(authorize is True and type(max_ticks) is int and 1<=max_ticks<=128 and
          type(poll_seconds) is int and 1<=poll_seconds<=3600,"worker_limits")
    root=_private_dir(Path(root).absolute())
    identity=_identity(root)
    stop=stop or Event();ticks=0;polls=0;latest=None
    with _daemon_lock(root):
        while not stop.is_set() and polls<max_ticks:
            polls+=1
            try:
                with RuntimeStand.open(root,runtime_binary=runtime) as stand,StandResearch(stand) as svc,StandCoordinationHost(svc,cid) as host:
                    _need(_stand_identity(stand)==identity,"scope_changed")
                    latest=host.status()
                    active=[n for n in DOMAINS if latest["stages"][n]["phase"] in ("READY","RUNNING","VALIDATING","VALIDATED")]
                    _need(len(active)<=1,"concurrent_owner_stages")
                    if latest["accounting"]["reconciliation_required"] or not latest["transport_admission_current"] or not active:break
                    latest=host.tick(active[0]);ticks+=1
            except StandError as exc:
                if str(exc)!="stand.busy":raise
            if polls<max_ticks:stop.wait(poll_seconds)
    return {"case_id":cid,"poll_attempts":polls,"ticks_completed":ticks,"status":latest,"stopped":True}


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("--root",required=True,type=Path);p.add_argument("--runtime",type=Path)
    sub=p.add_subparsers(dest="command",required=True)
    a=sub.add_parser("approve-case")
    for n in ("admission","route"):a.add_argument("--"+n,required=True,type=Path);a.add_argument("--"+n+"-sha256",required=True)
    a.add_argument("--approve-loopback-case",action="store_true")
    for n in ("status","tick","run","approve-stage","publish","accept","assemble"):
        a=sub.add_parser(n);a.add_argument("--case-id",required=True)
        if n=="tick":a.add_argument("--owner",choices=DOMAINS,required=True);a.add_argument("--approve-loopback-tick",action="store_true")
        elif n=="run":
            a.add_argument("--max-ticks",required=True,type=int);a.add_argument("--poll-seconds",type=int,default=5)
            a.add_argument("--approve-loopback-run",action="store_true")
        elif n!="status":
            a.add_argument("--document",type=Path,required=True);a.add_argument("--sha256",required=True)
            a.add_argument("--approve",action="store_true")
    a=p.parse_args(argv)
    try:
        if a.command=="run":
            stop=Event()
            def halt(*_):stop.set()
            for sig in (signal.SIGINT,signal.SIGTERM):signal.signal(sig,halt)
            result=run_approved(a.root,a.case_id,runtime=a.runtime,max_ticks=a.max_ticks,poll_seconds=a.poll_seconds,
                                authorize=a.approve_loopback_run,stop=stop)
        else:
            with RuntimeStand.open(a.root,runtime_binary=a.runtime) as stand,StandResearch(stand) as svc:
                if a.command=="approve-case":
                    result=StandCoordinationHost.approve(svc,_read_private(a.admission),a.admission_sha256,
                        _read_private(a.route),a.route_sha256,authorize=a.approve_loopback_case)
                else:
                    with StandCoordinationHost(svc,a.case_id) as host:
                        if a.command=="status":result=host.status()
                        elif a.command=="tick":
                            _need(a.approve_loopback_tick,"approval_required");result=host.tick(a.owner)
                        else:
                            methods={"approve-stage":host.approve_stage,"publish":host.publish,"accept":host.accept,"assemble":host.assemble}
                            result=methods[a.command](_read_private(a.document),a.sha256,authorize=a.approve)
        print(_json(result),flush=True);return 0
    except (StandCoordinationError,StandK18Error,StandResearchError,CoordinationError,CoordinatedHTTPError,ControlError,StandError,WorkerError) as e:
        code=str(e)
        print(_json({"error":code if re.fullmatch(r"[a-z_][a-z0-9_.]{0,100}",code) else "stand_coordination.failed_closed"}),flush=True);return 1
    except Exception:
        print(_json({"error":"stand_coordination.failed_closed"}),flush=True);return 1


if __name__=="__main__":raise SystemExit(main())
