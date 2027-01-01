"""Explicit owner-locked K18 local HTTP transport, no external endpoint path.

Uses the existing K05 bounded provider, F04 dispatch, and immutable stand
approval. A durable per-case marker immediately before POST provides a
conservative rate window across clean host reconstruction, not account-wide.
"""
from dataclasses import asdict
from datetime import datetime, timezone
from decimal import Decimal
import os
from uuid import uuid4
from time import sleep
from urllib.parse import urlsplit

from ._f04 import check_time, timestamp
from .contracts import content_digest
from .research_gateway import OpenAIResearchProvider
from .research_material import ResearchMaterial
from .stand_research import StandResearch, _route_digest, _route, _read_private, _sha
from .runtime_stand import _owned_file
from .contracts import validate_id
from .study_route import StudyRoute

TRANSPORT = "local_loopback_http_activity_backend"


class CoordinatedHTTPError(ValueError):
    def __init__(self,code):
        self.code=code
        super().__init__("coordination.http."+code)


def _need(ok, code):
    if not ok:
        raise CoordinatedHTTPError(code)


def _epoch(s):
    return datetime.fromisoformat(s.replace("Z","+00:00")).timestamp()


def _checked_route(route):
    _need(type(route) is StudyRoute,"route")
    u=urlsplit(route.config.endpoint)
    _need(u.scheme=="http" and u.hostname in ("127.0.0.1","::1") and
          route.config.route_kind=="customer_local" and route.config.allow_loopback_http is True and
          route.allowed_endpoint==route.config.endpoint and route.customer_authorized is True and
          route.credential is None and route.run_rate_gate is None,"route")


def _route_file(svc,cid):
    return svc.root/("k18-route-"+validate_id(cid)+".json")


def approve_loopback_transport(svc,stand_case_id,route_body,route_sha256,*,plan_sha256,suite_sha256,approval_deadline,authorize_loopback):
    """Explicit hash-approved private route document; no task/provider dispatch."""
    _need(type(svc) is StandResearch and svc.stand._lock_fd is not None and authorize_loopback is True,"authorization")
    svc.stand.session.authorize("coordination.transport.approve",subject={"scope":svc.scope,"kind":"runtime_feedback","id":validate_id(stand_case_id)})
    r=_route(route_body,route_sha256);_checked_route(r);check_time(approval_deadline)
    c=svc._case(stand_case_id)
    _need(c["plan_sha256"]==plan_sha256 and c["suite_sha256"]==suite_sha256 and c["model_material"] is True and c["run"] is None,"plan")
    a={"route_sha256":route_sha256,"route_digest":_route_digest(r),"scope":svc.scope,"source":svc.stand.source,
       "operator_id":svc.stand.operator_id,"stand_case_id":stand_case_id,"plan_sha256":plan_sha256,
       "suite_sha256":suite_sha256,"origin_manifest_digest":svc._synthetic_origin(c),"approval_deadline":approval_deadline}
    a["approval_digest"]=content_digest(a)
    path=_route_file(svc,stand_case_id)
    old=c.get("k18_http_approval")
    if old is not None:
        _need(old==a and _read_private(path)==route_body,"approval_conflict")
        return a
    _need(not c.get("k18_case_id"),"case_reserved")
    _need(0<_epoch(approval_deadline)-datetime.now(timezone.utc).timestamp()<=86400,"deadline")
    if path.exists() or path.is_symlink():
        _need(_read_private(path)==route_body,"approval_conflict")
    else:
        tmp=svc.root/(".k18-route-"+str(uuid4())+".tmp")
        try:
            with os.fdopen(_owned_file(tmp,create=True),"wb") as f:
                f.write(route_body);f.flush();os.fsync(f.fileno())
            os.rename(tmp,path)
            fd=os.open(svc.root,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(fd)
            finally:os.close(fd)
        finally:
            if tmp.exists():tmp.unlink()
    c["k18_http_approval"]=a;svc._save(c)
    return a


def reopen_loopback_transport(svc,material,stand_case_id):
    """Read exact prior explicit owner approval; cannot recreate/alter it."""
    _need(type(svc) is StandResearch and svc.stand._lock_fd is not None,"authorization")
    c=svc._case(stand_case_id);a=c.get("k18_http_approval")
    _need(type(a) is dict and a.get("approval_digest")==content_digest({k:v for k,v in a.items() if k!="approval_digest"}) and
          a["scope"]==svc.scope and a["source"]==svc.stand.source and a["operator_id"]==svc.stand.operator_id and
          a["stand_case_id"]==stand_case_id,"approval")
    route=_route(_read_private(_route_file(svc,stand_case_id)),a["route_sha256"])
    provider=CoordinatedLoopbackProvider(svc,material,route,stand_case_id=stand_case_id,
        approved_route_digest=a["route_digest"],approved_plan_sha256=a["plan_sha256"],approved_suite_sha256=a["suite_sha256"],
        approval_deadline=a["approval_deadline"],authorize_loopback=True,approval_digest=a["approval_digest"])
    return provider


class CoordinatedLoopbackProvider(OpenAIResearchProvider):
    """Only an explicit private stand owner can reconstruct this transport."""
    def __init__(self, svc, material, route, *, stand_case_id, approved_route_digest,
                 approved_plan_sha256, approved_suite_sha256, approval_deadline,
                 authorize_loopback,approval_digest):
        _need(type(svc) is StandResearch and svc.stand._lock_fd is not None and
              type(material) is ResearchMaterial and material.scope == svc.scope and
              type(route) is StudyRoute and authorize_loopback is True, "authorization")
        _checked_route(route)
        _need(_route_digest(route)==approved_route_digest,"route")
        c=svc._case(stand_case_id)
        _need(c["plan_sha256"]==approved_plan_sha256 and c["suite_sha256"]==approved_suite_sha256 and
              c["model_material"] is True and c["run"] is None, "plan")
        check_time(approval_deadline)
        self.svc,self.route=svc,route
        self.binding={"transport":TRANSPORT,"scope":svc.scope,"source":svc.stand.source,
            "stand_case_id":stand_case_id,"feedback_ref":c["feedback"]["feedback_ref"],
            "route_digest":approved_route_digest,"plan_sha256":approved_plan_sha256,
            "suite_sha256":approved_suite_sha256,"origin_manifest_digest":svc._synthetic_origin(c),
            "approval_deadline":approval_deadline}
        a=c.get("k18_http_approval")
        _need(type(a) is dict and a.get("approval_digest")==approval_digest and
              approval_digest==content_digest({k:v for k,v in a.items() if k!="approval_digest"}) and
              a["route_digest"]==approved_route_digest and a["plan_sha256"]==approved_plan_sha256 and
              a["suite_sha256"]==approved_suite_sha256 and a["approval_deadline"]==approval_deadline and
              a["origin_manifest_digest"]==self.binding["origin_manifest_digest"] and
              _sha(_read_private(_route_file(svc,stand_case_id)))==a["route_sha256"],"approval")
        self.binding["persisted_approval_digest"]=approval_digest
        self.binding_digest=content_digest(self.binding)
        self.co=None
        super().__init__(route.config,material,allowed_endpoints=(route.allowed_endpoint,))

    def attach(self, coordinator):
        _need(self.co is None and coordinator.session is self.svc.stand.session and
              coordinator.reader._registry is self.svc.registry, "scope")
        self.co=coordinator; self.clock=coordinator.workflow.gateway.clock
        with coordinator.session.atomic() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS k18_http_handoffs(
                scope TEXT NOT NULL, case_id TEXT NOT NULL, call_id TEXT NOT NULL,
                approval_digest TEXT NOT NULL, recorded_at TEXT NOT NULL,
                PRIMARY KEY(scope,call_id))""")

    def descriptor(self):
        _need(self.config==self.route.config and _route_digest(self.route)==self.binding["route_digest"] and
              content_digest(self.binding)==self.binding_digest,"route_changed")
        return {"transport":TRANSPORT,"transport_approval_digest":self.binding_digest}

    def validate_case(self, c, *, require_reserved=False, new=False):
        _need(self.descriptor()=={k:c.get(k) for k in ("transport","transport_approval_digest")} and
              c["scope"]==self.binding["scope"] and c["source"]==self.binding["source"] and
              c["feedback_ref"]==self.binding["feedback_ref"] and
              c["deadline"]<=self.binding["approval_deadline"], "case")
        if new:
            _need(0 < _epoch(c["deadline"])-self.clock().timestamp()<=self.route.admission.case_timeout_seconds,
                  "deadline")
        _need(timestamp(self.clock())<self.binding["approval_deadline"],"deadline")
        owner=self.svc._case(self.binding["stand_case_id"])
        _need(owner["run"] is None and owner["model_material"] is True and
              owner["plan_sha256"]==self.binding["plan_sha256"] and owner["suite_sha256"]==self.binding["suite_sha256"] and
              self.svc._synthetic_origin(owner)==self.binding["origin_manifest_digest"] and
              (owner.get("k18_case_id")==c["case_id"] if require_reserved else owner.get("k18_case_id") in (None,c["case_id"])),
              "owner_binding")
        a=owner.get("k18_http_approval")
        _need(type(a) is dict and a.get("approval_digest")==self.binding["persisted_approval_digest"] and
              a["approval_digest"]==content_digest({k:v for k,v in a.items() if k!="approval_digest"}) and
              a["route_digest"]==self.binding["route_digest"] and
              _sha(_read_private(_route_file(self.svc,self.binding["stand_case_id"])))==a["route_sha256"],"approval_changed")
        limit=asdict(self.route.limits()); total=c["case_limits"]
        _need(all(total[k]<=limit[k] for k in ("max_concurrent","max_calls","max_input_tokens","max_output_tokens")) and
              total["max_cost"]["currency"]==limit["max_cost"]["currency"] and
              Decimal(total["max_cost"]["amount"])<=Decimal(limit["max_cost"]["amount"]),"budget")
        _need(all(v["max_input_per_call"]<=self.route.admission.input_tokens and
                  v["max_output_per_call"]<=self.route.admission.output_tokens and
                  v["finish_corrections"]<=self.route.admission.finish_corrections and
                  v["model_calls"]<=self.route.study_model_ceiling() and
                  v["tool_calls"]<=self.route.study_tool_ceiling()
                  for v in c["stage_limits"].values()),"budget")

    def _timestamps(self, db, c):
        rows=db.execute("SELECT approval_digest,recorded_at FROM k18_http_handoffs WHERE scope=? AND case_id=? ORDER BY recorded_at",
                        (self.co.key,c["case_id"])).fetchall()
        _need(all(r[0]==self.binding_digest for r in rows),"handoff_integrity")
        return [_epoch(r[1]) for r in rows]

    def handoffs(self,c):
        with self.co.session.atomic() as db:return len(self._timestamps(db,c))

    def before_intent(self,c,s):
        """Wait only before reserve. Durable handoff records survive reopening."""
        self.validate_case(c,require_reserved=True)
        while True:
            now=self.clock().timestamp()
            with self.co.session.atomic() as db: marks=self._timestamps(db,c)
            _need(all(t<=now for t in marks),"clock_changed")
            live=[t for t in marks if now-t<60]
            if len(live)<self.route.admission.plan.requests_per_minute:return
            delay=max(0,live[0]+60-now)
            _need(delay<min(_epoch(c["deadline"]),_epoch(self.binding["approval_deadline"]))-now,"rate_deadline")
            sleep(delay)
            self.co._authorized_case(c);self.co._authorized_stage(c,s)

    def request_check(self,request,c,s):
        self.validate_case(c,require_reserved=True)
        _need(request.scope==c["scope"] and request.route_policy_ref==s["route_ref"] and
              request.deadline<=c["deadline"] and request.data_categories==("synthetic",),"request")
        _need(request.estimated_max_cost["currency"]==self.route.max_call_cost["currency"] and
              Decimal(request.estimated_max_cost["amount"])<=Decimal(self.route.max_call_cost["amount"]),"budget")

    def _check_current_payload(self,request,payload,key):
        # The existing K05 adapter reauthorizes exact credential and material
        # after connect. Our narrower case/owner/rate guard runs immediately
        # afterwards, before any credential or payload bytes leave the process.
        super()._check_current_payload(request,payload,key)
        co=self.co
        with co.journal.tx() as db:
            rows=db.execute("SELECT case_id,domain FROM k18_stage WHERE scope=? AND task_id=?",(co.key,request.task_ref["id"])).fetchall()
            _need(len(rows)==1,"task")
            cid,n=rows[0];c=co._case(db,cid);row,s=co._stage(db,cid,n)
            co._authorized_case(c);co._authorized_stage(c,s)
            task=co.session.get_task(request.task_ref["id"]);co._task_matches(c,s,task)
            co._verified_requirement(db,c,s)
            self.request_check(request,c,s)
        now=self.clock(); st=timestamp(now)
        _need(st<request.deadline and st<c["deadline"],"deadline")
        with co.session.atomic() as db:
            f=db.execute("SELECT state,operation_id,task_id FROM f04_call WHERE scope=? AND call_id=?",
                         (co.key,request.call_id)).fetchone()
            _need(f is not None and tuple(f)==("dispatched",request.operation_id,request.task_ref["id"]),"dispatch")
            marks=self._timestamps(db,c);seconds=now.timestamp()
            _need(all(t<=seconds for t in marks) and sum(seconds-t<60 for t in marks)<self.route.admission.plan.requests_per_minute,"rate")
            _need(not db.execute("SELECT 1 FROM k18_http_handoffs WHERE scope=? AND call_id=?",(co.key,request.call_id)).fetchone(),"duplicate_handoff")
            # Conservative one-time possible-handoff receipt. Crash after this
            # commit may mean no POST, but it never authorizes another send.
            db.execute("INSERT INTO k18_http_handoffs VALUES(?,?,?,?,?)",
                       (co.key,c["case_id"],request.call_id,self.binding_digest,st))
