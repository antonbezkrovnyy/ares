"""Explicit K20 profile HTTP transport over actual K05/F04 and K18 authority.

No synthetic peer substitution, no route discovery/fallback, no automatic
retry/reopen. The trusted runner must approve the exact owner manifest, role
plan and external execution separately. The local HTTP peer is only a test
fixture; even full success there is not evidence of real model quality.
"""
from __future__ import annotations
from copy import deepcopy
from dataclasses import asdict,replace
from datetime import datetime,timedelta
from decimal import Decimal
from pathlib import Path
from time import sleep
from ._f04 import timestamp
from .contracts import canonical_json,content_digest,load_json
from .coordinated_chain_admission import (ChainManualAdmission,ROLE_ORDER,ROLE_BY_NAME,verify_domain_role,need)
from .coordinated_chain_trace import ChainTrace
from .coordinated_http import CoordinatedHTTPError
from .domains import demo_scope
from .engine_types import EngineError,EngineWait
from .experiment_admission import CaseClock,AdmissionError
from .gateway import ContextAccess
from .research_gateway import ResearchBridge
from .study_route import _StudyHTTPProvider
from .research_trace import _read_file

LOCAL_TRANSPORT="local_http_coordinated_chain_activity_backend"
LIVE_TRANSPORT="authorized_http_coordinated_chain_activity_backend"

class CoordinatedChainProvider(_StudyHTTPProvider):
    def __init__(self,admission,material,manifest_path,*,external_execution_authorized=False):
        need(type(admission)is ChainManualAdmission and type(external_execution_authorized)is bool and
             external_execution_authorized is (admission.route.transport=="authorized-http-research") and
             material.scope==demo_scope(),"http_authority")
        self.admission=admission;self.manifest_path=Path(manifest_path)
        self._check_manifest();self.co=None;self.binding=None;self.binding_digest=None;self._roles={};self._disabled=False
        super().__init__(admission.route,material,CaseClock(admission.route.admission),None)
        self.route=admission.route

    def _check_manifest(self):
        # Exact immutable private owner manifest from a fresh run; no external
        # request can replace its controls or widen the route.
        need(_read_file(self.manifest_path,8*1024*1024)==self.admission.manifest(),"http_manifest")

    def attach(self,coordinator):
        need(self.co is None and coordinator.scope==demo_scope() and coordinator.material is self.store,"http_scope")
        self.co=coordinator;self.clock=coordinator.workflow.gateway.clock
        with coordinator.session.atomic()as db:
            db.execute("""CREATE TABLE IF NOT EXISTS k20_http_role(scope TEXT NOT NULL, case_id TEXT NOT NULL,
                manifest_digest TEXT NOT NULL, role TEXT NOT NULL, task_id TEXT NOT NULL, binding_digest TEXT NOT NULL,
                PRIMARY KEY(scope,case_id,role),UNIQUE(scope,task_id))""")
            db.execute("""CREATE TABLE IF NOT EXISTS k20_http_handoff(scope TEXT NOT NULL, case_id TEXT NOT NULL,
                manifest_digest TEXT NOT NULL,role TEXT NOT NULL,task_id TEXT NOT NULL,call_id TEXT NOT NULL,recorded_at TEXT NOT NULL,
                PRIMARY KEY(scope,call_id))""")

    def bind_origin(self,feedback,source,deadline,trace):
        from .coordinated_research import _id
        need(self.co is not None and self.binding is None and type(trace)is ChainTrace and trace.admission is self.admission,
             "http_origin")
        info=self.co._origin(feedback);owner=self.admission.manifest()["owner_corpus"]
        need(source==info["source"]==owner["source"] and feedback["entity"]["scope"]==self.co.scope and
             trace.binding["case_id"]==_id("case",feedback),"http_origin")
        need(timestamp(self.clock())<deadline and self.case_clock.remaining()>0,"http_deadline")
        self.trace=trace;self.binding={"profile":self.admission.public_identity()["profile"],"scope":self.co.scope,
            "source":source,"feedback_ref":deepcopy(feedback),"case_id":trace.binding["case_id"],"run_id":trace.binding["run_id"],
            "manifest_digest":self.admission.approved_manifest_digest,"route_digest":self.admission.public_identity()["route_digest"],
            "deadline":deadline,"transport":LOCAL_TRANSPORT if self.route.transport=="http-loopback-test" else LIVE_TRANSPORT}
        self.binding_digest=content_digest(self.binding)

    def descriptor(self):
        self._check_manifest();need(self.binding is not None and content_digest(self.binding)==self.binding_digest and
                                   self.config==self.route.config,"http_binding")
        return {"transport":self.binding["transport"],"transport_approval_digest":self.binding_digest}

    def validate_case(self,c,*,require_reserved=False,new=False):
        # K18 independently pins route policy revisions, owner plans and
        # requester rechecks. We bind its case to the one reviewed source.
        need(not self._disabled and self.descriptor()=={k:c.get(k) for k in ("transport","transport_approval_digest")} and
             all(c.get(k)==self.binding[k] for k in ("scope","source","feedback_ref","case_id","deadline")) and
             c["case_limits"]==asdict(self.route.limits()) and c["stage_limits"]=={n:asdict(v)for n,v in self.route.stage_limits().items()} and
             all(c["routes"][n]["limits"]==asdict(self.route.role_limits(n))for n in c["routes"]),"http_case")
        need(timestamp(self.clock())<c["deadline"] and self.case_clock.remaining()>0,"http_deadline")

    def _role_binding(self,name,domain,task,route):
        role=verify_domain_role(name,domain,task)
        need(task.get("trigger_ref")==self.binding["feedback_ref"] and task["scope"]==self.co.scope and
             route["entity"]["scope"]==self.co.scope,"http_role")
        return {"role":name,"task_id":task["task_id"],"scope":task["scope"],"route":deepcopy(route),
                "plan":self.co._owner_plan(domain,role.domain),"manifest_digest":self.admission.approved_manifest_digest}

    def register_role(self,name,domain,task_ref,route,*,authorize_role):
        """Independent host owner explicitly binds exact live task/route.

        The model cannot submit a role, approval, task, endpoint or arbitrary
        downstream job. Each preceding owner gate must already be accepted.
        """
        self.descriptor();need(callable(authorize_role)and task_ref["scope"]==self.co.scope,"http_role")
        task=self.co.session.get_task(task_ref["id"]);binding=self._role_binding(name,domain,task,route)
        old=self._roles.get(task["task_id"])
        need(old is None and len(self._roles)<len(ROLE_ORDER)and name==ROLE_ORDER[len(self._roles)] and
             list(self.trace._accepted)==list(ROLE_ORDER[:len(self._roles)]) and authorize_role(deepcopy(binding))is True,"http_role")
        with self.co.session.atomic()as db:
            db.execute("INSERT INTO k20_http_role VALUES(?,?,?,?,?,?)",(self.co.key,self.binding["case_id"],
                       self.admission.approved_manifest_digest,name,task["task_id"],content_digest(binding)))
        self._roles[task["task_id"]] = (binding,domain,deepcopy(task_ref),authorize_role)
        self._check_role(task["task_id"],route)

    def _check_role(self,tid,route):
        self.descriptor();need(not self._disabled and self.case_clock.remaining()>0 and timestamp(self.clock())<self.binding["deadline"],"http_deadline")
        registered=self._roles.get(tid);need(registered is not None,"http_role")
        binding,domain,tref,authorize=registered;name=binding["role"];task=self.co.session.get_task(tid)
        need(name not in self.trace._accepted and binding==self._role_binding(name,domain,task,route)and
             authorize(deepcopy(binding))is True,"http_role")
        cfg=self.config;gw=self.co.workflow.gateway
        with self.co.session.atomic()as db:
            row=db.execute("SELECT revision,body FROM f04_route WHERE scope=? AND id=?",(self.co.key,route["entity"]["id"])).fetchone()
            need(row is not None and row[0]==route["revision"],"http_route")
            p=load_json(row[1]);need(p["owner_domain"]==ROLE_BY_NAME[name].domain and p["enabled"] is True and
                 p["require_redaction"] is True and p["allowed_categories"]==["synthetic"] and
                 (p["requested_model"],p["payer"],p["route_kind"])==(cfg.model,cfg.payer,cfg.route_kind)and
                 gw.providers.get(p["provider_resource_key"])is self and p["limits"]==asdict(self.route.role_limits(name)),"http_route")
            rec=db.execute("SELECT binding_digest FROM k20_http_role WHERE scope=? AND case_id=? AND role=? AND task_id=?",
                           (self.co.key,self.binding["case_id"],name,tid)).fetchone()
            need(rec is not None and rec[0]==content_digest(binding),"http_role")
            buckets=gw._buckets(p)
            for dim,minimum in (("provider",self.route.limits()),("tenant",self.route.limits()),("payer",self.route.limits()),("policy",self.route.role_limits(name))):
                found=db.execute("SELECT body FROM f04_limit WHERE installation=? AND dimension=? AND bucket=?",(gw.installation,dim,buckets[dim])).fetchone()
                need(found is not None and load_json(found[0])==asdict(minimum),"http_budget")
            # No new role advances past an unknown or open effect of any other
            # role; same-role pending intent/reservation is handled by F04.
            prior=db.execute("SELECT task_id,state FROM f04_call WHERE scope=? AND task_id!=?",(self.co.key,tid)).fetchall()
            need(all(r[0] in self._roles and self._roles[r[0]][0]["role"] in self.trace._accepted and r[1]in {"settled","released"}for r in prior),"http_prior_effect")
        return registered

    def _by_stage(self,c,s):
        self.validate_case(c,require_reserved=True)
        ids=[tid for tid,(b,*_)in self._roles.items()if b["role"]==s["domain"] and b["route"]==s["route_ref"]]
        need(len(ids)==1,"http_role");return ids[0]

    def before_role_intent(self,tid,route):
        try:
            b,d,t,_=self._check_role(tid,route)
            self.trace.capture(b["role"],self.co.session,self.store,d,t,route,self.co.workflow,self.co.workflow.gateway)
            self.case_clock.before_intent()
            if self.route.run_rate_gate is not None:self.route.run_rate_gate.before_intent(self.case_clock.remaining())
            self.case_clock.check()
            # Durable pre-POST markers span auxiliary and main owner tasks.
            while True:
                now=self.clock().timestamp();marks=self._timestamps()
                need(all(x<=now for x in marks),"http_clock")
                live=[x for x in marks if now-x<60]
                if len(live)<self.route.admission.plan.requests_per_minute:break
                delay=max(0,live[0]+60-now)
                if delay>=self.case_clock.remaining():raise CoordinatedHTTPError("rate_deadline")
                sleep(delay);self._check_role(tid,route)
        except AdmissionError:raise CoordinatedHTTPError("deadline")from None
        except CoordinatedHTTPError:raise
        except Exception:raise CoordinatedHTTPError("policy")from None

    def before_intent(self,c,s):return self.before_role_intent(self._by_stage(c,s),s["route_ref"])

    def _request_check(self,request):
        b,_,t,_=self._check_role(request.task_ref["id"],request.route_policy_ref)
        need(request.task_ref==t and request.scope==self.co.scope and request.data_categories==("synthetic",)and
             request.deadline<=self.binding["deadline"] and
             request.estimated_input_tokens<=self.route.admission.input_tokens and request.estimated_output_tokens<=self.route.admission.output_tokens and
             request.estimated_max_cost["currency"]==self.route.max_call_cost["currency"] and
             Decimal(request.estimated_max_cost["amount"])<=Decimal(self.route.max_call_cost["amount"]),"http_request")
        return b

    def request_check(self,request,c,s):
        need(self._by_stage(c,s)==request.task_ref["id"],"http_role");return self._request_check(request)

    def access(self,request):
        # Can run inside F04 transaction: do not acquire the sidecar lock.
        try:self._request_check(request)
        except Exception:return ContextAccess(False,("synthetic",),False)
        return super().access(request)

    def _timestamps(self,db=None):
        if db is None:
            with self.co.session.atomic()as tx:return self._timestamps(tx)
        rows=db.execute("SELECT manifest_digest,recorded_at FROM k20_http_handoff WHERE scope=? AND case_id=? ORDER BY recorded_at",
                        (self.co.key,self.binding["case_id"])).fetchall()
        need(all(r[0]==self.admission.approved_manifest_digest for r in rows),"http_marker")
        return [datetime.fromisoformat(r[1].replace('Z','+00:00')).timestamp()for r in rows]

    def handoffs(self,c=None):
        if c is not None:need(c["case_id"]==self.binding["case_id"],"http_case")
        return len(self._timestamps())

    def _credential(self):
        if self._disabled:return None
        return super()._credential()

    def _check_current_payload(self,request,payload,key):
        # Exact K05 context and credential recheck after connect, before bytes.
        super()._check_current_payload(request,payload,key)
        b=self._request_check(request);co=self.co;role=ROLE_BY_NAME[b["role"]]
        if role.stage:
            with co.journal.tx()as db:
                c=co._case(db,self.binding["case_id"]);row,s=co._stage(db,c["case_id"],role.domain)
                need(row["task_id"]==request.task_ref["id"],"http_role")
                co._authorized_case(c);co._authorized_stage(c,s);co._task_matches(c,s,co.session.get_task(row["task_id"]))
                co._verified_requirement(db,c,s);self.request_check(request,c,s)
        now=self.clock();stamp=timestamp(now);seconds=now.timestamp()
        need(stamp<request.deadline and stamp<self.binding["deadline"] and self.case_clock.remaining()>0,"http_deadline")
        with co.session.atomic()as db:
            r=db.execute("SELECT state,operation_id,task_id FROM f04_call WHERE scope=? AND call_id=?",(co.key,request.call_id)).fetchone()
            need(r is not None and tuple(r)==("dispatched",request.operation_id,request.task_ref["id"]),"http_dispatch")
            marks=self._timestamps(db);need(len(marks)<self.route.admission.calls and all(t<=seconds for t in marks)and
                sum(seconds-t<60 for t in marks)<self.route.admission.plan.requests_per_minute,"http_budget")
            need(not db.execute("SELECT 1 FROM k20_http_handoff WHERE scope=? AND call_id=?",(co.key,request.call_id)).fetchone(),"http_duplicate")
            # Conservative possible-handoff marker (crash may occur before POST).
            db.execute("INSERT INTO k20_http_handoff VALUES(?,?,?,?,?,?,?)",(co.key,self.binding["case_id"],
                self.admission.approved_manifest_digest,role.role,request.task_ref["id"],request.call_id,stamp))

    def capture_stage(self,c,s):
        tid=self._by_stage(c,s);b,d,t,_=self._roles[tid]
        return self.trace.capture(b["role"],self.co.session,self.store,d,t,b["route"],self.co.workflow,self.co.workflow.gateway)

    def disable(self):self._disabled=True


def checked_chain_resolution(bridge,entry,ctx,decision):
    """Same classified-settled-only correction guard as the fixed StudyBridge.

    K18 main and aux tasks must not mistake a locally denied binding/policy
    choice for a safe provider schema correction. Unknown effects never reach
    this path and never authorize a fresh call.
    """
    if isinstance(decision,dict) and not decision:
        from .study_route import _correctable_wire_rejection
        binding,action=bridge.store._settled(entry,bridge.task,bridge.route)
        if ((binding["call"],binding["step"])!=(ctx.call_id,ctx.step_id) or
                bridge.store._resolution(ctx.call_id)!={}):raise EngineError("integrity.failed")
        if entry.get("accounting_status")=="confirmed" and _correctable_wire_rejection(action):return decision
        raise EngineError("tool.invalid_arguments")
    return decision


class ChainAuxBridge(ResearchBridge):
    """Same port and global admission for the independent auxiliary owner jobs."""
    def _resolve_current(self,entry,ctx):
        return checked_chain_resolution(self,entry,ctx,super()._resolve_current(entry,ctx))
    def _prepare(self,ctx):
        p=self.provider
        need(type(p)is CoordinatedChainProvider,"http_provider")
        try:p.before_role_intent(self.task["id"],self.route)
        except CoordinatedHTTPError as exc:
            if exc.code in {"rate_deadline","deadline"}:raise EngineWait("resource.unavailable")from None
            raise EngineError("policy.denied")from None
        req,aid=super()._prepare(ctx)
        req=replace(req,deadline=min(req.deadline,p.binding["deadline"],timestamp(p.clock()+timedelta(seconds=p.case_clock.remaining()))))
        try:p._request_check(req)
        except ValueError:raise EngineError("policy.denied")from None
        return req,aid
