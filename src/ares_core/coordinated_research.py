"""K18 same-origin bounded multi-owner coordination over K06/F02/F03/F04.

Private coordination journal retains approvals and exact pins, never prompt,
RAW, candidate bodies or answer keys. Only local ResearchScriptProvider is
admitted. No route provisioning, publication, activation or automatic retry.
"""
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import asdict,dataclass,replace
from datetime import datetime,timezone
from decimal import Decimal,localcontext
import json,os,sqlite3,stat
from pathlib import Path
from threading import RLock
from uuid import UUID

from .contracts import canonical_json,content_digest,validate_contract
from .coordinated_http import CoordinatedLoopbackProvider, CoordinatedHTTPError, TRANSPORT

def _chain_http(provider):
    # Exact explicitly approved profile type, imported lazily to preserve the
    # shared StageLimits admission dependency. No generic provider protocol.
    from .coordinated_chain_http import CoordinatedChainProvider
    return type(provider) is CoordinatedChainProvider

def _http(provider):return type(provider) is CoordinatedLoopbackProvider or _chain_http(provider)
from ._f04 import check_time,timestamp,ControlError
from .engine import AgentEngine
from .engine_types import Access,Limits as EngineLimits,EngineWait,EngineError,checked_ref
from .gateway import Limits as GatewayLimits
from .knowledge_registry import KnowledgeSession,to_version_ref,KnowledgeError
from .neighbor_requirements import capabilities,deficits
from .orchestration import LocalWorkflow
from .research_gateway import ResearchBridge,ResearchScriptProvider
from .research_material import ResearchMaterial
from .research_reconcile import ResearchReconciler,TaskPlan
from .temporal_adapter import ActivityBackend,Binding

DOMAINS=("parser","normalization","taxonomy")
_SCHEMA="""
CREATE TABLE k18_case(scope TEXT,case_id TEXT,origin_digest TEXT NOT NULL,body TEXT NOT NULL,digest TEXT NOT NULL,
 PRIMARY KEY(scope,case_id),UNIQUE(scope,origin_digest));
CREATE TABLE k18_stage(scope TEXT,case_id TEXT,domain TEXT,body TEXT NOT NULL,digest TEXT NOT NULL,
 task_id TEXT,requirement_id TEXT,accepted TEXT,accepted_digest TEXT,
 PRIMARY KEY(scope,case_id,domain),UNIQUE(scope,task_id),FOREIGN KEY(scope,case_id) REFERENCES k18_case(scope,case_id));
"""


class CoordinationError(ValueError):
    """Stable reason without private text."""


def _need(ok,code="invalid"):
    if not ok:raise CoordinationError("coordination."+code)


def _json(v):return canonical_json(v).decode()
def _hash(v):return content_digest(v)


def _decode(body,digest):
    try:
        v=json.loads(body)
        _need(type(v) is dict and _json(v)==body and _hash(v)==digest,"corrupt")
        return v
    except Exception:raise CoordinationError("coordination.corrupt") from None


def _id(label,v):return str(UUID(hex=_hash({"purpose":"k18."+label,"body":v})[:32],version=4))
def _int(n,lo,hi):return type(n) is int and lo<=n<=hi


def _money(m):
    w=validate_contract("Money",m)
    return w["currency"],Decimal(w["amount"])


def _lim(v):
    _need(type(v) is dict and set(v)=={"max_concurrent","max_calls","max_input_tokens","max_output_tokens","max_cost"}
          and type(v["max_concurrent"]) is int and v["max_concurrent"]==1
          and all(_int(v[k],0,(1<<53)-1) for k in ("max_calls","max_input_tokens","max_output_tokens")),"budget")
    _money(v["max_cost"]);return v


def _sum_caps(caps,total):
    t=_lim(total);c=[_lim(x) for x in caps];cur,amount=_money(t["max_cost"])
    with localcontext() as ctx:
        ctx.prec=100
        _need(all(_money(x["max_cost"])[0]==cur for x in c) and
              sum((_money(x["max_cost"])[1] for x in c),Decimal(0))<=amount and
              all(sum(x[k] for x in c)<=t[k] for k in ("max_calls","max_input_tokens","max_output_tokens")),"budget")


@dataclass(frozen=True)
class StageLimits:
    model_calls:int
    tool_calls:int
    max_input_per_call:int
    max_output_per_call:int
    context_results:int
    finish_corrections:int
    def __post_init__(self):
        EngineLimits(max_model_calls=self.model_calls,max_tool_calls=self.tool_calls,
                     context_results=self.context_results,max_corrections=self.finish_corrections)
        _need(_int(self.max_input_per_call,1,1<<20) and _int(self.max_output_per_call,1,16384),"budget")


class CoordinationJournal:
    """One authoritative local private sidecar; F02 remains authority for work."""
    def __init__(self,path):
        _need(str(path)!=":memory:","storage")
        try:
            p=Path(path);parent=p.parent.stat()
            _need(os.name!="posix" or parent.st_uid==os.getuid() and not parent.st_mode&0o077,"storage")
            fd=os.open(p,os.O_RDWR|os.O_CREAT|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0),0o600)
            try:
                s=os.fstat(fd)
                _need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and
                      (os.name!="posix" or s.st_uid==os.getuid() and not s.st_mode&0o077),"storage")
            finally:os.close(fd)
            self.db=sqlite3.connect(str(p),isolation_level=None,timeout=15,check_same_thread=False)
            self.db.row_factory=sqlite3.Row;self.lock=RLock()
            self.db.execute("PRAGMA foreign_keys=ON");self.db.execute("PRAGMA synchronous=FULL")
            with self.tx(write=True) as db:
                tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                if not tables:
                    for stmt in _SCHEMA.split(";"):
                        if stmt.strip():db.execute(stmt)
                    db.execute("CREATE TABLE k18_schema(version INTEGER PRIMARY KEY,digest TEXT NOT NULL)")
                    db.execute("INSERT INTO k18_schema VALUES(1,?)",(_hash({"schema":_SCHEMA}),))
                else:
                    _need(tables=={"k18_schema","k18_case","k18_stage"} and
                          [tuple(r) for r in db.execute("SELECT version,digest FROM k18_schema")]==[(1,_hash({"schema":_SCHEMA}))],"storage")
        except (OSError,sqlite3.Error,CoordinationError):
            if hasattr(self,"db"):self.db.close()
            raise CoordinationError("coordination.storage") from None
    @contextmanager
    def tx(self,*,write=False):
        with self.lock:
            try:
                self.db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                try:yield self.db;self.db.commit()
                except BaseException:self.db.rollback();raise
            except sqlite3.Error:raise CoordinationError("coordination.storage") from None
    def close(self):
        with self.lock:self.db.close()


class _StagePolicy:
    def __init__(self,c,case,stage,domain):
        self.c,self.case,self.stage=c,case,stage
        self.permissions={"task.run","task.finish","domain.find","domain.validate","model.call","evidence.read","effect.readback"}
        for t in domain.descriptor.tools:
            _need(t.owning_domain==stage["domain"],"owner")
            if t.effect_class in ("read","validate","draft_mutation"):
                self.permissions.update((*t.permissions,"tool."+t.effect_class))
        body={"stage":_hash(stage),"worker":stage["worker_id"],"gateway_actor":c.session.principal_id,
              "permissions":sorted(self.permissions)}
        self.ref={"entity":{"kind":"policy","id":_id("worker-policy",body),"scope":c.scope},
                  "revision":1,"content_digest":_hash(body)}
    def authorize(self,*,task,principal_id,action,refs):
        try:
            c,s=self.c,self.stage
            c._authorized_case(self.case);c._authorized_stage(self.case,s);c._task_matches(self.case,s,task)
            if principal_id not in (s["worker_id"],c.session.principal_id) or action not in self.permissions:return None
            if any(r["entity"]["scope"]!=c.scope for r in refs):return None
            return Access(deepcopy(self.ref),"worker" if principal_id==s["worker_id"] else "owner",
                          frozenset(self.permissions),frozenset({"local"}))
        except Exception:return None


class _CaseBridge(ResearchBridge):
    def __init__(self,*args,coordinator,case,stage,**kwargs):
        self.c,self.case,self.stage=coordinator,case,stage
        super().__init__(*args,**kwargs)
    def _prepare(self,ctx):
        try:self.c._before_handoff(self.case,self.stage)
        except CoordinationError:raise EngineWait("resource.quota_exhausted") from None
        if _http(self.c.provider):
            try:self.c.provider.before_intent(self.case,self.stage)
            except CoordinatedHTTPError as exc:
                if exc.code in {"deadline","rate_deadline"}:raise EngineWait("resource.unavailable") from None
                raise EngineError("policy.denied") from None
            except ValueError:raise EngineError("policy.denied") from None
        req,aid=super()._prepare(ctx)
        req=replace(req,deadline=min(req.deadline,self.case["deadline"]))
        if _http(self.c.provider):
            try:self.c.provider.request_check(req,self.case,self.stage)
            except CoordinatedHTTPError as exc:
                if exc.code=="budget":raise EngineWait("resource.quota_exhausted") from None
                raise EngineError("policy.denied") from None
            except ValueError:raise EngineError("policy.denied") from None
        return req,aid
    def _resolve_current(self,entry,ctx):
        decision=super()._resolve_current(entry,ctx)
        if _chain_http(self.c.provider):
            from .coordinated_chain_http import checked_chain_resolution
            return checked_chain_resolution(self,entry,ctx,decision)
        return decision
    def _live_material(self,request,env):
        # Can run under F04 transaction: do not acquire sidecar here.
        try:
            self.c._authorized_case(self.case);self.c._authorized_stage(self.case,self.stage)
            if self.stage["upstream_ref"] is not None:self.c._release(self.stage["upstream_ref"])
        except CoordinationError:raise EngineError("policy.denied") from None
        super()._live_material(request,env)


class ResearchCoordinator:
    def __init__(self,journal,reconciler,workflow,material,registry_reader,provider,*,
                 authorize_case,authorize_stage,authorize_release):
        _need(isinstance(journal,CoordinationJournal) and isinstance(reconciler,ResearchReconciler)
              and isinstance(workflow,LocalWorkflow) and workflow.session is reconciler.session
              and isinstance(material,ResearchMaterial) and (type(provider) is ResearchScriptProvider or _http(provider)) and provider.store is material
              and isinstance(registry_reader,KnowledgeSession) and
              all(callable(x) for x in (authorize_case,authorize_stage,authorize_release)),"config")
        self.journal,self.reconciler,self.workflow,self.material,self.reader=journal,reconciler,workflow,material,registry_reader
        self.session,self.scope,self.provider=workflow.session,workflow.scope,provider;self.key=self.session.scope_key
        _need(self.scope==material.scope==registry_reader.scope and self.session.principal["effective_role"]=="owner","scope")
        self.case_policy,self.stage_policy,self.release_policy=authorize_case,authorize_stage,authorize_release
        if _http(provider):provider.attach(self)

    def _authorize(self,action,subject=None):
        self.session.require_role("owner");self.session.authorize("coordination."+action,subject=subject)
    def _now(self):return timestamp(self.workflow.gateway.clock())
    def _case(self,db,cid):
        row=db.execute("SELECT body,digest FROM k18_case WHERE scope=? AND case_id=?",(self.key,cid)).fetchone()
        _need(row is not None,"case_not_found")
        v=_decode(row[0],row[1]);_need(v["scope"]==self.scope and v["case_id"]==cid,"scope");return v
    def _stage(self,db,cid,n,optional=False):
        row=db.execute("SELECT * FROM k18_stage WHERE scope=? AND case_id=? AND domain=?",(self.key,cid,n)).fetchone()
        if optional and row is None:return None,None
        _need(row is not None,"stage_not_approved")
        s=_decode(row["body"],row["digest"]);_need(s["case_id"]==cid and s["domain"]==n,"corrupt");return row,s
    def _rows(self,db,cid):
        return {r["domain"]:r for r in db.execute("SELECT * FROM k18_stage WHERE scope=? AND case_id=?",(self.key,cid))}
    def _origin(self,feedback):
        _need(type(feedback) is dict and feedback.get("entity",{}).get("scope")==self.scope,"scope")
        with self.session.atomic() as db:pin,origin=self.reconciler._signal(db,feedback["entity"]["id"])
        _need(pin==feedback and origin["outcome"]=="unknown_format","origin");return origin
    def _routes(self,refs):
        _need(type(refs) is dict and set(refs)==set(DOMAINS),"route")
        gw=self.workflow.gateway;cfg=self.provider.config;routes={};shared=None
        with self.session.atomic() as db:
            for n in DOMAINS:
                r=validate_contract("PolicyRef",refs[n]);_need(r["entity"]["scope"]==self.scope,"scope")
                row=db.execute("SELECT revision,body FROM f04_route WHERE scope=? AND id=?",
                               (self.key,r["entity"]["id"])).fetchone()
                _need(row is not None and r=={"entity":r["entity"],"revision":row[0]},"route_changed")
                p=json.loads(row[1])
                _need(p["enabled"] is True and p["policy_id"]==r["entity"]["id"] and p["owner_domain"]==n
                      and p["allowed_categories"]==["synthetic"] and p["require_redaction"] is True
                      and gw.providers.get(p["provider_resource_key"]) is self.provider and
                      (p["requested_model"],p["payer"],p["route_kind"])==(cfg.model,cfg.payer,cfg.route_kind),"route")
                cap=_lim(p["limits"]);b=gw._buckets(p)
                policy=db.execute("SELECT body FROM f04_limit WHERE installation=? AND dimension='policy' AND bucket=?",
                                  (gw.installation,b["policy"])).fetchone()
                _need(policy and json.loads(policy[0])==cap,"route_changed")
                s={k:v for k,v in b.items() if k!="policy"}
                if shared is None:shared=s
                _need(shared==s,"route")
                routes[n]={"ref":r,"body_digest":_hash(p),"limits":cap,"bucket":b["policy"]}
            _need(len({r["bucket"] for r in routes.values()})==3,"route")
            buckets={}
            for dim,key in shared.items():
                row=db.execute("SELECT revision,body FROM f04_limit WHERE installation=? AND dimension=? AND bucket=?",
                               (gw.installation,dim,key)).fetchone()
                _need(row is not None,"budget")
                buckets[dim]={"bucket":key,"revision":row[0],"digest":_hash(json.loads(row[1]))}
        return routes,buckets
    def _case_read_allowed(self,c):
        try:ok=self.case_policy(deepcopy(c))
        except Exception:ok=False
        _need(c["controller"]==self.session.principal and ok is True,"case_denied")
    def _authorized_case(self,c):
        self._authorize("case",c["feedback_ref"]["entity"])
        _need(self._now()<c["deadline"],"deadline");self._case_read_allowed(c)
        _need(self._routes({n:c["routes"][n]["ref"] for n in DOMAINS})==(c["routes"],c["shared_buckets"]),"route_changed")
        if _http(self.provider):
            try:self.provider.validate_case(c)
            except ValueError:raise CoordinationError("coordination.transport_denied") from None
        else:_need(c["transport"]=="local_script_activity_backend","transport")
    def create_case(self,feedback_ref,*,case_limits,route_refs,stage_limits,deadline,synthetic_authorized):
        self._authorize("create",feedback_ref.get("entity"))
        _need(synthetic_authorized is True and type(case_limits) is GatewayLimits and type(stage_limits) is dict
              and set(stage_limits)==set(DOMAINS) and all(type(x) is StageLimits for x in stage_limits.values()),"config")
        origin=self._origin(feedback_ref)
        try:
            _need(self._now()<check_time(deadline),"deadline")
            _need(0<(datetime.fromisoformat(deadline.replace("Z","+00:00"))-
                    self.workflow.gateway.clock().astimezone(timezone.utc)).total_seconds()<=86400,"deadline")
        except (ControlError,ValueError):raise CoordinationError("coordination.deadline") from None
        routes,buckets=self._routes(route_refs);total=asdict(case_limits)
        _sum_caps([x["limits"] for x in routes.values()],total)
        _need(all(stage_limits[n].model_calls<=routes[n]["limits"]["max_calls"] for n in DOMAINS),"budget")
        cid=_id("case",feedback_ref)
        c={"schema":"ares.coordinated.research/1","scope":self.scope,"case_id":cid,"feedback_ref":feedback_ref,
           "source":origin["source"],"synthetic_authorized":True,"controller":self.session.principal,
           "routes":routes,"shared_buckets":buckets,"case_limits":total,
           "stage_limits":{n:asdict(stage_limits[n]) for n in DOMAINS},"deadline":deadline,"transport":"local_script_activity_backend"}
        if _http(self.provider):
            c.update(self.provider.descriptor())
            try:self.provider.validate_case(c,new=True)
            except ValueError:raise CoordinationError("coordination.transport_denied") from None
        self._authorized_case(c)
        with self.journal.tx(write=True) as db:
            row=db.execute("SELECT body,digest FROM k18_case WHERE scope=? AND origin_digest=?",(self.key,_hash(feedback_ref))).fetchone()
            if row:
                _need(_decode(row[0],row[1])==c,"case_conflict")
            else:db.execute("INSERT INTO k18_case VALUES(?,?,?,?,?)",(self.key,cid,_hash(feedback_ref),_json(c),_hash(c)))
        return cid
    def _owner(self,owner,name):
        _need(isinstance(owner,KnowledgeSession) and owner._registry is self.reader._registry and owner.scope==self.scope
              and owner.domain==name and "owner" in owner._roles,"owner")
        return {"scope":owner.scope,"domain":name,"principal_id":owner._actor,"roles":sorted(owner._roles)}
    def _owner_plan(self,domain,name):
        _need(domain.descriptor.domain_id==name and domain.scope==self.scope and len(domain.descriptor.task_types)==1,"owner")
        p=TaskPlan.for_domain(domain);inputs=[checked_ref(r,self.scope) for r in p.input_refs]
        _need(1<=len(inputs)<=32 and type(p.goal_criteria) in (dict,list,tuple),"plan")
        goals=deepcopy(p.goal_criteria if type(p.goal_criteria) is dict else list(p.goal_criteria))
        _need(domain._bound({"scope":self.scope,"owner_domain":name,"kind":p.kind,"input_refs":inputs,
                            "goal_criteria":goals}) is True,"plan")
        return {"kind":p.kind,"input_refs":inputs,"goal_criteria":goals,
                "descriptor_refs":[checked_ref(getattr(domain.descriptor,k),self.scope)
                                   for k in ("definition_ref","instruction_ref","validator_ref")]}
    def _authorized_stage(self,c,s):
        self._authorize("stage",c["feedback_ref"]["entity"])
        try:ok=self.stage_policy(deepcopy(c),deepcopy(s))
        except Exception:ok=False
        _need(ok is True,"stage_denied")
    def _release(self,ref):
        _need(type(ref) is dict and ref.get("scope")==self.scope and ref.get("kind")=="rule","release")
        rec=self.reader.read(ref);receipt=self.reader.release_receipt(ref)
        _need(rec["ref"]==ref and receipt["passed"] is True and receipt["candidate_digest"]==ref["digest"]
              and all(x is True for x in receipt["checks"].values()) and rec.get("evidence"),"release")
        pending=[ref];seen=set()
        while pending:
            r=pending.pop()
            if r["digest"] in seen:continue
            _need(len(seen)<256 and self.reader.head(r["kind"],r["id"],domain=r["domain"])==r,"release_stale")
            seen.add(r["digest"]);pending.extend(self.reader.read(r)["dependencies"])
        return rec,receipt
    def _task_matches(self,c,s,t):
        p=s["plan"]
        _need(t["scope"]==self.scope and t["owner_domain"]==s["domain"] and t["trigger_ref"]==c["feedback_ref"]
              and t["kind"]==p["kind"] and t.get("input_refs")==p["input_refs"] and
              t.get("goal_criteria")==p["goal_criteria"] and not t.get("baseline_refs"),"task_binding")
        _need(self.reconciler.task_binding(t["task_id"])=={"feedback_ref":c["feedback_ref"],"source":c["source"],
                                                          "owner_domain":s["domain"]},"task_binding")
    def _predecessor(self,db,c,n):
        i=DOMAINS.index(n)
        if not i:return None
        r,s=self._stage(db,c["case_id"],DOMAINS[i-1]);_need(r["accepted"] is not None,"upstream_release_required")
        a=_decode(r["accepted"],r["accepted_digest"]);t=self.session.get_task(r["task_id"])
        self._task_matches(c,s,t)
        _need(t["state"]=="SUCCEEDED" and t["result_refs"]==[a["candidate_ref"]],"release")
        rec,receipt=self._release(a["release_ref"]);_need(_hash(receipt)==a["gate_digest"],"release")
        return a,rec,r["task_id"]
    def prepare_stage(self,cid,name,owner_session,domain,*,required_capabilities=(),criterion_ref=None,parent_recheck=None):
        _need(name in DOMAINS,"owner");owner=self._owner(owner_session,name);plan=self._owner_plan(domain,name)
        with self.journal.tx(write=True) as db:
            c=self._case(db,cid);self._authorized_case(c)
            prev=self._predecessor(db,c,name)
            if prev:
                a,rec,child=prev;pin=a["release_ref"]
                _need(type(required_capabilities) in (list,tuple) and callable(parent_recheck),"criterion")
                caps=capabilities(name,list(required_capabilities));criterion=checked_ref(criterion_ref,self.scope)
                _need(criterion in plan["input_refs"] and to_version_ref(pin,published=True) in plan["input_refs"],"criterion")
                _need(not deficits(name,caps,rec["content"]),"typed_requirement_needed")
            else:
                _need(not required_capabilities and criterion_ref is None and parent_recheck is None,"criterion")
                pin=None;caps=[];criterion=None;child=None
            s={"case_id":cid,"domain":name,"owner":owner,"plan":plan,"upstream_ref":pin,"required_capabilities":caps,
               "criterion_ref":criterion,"worker_id":_id("worker",{"case":cid,"domain":name,"owner":owner}),
               "route_ref":c["routes"][name]["ref"]}
            self._authorized_stage(c,s);row,old=self._stage(db,cid,name,optional=True)
            if row is None:
                for other in db.execute("SELECT body FROM k18_stage WHERE scope=? AND case_id=?",(self.key,cid)):
                    _need(json.loads(other[0])["owner"]["principal_id"]!=owner["principal_id"],"owner_not_independent")
                db.execute("INSERT INTO k18_stage(scope,case_id,domain,body,digest) VALUES(?,?,?,?,?)",
                           (self.key,cid,name,_json(s),_hash(s)))
            else:_need(old==s,"stage_conflict")
        t=self.reconciler.related_task(c["feedback_ref"]["entity"]["id"],name,
                                       TaskPlan(plan["kind"],tuple(plan["input_refs"]),plan["goal_criteria"]))
        self._task_matches(c,s,t);tid=t["task_id"]
        with self.journal.tx(write=True) as db:
            row,old=self._stage(db,cid,name)
            _need(old==s and row["task_id"] in (None,tid) and (row["task_id"] is not None or t["state"]=="REQUESTED"),"task_binding")
            db.execute("UPDATE k18_stage SET task_id=? WHERE scope=? AND case_id=? AND domain=?",(tid,self.key,cid,name))
        if t["state"]=="REQUESTED":
            t=self.session.transition_task(tid,"READY",expected_revision=t["revision"],operation_id=_id("ready",s))
        if prev:
            # Already covered forward criterion, not a novel typed deficit.
            req=self.reconciler.require_neighbor(self.workflow,tid,child,capability_kind="verified_upstream",criterion_ref=criterion)
            with self.journal.tx(write=True) as db:
                row,_=self._stage(db,cid,name);_need(row["requirement_id"] in (None,req["requirement_id"]),"task_binding")
                db.execute("UPDATE k18_stage SET requirement_id=? WHERE scope=? AND case_id=? AND domain=?",
                           (req["requirement_id"],self.key,cid,name))
            def recheck(parent,passed,actual):
                rec,_=self._release(pin)
                return (passed=={"capability_kind":"verified_upstream","criterion_ref":criterion}
                        and actual==rec and parent["input_refs"]==plan["input_refs"]
                        and not deficits(name,caps,rec["content"]) and parent_recheck(parent,passed,actual) is True)
            t=self.reconciler.close_neighbor(self.workflow,req["requirement_id"],self.reader,parent_recheck=recheck)
        self._task_matches(c,s,t);return self.status(cid)

    def _accounting(self,c,stages):
        gw=self.workflow.gateway;cur=c["case_limits"]["max_cost"]["currency"]
        calls=settled=released=unknown=inp=out=rin=rout=0
        with localcontext() as ctx:
            ctx.prec=100;actual=reserved=Decimal(0);per={}
            with self.session.atomic() as db:
                for n in DOMAINS:
                    tid=stages[n]["task_id"] if n in stages else None
                    rows=db.execute("SELECT call_id,task_id,request FROM f04_call WHERE scope=? AND route=?",
                                    (self.key,c["routes"][n]["bucket"])).fetchall()
                    _need(all(r[1]==tid for r in rows),"route_in_use")
                    if tid:
                        _need({r[0] for r in db.execute("SELECT call_id FROM f04_call WHERE scope=? AND task_id=?",(self.key,tid))}
                              =={r[0] for r in rows},"route_in_use")
                    ai=ao=ri=ro=done=rel=op=0;ac=rc=Decimal(0)
                    for r in rows:
                        _need(json.loads(r[2])["route_policy_ref"]==c["routes"][n]["ref"],"route_changed")
                        x=gw.get(r[0]);_need(x is not None,"accounting")
                        if x["state"]=="settled":
                            done+=1;ai+=x["actual_input_tokens"];ao+=x["actual_output_tokens"]
                            currency,m=_money(x["actual_cost"]);_need(currency==cur,"currency");ac+=m
                        elif x["state"]=="released":rel+=1
                        else:
                            op+=1;ri+=x["reserved_input_tokens"];ro+=x["reserved_output_tokens"]
                            currency,m=_money(x["estimated_max_cost"]);_need(currency==cur,"currency");rc+=m
                    cap=c["routes"][n]["limits"];_,mc=_money(cap["max_cost"])
                    over=done+op>cap["max_calls"] or ai+ri>cap["max_input_tokens"] or ao+ro>cap["max_output_tokens"] or ac+rc>mc
                    per[n]={"ledger_rows":len(rows),"settled":done,"released":rel,"open_or_unknown":op,
                            "known_input_tokens":ai,"known_output_tokens":ao,"reserved_input_tokens":ri,"reserved_output_tokens":ro,
                            "known_cost":format(ac,"f"),"reserved_cost":format(rc,"f"),"budget_exceeded":over}
                    calls+=len(rows);settled+=done;released+=rel;unknown+=op;inp+=ai;out+=ao;rin+=ri;rout+=ro;actual+=ac;reserved+=rc
            t=c["case_limits"];_,mc=_money(t["max_cost"])
            over=(settled+unknown>t["max_calls"] or inp+rin>t["max_input_tokens"] or out+rout>t["max_output_tokens"] or
                  actual+reserved>mc or any(x["budget_exceeded"] for x in per.values()))
            return {"currency":cur,"ledger_rows":calls,"settled":settled,"released":released,"open_or_unknown":unknown,
                    "known_input_tokens":inp,"known_output_tokens":out,"known_cost":format(actual,"f"),
                    "outstanding_input_tokens":rin,"outstanding_output_tokens":rout,"outstanding_cost":format(reserved,"f"),
                    "confirmed_cost_so_far":None if unknown else format(actual,"f"),"budget_exceeded":over,"domains":per}

    def _verified_requirement(self,db,c,s):
        """A recovered sidecar task cannot run between READY and requester recheck."""
        if s["upstream_ref"] is None:return
        prev,_,child=self._predecessor(db,c,s["domain"])
        row,_=self._stage(db,c["case_id"],s["domain"])
        rid=row["requirement_id"];tid=row["task_id"]
        _need(prev["release_ref"]==s["upstream_ref"],"release_stale")
        _need(rid is not None,"requester_recheck_required")
        req=self.session.get_requirement(rid)
        expected={"capability_kind":"verified_upstream","criterion_ref":s["criterion_ref"]}
        _need(req["source_task_id"]==tid and req["target_task_id"]==child and
              req["state"]=="SATISFIED" and req["requester_domain"]==s["domain"] and
              req["target_domain"]==DOMAINS[DOMAINS.index(s["domain"])-1] and
              req["criteria"]==[expected] and req["resolved_artifact_refs"]==[to_version_ref(s["upstream_ref"],published=True)] and
              req["resolved_evidence_refs"]==self.session.get_task(child)["evidence_refs"],"requester_recheck_required")
        with self.session.atomic() as f02:
            allowed=f02.execute("SELECT outcome FROM f04_recheck WHERE scope=? AND task_id=? AND requirement_id=? AND revision=?",
                                (self.key,tid,rid,req["revision"])).fetchone()
            _need(allowed is not None and allowed[0]=="matched","requester_recheck_required")

    def _claimed(self,task_id):
        # A lost marker after F03 terminal success is also uncertain. Never
        # require an active attempt to detect a prior unresolved claim.
        if self.session.get_task(task_id)["current_epoch"]==0:return False
        with self.session.atomic() as f02:
            return f02.execute("SELECT 1 FROM temporal_tick WHERE scope=? AND task_id=? AND state='claimed'",
                               (self.key,task_id)).fetchone() is not None

    def _before_handoff(self,c,s):
        self._authorized_case(c);self._authorized_stage(c,s)
        with self.journal.tx() as db:
            self._verified_requirement(db,c,s)
            a=self._accounting(c,self._rows(db,c["case_id"]))
        _need(not a["budget_exceeded"],"budget")
        _need(all(x["open_or_unknown"]==0 for n,x in a["domains"].items() if n!=s["domain"]),"accounting")

    def step(self,cid,name,domain):
        _need(name in DOMAINS,"owner")
        with self.journal.tx() as db:
            c=self._case(db,cid);r,s=self._stage(db,cid,name);tid=r["task_id"];_need(tid is not None,"task_binding")
        self._authorized_case(c);self._authorized_stage(c,s);_need(self._owner_plan(domain,name)==s["plan"],"plan_changed")
        task=self.session.get_task(tid);self._task_matches(c,s,task)
        if self._claimed(tid) or task["state"] not in ("READY","RUNNING","VALIDATING","VALIDATED"):return self.status(cid)
        _need(task["state"]!="READY" or task["current_epoch"]==0,"retry_requires_new_session")
        self._before_handoff(c,s)
        if _http(self.provider):
            try:self.provider.validate_case(c,require_reserved=True)
            except ValueError:raise CoordinationError("coordination.transport_denied") from None
        tref={"kind":"task","id":tid,"scope":self.scope}
        self.material.authorize_task(tref,s["route_ref"],name,synthetic_authorized=True,
                                    research_id=c["feedback_ref"]["entity"]["id"],available_until=c["deadline"])
        worker=self.session._store.session(self.scope,s["worker_id"],roles=("worker","domain"),domain=name)
        policy=_StagePolicy(self,c,s,domain);sl=StageLimits(**c["stage_limits"][name])
        def engine_for(current,admission):
            self._task_matches(c,s,current);_need(current["task_id"]==tid,"task_binding")
            bridge=_CaseBridge(self.workflow,self.material,domain,admission,s["route_ref"],self.provider,policy=policy,
                              max_input_tokens=sl.max_input_per_call,max_output_tokens=sl.max_output_per_call,
                              coordinator=self,case=c,stage=s)
            return AgentEngine(worker,domain,bridge,policy=policy,limits=EngineLimits(max_model_calls=sl.model_calls,
                     max_tool_calls=sl.tool_calls,context_results=sl.context_results,max_corrections=sl.finish_corrections))
        remain=(datetime.fromisoformat(c["deadline"].replace("Z","+00:00"))-
                self.workflow.gateway.clock().astimezone(timezone.utc)).total_seconds();_need(remain>0,"deadline")
        @contextmanager
        def bind(ref):
            _need(ref==tref,"scope");yield Binding(self.workflow,engine_for,s["worker_id"],ttl_seconds=max(1,min(86400,int(remain))))
        backend=ActivityBackend(bind);obs=backend.observe(tref)
        if obs["state"]=="READY":
            backend.admit({"task_ref":tref,"revision":obs["revision"],"attempt_id":_id("attempt",s),"operation_id":_id("admit",s)})
            obs=backend.observe(tref)
        if obs["runnable"]:
            req={"task_ref":tref,"revision":obs["revision"],"epoch":obs["epoch"],"attempt_id":obs["attempt_id"]}
            cp=self.session.get_checkpoint(tid)
            # Task revision need not change when F03 checkpoint progresses.
            # Exact checkpoint revision distinguishes subsequent legitimate
            # ticks without reopening a claimed or completed tick.
            req["operation_id"]=_id("tick",{"request":req,"checkpoint_revision":cp["revision"] if cp else 0})
            receipt=backend.tick(req);_need(receipt in ("completed","stale","uncertain"),"activity")
        if _chain_http(self.provider):self.provider.capture_stage(c,s)
        if self.session.get_task(tid)["state"] not in ("READY","RUNNING","VALIDATING","VALIDATED"):self.material.revoke_task(tid)
        return self.status(cid)

    def accept_release(self,cid,name,owner_session,release_ref,domain):
        owner=self._owner(owner_session,name)
        with self.journal.tx(write=True) as db:
            c=self._case(db,cid);self._authorized_case(c);row,s=self._stage(db,cid,name)
            _need(s["owner"]==owner and self._owner_plan(domain,name)==s["plan"],"owner")
            self._authorized_stage(c,s)
            tid=row["task_id"];task=self.session.get_task(tid);self._task_matches(c,s,task)
            _need(task["state"]=="SUCCEEDED" and len(task["result_refs"])==1 and task.get("evidence_refs")
                  and not self.session.list_pending_effects(tid),"unverified_task")
            self._verified_requirement(db,c,s)
            _need(not self._claimed(tid),"accounting")
            a=self._accounting(c,self._rows(db,cid))
            _need(not a["budget_exceeded"] and a["open_or_unknown"]==0,"accounting")
            _need(a["domains"][name]["ledger_rows"]==self.session.get_checkpoint(tid)["checkpoint"]["model_calls"],"accounting")
            rec,receipt=self._release(release_ref)
            _need(rec["ref"]["domain"]==name and (s["upstream_ref"] is None or s["upstream_ref"] in rec["dependencies"]),"release")
            candidate=task["result_refs"][0]
            def validated(tid_,cand):
                _need(tid_==tid and cand==candidate,"task_binding")
                if name=="parser":
                    if rec["content"].get("format")=="ares.parser/1.1.0":
                        # Graph F03 stages are exact K01 candidates, unlike the
                        # original independent legacy Parser draft vault.
                        from .parser_graph_research import GraphParserResearchDomain
                        _need(type(domain) is GraphParserResearchDomain,"release")
                        exact,native=domain._terminal_definition(task,candidate)
                        _need(exact==release_ref and native==rec["content"] and
                              candidate==to_version_ref(release_ref,published=candidate["entity"]["kind"]=="release"),"release")
                        proof=domain.validate(task,candidate)
                        _need(proof.passed and list(proof.evidence_refs)==task["evidence_refs"],"release")
                        return native
                    return domain.rule_for_candidate(tid,candidate)
                _need(candidate==to_version_ref(release_ref,published=candidate["entity"]["kind"]=="release"),"release")
                return rec["content"]
            accepted={"release_ref":release_ref,"candidate_ref":candidate,"task_id":tid,"gate_digest":_hash(receipt),"owner":owner}
            try:ok=self.release_policy(deepcopy(c),deepcopy(s),deepcopy(accepted))
            except Exception:ok=False
            _need(ok is True,"release_denied")
            if row["accepted"] is not None:_need(_decode(row["accepted"],row["accepted_digest"])==accepted,"release_conflict")
            self.reconciler.bind_publication(tid,self.reader,release_ref,read_validated_rule=validated)
            db.execute("UPDATE k18_stage SET accepted=?,accepted_digest=? WHERE scope=? AND case_id=? AND domain=?",
                       (_json(accepted),_hash(accepted),self.key,cid,name))
        return self.status(cid)
    def status(self,cid):
        self._authorize("read")
        with self.journal.tx() as db:
            c=self._case(db,cid);self._case_read_allowed(c);rows=self._rows(db,cid);stages={}
            for n in DOMAINS:
                if n not in rows:stages[n]={"phase":"not_approved","task_state":None};continue
                r,s=self._stage(db,cid,n);task=self.session.get_task(r["task_id"]) if r["task_id"] else None
                if task:self._task_matches(c,s,task)
                accept=_decode(r["accepted"],r["accepted_digest"]) if r["accepted"] else None
                claimed=bool(task and self._claimed(task["task_id"]))
                current=False
                if accept:
                    try:
                        _,receipt=self._release(accept["release_ref"]);current=_hash(receipt)==accept["gate_digest"]
                    except (CoordinationError,KnowledgeError):current=False
                phase=("uncertain_activity" if claimed else "release_accepted" if current else "release_stale" if accept else
                       "awaiting_owner_release" if task and task["state"]=="SUCCEEDED" else
                       "approved" if not task else task["state"])
                stages[n]={"phase":phase,"task_state":task["state"] if task else None,"task_id":r["task_id"],
                           "requirement_id":r["requirement_id"],"owner_principal":s["owner"]["principal_id"],
                           "worker_id":s["worker_id"],"release_ref":accept["release_ref"] if accept else None,
                           "candidate_ref":task["result_refs"][0] if task and len(task.get("result_refs",[]))==1 else None}
            a=self._accounting(c,rows);uncertain=any(s["phase"]=="uncertain_activity" for s in stages.values())
            if uncertain:a["confirmed_cost_so_far"]=None
            a["reconciliation_required"]=bool(uncertain or a["open_or_unknown"])
            result={"case_id":cid,"feedback_ref":c["feedback_ref"],"source":c["source"],"stages":stages,
                    "status":"owner_releases_bound" if all(s["phase"]=="release_accepted" for s in stages.values()) else "coordination_incomplete",
                    "accounting":a,"budget":c["case_limits"],"deadline":c["deadline"],"publication_authority":False,
                    "activation_authority":False,"external_model_calls":0}
            if c["transport"]==TRANSPORT:
                _need(type(self.provider) is CoordinatedLoopbackProvider and self.provider.descriptor()["transport_approval_digest"]==c["transport_approval_digest"],"transport")
                result.update(transport=TRANSPORT,transport_approval_digest=c["transport_approval_digest"],
                              possible_http_handoffs=self.provider.handoffs(c))
            elif _chain_http(self.provider):
                desc=self.provider.descriptor();_need(desc=={k:c[k]for k in desc},"transport")
                result.update(**desc,possible_http_handoffs=self.provider.handoffs(c),
                              handoff_scope="all_coordinated_profile_roles",
                              external_model_calls=0 if self.provider.route.transport=="http-loopback-test" else None)
            else:_need(type(self.provider) is ResearchScriptProvider,"transport")
            return result
