"""Owner-local durable Temporal supervisor control backend (SDK independent)."""
from __future__ import annotations
from dataclasses import asdict,dataclass
from contextlib import contextmanager
from uuid import UUID
from .contracts import validate_scope,validate_id,content_digest,load_json,canonical_json
from .domains.rules import token
from .runtime_stand import RuntimeStand,StandError
from .stand_learning import is_digest,need,js
from .stand_learning_supervisor import LearningSupervisor

@dataclass(frozen=True)
class ControlLimits:
    poll_seconds:int
    max_ticks:int
    activity_timeout_seconds:int
    def __post_init__(self):
        need(type(self.poll_seconds) is int and 1<=self.poll_seconds<=3600 and type(self.max_ticks) is int and 1<=self.max_ticks<=2**31-1 and type(self.activity_timeout_seconds) is int and 1<=self.activity_timeout_seconds<=86400+180,"temporal_control_limits")

def _binding(b):
    need(type(b) is dict and set(b)=={"scope","source","operator_id","policy_digest"} and validate_scope(b["scope"])==b["scope"] and token(b["source"]) and validate_id(b["operator_id"])==b["operator_id"] and is_digest(b["policy_digest"]),"temporal_control_binding")
    return load_json(canonical_json(b))

def supervisor_workflow_id(binding):return "ares/supervisor/"+content_digest(_binding(binding))
def supervisor_task_queue(binding):return "ares-supervisor-"+content_digest(_binding(binding))
def _op(binding,seq):return str(UUID(hex=content_digest({"purpose":"ares.temporal.supervisor.tick/1","binding":binding,"sequence":seq})[:32],version=4))
def _summary(status,next_sequence):return {"status":"observed","phase":status["phase"],"enabled":status["enabled"],"operator_reconcile_required":status["operator_reconcile_required"],"next_sequence":next_sequence}
def _uncertain():return {"status":"uncertain","phase":"needs_reconcile","enabled":False,"operator_reconcile_required":True,"next_sequence":None}
def _busy():return {"status":"busy","phase":"unavailable","enabled":None,"operator_reconcile_required":None,"next_sequence":None}

class ControlBackend:
    """Trusted local binding. Caller owns the existing stand daemon lock."""
    def __init__(self,root,runtime_binary,binding,limits,*,supervisor_factory=None,case_timeout_seconds=None):
        self.root=root;self.runtime_binary=runtime_binary;self.binding=_binding(binding)
        need(type(limits) is ControlLimits,"temporal_control_limits");self.limits=limits
        self.key=(js(self.binding["scope"]),self.binding["source"],self.binding["operator_id"],self.binding["policy_digest"])
        self.limit_doc=asdict(limits);self.limit_digest=content_digest(self.limit_doc)
        need((supervisor_factory is None and case_timeout_seconds is None) or (callable(supervisor_factory) and type(case_timeout_seconds) is int and 1<=case_timeout_seconds<=86400),"temporal_control_host")
        self.supervisor_factory=supervisor_factory;self.case_timeout_seconds=case_timeout_seconds
    def _request(self,req,*,sequence=False):
        fields={"binding","limits_digest"}|({"sequence","operation_id"} if sequence else set())
        need(type(req) is dict and set(req)==fields and req["binding"]==self.binding and req["limits_digest"]==self.limit_digest,"temporal_control_request")
        if sequence:
            n=req["sequence"]
            need(type(n) is int and 1<=n<=self.limits.max_ticks and req["operation_id"]==_op(self.binding,n),"temporal_control_operation")
    @contextmanager
    def _open(self):
        try:s=RuntimeStand.open(self.root,runtime_binary=self.runtime_binary)
        except StandError as e:
            if str(e)!="stand.busy":raise
            yield None;return
        with s:
            sup=(self.supervisor_factory or LearningSupervisor)(s);status=sup.status()
            need(all(status[k]==self.binding[k] for k in ("scope","source","operator_id","policy_digest")),"temporal_control_policy_changed")
            s.session.authorize("learning.supervisor.temporal")
            with s.session.atomic() as db:
                if self.supervisor_factory is None:
                    ex=sup.execution._row(db)
                    seconds=ex[0]["route"]["admission"]["case_timeout_seconds"]
                else:seconds=self.case_timeout_seconds
                need(type(seconds) is int and self.limits.activity_timeout_seconds>=seconds+180,"temporal_control_timeout")
                db.execute("""CREATE TABLE IF NOT EXISTS stand_supervisor_temporal_binding(
                    scope TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,policy_digest TEXT NOT NULL,
                    limits_body TEXT NOT NULL,limits_digest TEXT NOT NULL,PRIMARY KEY(scope,source,operator_id,policy_digest))""")
                db.execute("""CREATE TABLE IF NOT EXISTS stand_supervisor_temporal_ticks(
                    scope TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,policy_digest TEXT NOT NULL,
                    sequence INTEGER NOT NULL,operation_id TEXT NOT NULL,state TEXT NOT NULL,result TEXT,result_digest TEXT,
                    PRIMARY KEY(scope,source,operator_id,policy_digest,operation_id),UNIQUE(scope,source,operator_id,policy_digest,sequence))""")
                db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS stand_supervisor_temporal_inflight ON stand_supervisor_temporal_ticks(scope,source,operator_id,policy_digest) WHERE state='claimed'""")
                old=db.execute("SELECT limits_body,limits_digest FROM stand_supervisor_temporal_binding WHERE scope=? AND source=? AND operator_id=? AND policy_digest=?",self.key).fetchone()
                if old is None:db.execute("INSERT INTO stand_supervisor_temporal_binding VALUES(?,?,?,?,?,?)",(*self.key,js(self.limit_doc),self.limit_digest))
                else:need(tuple(old)==(js(self.limit_doc),self.limit_digest),"temporal_control_limits_changed")
            yield s,sup,status
    def _progress(self,db,status):
        row=db.execute("SELECT count(*),coalesce(max(sequence),0),coalesce(sum(state='claimed'),0),coalesce(sum(state NOT IN ('claimed','completed')),0) FROM stand_supervisor_temporal_ticks WHERE scope=? AND source=? AND operator_id=? AND policy_digest=?",self.key).fetchone()
        count,last,claimed,invalid=tuple(row)
        need(count==last and claimed<=1 and not invalid,"temporal_control_integrity")
        if claimed:return _uncertain()
        if count>=self.limits.max_ticks and status["enabled"]:
            return {"status":"observed","phase":"control_budget_exhausted","enabled":False,"operator_reconcile_required":False,"next_sequence":None}
        return _summary(status,last+1 if status["enabled"] else None)
    def _receipt(self,db,req):
        row=db.execute("SELECT sequence,state,result,result_digest FROM stand_supervisor_temporal_ticks WHERE scope=? AND source=? AND operator_id=? AND policy_digest=? AND operation_id=?",(*self.key,req["operation_id"])).fetchone()
        if row is None:return None
        need(row["sequence"]==req["sequence"],"temporal_control_operation")
        if row["state"]=="claimed":
            need(row["result"] is None and row["result_digest"] is None,"temporal_control_integrity");return _uncertain()
        need(row["state"]=="completed","temporal_control_integrity")
        v=load_json(row["result"])
        phases={'disabled','revoked','completed','rolled_back','needs_review','expired','activating','executing','capacity_blocked','awaiting_evidence'}
        need(type(v) is dict and set(v)=={'status','sequence','phase','enabled','operator_reconcile_required'} and
             content_digest(v)==row['result_digest'] and v['status']=='completed' and v['sequence']==req['sequence'] and
             v['phase'] in phases and type(v['enabled']) is bool and type(v['operator_reconcile_required']) is bool,'temporal_control_integrity')
        return v
    def observe(self,req):
        self._request(req)
        with self._open() as ctx:
            if ctx is None:return _busy()
            s,sup,status=ctx
            with s.session.atomic() as db:return self._progress(db,status)
    def tick_status(self,req):
        self._request(req,sequence=True)
        with self._open() as ctx:
            if ctx is None:return _busy()
            s,_,_=ctx
            with s.session.atomic() as db:return self._receipt(db,req) or {"status":"absent"}
    def tick(self,req):
        self._request(req,sequence=True)
        with self._open() as ctx:
            if ctx is None:return _busy()
            s,sup,status=ctx
            with s.session.atomic() as db:
                old=self._receipt(db,req)
                if old is not None:return old
                current=self._progress(db,status)
                if current["status"]=="uncertain":return current
                if not current["enabled"] or current["next_sequence"]!=req["sequence"]:return {"status":"stale"}
                db.execute("INSERT INTO stand_supervisor_temporal_ticks VALUES(?,?,?,?,?,?, 'claimed',NULL,NULL)",(*self.key,req["sequence"],req["operation_id"]))
            # Never hold DB transaction across HTTP/domain research or Rust gate.
            after=sup.tick(temporal_operation=req["operation_id"])
            result={"status":"completed","sequence":req["sequence"],"phase":after["phase"],"enabled":after["enabled"],"operator_reconcile_required":after["operator_reconcile_required"]}
            with s.session.atomic() as db:
                n=db.execute("UPDATE stand_supervisor_temporal_ticks SET state='completed',result=?,result_digest=? WHERE scope=? AND source=? AND operator_id=? AND policy_digest=? AND operation_id=? AND state='claimed'",(js(result),content_digest(result),*self.key,req["operation_id"])).rowcount
                need(n==1,"temporal_control_claim")
            return result
