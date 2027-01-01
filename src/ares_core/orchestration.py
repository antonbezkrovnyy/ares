"""Local durable-workflow activities and ports. No Temporal or NATS connection is emulated."""
from __future__ import annotations

from typing import Protocol

from ._f04 import (ControlError, OP_SCHEMA, check_id, check_receipt, count, dump, provision,
                   record_receipt, reject, scope, uid)
from .engine_types import EngineError, EngineWait


class WorkflowTransport(Protocol):
    """Production adapter signals a stable, scoped workflow ID. Signal is not business success."""
    def signal(self, *, workflow_id: str, message_id: str, subject: dict) -> None: ...


class DeliveryAck(Protocol):
    """NATS/other transport acknowledgement, called only after a local committed read/write."""
    def __call__(self) -> None: ...


_SCHEMA = [
    OP_SCHEMA,
    """CREATE TABLE IF NOT EXISTS f04_projection(scope TEXT NOT NULL,task_id TEXT NOT NULL,
       body TEXT NOT NULL,PRIMARY KEY(scope,task_id))""",
    """CREATE TABLE IF NOT EXISTS f04_delivery(scope TEXT NOT NULL,id TEXT NOT NULL,task_id TEXT NOT NULL,
       PRIMARY KEY(scope,id))""",
    """CREATE TABLE IF NOT EXISTS f04_recheck(scope TEXT NOT NULL,task_id TEXT NOT NULL,requirement_id TEXT NOT NULL,
       revision INTEGER NOT NULL,outcome TEXT NOT NULL, PRIMARY KEY(scope,task_id,requirement_id,revision))""",
]


class LocalWorkflow:
    def __init__(self,session,scheduler,gateway):
        if scheduler.session is not session or gateway.session is not session:
            raise ValueError("shared scoped transaction required")
        self.session,self.scheduler,self.gateway = session,scheduler,gateway
        self.skey,self.scope = session.scope_key, scope(session)
        provision(session,_SCHEMA)

    def _subject(self,task_id):
        return {"scope":self.scope.copy(),"kind":"task","id":check_id(task_id)}

    def _yield(self,c,task,state,*,revision,operation_id,reason,epoch=None,**metadata):
        r = self.session.transition_task(task,state,expected_revision=revision,epoch=epoch,operation_id=operation_id,
                                         reason_code=reason,**metadata)
        self.scheduler._release_task(c,task,"revoked" if state in {"PAUSED","CANCELLED"} else "released")
        self.gateway._release_task(c,task,reason)
        return r

    def _requirements_checked(self,c,task_id):
        for req in self.session.list_requirements(source_task_id=task_id,require_complete=True):
            if not req["blocking"]:
                continue
            if req["state"]!="SATISFIED":
                return False
            matched=c.execute("""SELECT 1 FROM f04_recheck WHERE scope=? AND task_id=? AND requirement_id=?
                                  AND revision=? AND outcome='matched'""",
                              (self.skey,task_id,req["requirement_id"],req["revision"])).fetchone()
            if not matched:
                return False
        return True

    def _operator(self,task_id,to_state,*,expected_revision,operation_id):
        self.session.require_role("operator","control","scheduler")
        body = {"task":check_id(task_id),"destination":to_state,"expected_revision":count(expected_revision,1)}
        body["actor"]=self.session.principal
        with self.session.atomic() as c:
            self.session.authorize("workflow.operator",subject=self._subject(task_id))
            task = self.session.get_task(task_id)
            prior = check_receipt(c,self.skey,"operator",operation_id,body)
            if prior is not None:
                self.session.authorize("workflow.read_receipt",subject=self._subject(task_id))
                return prior
            if to_state=="READY":
                # Generic operator resume only unpauses. Child status alone (including
                # SATISFIED while paused) is never proof of the requester's criterion.
                if task["revision"]!=expected_revision: reject("revision.conflict")
                if task["state"]!="PAUSED": reject("state.transition")
                if not self._requirements_checked(c,task_id): reject("dependency.unsatisfied")
                r=self.session.transition_task(task_id,"READY",expected_revision=expected_revision,operation_id=uid())
            else:
                r=self._yield(c,task_id,to_state,revision=expected_revision,operation_id=uid(),
                              reason="operator.pause" if to_state=="PAUSED" else "operator.cancel")
            return record_receipt(c,self.skey,"operator",operation_id,body,r)

    def pause(self,task_id,*,expected_revision,operation_id):
        return self._operator(task_id,"PAUSED",expected_revision=expected_revision,operation_id=operation_id)

    def cancel(self,task_id,*,expected_revision,operation_id):
        return self._operator(task_id,"CANCELLED",expected_revision=expected_revision,operation_id=operation_id)

    def resume(self,task_id,*,expected_revision,operation_id):
        return self._operator(task_id,"READY",expected_revision=expected_revision,operation_id=operation_id)

    def wait_dependency(self,task_id,requirement_id,*,expected_revision,operation_id,epoch=None):
        """Requirement creation/cycle checks belong to F02; no independent scheduler task graph."""
        self.session.require_role("domain","worker","control","operator","scheduler")
        body={"task":check_id(task_id),"requirement":check_id(requirement_id),"epoch":epoch,
              "expected_revision":count(expected_revision,1)}
        body["actor"]=self.session.principal
        with self.session.atomic() as c:
            self.session.authorize("workflow.wait",subject=self._subject(task_id))
            self.session.get_task(task_id)
            req=self.session.get_requirement(requirement_id)
            if req["source_task_id"]!=task_id or not req["blocking"]: reject("dependency.unsatisfied")
            prior=check_receipt(c,self.skey,"wait",operation_id,body)
            if prior is not None:
                self.session.authorize("workflow.read_receipt",subject=self._subject(task_id))
                return prior
            r=self._yield(c,task_id,"WAIT_DEPENDENCY",revision=expected_revision,operation_id=uid(),
                          reason="dependency.unsatisfied",epoch=epoch,
                          wait_ref={"kind":"requirement","id":requirement_id,"scope":self.scope},
                          resume_condition="requirement.resolved")
            return record_receipt(c,self.skey,"wait",operation_id,body,r)

    def signal_requirement(self,task_id,requirement_id,*,expected_revision,operation_id,recheck):
        """Target SATISFIED is not parent success. A deterministic requester-owned validator sees exact refs."""
        self.session.require_role("domain","operator","scheduler")
        body={"task":check_id(task_id),"requirement":check_id(requirement_id),"expected_revision":count(expected_revision,1)}
        body["actor"]=self.session.principal
        with self.session.atomic() as c:
            self.session.authorize("workflow.recheck",subject=self._subject(task_id))
            task=self.session.get_task(task_id); req=self.session.get_requirement(requirement_id)
            if req["source_task_id"]!=task_id or not req["blocking"] or req["requester_domain"]!=task["owner_domain"]:
                reject("dependency.unsatisfied")
            self.session.require_domain(req["requester_domain"])
            old=check_receipt(c,self.skey,"child",operation_id,body)
            if old is not None:
                self.session.authorize("workflow.read_receipt",subject=self._subject(task_id))
                return old
            if task["revision"]!=expected_revision: reject("revision.conflict")
            if task["state"] not in {"WAIT_DEPENDENCY","PAUSED"} or req["state"] not in {"SATISFIED","REJECTED","CANCELLED"}:
                reject("dependency.unsatisfied")
            # Evaluate each resolved blocking revision at most once. No workflow/child can declare the parent SUCCEEDED.
            existing=c.execute("SELECT outcome FROM f04_recheck WHERE scope=? AND task_id=? AND requirement_id=? AND revision=?",
                               (self.skey,task_id,requirement_id,req["revision"])).fetchone()
            if existing: accepted=existing[0]=="matched"
            else:
                accepted=False
                if req["state"]=="SATISFIED":
                    self.session.authorize("workflow.read_evidence",subject=self._subject(task_id))
                    accepted=recheck(task,req) is True  # trusted local requester validator; no I/O
                c.execute("INSERT INTO f04_recheck VALUES(?,?,?,?,?)",
                          (self.skey,task_id,requirement_id,req["revision"],"matched" if accepted else "failed"))
            if task["state"]=="PAUSED":
                # Retain the domain's decision while paused, without waking the task.
                r=task
            elif accepted:
                r=(self.session.transition_task(task_id,"READY",expected_revision=expected_revision,operation_id=uid())
                   if self._requirements_checked(c,task_id) else task)
            else:
                r=self.session.transition_task(task_id,"BLOCKED",expected_revision=expected_revision,operation_id=uid(),
                                               reason_code="dependency.unsatisfied",evidence_refs=req["resolved_evidence_refs"])
            return record_receipt(c,self.skey,"child",operation_id,body,r)

    def run_engine(self,engine,task_id,admission,*,max_steps=8):
        """Local workflow activity; business checkpoints stay with Engine/TaskService."""
        self.scheduler.assert_live(admission["admission_id"],task_id,admission["attempt_id"],admission["epoch"])
        try:
            def live(task,attempt,epoch):
                return self.scheduler.assert_live(admission["admission_id"],task,attempt,epoch)
            return engine.run(task_id,admission["attempt_id"],admission["epoch"],
                              max_steps=max_steps,admission_guard=live)
        finally:
            # Include direct engine yields, terminal statuses and worker failures.
            self.reconcile(task_id)

    def invoke(self,request,*,admission_id):
        """Stand-alone workflow activity. The Engine bridge below instead lets F03 record its own waits."""
        try:
            return self.gateway.invoke(request,admission_id=admission_id)
        except ControlError as e:
            if e.code in {"resource.quota_exhausted","resource.unavailable"}:
                with self.session.atomic() as c:
                    task=self.session.get_task(request.task_ref["id"])
                    if (task["state"]=="RUNNING" and task["active_attempt_id"]==request.attempt_id
                            and task["current_epoch"]==request.epoch):
                        self._yield(c,task["task_id"],"WAIT_RESOURCE",revision=task["revision"],operation_id=uid(),
                                    epoch=request.epoch,reason=e.code,resume_condition="resource.changed")
            raise

    def _project(self,c,task_id):
        self.session.authorize("workflow.project",subject=self._subject(task_id))
        task=self.session.get_task(task_id)
        effects=self.session.list_pending_effects(task_id)
        calls=c.execute("SELECT call_id,state FROM f04_call WHERE scope=? AND task_id=? ORDER BY call_id",
                        (self.skey,task_id)).fetchall()
        out={"workflow_id":"ares/"+"/".join(self.scope[k] for k in ("installation_id","tenant_id","environment_id"))+"/"+task_id,
             "scope":self.scope.copy(),"task_id":task_id,"state":task["state"],"revision":task["revision"],
             "epoch":task["current_epoch"],"attempt_id":task["active_attempt_id"],
             "pending_effects":[{"effect_id":e["effect_id"],"state":e["state"]} for e in effects],
             "calls":[{"call_id":r[0],"state":r[1]} for r in calls]}
        c.execute("""INSERT INTO f04_projection VALUES(?,?,?) ON CONFLICT(scope,task_id)
                     DO UPDATE SET body=excluded.body""",(self.skey,task_id,dump(out)))
        return out

    def reconcile(self,task_id):
        """Pull from trusted business facts. No new task, attempt, model call, or business signal."""
        self.session.require_role("operator","control","scheduler","gateway","ledger")
        with self.session.atomic() as c:
            self.session.authorize("workflow.reconcile",subject=self._subject(task_id))
            self.scheduler.refresh(task_id)
            self.gateway.sweep(task_id)
            return self._project(c,task_id)

    def deliver(self,task_id,*,message_id,ack:DeliveryAck):
        """Record signal + reconstruct projection atomically BEFORE transport ACK; redelivery is harmless."""
        check_id(message_id)
        self.session.require_role("operator","control","scheduler","gateway","ledger")
        with self.session.atomic() as c:
            self.session.authorize("workflow.reconcile",subject=self._subject(task_id))
            old=c.execute("SELECT task_id FROM f04_delivery WHERE scope=? AND id=?",(self.skey,message_id)).fetchone()
            if old and old[0]!=task_id: reject("operation.key_conflict")
            if not old:
                c.execute("INSERT INTO f04_delivery VALUES(?,?,?)",(self.skey,message_id,task_id))
            projection=self._project(c,task_id)
        ack()  # failure here does not roll back the business read/receipt and never triggers a second model call
        return projection


class GatewayDecisionAdapter:
    """F03 decision port. Only immutable result refs cross the accounting boundary."""
    def __init__(self,workflow,request_for,resolve_decision):
        self.workflow,self.request_for,self.resolve_decision=workflow,request_for,resolve_decision

    def assert_admission(self,task_id,attempt_id,epoch):
        return self.workflow.scheduler.assert_attempt_admitted(task_id,attempt_id,epoch)

    def _resolve(self,entry):
        ref=entry["result_ref"]
        # The resolver must also check current owner ACL and material digest on readback.
        from ._f04 import timestamp
        if ref.get("available_until","~") <= timestamp(self.workflow.gateway.clock()):
            raise EngineError("input.expired")
        self.workflow.session.authorize("gateway.read_result",subject=ref["version"]["entity"])
        return self.resolve_decision(ref)

    def recover(self,call_id):
        entry=self.workflow.gateway.get(call_id)
        if entry and entry["state"]=="settled": return self._resolve(entry)
        if entry and entry["state"]=="released":
            raise EngineWait(entry.get("reason_code","resource.unavailable"))
        return None

    def recover_context(self,context):
        # Negative recovery must seal the old ID durably; a read of mere absence is not authority to resubmit.
        from .engine import ModelNotDispatched
        entry=self.workflow.gateway.recover_for_attempt(context.call_id,task_id=context.task_id,
                                                        epoch=context.epoch,attempt_id=context.attempt_id)
        if entry["state"]=="settled":
            return self._resolve(entry)
        if entry["state"]=="released":
            if entry.get("reason_code")=="model.not_dispatched":
                raise ModelNotDispatched()
            raise EngineWait(entry.get("reason_code","resource.unavailable"))
        return None

    def decide(self,context):
        request,admission_id=self.request_for(context)
        if ((request.call_id,request.scope,request.task_ref["id"],request.attempt_id,request.epoch,request.step_id)
                != (context.call_id,context.scope,context.task_id,context.attempt_id,context.epoch,context.step_id)):
            raise EngineError("scope.denied")
        try: entry=self.workflow.gateway.invoke(request,admission_id=admission_id)
        except ControlError as e:
            if e.code in {"resource.unavailable","resource.quota_exhausted"}:
                raise EngineWait(e.code) from None
            raise EngineError(e.code) from None
        return self._resolve(entry)
