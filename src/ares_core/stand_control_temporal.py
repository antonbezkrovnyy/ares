"""Optional real Temporal workflow for the durable local supervisor control."""
from __future__ import annotations
from dataclasses import asdict
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from temporalio import activity,workflow
from temporalio.client import Client
from temporalio.common import RetryPolicy,WorkflowIDReusePolicy
from temporalio.exceptions import ActivityError,ApplicationError,WorkflowAlreadyStartedError
from temporalio.worker import Worker
with workflow.unsafe.imports_passed_through():
    from .contracts import content_digest
    from .stand_learning import need
    from .stand_control_backend import (ControlBackend,ControlLimits,_op,_binding,_uncertain,supervisor_workflow_id,supervisor_task_queue)

class ControlActivities:
    def __init__(self,backend):self.backend=backend
    def _run(self,fn,req):
        try:return fn(req)
        except Exception:raise ApplicationError("supervisor control unavailable",type="supervisor.control.failed_closed",non_retryable=True) from None
    @activity.defn(name="ares.supervisor.observe.v1")
    def observe(self,req:dict)->dict:return self._run(self.backend.observe,req)
    @activity.defn(name="ares.supervisor.tick.v1")
    def tick(self,req:dict)->dict:return self._run(self.backend.tick,req)
    @activity.defn(name="ares.supervisor.tick_status.v1")
    def tick_status(self,req:dict)->dict:return self._run(self.backend.tick_status,req)

def _observe_options():return {"start_to_close_timeout":timedelta(seconds=30),"schedule_to_close_timeout":timedelta(seconds=90),"retry_policy":RetryPolicy(maximum_attempts=3)}

@workflow.defn(name="ares.supervisor.control.v1")
class SupervisorControlWorkflow:
    def __init__(self):self.generation=0
    @workflow.signal(name="wake")
    def wake(self)->None:self.generation+=1
    @workflow.run
    async def run(self,doc:dict)->dict:
        try:
            need(type(doc) is dict and set(doc)=={"binding","limits"},"temporal_control_input")
            b=_binding(doc["binding"]);lim=ControlLimits(**doc["limits"])
            need(workflow.info().workflow_id==supervisor_workflow_id(b),"temporal_control_binding")
        except Exception:raise ApplicationError("invalid supervisor control binding",non_retryable=True) from None
        base={"binding":b,"limits_digest":content_digest(asdict(lim))}
        for _ in range(100):
            generation=self.generation
            try:current=await workflow.execute_activity("ares.supervisor.observe.v1",base,result_type=dict,**_observe_options())
            except ActivityError:return {"status":"unavailable","phase":"control_observe_unavailable","enabled":False,"operator_reconcile_required":True}
            if current["status"]!="busy":
                if not current["enabled"]:return current
                seq=current["next_sequence"];req={**base,"sequence":seq,"operation_id":_op(b,seq)}
                try:
                    result=await workflow.execute_activity("ares.supervisor.tick.v1",req,result_type=dict,start_to_close_timeout=timedelta(seconds=lim.activity_timeout_seconds),schedule_to_close_timeout=timedelta(seconds=lim.activity_timeout_seconds+90),retry_policy=RetryPolicy(maximum_attempts=1))
                except ActivityError:
                    # A lost response can race an owner-lock observation or a
                    # still-running activity. Wait only for exact receipt readback
                    # within the explicitly approved time window; never re-tick.
                    deadline=workflow.now()+timedelta(seconds=lim.activity_timeout_seconds)
                    while True:
                        try:result=await workflow.execute_activity("ares.supervisor.tick_status.v1",req,result_type=dict,**_observe_options())
                        except ActivityError:return _uncertain()
                        if result["status"]!="busy":break
                        remaining=(deadline-workflow.now()).total_seconds()
                        if remaining<=0:return _uncertain()
                        await workflow.sleep(timedelta(seconds=min(lim.poll_seconds,remaining)))
                    if result["status"]!="completed":return _uncertain()
                if result["status"]=="uncertain":return result
                if result["status"]=="completed" and not result["enabled"]:return result
                if result["status"] not in ("completed","busy","stale"):return _uncertain()
            try:await workflow.wait_condition(lambda:self.generation!=generation,timeout=timedelta(seconds=lim.poll_seconds))
            except TimeoutError:pass
        workflow.continue_as_new(doc)

async def notify_supervisor(client:Client,binding,*,task_queue,limits):
    b=_binding(binding);need(type(limits) is ControlLimits and task_queue==supervisor_task_queue(b),"temporal_control_queue")
    wid=supervisor_workflow_id(b);limit_doc=asdict(limits);digest=content_digest(limit_doc)
    try:
        handle=await client.start_workflow(SupervisorControlWorkflow.run,{"binding":b,"limits":limit_doc},id=wid,task_queue=task_queue,id_reuse_policy=WorkflowIDReusePolicy.REJECT_DUPLICATE,start_signal="wake",memo={"ares_supervisor_limits_digest":digest})
    except WorkflowAlreadyStartedError:handle=client.get_workflow_handle(wid)
    # Signal-with-start may have selected an existing run. A wake is harmless,
    # but never present a differently configured run as the requested binding.
    description=await handle.describe();memo=await description.memo()
    need(memo.get("ares_supervisor_limits_digest")==digest,"temporal_control_limits_changed")
    return handle

async def run_supervisor_worker(client:Client,*,root,runtime_binary,binding,task_queue,limits,stop=None,backend=None):
    need(type(limits) is ControlLimits and task_queue==supervisor_task_queue(binding),"temporal_control_queue")
    if backend is None:backend=ControlBackend(root,runtime_binary,binding,limits)
    need(isinstance(backend,ControlBackend) and backend.binding==binding and backend.root==root and backend.runtime_binary==runtime_binary and backend.limits==limits,"temporal_control_host")
    acts=ControlActivities(backend)
    with ThreadPoolExecutor(max_workers=1) as executor:
        worker=Worker(client,task_queue=task_queue,workflows=[SupervisorControlWorkflow],activities=[acts.observe,acts.tick,acts.tick_status],activity_executor=executor,max_concurrent_activities=1)
        if stop is None:await worker.run()
        else:
            async with worker:await stop.wait()
