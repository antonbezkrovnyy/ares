"""Optional real Temporal SDK adapter. Install the project's temporal extra."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

from temporalio import activity, workflow
from temporalio.client import Client
from temporalio.common import RetryPolicy, WorkflowIDReusePolicy
from temporalio.exceptions import ActivityError, ApplicationError
from temporalio.worker import Worker

with workflow.unsafe.imports_passed_through():
    from ._f04 import ControlError
    from .contracts import ContractError
    from .state import StateError
    from .temporal_adapter import ACTIVE, TERMINAL, ActivityBackend, workflow_id


class TemporalActivities:
    def __init__(self, backend: ActivityBackend):
        self.backend = backend

    def _run(self, handler, request):
        try:
            return handler(request)
        except (ControlError, ContractError, StateError) as exc:
            # The business error itself remains in the authoritative store. No provider
            # messages, details or raw inputs appear in the orchestration history.
            raise ApplicationError("business activity rejected", type=exc.code,
                                   non_retryable=exc.code not in {"storage.unavailable", "storage.commit_unknown"}) from None
        except Exception:
            raise ApplicationError("business activity interrupted", type="activity.interrupted") from None

    @activity.defn(name="ares.observe.v1")
    def observe(self, task_ref: dict) -> dict:
        return self._run(self.backend.observe, task_ref)

    @activity.defn(name="ares.admit.v1")
    def admit(self, request: dict) -> None:
        return self._run(self.backend.admit, request)

    @activity.defn(name="ares.tick_status.v1")
    def tick_status(self, request: dict) -> str:
        return self._run(self.backend.tick_status, request)

    @activity.defn(name="ares.tick.v1")
    def tick(self, request: dict) -> str:
        return self._run(self.backend.tick, request)


def _control_retry():
    return RetryPolicy(initial_interval=timedelta(seconds=1), maximum_interval=timedelta(seconds=4),
                       maximum_attempts=3)


def _observe_options():
    return {"start_to_close_timeout": timedelta(seconds=20),
            "schedule_to_close_timeout": timedelta(seconds=90), "retry_policy": _control_retry()}


@workflow.defn(name="ares.research.v1")
class ResearchWorkflow:
    """Signals only wake a read of committed facts. No signal grants admission."""
    def __init__(self):
        self._generation = 0

    @workflow.signal(name="wake")
    def wake(self) -> None:
        self._generation += 1

    @workflow.run
    async def run(self, task_ref: dict) -> dict:
        try:
            expected_id = workflow_id(task_ref)
        except (ControlError, ContractError):
            raise ApplicationError("invalid task reference", non_retryable=True) from None
        if workflow.info().workflow_id != expected_id:
            raise ApplicationError("incorrect scoped workflow id", non_retryable=True)
        for _ in range(100):
            generation = self._generation
            current = await workflow.execute_activity("ares.observe.v1", task_ref,
                                                      result_type=dict, **_observe_options())
            state = current["state"]
            if state in TERMINAL:
                return current
            if state == "READY":
                req = {"task_ref": task_ref, "revision": current["revision"],
                       "attempt_id": str(workflow.uuid4()), "operation_id": str(workflow.uuid4())}
                try:
                    await workflow.execute_activity("ares.admit.v1", req, **_observe_options())
                except ActivityError:
                    # The grant may already be durably committed even if all
                    # activity attempts lost their responses. No new grant key.
                    after = await workflow.execute_activity("ares.observe.v1", task_ref,
                                                           result_type=dict, **_observe_options())
                    if after["state"] in TERMINAL:
                        return after
                    if after["state"] == "READY":
                        raise
                    continue
            elif state in ACTIVE and current["runnable"]:
                req = {"task_ref": task_ref, "revision": current["revision"],
                       "attempt_id": current["attempt_id"], "epoch": current["epoch"],
                       "operation_id": str(workflow.uuid4())}
                try:
                    result = await workflow.execute_activity(
                        "ares.tick.v1", req, result_type=str,
                        start_to_close_timeout=timedelta(seconds=60),
                        schedule_to_close_timeout=timedelta(seconds=90),
                        # A timed-out process can still be executing. No automatic
                        # retry of a potentially in-flight effect-bearing activity.
                        retry_policy=RetryPolicy(maximum_attempts=1))
                except ActivityError:
                    # A terminal commit may have happened before the activity
                    # reply. Read business facts before deciding what to do.
                    after = await workflow.execute_activity("ares.observe.v1", task_ref,
                                                           result_type=dict, **_observe_options())
                    if after["state"] in TERMINAL:
                        return after
                    receipt = await workflow.execute_activity("ares.tick_status.v1", req,
                                                              result_type=str, **_observe_options())
                    if receipt == "completed":
                        continue  # proven completed; next tick uses a new ID
                    if after["runnable"] and after["attempt_id"] == current["attempt_id"]:
                        # No unresolved claim: failure is not a license to loop.
                        raise
                else:
                    if result == "completed":
                        continue
            # Durable timer heals a lost wake; only authoritative owner changes
            # WAIT_* / PAUSED / BLOCKED back to READY (never the timer itself).
            try:
                await workflow.wait_condition(lambda: self._generation != generation,
                                              timeout=timedelta(seconds=5))
            except TimeoutError:
                pass
        # Bound history size for tasks that can stay paused for days. Any signal
        # at the boundary is only a hint; the next run reads committed facts.
        workflow.continue_as_new(task_ref)


async def notify_task(client: Client, task_ref: dict, *, task_queue: str):
    """Trusted ingress calls this only after committing its inbox/business event.

    A completed workflow may get a new *control run* for the same task ID (e.g.
    late effect notification). This never creates another business task/attempt.
    """
    wid = workflow_id(task_ref)
    return await client.start_workflow(
        ResearchWorkflow.run, task_ref, id=wid, task_queue=task_queue,
        id_reuse_policy=WorkflowIDReusePolicy.ALLOW_DUPLICATE, start_signal="wake")


async def run_worker(client: Client, backend: ActivityBackend, *, task_queue: str, max_workers: int = 4):
    """Blocking worker entry point for a trusted composition root."""
    if type(max_workers) is not int or not 1 <= max_workers <= 64:
        raise ValueError("invalid worker concurrency")
    activities = TemporalActivities(backend)
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        worker = Worker(client, task_queue=task_queue, workflows=[ResearchWorkflow],
                        activities=[activities.observe, activities.admit, activities.tick, activities.tick_status],
                        activity_executor=executor, max_concurrent_activities=max_workers)
        await worker.run()
