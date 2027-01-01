"""Trusted activity bindings for Temporal. All business facts stay in F02/F03/F04.

No SDK import is needed for offline tests. The host must authenticate the scope,
supply scoped service sessions and register domain implementations independently
of workflow input. The Temporal history contains only control IDs and state.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, ContextManager

from ._f04 import ControlError, check_id, check_receipt, count, provision, record_receipt, OP_SCHEMA
from .contracts import validate_scope
from .state import StateError


ACTIVE = frozenset(("RUNNING", "VALIDATING", "VALIDATED"))
TERMINAL = frozenset(("SUCCEEDED", "FAILED", "REJECTED", "CANCELLED"))

_SCHEMA = [
    OP_SCHEMA,
    """CREATE TABLE IF NOT EXISTS temporal_tick (
       scope TEXT NOT NULL, operation_id TEXT NOT NULL, task_id TEXT NOT NULL,
       attempt_id TEXT NOT NULL, epoch INTEGER NOT NULL, revision INTEGER NOT NULL,
       state TEXT NOT NULL, PRIMARY KEY(scope,operation_id))""",
    """CREATE UNIQUE INDEX IF NOT EXISTS temporal_one_inflight
       ON temporal_tick(scope,task_id,attempt_id,epoch) WHERE state='claimed'""",
]


def workflow_id(task_ref: dict) -> str:
    if not isinstance(task_ref, dict) or set(task_ref) != {"scope", "kind", "id"} or task_ref["kind"] != "task":
        raise ControlError("schema.invalid")
    scope = validate_scope(task_ref["scope"])
    return "ares/" + "/".join(scope[k] for k in ("installation_id", "tenant_id", "environment_id")) + "/" + check_id(task_ref["id"])


@dataclass(frozen=True)
class Binding:
    """Host configuration for a task. Not serialized in workflow history."""
    workflow: object  # LocalWorkflow
    engine_for: Callable  # (task, admission) -> AgentEngine with appointed worker session
    executor_id: str
    resource_class: str = "research"
    ttl_seconds: int = 300


class ActivityBackend:
    def __init__(self, bind: Callable[[dict], ContextManager[Binding]]):
        self.bind = bind

    @staticmethod
    def _verify(binding, task_ref):
        wf = binding.workflow
        if wf.session.scope != task_ref["scope"]:
            raise ControlError("scope.denied")
        wf.session.require_role("scheduler", "control")
        wf.session.authorize("workflow.temporal", subject=task_ref)
        wf.session.get_task(task_ref["id"])
        provision(wf.session, _SCHEMA)
        return wf

    def observe(self, task_ref: dict) -> dict:
        """Reconstruct from authoritative state; do not make an engine or a new attempt."""
        wid = workflow_id(task_ref)
        with self.bind(task_ref) as binding:
            wf = self._verify(binding, task_ref)
            tid = task_ref["id"]
            with wf.session.atomic() as c:
                wf.reconcile(tid)
                task = wf.session.get_task(tid)
                out = {"state": task["state"], "revision": task["revision"],
                       "epoch": task["current_epoch"], "attempt_id": task["active_attempt_id"],
                       "runnable": False}
                if task["state"] in ACTIVE and task.get("workflow_ref") == wid:
                    attempt = wf.session.get_attempt(task["active_attempt_id"])
                    if attempt["executor_id"] != binding.executor_id:
                        return out
                    # A claimed activity may still be running even if Temporal timed out.
                    # Never launch another tick in that epoch until it finishes or F02 fences it.
                    claimed = c.execute("""SELECT 1 FROM temporal_tick WHERE scope=? AND task_id=?
                                           AND attempt_id=? AND epoch=? AND state='claimed'""",
                                        (wf.skey, tid, task["active_attempt_id"], task["current_epoch"])).fetchone()
                    out["runnable"] = claimed is None
                return out

    def admit(self, request: dict) -> None:
        ref = request["task_ref"]
        wid = workflow_id(ref)
        with self.bind(ref) as binding:
            wf = self._verify(binding, ref)
            try:
                wf.scheduler.start(ref["id"], check_id(request["attempt_id"]),
                                   expected_revision=count(request["revision"], 1),
                                   operation_id=check_id(request["operation_id"]),
                                   resource_class=binding.resource_class,
                                   ttl_seconds=binding.ttl_seconds,
                                   executor_id=binding.executor_id, workflow_ref=wid)
            except (ControlError, StateError) as exc:
                # The owner may have moved on, or admission may have committed WAIT_RESOURCE.
                # The workflow always observes committed facts again, never force-resumes.
                if exc.code not in {"revision.conflict", "state.transition", "task.invalid_transition",
                                    "resource.unavailable", "dependency.unsatisfied"}:
                    raise

    def tick_status(self, request: dict) -> str:
        """Read a tick receipt without granting dispatch, including after a lost response."""
        ref = request["task_ref"]
        workflow_id(ref)
        body = {"task": ref["id"], "attempt": check_id(request["attempt_id"]),
                "epoch": count(request["epoch"], 1), "revision": count(request["revision"], 1)}
        op = check_id(request["operation_id"])
        with self.bind(ref) as binding:
            wf = self._verify(binding, ref)
            with wf.session.atomic() as c:
                old = check_receipt(c, wf.skey, "temporal.tick", op, body)
                if old is not None:
                    return old["status"]
                claim = c.execute("""SELECT task_id,attempt_id,epoch,revision FROM temporal_tick
                                     WHERE scope=? AND operation_id=?""", (wf.skey, op)).fetchone()
                if claim:
                    if tuple(claim) != tuple(body.values()):
                        raise ControlError("operation.key_conflict")
                    return "uncertain"
                return "absent"

    def tick(self, request: dict) -> str:
        """One bounded F03 tick. Durable claim precedes any external effect.

        A retry of a completed tick returns its control receipt. An unresolved claim
        means *uncertain*, not permission to run again. Reconcile/expiry revoke the
        old epoch; an authorized explicit READY transition is needed to retry.
        """
        ref = request["task_ref"]
        wid = workflow_id(ref)
        op = check_id(request["operation_id"])
        tid = ref["id"]
        attempt = check_id(request["attempt_id"])
        epoch = count(request["epoch"], 1)
        revision = count(request["revision"], 1)
        body = {"task": tid, "attempt": attempt, "epoch": epoch, "revision": revision}
        with self.bind(ref) as binding:
            wf = self._verify(binding, ref)
            s = wf.session
            with s.atomic() as c:
                old = check_receipt(c, wf.skey, "temporal.tick", op, body)
                if old is not None:
                    return old["status"]
                claim = c.execute("""SELECT task_id,attempt_id,epoch,revision FROM temporal_tick
                                     WHERE scope=? AND operation_id=?""", (wf.skey, op)).fetchone()
                if claim:
                    if tuple(claim) != (tid, attempt, epoch, revision):
                        raise ControlError("operation.key_conflict")
                    return "uncertain"
                task = s.get_task(tid)
                if (task["state"] not in ACTIVE or task["revision"] != revision or
                        task["active_attempt_id"] != attempt or task["current_epoch"] != epoch or
                        task.get("workflow_ref") != wid):
                    return "stale"
                if s.get_attempt(attempt)["executor_id"] != binding.executor_id:
                    raise ControlError("scope.denied")
                active = c.execute("""SELECT 1 FROM temporal_tick WHERE scope=? AND task_id=?
                                      AND attempt_id=? AND epoch=? AND state='claimed'""",
                                   (wf.skey, tid, attempt, epoch)).fetchone()
                if active:
                    return "uncertain"
                admission = wf.scheduler.assert_attempt_admitted(tid, attempt, epoch)
                c.execute("INSERT INTO temporal_tick VALUES(?,?,?,?,?,?,?)",
                          (wf.skey, op, tid, attempt, epoch, revision, "claimed"))
            # Never hold a database transaction across a provider call.
            # Engine creation itself must be side-effect free.
            engine = binding.engine_for(task, admission)
            if (engine.session.scope != ref["scope"] or engine.session.principal_id != binding.executor_id):
                raise ControlError("scope.denied")
            wf.run_engine(engine, tid, admission, max_steps=4)
            # A crash before this marker intentionally leaves an unresolved claim.
            with s.atomic() as c:
                s.authorize("workflow.temporal", subject=ref)
                c.execute("UPDATE temporal_tick SET state='completed' WHERE scope=? AND operation_id=?",
                          (wf.skey, op))
                record_receipt(c, wf.skey, "temporal.tick", op, body, {"status": "completed"})
            return "completed"
