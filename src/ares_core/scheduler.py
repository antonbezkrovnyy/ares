"""Transactional task admissions. The task service, not the scheduler, owns Task state."""
from __future__ import annotations

from ._f04 import (ControlError, OP_SCHEMA, check_id, check_receipt, count, expires, now_utc,
                   provision, record_receipt, reject, scope, timestamp, token, uid)


_SCHEMA = [
    OP_SCHEMA,
    """CREATE TABLE IF NOT EXISTS f04_capacity (
       installation TEXT NOT NULL, class TEXT NOT NULL, slots INTEGER NOT NULL, PRIMARY KEY(installation,class))""",
    """CREATE TABLE IF NOT EXISTS f04_admission (
       scope TEXT NOT NULL, installation TEXT NOT NULL, id TEXT NOT NULL, task TEXT NOT NULL, attempt TEXT NOT NULL,
       epoch INTEGER NOT NULL, class TEXT NOT NULL, priority TEXT NOT NULL, issued TEXT NOT NULL,
       expires TEXT NOT NULL, state TEXT NOT NULL, PRIMARY KEY(scope,id), UNIQUE(scope,task,attempt))""",
    "CREATE INDEX IF NOT EXISTS f04_active_slot ON f04_admission(installation,class,state,expires)",
]


class Scheduler:
    def __init__(self, session, capacities=None, *, clock=now_utc):
        self.session, self.clock = session, clock
        self.skey, self.scope = session.scope_key, scope(session)
        self.installation = self.scope["installation_id"]
        provision(session, _SCHEMA)
        # Host-supplied immutable common profile. A new session cannot enlarge an existing class.
        if capacities is not None:
            session.require_role("control", "scheduler")
            with session.atomic() as c:
                for cls, n in capacities.items():
                    token(cls); count(n)
                    c.execute("INSERT OR IGNORE INTO f04_capacity VALUES (?,?,?)", (self.installation, cls, n))
                    old = c.execute("SELECT slots FROM f04_capacity WHERE installation=? AND class=?",
                                    (self.installation, cls)).fetchone()[0]
                    if old != n:
                        reject("revision.conflict")

    def _view(self, r):
        return {"admission_id": r["id"], "task_ref": {"kind": "task", "id": r["task"], "scope": self.scope.copy()},
                "attempt_id": r["attempt"], "epoch": r["epoch"], "resource_class": r["class"],
                "priority_class": r["priority"], "issued_at": r["issued"], "expires_at": r["expires"],
                "state": r["state"]}

    def _row(self, c, admission_id):
        check_id(admission_id)
        row = c.execute("SELECT * FROM f04_admission WHERE scope=? AND id=?", (self.skey, admission_id)).fetchone()
        if not row:
            reject("scope.denied")
        return row

    def get(self, admission_id):
        with self.session.atomic() as c:
            r = self._row(c, admission_id)
            self.session.get_task(r["task"])
            self.session.authorize("scheduler.read", subject={"kind":"task","id":r["task"],"scope":self.scope})
            return self._view(r)

    def start(self, task_id, attempt_id, *, expected_revision, operation_id, resource_class="research",
              priority_class="normal", ttl_seconds=300, workflow_ref=None, executor_id=None):
        """Grant + start one attempt atomically. A capacity denial is an explicit WAIT_RESOURCE."""
        for i in (task_id, attempt_id, operation_id):
            check_id(i)
        self.session.require_role("scheduler", "control")
        executor_id = self.session.principal_id if executor_id is None else check_id(executor_id)
        body = {"task": task_id, "attempt": attempt_id, "expected_revision": count(expected_revision, 1),
                "class": token(resource_class), "priority": token(priority_class), "ttl": count(ttl_seconds, 1),
                "workflow_ref": workflow_ref, "executor_id": executor_id}
        body["actor"] = self.session.principal
        now = self.clock(); ts = timestamp(now); end = expires(now, ttl_seconds)
        with self.session.atomic() as c:
            self.session.authorize("scheduler.start", subject={"kind":"task","id":task_id,"scope":self.scope})
            task = self.session.get_task(task_id)
            prior = check_receipt(c, self.skey, "grant", operation_id, body)
            if prior is not None:
                self.session.authorize("scheduler.read",subject={"scope":self.scope,"kind":"task","id":task_id})
            if prior is None:
                if task["revision"] != expected_revision:
                    reject("revision.conflict")
                if task["state"] != "READY":
                    reject("task.invalid_transition")
                # On direct Engine halt or a crash after terminal commit, a slot may
                # still be marked granted. Repair from the authoritative scoped Task
                # before denying the next request, without a second task queue.
                stale_candidates = c.execute(
                    "SELECT DISTINCT task FROM f04_admission WHERE scope=? AND class=? AND state='granted'",
                    (self.skey, resource_class)).fetchall()
                for (candidate,) in stale_candidates:
                    self.refresh(candidate)
                slots = c.execute("SELECT slots FROM f04_capacity WHERE installation=? AND class=?",
                                  (self.installation, resource_class)).fetchone()
                used = c.execute("""SELECT COUNT(*) FROM f04_admission WHERE installation=? AND class=?
                                    AND state='granted' AND expires>?""", (self.installation, resource_class, ts)).fetchone()[0]
                if slots is None or used >= slots[0]:
                    self.session.transition_task(task_id, "WAIT_RESOURCE", expected_revision=expected_revision,
                                                 operation_id=uid(), reason_code="resource.unavailable")
                    prior = {"error": "resource.unavailable"}
                else:
                    started = self.session.start_attempt(task_id, attempt_id, expected_revision=expected_revision,
                                                         operation_id=uid(), workflow_ref=workflow_ref, executor_id=executor_id)
                    aid = uid()
                    c.execute("INSERT INTO f04_admission VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                              (self.skey,self.installation,aid,task_id,attempt_id,started["current_epoch"],
                               resource_class,priority_class,ts,end,"granted"))
                    prior = {"admission_id": aid}
                record_receipt(c,self.skey,"grant",operation_id,body,prior)
            if "admission_id" in prior:
                return self._view(self._row(c,prior["admission_id"]))
        raise ControlError(prior["error"])

    def assert_live(self, admission_id, task_id, attempt_id, epoch):
        with self.session.atomic() as c:
            self.session.assert_attempt(task_id, epoch=epoch, attempt_id=attempt_id)
            r = self._row(c, admission_id)
            if (r["task"],r["attempt"],r["epoch"]) != (task_id,attempt_id,epoch) or r["state"] != "granted":
                reject("executor.stale_epoch")
            if r["expires"] <= timestamp(self.clock()):
                reject("resource.unavailable")
            return self._view(r)

    def assert_attempt_admitted(self,task_id,attempt_id,epoch):
        """Check current authority without allocating a model call (tools, validation, etc.)."""
        with self.session.atomic() as c:
            self.session.assert_attempt(task_id,epoch=epoch,attempt_id=attempt_id)
            row=c.execute("SELECT id FROM f04_admission WHERE scope=? AND task=? AND attempt=? AND epoch=?",
                          (self.skey,task_id,attempt_id,epoch)).fetchone()
            if not row:
                reject("resource.unavailable")
            return self.assert_live(row[0],task_id,attempt_id,epoch)

    def _release_task(self, c, task_id, state="released"):
        # Caller holds the task owner's transaction and has verified authority/CAS.
        c.execute("""UPDATE f04_admission SET state=? WHERE scope=? AND task=? AND state='granted'""",
                  (state,self.skey,task_id))

    def refresh(self, task_id):
        """Synchronize admissions for authoritative transitions made by another component."""
        with self.session.atomic() as c:
            self.session.require_role("scheduler", "control", "operator")
            self.session.authorize("scheduler.refresh", subject={"kind":"task","id":task_id,"scope":self.scope})
            task = self.session.get_task(task_id)
            ts = timestamp(self.clock())
            for r in c.execute("SELECT * FROM f04_admission WHERE scope=? AND task=? AND state='granted'",
                               (self.skey,task_id)).fetchall():
                if r["expires"] <= ts:
                    state = "expired"
                elif task["current_epoch"] != r["epoch"] or task["active_attempt_id"] != r["attempt"]:
                    state = "revoked" if task["state"] in {"PAUSED","CANCELLED"} else "released"
                else:
                    continue
                c.execute("UPDATE f04_admission SET state=? WHERE scope=? AND id=?", (state,self.skey,r["id"]))
                if state == "expired" and task["current_epoch"] == r["epoch"] and task["active_attempt_id"] == r["attempt"]:
                    # VALIDATING cannot directly enter WAIT_RESOURCE. WAIT_RETRY is legitimate there.
                    dest = "WAIT_RETRY" if task["state"] == "VALIDATING" else "WAIT_RESOURCE"
                    task = self.session.transition_task(task_id, dest, expected_revision=task["revision"],
                                                        epoch=r["epoch"],operation_id=uid(),reason_code="resource.unavailable")
            return task
