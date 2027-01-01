import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

from ares_core._f04 import ControlError
from ares_core.gateway import ContextAccess, ModelGateway
from ares_core.scheduler import Scheduler
from ares_core.state import SQLiteStateStore, StateError
from test_gateway import Harness, id4


class SchedulerTests(unittest.TestCase):
    def setUp(self):
        self.temp=self.enterContext(TemporaryDirectory())
        self.store=self.enterContext(SQLiteStateStore(Path(self.temp)/"control.sqlite"))
        self.h=Harness(self.store,slots=1)

    def test_capacity_rejects_without_attempt_and_retry_is_scoped(self):
        a=self.h.start(); t=self.h.task()
        op,attempt=id4(),id4()
        for _ in range(2):
            with self.assertRaises(ControlError) as e:
                self.h.sch.start(t["task_id"],attempt,expected_revision=t["revision"],operation_id=op)
            self.assertEqual(e.exception.code,"resource.unavailable")
        waited=self.h.session.get_task(t["task_id"])
        self.assertEqual(waited["state"],"WAIT_RESOURCE")
        self.assertIsNone(waited["active_attempt_id"])
        with self.assertRaises(ControlError) as e:
            self.h.sch.start(t["task_id"],attempt,expected_revision=t["revision"],operation_id=op,priority_class="urgent")
        self.assertEqual(e.exception.code,"operation.key_conflict")
        self.assertEqual(self.h.sch.get(a["admission_id"])["state"],"granted")

    def test_crash_after_terminal_or_pause_before_slot_cleanup(self):
        a=self.h.start()
        t=self.h.session.get_task(a["task_ref"]["id"])
        self.h.session.transition_task(t["task_id"],"CANCELLED",expected_revision=t["revision"],operation_id=id4())
        # A subsequent grant repairs the orphan from the real Task state.
        self.assertEqual(self.h.start()["state"],"granted")
        self.assertEqual(self.h.sch.get(a["admission_id"])["state"],"revoked")

    def test_distinct_scheduler_executor_gateway_and_unassigned_worker(self):
        auth=self.h.session;s=self.h.scope
        scheduler_principal=self.store.session(s,id4(),roles=("scheduler",))
        worker=self.store.session(s,id4(),roles=("worker",),domain="parser")
        gateway_principal=self.store.session(s,id4(),roles=("gateway",))
        scheduler=Scheduler(scheduler_principal,clock=self.h.clock)
        worker_scheduler=Scheduler(worker,clock=self.h.clock)
        gateway_scheduler=Scheduler(gateway_principal,clock=self.h.clock)
        gateway=ModelGateway(gateway_principal,gateway_scheduler,providers=self.h.gw.providers,
                             context_access=lambda r: ContextAccess(True,("synthetic",),True))
        task=self.h.task()
        a=scheduler.start(task["task_id"],id4(),expected_revision=task["revision"],operation_id=id4(),
                          executor_id=worker.principal_id)
        self.assertEqual(auth.get_attempt(a["attempt_id"])["executor_id"],worker.principal_id)
        worker_scheduler.assert_attempt_admitted(task["task_id"],a["attempt_id"],a["epoch"])
        outsider=self.store.session(s,id4(),roles=("worker",),domain="parser")
        with self.assertRaises(StateError) as e:
            Scheduler(outsider,clock=self.h.clock).assert_attempt_admitted(task["task_id"],a["attempt_id"],a["epoch"])
        self.assertEqual(e.exception.code,"scope.denied")
        _,r=self.h.request(a)
        self.assertEqual(gateway.invoke(r,admission_id=a["admission_id"])["state"],"settled")
        self.assertEqual(self.h.sent,[r.call_id])

    def test_actor_bound_admission_replay(self):
        t=self.h.task(); op=id4(); attempt=id4()
        self.h.sch.start(t["task_id"],attempt,expected_revision=t["revision"],operation_id=op)
        second=Scheduler(self.store.session(self.h.scope,id4(),roles=("scheduler",)),clock=self.h.clock)
        with self.assertRaises(ControlError) as e:
            second.start(t["task_id"],attempt,expected_revision=t["revision"],operation_id=op,
                         executor_id=self.h.session.principal_id)
        self.assertEqual(e.exception.code,"operation.key_conflict")


if __name__=="__main__": unittest.main()
