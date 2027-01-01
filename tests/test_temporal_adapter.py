"""F04 Temporal activity acceptance, including ambiguous and overlapping deliveries."""
import importlib.util
import os
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event

from ares_core._f04 import ControlError
from ares_core.engine import AgentEngine, Decision, ToolCall
from ares_core.engine_fixture import FixtureDomain, ScriptedGateway
from ares_core.state import SQLiteStateStore
from ares_core.temporal_adapter import ActivityBackend, Binding, workflow_id
from test_gateway import Harness, id4

HAS_SDK = importlib.util.find_spec("temporalio") is not None


class Fixture:
    def __init__(self, store):
        self.h = Harness(store, policy=False)
        self.session = self.h.session
        self.domain = FixtureDomain(self.h.scope, existing=True)
        self.gateway = ScriptedGateway()
        self.calls = 0
        self.engine_callback = lambda: None
        self.binding = Binding(self.h.wf, self.engine, self.session.principal_id, ttl_seconds=30)
        self.backend = ActivityBackend(lambda ref: nullcontext(self.binding))
        self.task = self.session.create_task(id4(), owner_domain="fixture", kind="investigate", operation_id=id4())
        self.task = self.session.transition_task(self.task["task_id"], "READY",
                                                 expected_revision=self.task["revision"], operation_id=id4())
        self.ref = {"kind": "task", "id": self.task["task_id"], "scope": self.h.scope}
        self.admit_req = {"task_ref": self.ref, "revision": self.task["revision"],
                          "attempt_id": id4(), "operation_id": id4()}

    def engine(self, task, admission):
        self.calls += 1
        self.engine_callback()
        return AgentEngine(self.session, self.domain, self.gateway)

    def admit(self):
        self.backend.admit(self.admit_req)
        return self.backend.observe(self.ref)

    def tick_req(self):
        obs = self.backend.observe(self.ref)
        return {"task_ref": self.ref, "revision": obs["revision"], "epoch": obs["epoch"],
                "attempt_id": obs["attempt_id"], "operation_id": id4()}


class TemporalActivitiesTests(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(TemporaryDirectory())
        self.path = Path(tmp) / "state.sqlite"
        self.db = self.enterContext(SQLiteStateStore(self.path))
        self.f = Fixture(self.db)

    def test_replay_admission_and_tick_does_not_create_second_attempt_or_engine_call(self):
        first = self.f.admit()
        self.assertEqual(self.f.admit(), first)
        req = self.f.tick_req()
        self.assertEqual(self.f.backend.tick_status(req), "absent")
        self.assertEqual(self.f.backend.tick(req), "completed")
        self.assertEqual(self.f.backend.tick_status(req), "completed")
        self.assertEqual(self.f.backend.tick(req), "completed")
        self.assertEqual(self.f.calls, 1)
        seen = self.f.backend.observe(self.f.ref)
        self.assertEqual(seen["state"], "SUCCEEDED")
        self.assertEqual(self.f.backend.tick({**req, "operation_id": id4()}), "stale")
        self.assertEqual(self.f.gateway.calls, 0)
        with self.assertRaises(ControlError):
            self.f.backend.tick({**req, "revision": req["revision"]+1})

    def test_unknown_tick_claim_survives_reopen_and_fences_old_attempt(self):
        original = self.f.admit()
        req = self.f.tick_req()
        def crash():
            raise RuntimeError("simulated process interruption after durable claim")
        self.f.engine_callback = crash
        with self.assertRaises(RuntimeError):
            self.f.backend.tick(req)
        with SQLiteStateStore(self.path) as fresh:
            other = Harness(fresh, scope=self.f.h.scope, principal=self.f.session.principal_id,
                            clock=self.f.h.clock, policy=False)
            backend = ActivityBackend(lambda ref: nullcontext(Binding(other.wf, self.f.engine,
                                      other.session.principal_id, ttl_seconds=30)))
            self.assertEqual(backend.tick_status(req), "uncertain")
            self.assertEqual(backend.tick(req), "uncertain")
            self.assertEqual(backend.tick({**req, "operation_id": id4()}), "uncertain")
            self.assertFalse(backend.observe(self.f.ref)["runnable"])
            self.assertEqual(self.f.calls, 1)
            self.f.h.clock.tick(31)
            waiting = backend.observe(self.f.ref)
            self.assertEqual(waiting["state"], "WAIT_RESOURCE")
            self.assertGreater(waiting["epoch"], original["epoch"])
            # Timer doesn't invent policy/repair facts; owner authorizes explicit resume.
            task = other.session.transition_task(self.f.ref["id"], "READY",
                       expected_revision=waiting["revision"], operation_id=id4())
            backend.admit({**self.f.admit_req, "revision": task["revision"],
                           "attempt_id": id4(), "operation_id": id4()})
            active = backend.observe(self.f.ref)
            self.assertGreater(active["epoch"], original["epoch"])
            self.assertTrue(active["runnable"])
            self.assertNotEqual(active["attempt_id"], req["attempt_id"])
            self.assertEqual(backend.tick(req), "uncertain")
        self.assertEqual(self.f.calls, 1)

    def test_concurrent_duplicate_tick_cannot_overlap_and_pause_fences_worker(self):
        self.f.admit()
        req = self.f.tick_req()
        entered, release = Event(), Event()
        def hold():
            entered.set()
            if not release.wait(5):
                raise TimeoutError("fixture")
        self.f.engine_callback = hold
        with ThreadPoolExecutor(max_workers=2) as pool:
            future = pool.submit(self.f.backend.tick, req)
            try:
                self.assertTrue(entered.wait(5))
                self.assertEqual(self.f.backend.tick(req), "uncertain")
                self.assertEqual(self.f.backend.tick({**req, "operation_id": id4()}), "uncertain")
                rev = self.f.backend.observe(self.f.ref)["revision"]
                self.f.h.wf.pause(self.f.ref["id"], expected_revision=rev, operation_id=id4())
            finally:
                release.set()
            with self.assertRaises(Exception):
                future.result(5)
        self.assertEqual(self.f.calls, 1)
        self.assertEqual(self.f.backend.observe(self.f.ref)["state"], "PAUSED")
        self.assertEqual(self.f.gateway.calls, 0)

    def test_wrong_scope_and_unowned_attempt_denied(self):
        with self.assertRaises(ControlError):
            self.f.backend.observe({**self.f.ref, "scope": {**self.f.h.scope, "tenant_id": id4()}})
        self.assertNotEqual(workflow_id(self.f.ref), workflow_id({**self.f.ref,
                                "scope": {**self.f.h.scope, "tenant_id": id4()}}))
        self.f.h.start(self.f.task)
        self.assertFalse(self.f.backend.observe(self.f.ref)["runnable"])
        self.assertEqual(self.f.backend.tick(self.f.tick_req()), "stale")


@unittest.skipUnless(HAS_SDK, "install temporalio for SDK sandbox validation")
class TemporalSDKTests(unittest.IsolatedAsyncioTestCase):
    async def test_workflow_sandbox_accepts_definition(self):
        from temporalio import workflow
        from temporalio.worker.workflow_sandbox import SandboxedWorkflowRunner
        from ares_core.temporal_workflow import ResearchWorkflow
        SandboxedWorkflowRunner().prepare_workflow(workflow._Definition.must_from_class(ResearchWorkflow))


@unittest.skipUnless(HAS_SDK and (os.environ.get("TEMPORAL_ADDRESS") or os.environ.get("TEMPORAL_TEST_SERVER") == "1"),
                     "set TEMPORAL_ADDRESS or TEMPORAL_TEST_SERVER=1 for real service")
class TemporalServiceTests(unittest.IsolatedAsyncioTestCase):
    async def _client(self):
        from temporalio.client import Client
        if os.environ.get("TEMPORAL_ADDRESS"):
            return await Client.connect(os.environ["TEMPORAL_ADDRESS"],
                                        namespace=os.environ.get("TEMPORAL_NAMESPACE", "default"))
        from temporalio.testing import WorkflowEnvironment
        env = await WorkflowEnvironment.start_local()
        self.addAsyncCleanup(env.shutdown)
        return env.client

    def _fixture(self):
        tmp = self.enterContext(TemporaryDirectory())
        db = self.enterContext(SQLiteStateStore(Path(tmp) / "state.sqlite"))
        return Fixture(db)

    async def test_worker_restarts_after_pause_and_signal_replays_history(self):
        import asyncio
        from temporalio.worker import Worker, Replayer
        from ares_core.temporal_workflow import ResearchWorkflow, TemporalActivities, notify_task

        f = self._fixture()
        client = await self._client()
        queue = "ares-test-" + id4()
        paused = f.h.wf.pause(f.ref["id"], expected_revision=f.task["revision"], operation_id=id4())
        activities = TemporalActivities(f.backend)
        with ThreadPoolExecutor(max_workers=4) as executor:
            def worker():
                return Worker(client, task_queue=queue, workflows=[ResearchWorkflow],
                              activities=[activities.observe, activities.admit, activities.tick, activities.tick_status],
                              activity_executor=executor)
            async with worker():
                handle = await notify_task(client, f.ref, task_queue=queue)
                await handle.signal("wake")
                # Observe activity must have committed; worker exits while workflow waits.
                async def observed_pause():
                    while True:
                        history = await handle.fetch_history()
                        if any(event.HasField("activity_task_completed_event_attributes")
                               for event in history.events):
                            return
                        await asyncio.sleep(0.1)
                await asyncio.wait_for(observed_pause(), timeout=20)
            self.assertEqual(f.calls, 0)
            f.h.wf.resume(f.ref["id"], expected_revision=paused["revision"], operation_id=id4())
            await notify_task(client, f.ref, task_queue=queue)
            async with worker():
                result = await asyncio.wait_for(handle.result(), timeout=45)
            self.assertEqual(result["state"], "SUCCEEDED")
            self.assertEqual(f.calls, 1)
            self.assertEqual(f.gateway.calls, 0)
            await Replayer(workflows=[ResearchWorkflow]).replay_workflow(await handle.fetch_history())


    async def test_lost_nonterminal_tick_response_reconciles_receipt_without_reexecuting_tick(self):
        import asyncio
        from temporalio import activity
        from temporalio.exceptions import ApplicationError
        from temporalio.worker import Worker, Replayer
        from ares_core.temporal_workflow import ResearchWorkflow, TemporalActivities, notify_task

        f = self._fixture()
        f.domain.existing = False
        f.gateway = ScriptedGateway([Decision.tools(ToolCall("lookup", {"slot": "a"})) for _ in range(4)]
                                     + [Decision.finish(f.domain.candidate_ref)])
        activities = TemporalActivities(f.backend)
        client = await self._client()
        queue = "ares-loss-" + id4()
        attempts, grants = [], []

        @activity.defn(name="ares.admit.v1")
        def interrupted_admission(request: dict) -> None:
            activities.admit(request)
            grants.append(request["operation_id"])
            # Model exhausted activity retries / a final failed response. The
            # owner has already committed RUNNING. The workflow must observe it.
            raise ApplicationError("synthetic lost admission response", non_retryable=True)

        @activity.defn(name="ares.tick.v1")
        def interrupted_tick(request: dict) -> str:
            result = activities.tick(request)
            attempts.append(request["operation_id"])
            if len(attempts) == 1:
                # A committed nonterminal bounded tick loses its response. The
                # workflow must reconcile by read-only receipt, not run it again.
                if f.backend.observe(f.ref)["state"] != "RUNNING":
                    raise AssertionError("fixture must yield at tick boundary")
                raise ApplicationError("synthetic lost response")
            return result

        with ThreadPoolExecutor(max_workers=4) as executor:
            async with Worker(client, task_queue=queue, workflows=[ResearchWorkflow],
                              activities=[activities.observe, interrupted_admission, interrupted_tick,
                                          activities.tick_status], activity_executor=executor):
                handle = await notify_task(client, f.ref, task_queue=queue)
                result = await asyncio.wait_for(handle.result(), timeout=45)
        self.assertEqual(result["state"], "SUCCEEDED")
        self.assertEqual(len(grants), 1)
        self.assertEqual(len(attempts), 2)
        self.assertEqual(len(set(attempts)), 2)
        self.assertEqual(f.calls, 2)
        self.assertEqual(f.gateway.calls, 5)
        await Replayer(workflows=[ResearchWorkflow]).replay_workflow(await handle.fetch_history())


if __name__ == "__main__":
    unittest.main()
