"""One opt-in path across *all three* actual infrastructure adapters and F05.

A trusted in-process coordinator creates a task from the confirmed research
receipt; this is not a continuous service that subscribes to task-created facts.
"""
import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from copy import deepcopy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import unittest
from uuid import uuid4

from ares_core.contracts import content_digest, digest_bytes
from ares_core.domains import DomainTools, baseline_examples, baseline_rules, evaluate, validate_rules
from ares_core.engine import AgentEngine
from ares_core.engine_fixture import FixturePolicy, ScriptedGateway
from ares_core.engine_types import Decision, ToolCall
from ares_core.gateway import ModelGateway
from ares_core.nats_transport import DeliveryPolicy, InboxConsumer, JetStreamTransport, OutboxPublisher, ScopedRoute
from ares_core.orchestration import LocalWorkflow
from ares_core.scheduler import Scheduler
from ares_core.temporal_adapter import ActivityBackend, Binding

VECTORS = Path(__file__).resolve().parents[1] / "schemas/f01/fixtures/contract-vectors.json"
ENV = ("ARES_TEST_POSTGRES_DSN", "ARES_TEST_NATS_URL", "TEMPORAL_ADDRESS")


def uid():
    return str(uuid4())


@unittest.skipUnless(all(os.environ.get(k) for k in ENV), "requires isolated PostgreSQL, NATS, Temporal")
class CrossServicePilot(unittest.IsolatedAsyncioTestCase):
    async def test_research_broker_receipt_temporal_domain_check(self):
        import nats
        import psycopg
        from psycopg import sql
        from temporalio.client import Client
        from temporalio.worker import Worker
        from ares_core.postgres import PostgreSQLStateStore, migrate_postgres
        from ares_core.temporal_workflow import ResearchWorkflow, TemporalActivities, notify_task

        dsn = os.environ[ENV[0]]
        schema = "ares_test_" + uuid4().hex
        def cleanup():
            with psycopg.connect(dsn, autocommit=True) as db:
                db.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))
        self.addCleanup(cleanup)
        migrate_postgres(dsn, schema=schema)
        pg = self.enterContext(PostgreSQLStateStore(dsn, schema=schema))
        nc = await nats.connect(os.environ[ENV[1]], connect_timeout=2, allow_reconnect=False)
        self.addAsyncCleanup(nc.close)
        js = nc.jetstream(timeout=2)
        vectors = json.loads(VECTORS.read_text())
        cmd, principal = vectors["examples"]["research.create"], vectors["examples"]["Principal"]
        scope = cmd["scope"]
        subm = pg.session(scope, principal)
        owner = pg.session(scope, uid(), roles=("owner",))
        route = ScopedRoute(scope, "command", "in-" + uuid4().hex,
                            producer_id=cmd["producer_id"], principal=principal)
        event_route = ScopedRoute(scope, "event", "out-" + uuid4().hex)
        policy = DeliveryPolicy(ack_wait=5, io_timeout=2, fetch_timeout=2,
                                duplicate_window=10, max_age=120)
        transport = JetStreamTransport(js, route, policy)
        events = JetStreamTransport(js, event_route, policy)
        async def remove_streams():
            for stream in (route.stream, route.reject_stream, event_route.stream, event_route.reject_stream):
                try:
                    await js.delete_stream(stream)
                except Exception:
                    pass
        self.addAsyncCleanup(remove_streams)
        await transport.ensure()
        await events.ensure()
        sub = await transport.bind("pilot")
        receiver = InboxConsumer(transport, subm, durable="pilot")
        await transport.publish_envelope(cmd)
        self.assertEqual((await receiver.poll_once(sub)).outcome, "committed")
        duplicate = deepcopy(cmd)
        duplicate["message_id"] = uid()
        await transport.publish_envelope(duplicate)
        self.assertEqual((await receiver.poll_once(sub)).outcome, "committed")
        research = subm.operation_result(cmd["operation_id"])
        self.assertEqual(research["revision"], 1)
        self.assertEqual(len(owner.list_outbox()), 1)
        self.assertEqual((await OutboxPublisher(events).publish_pending(owner)).published, 1)
        self.assertEqual((await js.stream_info(event_route.stream)).state.messages, 1)
        records = vectors["raw_synthetic_fixture"]["records"]
        self.assertEqual(digest_bytes(("\n".join(records) + "\n").encode()),
                         research["input_set"]["version"]["content_digest"])
        rules, examples = baseline_rules(), baseline_examples()
        # Materialize a scoped copy of the distributed example suite: raw
        # records, independent expected outcomes, example IDs do not change.
        for example in examples:
            example["scope"] = deepcopy(scope)
        report = validate_rules(rules, examples)
        self.assertTrue(report["passed"])

        clock = lambda: datetime(2026, 3, 10, 10, 16, tzinfo=timezone.utc)
        scheduler = Scheduler(owner, {"research": 1}, clock=clock)
        workflow = LocalWorkflow(owner, scheduler, ModelGateway(owner, scheduler, providers={}))
        ref = {"entity": {"kind": "research", "id": research["research_id"], "scope": scope}, "revision": 1}
        client = await Client.connect(os.environ[ENV[2]],
                                      namespace=os.environ.get("TEMPORAL_NAMESPACE", "default"))
        completed = []
        for domain_name, group in (("parser", "parsers"), ("normalization", "normalizers"),
                                   ("taxonomy", "taxonomies")):
            with self.subTest(domain=domain_name):
                domain = DomainTools(scope, domain_name, rules.to_dict()[group][0]["id"], rules, examples)
                # Scripted decisions, not a real model or a claim that the candidate is
                # already published. Engine runs the domain-owned tool and validator.
                scripted = ScriptedGateway([Decision.tools(ToolCall("validate.rule", {})),
                                            Decision.finish(domain.candidate_ref)])
                domain_policy = FixturePolicy(scope)
                domain_policy.permissions |= {"tool.validate"}
                binding = Binding(workflow,
                                  lambda task, admission: AgentEngine(owner, domain, scripted,
                                                                     policy=domain_policy),
                                  owner.principal_id, ttl_seconds=60)
                backend = ActivityBackend(lambda task_ref: nullcontext(binding))
                # Exact candidate, suite, and full dependency snapshot are the three
                # input refs. Each task also points to the committed F01 research.
                task = owner.create_task(uid(), owner_domain=domain_name, kind="validate_rule", operation_id=uid(),
                                         research_ref=ref, trigger_ref=ref, input_refs=domain.task_inputs,
                                         goal_criteria=domain.goal_criteria)
                owner.transition_task(task["task_id"], "READY", expected_revision=task["revision"], operation_id=uid())
                task_ref = {"kind": "task", "id": task["task_id"], "scope": scope}
                activities = TemporalActivities(backend)
                queue = "ares-pilot-" + uuid4().hex
                with ThreadPoolExecutor(max_workers=4) as executor:
                    async with Worker(client, task_queue=queue, workflows=[ResearchWorkflow],
                                      activities=[activities.observe, activities.admit, activities.tick, activities.tick_status],
                                      activity_executor=executor):
                        handle = await notify_task(client, task_ref, task_queue=queue)
                        try:
                            result = await asyncio.wait_for(handle.result(), timeout=45)
                        except BaseException:
                            await handle.cancel()
                            raise
                self.assertEqual(result["state"], "SUCCEEDED")
                with PostgreSQLStateStore(dsn, schema=schema) as reopened:
                    readback = reopened.session(scope, owner.principal_id)
                    current = readback.get_task(task["task_id"])
                    self.assertEqual(current["state"], "SUCCEEDED")
                    self.assertEqual(current["result_refs"], [domain.candidate_ref])
                    self.assertEqual(current["research_ref"], ref)
                    self.assertEqual(readback.list_pending_effects(task["task_id"]), [])
                    checkpoint = readback.get_checkpoint(task["task_id"])["checkpoint"]
                    self.assertEqual(checkpoint["model_calls"], 2)
                    self.assertEqual(checkpoint["tool_calls"], 1)
                self.assertEqual(scripted.calls, 2)
                completed.append(domain_name)
        self.assertEqual(completed, ["parser", "normalization", "taxonomy"])
        output = [evaluate(rules, raw, scope, "synthetic.audit", uid()) for raw in records]
        self.assertEqual([x["event"] is not None for x in output], [True, True, False, False])
        await sub.unsubscribe()
