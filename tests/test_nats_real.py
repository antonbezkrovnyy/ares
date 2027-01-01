"""Opt-in isolated JetStream integration. Requires nats-server with JetStream."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4

from ares_core.nats_transport import (
    DeliveryPolicy, InboxConsumer, JetStreamTransport, OutboxPublisher, ScopedRoute,
    TransportError,
)
from ares_core.state import SQLiteStateStore
from test_nats_transport import fixtures


@unittest.skipUnless(os.environ.get('ARES_TEST_NATS_URL'), 'ARES_TEST_NATS_URL is not configured')
class RealNatsIntegration(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        import nats

        self.nc = await nats.connect(os.environ['ARES_TEST_NATS_URL'], connect_timeout=2,
                                     allow_reconnect=False)
        self.js = self.nc.jetstream(timeout=2)
        self.temp = TemporaryDirectory()
        self.path = Path(self.temp.name) / 'state'
        self.store = SQLiteStateStore(self.path)
        self.cmd, self.principal = fixtures()
        self.scope = self.cmd['scope']
        self.session = self.store.session(self.scope, self.principal)
        self.publisher_session = self.store.session(self.scope, str(uuid4()), roles=('owner',))
        suffix = uuid4().hex
        self.command_route = ScopedRoute(self.scope, 'command', 'in-' + suffix,
                                         producer_id=self.cmd['producer_id'], principal=self.principal)
        self.event_route = ScopedRoute(self.scope, 'event', 'out-' + suffix)
        self.policy = DeliveryPolicy(ack_wait=2, io_timeout=1, fetch_timeout=1,
                                     retry_delay=.1, max_retry_delay=.3, max_deliver=3,
                                     duplicate_window=10, max_age=100)
        self.transport = JetStreamTransport(self.js, self.command_route, self.policy)
        self.events = JetStreamTransport(self.js, self.event_route, self.policy)
        self.durable = 'test-owner'

    async def asyncTearDown(self):
        if hasattr(self, 'command_route'):
            for route in (self.command_route, self.event_route):
                for stream in (route.stream, route.reject_stream):
                    try:
                        await self.js.delete_stream(stream)
                    except Exception:
                        pass
        if hasattr(self, 'nc'):
            await self.nc.close()
        if hasattr(self, 'store'):
            self.store.close()
            self.temp.cleanup()

    async def test_actual_ack_dedupe_redelivery_and_outbox(self):
        await self.transport.ensure()
        await self.transport.ensure()  # provision idempotently, no update
        await self.events.ensure()
        sub = await self.transport.bind(self.durable)
        await self.transport.publish_envelope(self.cmd)
        await self.transport.publish_envelope(self.cmd)
        info = await self.js.stream_info(self.command_route.stream)
        self.assertEqual(info.state.messages, 1)
        first = (await sub.fetch(1, timeout=2))[0]
        # Simulated worker stop after DB commit before transport ACK.
        self.session.apply_envelope(self.cmd)
        self.assertEqual(first.metadata.num_delivered, 1)
        await sub.unsubscribe()
        with SQLiteStateStore(self.path) as restarted:
            consumer = InboxConsumer(self.transport, restarted.session(self.scope, self.principal),
                                     durable=self.durable)
            sub = await self.transport.bind(self.durable)
            redelivered = (await sub.fetch(1, timeout=4))[0]
            self.assertGreaterEqual(redelivered.metadata.num_delivered, 2)
            self.assertEqual((await consumer.consume(redelivered)).outcome, 'committed')
            self.assertEqual(len(restarted.session(self.scope, self.principal).list_outbox()), 1)
            changed = deepcopy(self.cmd)
            changed['payload']['data']['input_count'] += 1
            await self.transport.publish_envelope(changed)
            result = await consumer.poll_once(sub)
            self.assertEqual(result.outcome, 'rejected')
            self.assertEqual(result.reason, 'integrity.failed')
            info = await self.js.stream_info(self.command_route.reject_stream)
            self.assertEqual(info.state.messages, 1)
        result = await OutboxPublisher(self.events).publish_pending(self.publisher_session)
        self.assertEqual(result.published, 1)
        self.assertFalse(self.publisher_session.list_outbox(pending_only=True))
        self.assertEqual((await self.js.stream_info(self.event_route.stream)).state.messages, 1)
        consumer_info = await self.js.consumer_info(self.command_route.stream, self.durable)
        self.assertEqual(consumer_info.num_ack_pending, 0)
        await sub.unsubscribe()

    async def test_full_stream_rejects_next_publish_keeps_durable_pending(self):
        events = JetStreamTransport(self.js, self.event_route, replace(self.policy, max_messages=1))
        await events.ensure()
        for _ in range(2):
            self.publisher_session.create_task(str(uuid4()), owner_domain='parser', kind='fixture',
                                               operation_id=str(uuid4()))
        report = await OutboxPublisher(events).publish_pending(self.publisher_session)
        self.assertEqual((report.published, report.failed), (1, 1))
        self.assertEqual((await self.js.stream_info(self.event_route.stream)).state.messages, 1)
        self.assertEqual(len(self.publisher_session.list_wire_outbox(limit=10)), 1)

    async def test_reject_misconfigured_durable_without_mutating(self):
        await self.transport.ensure()
        await self.transport.bind(self.durable)
        alternative = JetStreamTransport(
            self.js, self.command_route,
            DeliveryPolicy(ack_wait=2, io_timeout=1, fetch_timeout=1,
                           max_deliver=4, duplicate_window=10, max_age=100))
        with self.assertRaises(TransportError) as err:
            await alternative.bind(self.durable)
        self.assertEqual(err.exception.code, 'transport.config_mismatch')
        info = await self.js.consumer_info(self.command_route.stream, self.durable)
        self.assertEqual(info.config.max_deliver, 3)


if __name__ == '__main__':
    unittest.main()
