"""Offline contract and failure tests; no claim of broker integration."""
from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from uuid import uuid4

from ares_core.contracts import canonical_json
from ares_core.nats_transport import (
    ConsumeReport, DeliveryPolicy, InboxConsumer, JetStreamTransport, OutboxPublisher,
    ScopedRoute, TransportError,
)
from ares_core.state import SQLiteStateStore


def fixtures():
    path = Path(__file__).resolve().parents[1] / 'schemas/f01/fixtures/contract-vectors.json'
    values = json.loads(path.read_text())['examples']
    return values['research.create'], values['Principal']


class FakeJetStream:
    """Simulates broker dedup and ambiguous publish; doesn't implement storage/retention."""
    def __init__(self):
        self.messages = []
        self.ids = {}
        self.fail_before = False
        self.fail_after = False
        self.wrong_stream = False

    async def publish(self, subject, data, *, timeout, headers):
        if self.fail_before:
            raise TimeoutError
        key = (headers['Nats-Expected-Stream'], headers['Nats-Msg-Id'])
        duplicate = key in self.ids
        if not duplicate:
            self.ids[key] = len(self.messages) + 1
            self.messages.append((subject, data, headers))
        if self.fail_after:
            raise TimeoutError
        return SimpleNamespace(stream='wrong' if self.wrong_stream else key[0],
                               seq=self.ids[key], duplicate=duplicate)


class FakeMessage:
    def __init__(self, route, envelope=None, *, data=None, subject=None, delivery=1,
                 sequence=1, ack_lost=False):
        self.subject = subject if subject is not None else route.subject(envelope)
        self.data = data if data is not None else canonical_json(envelope)
        self.metadata = SimpleNamespace(
            stream=route.stream, consumer='receiver', num_delivered=delivery,
            sequence=SimpleNamespace(stream=sequence))
        self.acks = 0
        self.naks = []
        self.ack_lost = ack_lost

    async def ack_sync(self, *, timeout):
        if self.ack_lost:
            raise TimeoutError
        self.acks += 1

    async def nak(self, *, delay):
        self.naks.append(delay)


class FakeSubscription:
    def __init__(self, value):
        self.value = value

    async def fetch(self, count, *, timeout):
        if isinstance(self.value, Exception):
            raise self.value
        return self.value


class NatsTransportTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'db'
        self.store = SQLiteStateStore(self.path)
        self.addCleanup(self.store.close)
        self.cmd, self.principal = fixtures()
        self.scope = self.cmd['scope']
        self.session = self.store.session(self.scope, self.principal)
        self.publish_session = self.store.session(self.scope, '00000000-0000-4000-8000-000000000042',
                                                  roles=('owner',))
        self.command_route = ScopedRoute(self.scope, 'command', 'control-in',
                                         producer_id=self.cmd['producer_id'], principal=self.principal)
        self.event_route = ScopedRoute(self.scope, 'event', 'control-out')
        self.js = FakeJetStream()
        self.transport = JetStreamTransport(self.js, self.command_route)
        self.consumer = InboxConsumer(self.transport, self.session, durable='receiver')
        self.publisher = OutboxPublisher(JetStreamTransport(self.js, self.event_route))

    async def test_publish_immutable_dedupe_does_not_mask_conflicting_message(self):
        await self.transport.publish_envelope(self.cmd)
        await self.transport.publish_envelope(deepcopy(self.cmd))
        self.assertEqual(len(self.js.messages), 1)
        changed = deepcopy(self.cmd)
        changed['payload']['data']['input_count'] += 1
        await self.transport.publish_envelope(changed)
        self.assertEqual(len(self.js.messages), 2)
        for index, raw in enumerate(list(self.js.messages), 1):
            report = await self.consumer.consume(FakeMessage(
                self.command_route, data=raw[1], subject=raw[0], sequence=index))
            self.assertEqual(report.outcome, 'committed' if index == 1 else 'rejected')
        self.assertEqual(len(self.session.list_outbox()), 1)
        self.assertEqual(json.loads(self.js.messages[-1][1])['reason_code'], 'integrity.failed')

    async def test_commit_then_ack_loss_then_restart_exact_and_semantic_replay(self):
        first = FakeMessage(self.command_route, self.cmd, ack_lost=True)
        self.assertEqual((await self.consumer.consume(first)).outcome, 'unconfirmed')
        self.assertEqual(first.acks, 0)
        result = self.session.operation_result(self.cmd['operation_id'])
        with SQLiteStateStore(self.path) as restarted:
            session = restarted.session(self.scope, self.principal)
            receiver = InboxConsumer(self.transport, session, durable='receiver')
            repeat = FakeMessage(self.command_route, self.cmd, delivery=2)
            self.assertEqual((await receiver.consume(repeat)).outcome, 'committed')
            self.assertEqual(repeat.acks, 1)
            semantic = deepcopy(self.cmd)
            semantic['message_id'] = str(uuid4())
            third = FakeMessage(self.command_route, semantic, sequence=2)
            self.assertEqual((await receiver.consume(third)).outcome, 'committed')
            self.assertEqual(session.operation_result(self.cmd['operation_id']), result)
            self.assertEqual(len(session.list_outbox()), 1)

    async def test_publish_ack_loss_then_restart_and_same_wire_bytes(self):
        self.session.apply_envelope(self.cmd)
        self.js.fail_after = True
        report = await self.publisher.publish_pending(self.publish_session)
        self.assertEqual((report.published, report.failed), (0, 1))
        self.assertEqual(len(self.publish_session.list_outbox(pending_only=True)), 1)
        self.js.fail_after = False
        with SQLiteStateStore(self.path) as restarted:
            session = restarted.session(self.scope, self.publish_session.principal)
            # The simulated restarted publisher reads the same durable outbox.
            report = await OutboxPublisher(JetStreamTransport(self.js, self.event_route)).publish_pending(session)
            self.assertEqual((report.published, report.failed), (1, 0))
            self.assertFalse(session.list_outbox(pending_only=True))
        self.assertEqual(len(self.js.messages), 1)

    async def test_wrong_stream_ack_never_marks_published(self):
        self.session.apply_envelope(self.cmd)
        self.js.wrong_stream = True
        report = await self.publisher.publish_pending(self.publish_session)
        self.assertEqual(report.failed, 1)
        self.assertEqual(len(self.publish_session.list_outbox(pending_only=True)), 1)

    async def test_read_is_not_authority_to_publish(self):
        self.session.apply_envelope(self.cmd)
        reader = self.store.session(self.scope, str(uuid4()), roles=('reader',))
        self.assertEqual(len(reader.list_wire_outbox(limit=1)), 1)
        report = await self.publisher.publish_pending(reader)
        self.assertEqual(report.failed, 1)
        self.assertFalse(self.js.messages)

        def policy(principal, action, subject):
            return action != 'outbox.publish'

        with SQLiteStateStore(Path(self.temp.name) / 'deny-publish.db', policy=policy) as store:
            writer = store.session(self.scope, self.principal)
            writer.apply_envelope(self.cmd)
            publisher_session = store.session(self.scope, str(uuid4()), roles=('publisher',))
            report = await self.publisher.publish_pending(publisher_session)
            self.assertEqual(report.failed, 1)
            self.assertFalse(self.js.messages)
            self.assertEqual(len(publisher_session.list_wire_outbox(limit=1)), 1)

    async def test_internal_only_outbox_is_not_published(self):
        self.publish_session.create_task(str(uuid4()), owner_domain='parser', kind='fixture',
                                         operation_id=str(uuid4()))
        # A checkpoint/admission transition may lack a wire schema. Directly use
        # an existing local state operation creating an internal ledger event.
        candidates = self.publish_session.list_outbox()
        with self.publish_session.atomic() as conn:
            conn.execute('UPDATE f02_outbox SET envelope=NULL WHERE event_id=?', (candidates[0]['event_id'],))
        report = await self.publisher.publish_pending(self.publish_session)
        self.assertEqual((report.published, report.skipped_local), (0, 0))
        self.assertEqual(self.publish_session.list_wire_outbox(limit=1), [])
        self.assertEqual(self.js.messages, [])

    async def test_wire_outbox_page_limit_skips_unauthorized_head(self):
        publisher_id, first_id, second_id = str(uuid4()), str(uuid4()), str(uuid4())

        def policy(principal, action, subject):
            return not (principal['principal_id'] == publisher_id and subject
                        and subject['id'] == first_id)

        with SQLiteStateStore(Path(self.temp.name) / 'acl.db', policy=policy) as store:
            writer = store.session(self.scope, str(uuid4()), roles=('owner',))
            for task_id in (first_id, second_id):
                writer.create_task(task_id, owner_domain='parser', kind='fixture',
                                   operation_id=str(uuid4()))
            publisher_session = store.session(self.scope, publisher_id, roles=('publisher',))
            rows = publisher_session.list_wire_outbox(limit=1)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]['subject']['id'], second_id)
            report = await self.publisher.publish_pending(publisher_session, limit=1)
            self.assertEqual(report.published, 1)
            self.assertEqual([row['subject']['id'] for row in writer.list_wire_outbox(limit=1)],
                             [first_id])

    async def test_policy_scope_and_principal_are_trusted_config(self):
        other_scope = {**self.scope, 'tenant_id': str(uuid4())}
        other = deepcopy(self.cmd)
        other['scope'] = other_scope
        other['subject']['scope'] = other_scope
        message = FakeMessage(self.command_route, data=canonical_json(other),
                              subject=self.command_route.subject(self.cmd))
        result = await self.consumer.consume(message)
        self.assertEqual(result, ConsumeReport('rejected', 'scope.denied'))
        self.assertEqual(message.acks, 1)
        self.assertFalse(self.session.list_outbox())
        diag = json.loads(self.js.messages[-1][1])
        self.assertNotIn(other_scope['tenant_id'], str(diag))
        self.assertEqual(set(diag), {'stream_sequence', 'consumer', 'reason_code', 'exhausted'})
        with self.assertRaises(TransportError):
            InboxConsumer(self.transport, self.publish_session, durable='receiver')
        with self.assertRaises(TransportError):
            ScopedRoute(self.scope, 'command', 'unbound', producer_id=self.cmd['producer_id'])
        with self.assertRaises(TransportError):
            await self.transport.publish_envelope(other)
        self.assertNotEqual(self.event_route.stream, ScopedRoute(other_scope, 'event', 'control-out').stream)

    async def test_malformed_unconfirmed_reject_not_acked(self):
        self.js.fail_before = True
        msg = FakeMessage(self.command_route, data=b'{"raw":"sensitive","raw":1}',
                          subject=self.command_route.subject(self.cmd))
        report = await self.consumer.consume(msg)
        self.assertEqual(report.outcome, 'unconfirmed')
        self.assertEqual(msg.acks, 0)
        self.assertFalse(self.js.messages)
        self.js.fail_before = False
        report = await self.consumer.consume(msg)
        self.assertEqual(report, ConsumeReport('rejected', 'schema.invalid'))
        self.assertEqual(msg.acks, 1)
        self.assertNotIn(b'sensitive', self.js.messages[-1][1])

    async def test_retry_delay_and_exhaustion_have_bounded_safe_diagnostic(self):
        class Down:
            scope = self.scope
            principal = self.principal

            def apply_envelope(self, envelope):
                raise RuntimeError('private database error')

        policy = DeliveryPolicy(max_deliver=3, retry_delay=1, max_retry_delay=2)
        receiver = InboxConsumer(JetStreamTransport(self.js, self.command_route, policy), Down(),
                                 durable='receiver')
        for delivery in (1, 2, 3):
            msg = FakeMessage(self.command_route, self.cmd, delivery=delivery)
            report = await receiver.consume(msg)
            if delivery < 3:
                self.assertEqual(report.outcome, 'retry')
                self.assertEqual(msg.naks, [delivery])
                self.assertEqual(msg.acks, 0)
            else:
                self.assertEqual(report.outcome, 'exhausted')
                self.assertEqual(msg.acks, 1)
                self.assertEqual(json.loads(self.js.messages[-1][1])['exhausted'], True)
                self.assertNotIn(b'database error', self.js.messages[-1][1])

    async def test_precommit_crash_retry_then_apply(self):
        class Interrupt:
            scope = self.scope
            principal = self.principal

            def apply_envelope(_, envelope):
                with self.session.atomic():
                    self.session.apply_envelope(envelope)
                    raise RuntimeError('crash before transaction commit')

        receiver = InboxConsumer(self.transport, Interrupt(), durable='receiver')
        first = FakeMessage(self.command_route, self.cmd)
        self.assertEqual((await receiver.consume(first)).outcome, 'retry')
        self.assertFalse(self.session.list_outbox())
        redelivery = FakeMessage(self.command_route, self.cmd, delivery=2)
        self.assertEqual((await self.consumer.consume(redelivery)).outcome, 'committed')
        self.assertEqual(len(self.session.list_outbox()), 1)

    async def test_poll_idle_and_wrong_metadata_fail_closed(self):
        self.assertEqual((await self.consumer.poll_once(FakeSubscription(TimeoutError()))).outcome, 'idle')
        self.assertEqual((await self.consumer.poll_once(FakeSubscription([]))).outcome, 'idle')
        msg = FakeMessage(self.command_route, self.cmd)
        msg.metadata.stream = 'wrong'
        with self.assertRaises(TransportError):
            await self.consumer.consume(msg)
        self.assertEqual(msg.acks, 0)
        self.assertFalse(self.session.list_outbox())

    def test_bounded_file_backed_stream_config(self):
        spec = self.transport._stream_spec(reject=False)
        self.assertEqual(spec['storage'], 'file')
        self.assertEqual(spec['retention'], 'limits')
        self.assertEqual(spec['discard'], 'new')
        self.assertGreater(spec['max_msgs'], 0)
        self.assertGreater(spec['max_age'], spec['duplicate_window'])
        self.assertNotEqual(spec['subjects'], self.transport._stream_spec(reject=True)['subjects'])
        with self.assertRaises(TransportError):
            DeliveryPolicy(max_deliver=0)
        with self.assertRaises(TransportError):
            DeliveryPolicy(max_age=1, duplicate_window=3)


if __name__ == '__main__':
    unittest.main()
