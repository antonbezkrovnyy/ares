"""F01/F02 JetStream bridge: transport, never a business-state authority.

Configuration and session factories are trusted deployment boundaries. NATS
credentials/subject ACLs must bind the command route to its authenticated
producer; MessageEnvelope.producer_id is a claim, not authentication.
No network action runs inside the owner transaction.
"""
from __future__ import annotations

import asyncio
import math
import re
from dataclasses import dataclass
from typing import Any, Mapping, Protocol

from .contracts import (
    ContractError, MAX_WIRE_BYTES, canonical_json, content_digest, envelope_digest,
    load_json, validate_contract, validate_envelope, validate_scope,
)
from .contracts_schema import ERRORS
from .state import StateError


class TransportError(Exception):
    """Safe error without subject, message content, or client error body."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


class OutboxPort(Protocol):
    scope: dict

    def list_outbox(self, *, pending_only: bool = False) -> list[dict]: ...
    def authorize_outbox_publish(self, event_id: str) -> None: ...
    def mark_outbox_published(self, event_id: str) -> None: ...


class InboxPort(Protocol):
    scope: dict

    def apply_envelope(self, envelope: dict) -> dict: ...


@dataclass(frozen=True, init=False)
class ScopedRoute:
    """An isolated route for a scope and deployment-chosen channel.

    Both publisher and consumer need the same route. A command route must be
    dedicated to one authenticated producer/role (enforced by an external ACL).
    The hash avoids embedding tenant IDs in names, but is not authorization.
    """

    _scope: bytes
    kind: str
    channel: str
    producer_id: str | None
    _principal: bytes | None

    def __init__(self, scope: Mapping[str, Any], kind: str, channel: str,
                 *, producer_id: str | None = None, principal: Mapping[str, Any] | None = None):
        scope_wire = validate_scope(dict(scope))
        if (kind not in {'command', 'event'} or not isinstance(channel, str)
                or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', channel)
                or (kind == 'command' and (producer_id is None or principal is None))
                or (producer_id is not None and (not isinstance(producer_id, str)
                    or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}', producer_id)))):
            raise TransportError('transport.config_invalid')
        principal_wire = validate_contract('Principal', dict(principal)) if principal is not None else None
        if principal_wire is not None and principal_wire['scope'] != scope_wire:
            raise TransportError('scope.denied')
        object.__setattr__(self, '_principal', canonical_json(principal_wire) if principal_wire is not None else None)
        object.__setattr__(self, '_scope', canonical_json(scope_wire))
        object.__setattr__(self, 'kind', kind)
        object.__setattr__(self, 'channel', channel)
        object.__setattr__(self, 'producer_id', producer_id)

    @property
    def scope(self) -> dict:
        return load_json(self._scope)

    @property
    def principal(self) -> dict | None:
        return load_json(self._principal) if self._principal is not None else None

    @property
    def key(self) -> str:
        return content_digest({'scope': self.scope, 'kind': self.kind,
                               'channel': self.channel, 'producer_id': self.producer_id,
                               'principal': self.principal})

    @property
    def stream(self) -> str:
        return 'ARES_DATA_' + self.key

    @property
    def reject_stream(self) -> str:
        return 'ARES_REJECT_' + self.key

    @property
    def prefix(self) -> str:
        return 'ares.v1.' + self.key

    @property
    def filter_subject(self) -> str:
        return self.prefix + '.data.>'

    @property
    def reject_subject(self) -> str:
        return self.prefix + '.reject'

    def subject(self, envelope: dict) -> str:
        if envelope['scope'] != self.scope:
            raise TransportError('scope.denied')
        if envelope['kind'] != self.kind:
            raise TransportError('schema.unsupported')
        if self.producer_id is not None and envelope['producer_id'] != self.producer_id:
            raise TransportError('policy.denied')
        return self.prefix + '.data.' + envelope['message_type']


@dataclass(frozen=True)
class DeliveryPolicy:
    # Bounded control-plane streams, NOT raw telemetry retention settings.
    max_messages: int = 100_000
    max_bytes: int = 128 * 1024 * 1024
    max_message_bytes: int = 512 * 1024
    max_age: float = 7 * 24 * 3600
    duplicate_window: float = 120
    replicas: int = 1
    ack_wait: float = 30
    max_deliver: int = 5
    max_ack_pending: int = 32
    max_consumers: int = 32
    max_waiting: int = 32
    retry_delay: float = 1
    max_retry_delay: float = 60
    io_timeout: float = 5
    fetch_timeout: float = 1

    def __post_init__(self):
        ints = (self.max_messages, self.max_bytes, self.max_message_bytes, self.replicas,
                self.max_deliver, self.max_ack_pending, self.max_consumers, self.max_waiting)
        seconds = (self.max_age, self.duplicate_window, self.ack_wait, self.retry_delay,
                   self.max_retry_delay, self.io_timeout, self.fetch_timeout)
        if (any(type(v) is not int or not 0 < v <= 2**63 - 1 for v in ints)
                or any(type(v) not in (int, float) or not math.isfinite(v) or not 0 < v <= 10**9
                       for v in seconds)
                or not 512 <= self.max_message_bytes <= min(MAX_WIRE_BYTES, self.max_bytes)
                or not self.duplicate_window <= self.max_age
                or not self.ack_wait < self.max_age
                or not self.retry_delay <= self.max_retry_delay < self.max_age
                or not 1 <= self.replicas <= 5
                or not 1 <= self.max_deliver <= 1000
                or not self.io_timeout < self.ack_wait):
            raise TransportError('transport.config_invalid')

    def delay(self, delivery: int) -> float:
        return min(self.max_retry_delay, self.retry_delay * (2 ** min(max(delivery - 1, 0), 30)))


@dataclass(frozen=True)
class PublishReport:
    published: int
    skipped_local: int
    failed: int
    failure_reason: str | None = None


@dataclass(frozen=True)
class ConsumeReport:
    outcome: str   # idle, committed, rejected, exhausted, retry, unconfirmed
    reason: str | None = None


class JetStreamTransport:
    """Operate on a nats-py JetStreamContext (or a protocol-compatible test fake)."""

    def __init__(self, js: Any, route: ScopedRoute, policy: DeliveryPolicy | None = None):
        self.js, self.route = js, route
        self.policy = policy or DeliveryPolicy()

    async def _bounded(self, awaitable):
        return await asyncio.wait_for(awaitable, self.policy.io_timeout)

    def _stream_spec(self, *, reject: bool) -> dict:
        return {
            'name': self.route.reject_stream if reject else self.route.stream,
            'subjects': [self.route.reject_subject if reject else self.route.filter_subject],
            'retention': 'limits', 'storage': 'file', 'discard': 'new',
            'max_msgs': self.policy.max_messages, 'max_bytes': self.policy.max_bytes,
            'max_age': self.policy.max_age,
            'max_msg_size': self.policy.max_message_bytes,
            'duplicate_window': self.policy.duplicate_window,
            'num_replicas': self.policy.replicas, 'no_ack': False,
            'max_consumers': self.policy.max_consumers, 'max_msgs_per_subject': -1,
            'discard_new_per_subject': False, 'deny_delete': True, 'deny_purge': True,
            'allow_rollup_hdrs': False, 'sealed': False,
        }

    @staticmethod
    def _compare(config: Any, expected: dict) -> None:
        if any(getattr(config, field, None) != value for field, value in expected.items()):
            raise TransportError('transport.config_mismatch')

    async def ensure(self) -> None:
        """Create absent streams; never silently modify or purge existing streams."""
        from nats.js.api import StreamConfig
        from nats.js.errors import NotFoundError

        for reject in (False, True):
            spec = self._stream_spec(reject=reject)
            try:
                try:
                    info = await self._bounded(self.js.stream_info(spec['name']))
                except NotFoundError:
                    await self._bounded(self.js.add_stream(config=StreamConfig(**spec)))
                    info = await self._bounded(self.js.stream_info(spec['name']))
                self._compare(info.config, spec)
                if any(getattr(info.config, field, None) for field in (
                        'mirror', 'sources', 'republish', 'subject_transform', 'allow_msg_ttl')):
                    raise TransportError('transport.config_mismatch')
            except TransportError:
                raise
            except Exception:
                raise TransportError('transport.unavailable') from None

    async def bind(self, durable: str):
        """Bind an explicit-ACK pull durable with exact route filter and bounded delivery."""
        from nats.js.api import ConsumerConfig
        from nats.js.errors import NotFoundError

        if not isinstance(durable, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', durable):
            raise TransportError('transport.config_invalid')
        expected = {
            'durable_name': durable, 'filter_subject': self.route.filter_subject,
            'ack_policy': 'explicit', 'deliver_policy': 'all', 'replay_policy': 'instant',
            'ack_wait': self.policy.ack_wait, 'max_deliver': self.policy.max_deliver,
            'max_ack_pending': self.policy.max_ack_pending,
            'max_waiting': self.policy.max_waiting,
        }
        try:
            try:
                info = await self._bounded(self.js.consumer_info(self.route.stream, durable))
            except NotFoundError:
                await self._bounded(self.js.add_consumer(self.route.stream, config=ConsumerConfig(**expected)))
                info = await self._bounded(self.js.consumer_info(self.route.stream, durable))
            self._compare(info.config, expected)
            # Existing push or multi-filter consumers are not interchangeable.
            if (getattr(info.config, 'deliver_subject', None)
                    or getattr(info.config, 'filter_subjects', None)
                    or getattr(info.config, 'backoff', None)
                    or getattr(info.config, 'inactive_threshold', None)
                    or getattr(info.config, 'headers_only', None)
                    or getattr(info.config, 'mem_storage', None)
                    or getattr(info.config, 'num_replicas', None) not in (0, None, self.policy.replicas)):
                raise TransportError('transport.config_mismatch')
            return await self._bounded(self.js.pull_subscribe(
                self.route.filter_subject, durable=durable, stream=self.route.stream))
        except TransportError:
            raise
        except Exception:
            raise TransportError('transport.unavailable') from None

    async def _publish(self, subject: str, stream: str, data: bytes, msg_id: str) -> None:
        if len(data) > self.policy.max_message_bytes:
            raise TransportError('schema.invalid')
        try:
            ack = await self._bounded(self.js.publish(
                subject, data, timeout=self.policy.io_timeout,
                headers={'Nats-Msg-Id': msg_id, 'Nats-Expected-Stream': stream}))
            if getattr(ack, 'stream', None) != stream or not (
                    type(getattr(ack, 'seq', None)) is int and ack.seq > 0):
                raise TransportError('transport.publish_unconfirmed')
        except TransportError:
            raise
        except Exception:
            raise TransportError('transport.publish_unconfirmed') from None

    async def publish_envelope(self, envelope: dict) -> None:
        try:
            env = validate_envelope(envelope)
        except ContractError as exc:
            raise TransportError(exc.code) from None
        subject = self.route.subject(env)
        # Dedup identical immutable bytes within broker window. Different bytes at
        # the same ID MUST reach the inbox so the owner can detect its conflict.
        dedup = content_digest({'route': self.route.key, 'message_id': env['message_id'],
                                'digest': envelope_digest(env)})
        await self._publish(subject, self.route.stream, canonical_json(env), dedup)

    async def reject(self, sequence: int, durable: str, reason: str, *, exhausted: bool) -> None:
        """Persist a bounded diagnostic, not the message or unauthorized scope."""
        diag = {'stream_sequence': sequence, 'consumer': durable,
                'reason_code': reason, 'exhausted': exhausted}
        dedup = content_digest({'route': self.route.key, 'diagnostic': diag})
        await self._publish(self.route.reject_subject, self.route.reject_stream,
                            canonical_json(diag), dedup)


class OutboxPublisher:
    def __init__(self, transport: JetStreamTransport):
        if transport.route.kind != 'event':
            raise TransportError('transport.config_invalid')
        self.transport = transport

    async def publish_pending(self, session: OutboxPort, *, limit: int = 100) -> PublishReport:
        if session.scope != self.transport.route.scope:
            raise TransportError('scope.denied')
        if type(limit) is not int or not 1 <= limit <= 1_000:
            raise TransportError('transport.config_invalid')
        wire_query = getattr(session, 'list_wire_outbox', None)
        rows = (await asyncio.to_thread(wire_query, limit=limit) if callable(wire_query)
                else await asyncio.to_thread(session.list_outbox, pending_only=True))
        published = skipped = failed = 0
        failure_reason = None
        for row in rows:
            env = row.get('envelope')
            if env is None:
                skipped += 1
                continue  # internal ledger entries are NOT wire messages
            if published + failed >= limit:
                break
            try:
                env = validate_envelope(env)
                if (row['event_id'] != env['message_id']
                        or row['operation_id'] != env['operation_id']
                        or row['event_type'] != env['message_type']
                        or row['subject'] != env['subject']
                        or row['revision'] != env['resulting_revision']):
                    raise TransportError('integrity.failed')
                await asyncio.to_thread(session.authorize_outbox_publish, row['event_id'])
                await self.transport.publish_envelope(env)
                # A commit failure after broker ACK leaves the row pending; retry
                # preserves bytes/IDs, and the receiving inbox remains authoritative.
                await asyncio.to_thread(session.mark_outbox_published, row['event_id'])
            except Exception as exc:
                failed += 1
                code = getattr(exc, 'code', None) if isinstance(exc, (ContractError, StateError, TransportError)) else None
                failure_reason = code if code in ERRORS or code in {
                    'state.not_found', 'storage.unavailable', 'transport.publish_unconfirmed',
                    'transport.unavailable', 'transport.config_invalid'} else 'transport.transient'
                break  # bounded retry by caller; do not leapfrog a failed event
            published += 1
        return PublishReport(published, skipped, failed, failure_reason)


_TERMINAL = frozenset({
    'schema.invalid', 'schema.unsupported', 'scope.denied', 'policy.denied',
    'operation.key_conflict', 'revision.conflict', 'executor.stale_epoch',
    'integrity.failed', 'state.not_found', 'state.transition', 'validation.failed',
    'artifact.stale_validation', 'dependency.cycle', 'input.expired',
})


class InboxConsumer:
    """Apply via trusted owner session; ACK only after commit or durable rejection.

    For F02 the session accepts research commands only. Other consumers can
    implement InboxPort, provided apply_envelope is durable and idempotent.
    """

    def __init__(self, transport: JetStreamTransport, session: InboxPort, *, durable: str,
                 allowed_types: tuple[str, ...] = ('research.create', 'research.revise')):
        if session.scope != transport.route.scope:
            raise TransportError('scope.denied')
        if not isinstance(durable, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', durable):
            raise TransportError('transport.config_invalid')
        self.transport, self.session, self.durable = transport, session, durable
        self.allowed_types = frozenset(allowed_types)
        # F02 command principal comes from a trusted session, not the message.
        if transport.route.kind == 'command' and getattr(session, 'principal', None) != transport.route.principal:
            raise TransportError('policy.denied')

    async def poll_once(self, subscription) -> ConsumeReport:
        try:
            messages = await asyncio.wait_for(
                subscription.fetch(1, timeout=self.transport.policy.fetch_timeout),
                self.transport.policy.fetch_timeout + self.transport.policy.io_timeout)
        except Exception as exc:
            # nats.errors.TimeoutError and nats.js.errors.FetchTimeoutError are
            # empty pulls; network and server errors are distinguishable failures.
            if isinstance(exc, TimeoutError) or type(exc).__name__ in {'TimeoutError', 'FetchTimeoutError'}:
                return ConsumeReport('idle')
            raise TransportError('transport.unavailable') from None
        if not messages:
            return ConsumeReport('idle')
        if len(messages) != 1:
            raise TransportError('transport.protocol_error')
        return await self.consume(messages[0])

    async def consume(self, msg) -> ConsumeReport:
        try:
            meta = msg.metadata
            sequence, delivery = meta.sequence.stream, meta.num_delivered
            if (meta.stream != self.transport.route.stream or meta.consumer != self.durable
                    or type(sequence) is not int or sequence < 1
                    or type(delivery) is not int or delivery < 1):
                raise ValueError
        except Exception:
            raise TransportError('transport.protocol_error') from None

        try:
            if type(msg.data) is not bytes or len(msg.data) > self.transport.policy.max_message_bytes:
                raise TransportError('schema.invalid')
            envelope = validate_envelope(load_json(msg.data))
            if msg.subject != self.transport.route.subject(envelope):
                raise TransportError('integrity.failed')
            if envelope['message_type'] not in self.allowed_types:
                raise TransportError('schema.unsupported')
            await asyncio.to_thread(self.session.apply_envelope, envelope)
        except (ContractError, StateError, TransportError) as exc:
            code = exc.code
            if code in _TERMINAL:
                return await self._reject(msg, sequence, code, exhausted=False)
            return await self._retry(msg, sequence, delivery, code if code in ERRORS else 'transport.transient')
        except Exception:
            return await self._retry(msg, sequence, delivery, 'transport.transient')
        return await self._ack(msg, 'committed')

    async def _ack(self, msg, outcome: str, reason: str | None = None) -> ConsumeReport:
        try:
            await self.transport._bounded(msg.ack_sync(timeout=self.transport.policy.io_timeout))
        except Exception:
            # The consumer may be redelivered even after commit; no local rollback.
            return ConsumeReport('unconfirmed', 'transport.transient')
        return ConsumeReport(outcome, reason)

    async def _reject(self, msg, sequence: int, code: str, *, exhausted: bool) -> ConsumeReport:
        try:
            await self.transport.reject(sequence, self.durable, code, exhausted=exhausted)
        except Exception:
            # Never acknowledge a rejected message whose durable diagnostic is
            # unconfirmed. Final-attempt failure requires operator/advisory recovery.
            return ConsumeReport('unconfirmed', 'transport.transient')
        return await self._ack(msg, 'exhausted' if exhausted else 'rejected', code)

    async def _retry(self, msg, sequence: int, delivery: int, code: str) -> ConsumeReport:
        if delivery >= self.transport.policy.max_deliver:
            return await self._reject(msg, sequence, code, exhausted=True)
        try:
            await self.transport._bounded(msg.nak(delay=self.transport.policy.delay(delivery)))
        except Exception:
            return ConsumeReport('unconfirmed', 'transport.transient')
        return ConsumeReport('retry', code)
