"""ARES F02 local transactional reference, not a PostgreSQL adapter or task queue.

The session boundary accepts an ALREADY authenticated principal; it is not a login API.
Policies are evaluated again on each read/write/replay. Object identity is not authority.
Use one database per component installation for this local adapter; every key includes
installation, tenant, environment. No network side effects may run inside atomic().
"""
from __future__ import annotations

import json
import re
import sqlite3
import threading
import uuid
from collections import deque
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol, TypedDict

from .contracts import (
    ContractError, canonical_json, command_fingerprint, content_digest, envelope_digest,
    validate_contract, validate_envelope, validate_scope,
)

from .control_capacity import checkpoint_fits

Json = dict[str, Any]


class StateError(Exception):
    """Safe, stable failure: no SQL, raw inputs, protected refs or provider bodies."""
    def __init__(self, code: str, *, cycle: tuple[str, ...] = ()):
        self.code, self.cycle = code, cycle
        super().__init__(code)


class TaskRecord(TypedDict):
    task_id: str
    scope: Json
    state: str
    revision: int
    owner_domain: str
    kind: str
    current_epoch: int
    active_attempt_id: str | None


class CheckpointRecord(TypedDict):
    task_id: str
    attempt_id: str
    epoch: int
    revision: int
    checkpoint: Json


class StatePort(Protocol):
    """Trusted service boundary; backend ownership is not transferred to consumers."""
    def session(self, scope: Mapping[str, Any], principal_id: str | Mapping[str, Any],
                *, roles: tuple[str, ...] = ('owner',), domain: str | None = None) -> StateSession: ...
    def close(self) -> None: ...


class TaskPersistence(Protocol):
    """The application-facing repository port. SQLite-specific atomic() is separate."""
    def get_task(self, task_id: str) -> TaskRecord: ...
    def get_checkpoint(self, task_id: str) -> CheckpointRecord | None: ...
    def assert_attempt(self, task_id: str, *, epoch: int, attempt_id: str | None = None,
                       expected_revision: int | None = None) -> TaskRecord: ...
    def get_effect(self, effect_id: str) -> Json: ...
    def apply_envelope(self, envelope: Json) -> Json: ...


_ALLOWED = {
    'REQUESTED': {'READY', 'WAIT_INPUT', 'REJECTED'},
    'READY': {'WAIT_RESOURCE', 'WAIT_DEPENDENCY', 'PAUSED'},  # RUNNING only by admission
    'RUNNING': {'WAIT_DEPENDENCY', 'WAIT_INPUT', 'WAIT_RESOURCE', 'WAIT_RETRY',
                'VALIDATING', 'PAUSED', 'BLOCKED', 'FAILED'},
    'WAIT_DEPENDENCY': {'READY', 'BLOCKED', 'PAUSED'},
    'WAIT_INPUT': {'READY', 'BLOCKED', 'PAUSED'},
    'WAIT_RESOURCE': {'READY', 'BLOCKED', 'PAUSED'},
    'WAIT_RETRY': {'READY', 'BLOCKED', 'FAILED', 'PAUSED'},
    'VALIDATING': {'VALIDATED', 'RUNNING', 'WAIT_DEPENDENCY', 'WAIT_RETRY',
                   'BLOCKED', 'FAILED', 'PAUSED'},
    'VALIDATED': {'SUCCEEDED', 'READY', 'WAIT_RESOURCE', 'WAIT_RETRY',
                  'BLOCKED', 'FAILED', 'PAUSED'},
    'PAUSED': {'READY', 'BLOCKED'}, 'BLOCKED': {'READY'},
}
_REQ = {
    'REQUESTED': {'ACCEPTED', 'REJECTED', 'BLOCKED', 'CANCELLED'},
    'ACCEPTED': {'IN_PROGRESS', 'VERIFICATION', 'WAITING_DEPENDENCY', 'BLOCKED', 'CANCELLED'},
    'IN_PROGRESS': {'WAITING_DEPENDENCY', 'VERIFICATION', 'BLOCKED', 'CANCELLED'},
    'WAITING_DEPENDENCY': {'IN_PROGRESS', 'BLOCKED', 'CANCELLED'},
    'VERIFICATION': {'SATISFIED', 'IN_PROGRESS', 'WAITING_DEPENDENCY', 'BLOCKED', 'CANCELLED'},
    'BLOCKED': {'ACCEPTED', 'REJECTED', 'CANCELLED'},
}
_ACTIVE = {'RUNNING', 'VALIDATING', 'VALIDATED'}
_MAX = 2**53 - 1
_ROLES = {'owner', 'operator', 'worker', 'scheduler', 'ledger', 'domain', 'control',
          'gateway', 'reader', 'analyst', 'publisher', 'auditor', 'researcher'}
_NO_DATA = {'raw', 'raw_event', 'raw_events', 'raw_data', 'secret', 'secrets',
            'credentials', 'password', 'access_token', 'api_key', 'authorization',
            'provider_body', 'body', 'prompt', 'raw_body'}
_TOKEN = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z')


def _now() -> str:
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')


def _newid() -> str:
    return str(uuid.uuid4())


def _id(value: Any) -> str:
    try:
        obj = uuid.UUID(value)
        if not isinstance(value, str) or obj.version != 4 or str(obj) != value:
            raise ValueError
    except (ValueError, TypeError, AttributeError):
        raise StateError('schema.invalid') from None
    return value


def _token(value: Any) -> str:
    if not isinstance(value, str) or not _TOKEN.fullmatch(value):
        raise StateError('schema.invalid')
    return value


def _count(value: Any) -> int:
    if type(value) is not int or not 0 <= value <= _MAX:
        raise StateError('schema.invalid')
    return value


def _check_rev(record: Json, expected: int) -> None:
    if record['revision'] != _count(expected):
        raise StateError('revision.conflict')


def _text(value: Any) -> str:
    try:
        return canonical_json(value).decode('utf-8')
    except ContractError as exc:
        raise StateError(exc.code) from None


def _safe_tree(value: Any, scope: Json, depth: int = 0) -> None:
    if depth > 64:
        raise StateError('schema.invalid')
    if isinstance(value, dict):
        if set(value) == set(scope) and value != scope:
            raise StateError('scope.denied')
        for key, child in value.items():
            if not isinstance(key, str):
                raise StateError('schema.invalid')
            if key.lower() in _NO_DATA:
                raise StateError('policy.denied')
            if key == 'scope' and child != scope:
                raise StateError('scope.denied')
            _safe_tree(child, scope, depth + 1)
    elif isinstance(value, list | tuple):
        for child in value:
            _safe_tree(child, scope, depth + 1)


def _fields(meta: Json, allowed: set[str]) -> None:
    if set(meta) - allowed:
        raise StateError('schema.invalid')


_DDL = """
CREATE TABLE IF NOT EXISTS f02_history(
 scope TEXT NOT NULL, kind TEXT NOT NULL, id TEXT NOT NULL, revision INTEGER NOT NULL CHECK(revision>0),
 value TEXT NOT NULL, PRIMARY KEY(scope,kind,id,revision)
);
CREATE INDEX IF NOT EXISTS f02_effect_task ON f02_history(
 scope,json_extract(value,'$.task_id'),id,revision) WHERE kind='effect';
CREATE TABLE IF NOT EXISTS f02_operations(
 scope TEXT NOT NULL, operation_id TEXT NOT NULL, fingerprint TEXT NOT NULL,
 subject_kind TEXT NOT NULL, subject_id TEXT NOT NULL, outcome TEXT NOT NULL,
 created_at TEXT NOT NULL, PRIMARY KEY(scope,operation_id)
);
CREATE TABLE IF NOT EXISTS f02_inbox(
 scope TEXT NOT NULL, message_id TEXT NOT NULL, envelope_fingerprint TEXT NOT NULL,
 operation_id TEXT NOT NULL, PRIMARY KEY(scope,message_id),
 FOREIGN KEY(scope,operation_id) REFERENCES f02_operations(scope,operation_id)
);
CREATE TABLE IF NOT EXISTS f02_outbox(
 ordinal INTEGER PRIMARY KEY AUTOINCREMENT, scope TEXT NOT NULL, event_id TEXT NOT NULL,
 operation_id TEXT NOT NULL, event_type TEXT NOT NULL, subject_kind TEXT NOT NULL,
 subject_id TEXT NOT NULL, revision INTEGER NOT NULL, created_at TEXT NOT NULL,
 published INTEGER NOT NULL DEFAULT 0, envelope TEXT,
 UNIQUE(scope,event_id), UNIQUE(scope,operation_id),
 FOREIGN KEY(scope,operation_id) REFERENCES f02_operations(scope,operation_id)
);
CREATE INDEX IF NOT EXISTS f02_outbox_pending ON f02_outbox(scope,published,ordinal);
CREATE TABLE IF NOT EXISTS f02_edges(
 scope TEXT NOT NULL, requirement_id TEXT NOT NULL, source TEXT NOT NULL, target TEXT NOT NULL,
 PRIMARY KEY(scope,requirement_id)
);
CREATE INDEX IF NOT EXISTS f02_edges_by_source ON f02_edges(scope,source);
"""


class SQLiteStateStore:
    """One connection per store. Multiple independent stores on the same file serialize
    writers with BEGIN IMMEDIATE. Crash rollback is by SQLite, not by in-memory cleanup.
    """
    def __init__(self, path: str | Path, *,
                 policy: Callable[[Json, str, Json | None], bool] | None = None,
                 neighbors: set[tuple[str, str]] | None = None, existing: bool = False):
        if type(existing) is not bool:raise StateError("schema.invalid")
        target=Path(path).resolve(strict=True).as_uri()+"?mode=rw" if existing else str(path)
        self._db = sqlite3.connect(target,uri=existing,isolation_level=None,check_same_thread=False,timeout=10.0)
        self._db.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        self._local = threading.local()
        self._policy = policy
        self._neighbors = frozenset(
            {('taxonomy', 'normalization'), ('normalization', 'parser')}
            if neighbors is None else neighbors)
        self._db.execute('PRAGMA foreign_keys=ON')
        if existing:
            try:
                if self._db.execute('PRAGMA journal_mode').fetchone()[0]!='wal':raise StateError('storage.unavailable')
                tables={r[0] for r in self._db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                if not {'f02_history','f02_operations','f02_inbox','f02_outbox','f02_edges'}<=tables:raise StateError('storage.unavailable')
            except BaseException:self._db.close();raise
        else:self._db.execute('PRAGMA journal_mode=WAL')
        self._db.execute('PRAGMA synchronous=FULL')
        if not existing:self._db.executescript(_DDL)

    def session(self, scope: Mapping[str, Any], principal_id: str | Mapping[str, Any],
                *, roles: tuple[str, ...] = ('owner',), domain: str | None = None) -> StateSession:
        return StateSession(self, scope, principal_id, roles=roles, domain=domain)

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            depth = getattr(self._local, 'depth', 0)
            mark = f'f02_{depth}'
            self._db.execute(f'SAVEPOINT {mark}' if depth else 'BEGIN IMMEDIATE')
            self._local.depth = depth + 1
            try:
                yield self._db
                self._db.execute(f'RELEASE SAVEPOINT {mark}' if depth else 'COMMIT')
            except BaseException:
                if depth:
                    self._db.execute(f'ROLLBACK TO SAVEPOINT {mark}')
                    self._db.execute(f'RELEASE SAVEPOINT {mark}')
                elif self._db.in_transaction:
                    self._db.rollback()
                raise
            finally:
                self._local.depth = depth

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> SQLiteStateStore:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()


class StateSession:
    """Scoped local service principal. Construct only on trusted side of authentication."""
    def __init__(self, store: SQLiteStateStore, scope: Mapping[str, Any],
                 principal_id: str | Mapping[str, Any], *, roles: tuple[str, ...], domain: str | None):
        if callable(getattr(scope, 'to_dict', None)):
            scope = scope.to_dict()
        if callable(getattr(principal_id, 'to_dict', None)):
            principal_id = principal_id.to_dict()
        if not isinstance(scope, Mapping):
            scope = {k: getattr(scope, k, None)
                     for k in ('installation_id', 'tenant_id', 'environment_id')}
        try:
            wire_scope = validate_scope(dict(scope))
            if isinstance(principal_id, Mapping):
                principal = validate_contract('Principal', dict(principal_id))
                if principal['scope'] != wire_scope:
                    raise StateError('scope.denied')
                roles = (principal['effective_role'],)
            else:
                if not roles:
                    raise StateError('scope.denied')
                principal = validate_contract('Principal', {
                    'principal_id': principal_id, 'principal_kind': 'service',
                    'effective_role': roles[0], 'scope': wire_scope})
        except ContractError as exc:
            raise StateError(exc.code) from None
        if not set(roles) <= _ROLES:
            raise StateError('scope.denied')
        self._store = store
        self._scope_key = _text(wire_scope)
        self._principal_key = _text(principal)
        self._roles = frozenset(roles)
        self._domain = None if domain is None else _token(domain)

    @property
    def scope_key(self) -> str:
        return self._scope_key

    @property
    def scope(self) -> Json:
        return json.loads(self._scope_key)

    @property
    def principal(self) -> Json:
        return json.loads(self._principal_key)

    @property
    def principal_id(self) -> str:
        return self.principal['principal_id']

    def require_role(self, *roles: str) -> None:
        if 'owner' not in self._roles and self._roles.isdisjoint(roles):
            raise StateError('scope.denied')

    def authorize(self, action: str, *, subject: Json | None = None) -> None:
        _token(action)
        if subject is not None:
            # Callers may pin a VersionRef; evaluate the policy on the scoped entity,
            # never accept an unscoped object merely because its ID is known.
            _safe_tree(subject, self.scope)
            subj = subject.get('entity', subject)
            if not isinstance(subj, dict) or subj.get('scope') != self.scope:
                raise StateError('scope.denied')
            subject = dict(subj)
        if self._store._policy is not None:
            try:
                ok = self._store._policy(self.principal, action, subject)
            except Exception:
                ok = False  # no body/trace from external policy in public errors
            if ok is not True:
                raise StateError('policy.denied')

    def require_domain(self, domain: str) -> None:
        """Only the subject's appointed domain, or the trusted installation owner."""
        _token(domain)
        if 'owner' not in self._roles and self._domain != domain:
            raise StateError('scope.denied')
        self.authorize('domain.' + domain)

    _own_domain = require_domain

    def atomic(self):
        """SQLite adapter unit-of-work for colocated trusted F03/F04 adapters."""
        return self._store._tx()

    def _ref(self, kind: str, id_: str) -> Json:
        return {'kind': _token(kind), 'id': _id(id_), 'scope': self.scope}

    def _one(self, conn: sqlite3.Connection, kind: str, id_: str,
             revision: int | None = None, *, optional: bool = False) -> Json | None:
        ref = self._ref(kind, id_)
        self.authorize('read', subject=ref)
        params = (self.scope_key, kind, id_)
        sql = 'SELECT value FROM f02_history WHERE scope=? AND kind=? AND id=?'
        if revision is not None:
            sql += ' AND revision=?'
            params += (_count(revision),)
        row = conn.execute(sql + ' ORDER BY revision DESC LIMIT 1', params).fetchone()
        if row is None:
            if optional:
                return None
            raise StateError('state.not_found')
        return json.loads(row[0])

    def _get(self, kind: str, id_: str, revision: int | None = None) -> Json:
        with self._store._lock:
            return self._one(self._store._db, kind, id_, revision)

    def _all(self, conn: sqlite3.Connection, kind: str) -> list[Json]:
        self.authorize('read')
        rows = conn.execute(
            """SELECT h.value FROM f02_history h WHERE h.scope=? AND h.kind=? AND NOT EXISTS
            (SELECT 1 FROM f02_history n WHERE n.scope=h.scope AND n.kind=h.kind AND n.id=h.id
            AND n.revision>h.revision) ORDER BY h.id""", (self.scope_key, kind))
        result = []
        for row in rows:
            doc = json.loads(row[0])
            key = doc.get(kind+'_id') or doc.get('task_id')
            try:
                self.authorize('read', subject=self._ref(kind, key))
            except StateError as err:
                if err.code not in {'scope.denied', 'policy.denied'}:
                    raise
                continue
            result.append(doc)
        return result

    def _put(self, conn: sqlite3.Connection, kind: str, id_: str, record: Json, expected: int) -> Json:
        before = self._one(conn, kind, id_, optional=True)
        if _count(expected) != (before['revision'] if before else 0):
            raise StateError('revision.conflict')
        now = _now()
        row = {**record, 'scope': self.scope, 'revision': expected+1,
               'created_at': before['created_at'] if before else now, 'updated_at': now}
        _safe_tree(row, self.scope)
        data = _text(row)
        conn.execute('INSERT INTO f02_history(scope,kind,id,revision,value) VALUES(?,?,?,?,?)',
                     (self.scope_key, kind, id_, expected+1, data))
        return json.loads(data)

    def _domain_command(self, conn: sqlite3.Connection, action: str, kind: str,
                        id_: str, payload: Json) -> None:
        """Same-tenant identifiers aren't authority over a neighbor's task either.
        Recheck assignments before receipt replay, independently of epoch/CAS.
        Trusted multi-domain infrastructure acts through its *own* role, not 'domain'.
        """
        if 'domain' not in self._roles or 'owner' in self._roles:
            return
        if kind == 'requirement':
            domain = (payload['requester_domain'] if action == 'requirement.request' else
                      self._one(conn,kind,id_)['requester_domain' if action == 'requirement.cancel_requested'
                                                else 'target_domain'])
        elif action == 'task.enqueue':
            domain = payload['owner_domain']
        elif kind in {'task','checkpoint','step','effect'}:
            if kind in {'task','checkpoint'}:
                task_id = id_
            elif 'task_id' in payload:
                task_id = payload['task_id']
            else:
                task_id = self._one(conn,kind,id_)['task_id']
            domain = self._one(conn,'task',task_id)['owner_domain']
        else:
            return
        self.require_domain(domain)

    def _operation(self, action: str, kind: str, id_: str, *, operation_id: str,
                   message_id: str | None, expected: int | None, payload: Json,
                   roles: tuple[str, ...], fn: Callable[[sqlite3.Connection], Json],
                   result_id: str | None = None, envelope: Json | None = None,
                   event: str | None = None) -> tuple[Json, bool]:
        """Second return value means NEW transaction, never permission to repeat I/O."""
        _id(operation_id)
        ref = self._ref(kind, id_)
        if expected is not None:
            _count(expected)
        if message_id is not None:
            _id(message_id)
        self.require_role(*roles)
        self.authorize(action, subject=ref)
        _safe_tree(payload, self.scope)
        original_payload = _text(payload)
        semantic = {'scope': self.scope, 'principal': self.principal, 'action': action,
                    'schema_version': '1.0.0', 'operation_id': operation_id, 'subject': ref,
                    'expected_revision': expected, 'payload': payload}
        try:
            fp = command_fingerprint(envelope, self.principal) if envelope else content_digest(semantic)
            whole = (envelope_digest(envelope) if envelope else
                     content_digest({'semantic': semantic, 'message_id': message_id}))
        except ContractError as exc:
            raise StateError(exc.code) from None
        with self.atomic() as conn:
            # Check inside the write boundary too, including before replay.
            self.authorize(action, subject=ref)
            self._domain_command(conn,action,kind,id_,payload)
            msg = conn.execute('SELECT envelope_fingerprint FROM f02_inbox WHERE scope=? AND message_id=?',
                               (self.scope_key, message_id)).fetchone() if message_id else None
            if msg and msg[0] != whole:
                raise StateError('integrity.failed')
            record = conn.execute('SELECT * FROM f02_operations WHERE scope=? AND operation_id=?',
                                  (self.scope_key, operation_id)).fetchone()
            if record:
                if record['fingerprint'] != fp:
                    raise StateError('operation.key_conflict')
                self.authorize('read', subject=self._ref(record['subject_kind'], record['subject_id']))
                result, is_new = json.loads(record['outcome']), False
            else:
                # A public local mutation and an external effect must not silently
                # claim the same durable operation_id for two different effects.
                used = conn.execute("""SELECT 1 FROM f02_history WHERE scope=?
                                     AND kind='effect' AND id=? LIMIT 1""",
                                    (self.scope_key, operation_id)).fetchone()
                if used:
                    raise StateError('operation.key_conflict')
                result = fn(conn)
                if _text(payload) != original_payload:
                    raise StateError('integrity.failed')
                actual_id = result[result_id] if result_id else id_
                actual_kind = 'research' if kind == 'research_intent' else kind
                actual_ref = self._ref(actual_kind, actual_id)
                self.authorize('read', subject=actual_ref)
                is_new = True
                conn.execute('INSERT INTO f02_operations VALUES(?,?,?,?,?,?,?)',
                             (self.scope_key, operation_id, fp, actual_kind, actual_id, _text(result), _now()))
                event_id, now = _newid(), _now()
                event_wire = None
                version = {'entity': actual_ref, 'revision': result['revision']}
                event_data = None
                if envelope is not None:
                    event_data = {'research_ref':version}
                elif event in {'task.requested','task.state_changed'}:
                    event_data = {'task_ref':version, 'state':result['state']}
                elif event in {'requirement.requested','requirement.resolved','requirement.blocked'}:
                    event_data = {'requirement_ref':version}
                    if result.get('reason_code'):
                        event_data['reason_code'] = result['reason_code']
                elif event == 'effect.unknown':
                    event_data = {'effect_ref':version, 'reason_code':'effect.unknown'}
                if event_data is not None:
                    event_wire = {'message_id': event_id, 'kind': 'event', 'message_type': event,
                                  'schema_version': '1.0.0', 'producer_id': self.principal_id,
                                  'scope': self.scope, 'occurred_at': now,
                                  'correlation_id': envelope['correlation_id'] if envelope else operation_id,
                                  'operation_id': operation_id,
                                  'subject': actual_ref, 'resulting_revision': result['revision'],
                                  'partition_key': envelope['partition_key'] if envelope else actual_id,
                                  'payload': {'schema_id': event, 'schema_version': '1.0.0',
                                              'data': event_data}}
                    if message_id is not None:
                        event_wire['causation_id'] = message_id
                    try:
                        validate_envelope(event_wire)
                    except ContractError as exc:
                        raise StateError(exc.code) from None
                conn.execute("""INSERT INTO f02_outbox(scope,event_id,operation_id,event_type,subject_kind,
                             subject_id,revision,created_at,envelope) VALUES(?,?,?,?,?,?,?,?,?)""",
                             (self.scope_key, event_id, operation_id, event or action, actual_kind,
                              actual_id, result['revision'], now, _text(event_wire) if event_wire else None))
            if message_id and not msg:
                conn.execute('INSERT INTO f02_inbox VALUES(?,?,?,?)',
                             (self.scope_key, message_id, whole, operation_id))
            return result, is_new

    def apply_envelope(self, envelope: Json) -> Json:
        """Consume the F01 research command and persist its business fact before ACK."""
        if not isinstance(envelope, Mapping) or envelope.get('scope') != self.scope:
            raise StateError('scope.denied')
        self.require_role('control', 'operator', 'analyst', 'researcher')
        self.authorize('research.receive')
        try:
            cmd = validate_envelope(envelope)
        except ContractError as exc:
            raise StateError(exc.code) from None
        action = cmd['message_type']
        if cmd['kind'] != 'command' or action not in ('research.create', 'research.revise'):
            raise StateError('schema.unsupported')
        data = cmd['payload']['data']
        is_create = action == 'research.create'

        def apply(conn: sqlite3.Connection) -> Json:
            actual_id = _newid() if is_create else cmd['subject']['id']
            if not is_create:
                _check_rev(self._one(conn, 'research', actual_id), cmd['expected_revision'])
            doc = {**data, 'research_id': actual_id, 'scope': self.scope,
                   'revision': cmd['expected_revision']+1, 'principal': self.principal,
                   'created_at': _now()}
            if not is_create:
                doc['prior_request_revision'] = cmd['expected_revision']
            try:
                validate_contract('ResearchRequest', doc)
            except ContractError as exc:
                raise StateError(exc.code) from None
            # Research wire is a closed F01 schema; generic history bookkeeping is not wire data.
            stored = self._put(conn, 'research', actual_id, doc, cmd['expected_revision'])
            return {key: stored[key] for key in doc}

        return self._operation(action, cmd['subject']['kind'], cmd['subject']['id'],
                               operation_id=cmd['operation_id'], message_id=cmd['message_id'],
                               expected=cmd['expected_revision'], payload=cmd['payload'],
                               roles=('control','operator','analyst','researcher'), fn=apply,
                               result_id='research_id', envelope=cmd,
                               event='research.created' if is_create else 'research.revised')[0]

    def get_research(self, research_id: str, revision: int | None = None) -> Json:
        row = self._get('research', research_id, revision)
        row.pop('updated_at', None)
        return row

    def operation_result(self, operation_id: str) -> Json:
        _id(operation_id)
        self.authorize('operation.read')
        with self._store._lock:
            row = self._store._db.execute(
                'SELECT * FROM f02_operations WHERE scope=? AND operation_id=?',
                (self.scope_key, operation_id)).fetchone()
            if not row:
                raise StateError('state.not_found')
            self.authorize('read', subject=self._ref(row['subject_kind'], row['subject_id']))
            return json.loads(row['outcome'])

    def get_task(self, task_id: str, revision: int | None = None) -> TaskRecord:
        return self._get('task', task_id, revision)

    def get_attempt(self, attempt_id: str, revision: int | None = None) -> Json:
        return self._get('attempt', attempt_id, revision)

    def create_task(self, task_id: str, *, owner_domain: str, kind: str, operation_id: str,
                    message_id: str | None = None, **metadata: Any) -> TaskRecord:
        _token(owner_domain)
        _token(kind)
        _fields(metadata, {'research_ref', 'trigger_ref', 'goal_criteria', 'input_refs',
                           'baseline_refs', 'policy_ref', 'budget_ref', 'priority_class'})
        for key in ('research_ref', 'trigger_ref', 'policy_ref', 'budget_ref'):
            if key in metadata:
                self._version(metadata[key])
        for key in ('input_refs', 'baseline_refs'):
            if key in metadata:
                self._versions(metadata[key])
        data = {'owner_domain': owner_domain, 'kind': kind, **metadata}
        if 'domain' in self._roles:
            self.require_domain(owner_domain)
        def apply(conn):
            return self._put(conn, 'task', task_id, {
                **data, 'task_id': task_id, 'state': 'REQUESTED', 'current_epoch': 0,
                'active_attempt_id': None, 'result_refs': []}, 0)
        return self._operation('task.enqueue','task',task_id, operation_id=operation_id,
                               message_id=message_id, expected=0, payload=data,
                               roles=('domain','control','operator'), fn=apply,
                               event='task.requested')[0]

    def _version(self, ref: Json) -> Json:
        _safe_tree(ref, self.scope)
        try:
            return validate_contract('VersionRef', ref)
        except ContractError as exc:
            raise StateError(exc.code) from None

    def _versions(self, refs: Any, *, nonempty: bool = False) -> list[Json]:
        if not isinstance(refs, list) or nonempty and not refs:
            raise StateError('validation.failed')
        return [self._version(ref) for ref in refs]

    def _active(self, conn, task_id, epoch, attempt_id=None, expected_revision=None):
        task = self._one(conn, 'task', task_id)
        if 'domain' in self._roles:
            self.require_domain(task['owner_domain'])
        if (not task['active_attempt_id'] or task['state'] not in _ACTIVE
                or task['current_epoch'] != _count(epoch)
                or (attempt_id is not None and task['active_attempt_id'] != _id(attempt_id))):
            raise StateError('executor.stale_epoch')
        if expected_revision is not None:
            _check_rev(task, expected_revision)
        attempt = self._one(conn, 'attempt', task['active_attempt_id'])
        if ('worker' in self._roles and not self._roles.intersection({'operator', 'owner'})
                and attempt['executor_id'] != self.principal_id):
            raise StateError('scope.denied')
        return task

    def assert_attempt(self, task_id: str, *, epoch: int, attempt_id: str | None = None,
                       expected_revision: int | None = None) -> TaskRecord:
        self.authorize('attempt.assert', subject=self._ref('task', task_id))
        with self._store._lock:
            return self._active(self._store._db, task_id, epoch, attempt_id, expected_revision)

    def start_attempt(self, task_id: str, attempt_id: str, *, expected_revision: int, operation_id: str,
                      executor_id: str = 'local', workflow_ref: Any = None,
                      message_id: str | None = None) -> TaskRecord:
        _id(attempt_id)
        executor_id = self.principal_id if executor_id == 'local' else _id(executor_id)
        data = {'attempt_id': attempt_id, 'executor_id': executor_id, 'workflow_ref': workflow_ref}
        def apply(conn):
            task = self._one(conn, 'task', task_id)
            _check_rev(task, expected_revision)
            if task['state'] != 'READY' or task['active_attempt_id'] or self._blocked(conn, task_id):
                raise StateError('dependency.unsatisfied' if self._blocked(conn, task_id) else 'state.transition')
            epoch = task['current_epoch']+1
            self._put(conn, 'attempt', attempt_id, {
                **data, 'task_id': task_id, 'epoch': epoch, 'state': 'active',
                'checkpoint_revision': 0, 'started_at': _now()}, 0)
            task.update(state='RUNNING', active_attempt_id=attempt_id, current_epoch=epoch,
                        workflow_ref=workflow_ref)
            task.pop('reason_code', None)
            return self._put(conn, 'task', task_id, task, expected_revision)
        return self._operation('task.admit','task',task_id,operation_id=operation_id,
                               message_id=message_id,expected=expected_revision,payload=data,
                               roles=('scheduler','operator'),fn=apply,event='task.state_changed')[0]

    def transition_task(self, task_id: str, to_state: str, *, expected_revision: int,
                        operation_id: str, epoch: int | None = None, message_id: str | None = None,
                        attempt_id: str | None = None, **metadata: Any) -> TaskRecord:
        _fields(metadata, {'reason_code','evidence_refs','result_refs','resume_condition','wait_ref',
                           'validation_ref','checkpoint_ref','policy_ref'})
        if 'reason_code' in metadata:
            _token(metadata['reason_code'])
        if 'evidence_refs' in metadata:
            self._versions(metadata['evidence_refs'])
        if 'result_refs' in metadata:
            self._versions(metadata['result_refs'])
        if to_state in {'VALIDATING','VALIDATED','SUCCEEDED'}:
            # Scheduler admission is not authority to validate or declare a domain result.
            self.require_role('domain','worker')
        if 'domain' in self._roles:
            self.require_domain(self.get_task(task_id)['owner_domain'])
        data = {'to_state': to_state, 'epoch': epoch, 'attempt_id': attempt_id, **metadata}
        def apply(conn):
            task = self._one(conn, 'task', task_id)
            if epoch is not None:
                self._active(conn, task_id, epoch, attempt_id)
            elif ('worker' in self._roles and not self._roles.intersection({'owner','operator'})) or (
                    task['active_attempt_id'] and to_state not in {'PAUSED','CANCELLED'}
                    and not self._roles.intersection({'owner','operator','scheduler'})):
                raise StateError('executor.stale_epoch')
            _check_rev(task, expected_revision)
            src = task['state']
            if src not in _ALLOWED or (to_state != 'CANCELLED' and to_state not in _ALLOWED[src]):
                raise StateError('state.transition')
            if to_state in {'PAUSED','CANCELLED'}:
                self.require_role('control','operator','scheduler')
            if to_state == 'READY' and self._blocked(conn, task_id):
                raise StateError('dependency.unsatisfied')
            if to_state.startswith('WAIT_') or to_state in {'BLOCKED','REJECTED','FAILED'}:
                if not metadata.get('reason_code'):
                    raise StateError('schema.invalid')
            if to_state == 'VALIDATED':
                self._versions(metadata.get('evidence_refs', []), nonempty=True)
            if to_state == 'SUCCEEDED':
                # A requirement may have appeared during validation. Same transaction
                # as terminal CAS so a concurrent insertion cannot race a false success.
                if self._blocked(conn, task_id):
                    raise StateError('dependency.unsatisfied')
                self._versions(metadata.get('result_refs', []), nonempty=True)
                # Terminal success must not hide an unsettled external mutation.
                # A policy may hide other owners' effects from this principal.
                # Evaluate this invariant on scoped stored facts, not a filtered view.
                unresolved = conn.execute("""SELECT 1 FROM f02_history h
                    WHERE h.scope=? AND h.kind='effect' AND json_extract(h.value,'$.task_id')=?
                    AND json_extract(h.value,'$.state') IN ('INTENT','DISPATCHED','UNKNOWN')
                    AND NOT EXISTS (SELECT 1 FROM f02_history n WHERE n.scope=h.scope
                                    AND n.kind=h.kind AND n.id=h.id AND n.revision>h.revision)
                    LIMIT 1""",(self.scope_key, task_id)).fetchone()
                if unresolved:
                    raise StateError('effect.unknown')
            if task['active_attempt_id'] and to_state not in _ACTIVE:
                attempt = self._one(conn, 'attempt', task['active_attempt_id'])
                attempt.update(state=('completed' if to_state == 'SUCCEEDED' else
                                      'failed' if to_state == 'FAILED' else 'stopped'), ended_at=_now())
                self._put(conn, 'attempt', attempt['attempt_id'], attempt, attempt['revision'])
                task.update(active_attempt_id=None, current_epoch=task['current_epoch']+1)
            task.pop('reason_code', None)
            task.pop('resume_condition', None)
            task.update(state=to_state, **metadata)
            return self._put(conn,'task',task_id,task,expected_revision)
        return self._operation('task.transition','task',task_id,operation_id=operation_id,
                               message_id=message_id,expected=expected_revision,payload=data,
                               roles=('worker','domain','control','operator','scheduler'), fn=apply,
                               event='task.state_changed')[0]

    def _checkpoint_proofs(self, task_id: str, checkpoint: Json) -> None:
        """A planned invocation ID can exist before dispatch, a LEDGER reference cannot.
        Verify explicit durable references without inspecting protected data bodies.
        """
        for field in ('evidence_refs', 'validation_refs', 'input_refs', 'version_refs'):
            if field not in checkpoint:
                continue
            refs = checkpoint[field]
            if not isinstance(refs, list):
                raise StateError('schema.invalid')
            for ref in refs:
                if isinstance(ref, dict) and 'version' in ref:
                    _safe_tree(ref,self.scope)
                    try:
                        validate_contract('ProtectedRef',ref)
                    except ContractError as exc:
                        raise StateError(exc.code) from None
                else:
                    self._version(ref)
        for field in ('program_position','next_action'):
            if field in checkpoint:
                _token(checkpoint[field])
        if 'ledger_refs' not in checkpoint:
            return
        for ref in self._versions(checkpoint['ledger_refs']):
            entity = ref['entity']
            if entity['kind'] not in {'effect','operation'}:
                raise StateError('schema.invalid')
            try:
                record = self.get_effect(entity['id'],ref['revision'])
            except StateError as exc:
                if exc.code == 'state.not_found':
                    raise StateError('input.unavailable') from None
                raise
            if record.get('task_id',task_id) != task_id:
                raise StateError('scope.denied')
            if ref.get('content_digest') not in (None,content_digest(record)):
                raise StateError('integrity.failed')

    def get_checkpoint(self, task_id: str, revision: int | None = None) -> CheckpointRecord | None:
        with self._store._lock:
            return self._one(self._store._db, 'checkpoint', task_id, revision, optional=True)

    def save_checkpoint(self, task_id: str, *, epoch: int, expected_revision: int, checkpoint: Json,
                        operation_id: str, message_id: str | None = None, attempt_id: str | None = None,
                        expected_task_revision: int | None = None) -> CheckpointRecord:
        if not isinstance(checkpoint, dict) or not checkpoint:
            raise StateError('schema.invalid')
        try:
            if not checkpoint_fits(checkpoint):
                raise StateError('resource.quota_exhausted')
        except ContractError as exc:
            raise StateError(exc.code) from None
        data = {'epoch': epoch,'attempt_id': attempt_id,'expected_task_revision':expected_task_revision,
                'checkpoint': checkpoint}
        def apply(conn):
            task = self._active(conn, task_id, epoch, attempt_id, expected_task_revision)
            self._checkpoint_proofs(task_id, checkpoint)
            row = self._put(conn,'checkpoint',task_id,{
                'task_id':task_id,'attempt_id':task['active_attempt_id'],'epoch':epoch,
                'checkpoint': checkpoint},expected_revision)
            attempt = self._one(conn,'attempt',task['active_attempt_id'])
            attempt.update(state='checkpointed', checkpoint_revision=row['revision'])
            self._put(conn,'attempt',attempt['attempt_id'],attempt,attempt['revision'])
            return row
        return self._operation('checkpoint.save','checkpoint',task_id,operation_id=operation_id,
                               message_id=message_id,expected=expected_revision,payload=data,
                               roles=('worker','domain','operator'),fn=apply)[0]

    def record_step(self, task_id: str, step_id: str, *, kind: str, state: str, epoch: int,
                    expected_revision: int, operation_id: str, input_refs: list[Json] | None = None,
                    result_refs: list[Json] | None = None, checkpoint_ref: Json | None = None,
                    attempt_id: str | None = None, expected_task_revision: int | None = None) -> Json:
        if kind not in {'model','tool','validate','publish','wait'}:
            raise StateError('schema.invalid')
        transition = {None: {'planned'}, 'planned': {'running'}, 'running': {'settled','unknown'},
                      'unknown': {'settled'}}
        data = {'task_id':task_id,'step_id':step_id,'epoch':epoch,'kind':kind,'state':state,
                'input_refs':self._versions(input_refs or []),'result_refs':self._versions(result_refs or []),
                'checkpoint_ref':checkpoint_ref,'attempt_id':attempt_id,
                'expected_task_revision':expected_task_revision}
        def apply(conn):
            task = self._active(conn, task_id, epoch, attempt_id, expected_task_revision)
            old = self._one(conn, 'step', step_id, optional=True)
            if old and (old['attempt_id'] != task['active_attempt_id'] or old['kind'] != kind
                        or old['task_id'] != task_id or old['input_refs'] != data['input_refs']):
                raise StateError('operation.key_conflict')
            if state not in transition.get(old['state'] if old else None, ()):
                raise StateError('state.transition')
            return self._put(conn,'step',step_id, {**data, 'attempt_id':task['active_attempt_id'],
                                                    'operation_id':operation_id}, expected_revision)
        return self._operation('step.record','step',step_id,operation_id=operation_id,message_id=None,
                               expected=expected_revision,payload=data,roles=('worker','domain','operator'),
                               fn=apply)[0]

    def get_step(self, step_id: str, revision: int | None = None) -> Json:
        return self._get('step',step_id,revision)

    def begin_effect(self, task_id: str, effect_id: str, *, epoch: int, operation_id: str, request: Json,
                     message_id: str | None = None, attempt_id: str | None = None,
                     expected_task_revision: int | None = None) -> Json:
        """Reserve effect_id, the business operation's canonical ID (e.g. ModelRequest.operation_id).
        operation_id here identifies the LOCAL lifecycle command, not the provider call.
        A successful local intent receipt is never proof of a completed external action.
        """
        if not isinstance(request, dict) or not request:
            raise StateError('schema.invalid')
        data = {'task_id':task_id,'epoch':epoch,'request':request,'attempt_id':attempt_id,
                'expected_task_revision':expected_task_revision}
        def apply(conn):
            task = self._active(conn, task_id, epoch, attempt_id, expected_task_revision)
            if (self._one(conn,'effect',effect_id,optional=True) is not None or
                    conn.execute('SELECT 1 FROM f02_operations WHERE scope=? AND operation_id=?',
                                 (self.scope_key, effect_id)).fetchone()):
                raise StateError('operation.key_conflict')
            return self._put(conn,'effect',effect_id,{
                'effect_id':effect_id,'operation_id':effect_id,'task_id':task_id,'epoch':epoch,
                'attempt_id':task['active_attempt_id'],'task_revision':task['revision'],
                'state':'INTENT','request':request, 'semantic_fingerprint':content_digest(request),'dispatch_count':0},0)
        return self._operation('effect.intent','effect',effect_id,operation_id=operation_id,
                               message_id=message_id,expected=0,payload=data,
                               roles=('worker','domain','gateway','operator'),fn=apply)[0]

    def get_effect(self, effect_id: str, revision: int | None = None) -> Json:
        with self._store._lock:
            row = self._one(self._store._db, 'effect', effect_id, revision, optional=True)
            if row is not None:
                return row
            # Local owner mutations settle atomically. The durable receipt IS their
            # ledger record; no parallel source of truth or fake transport dispatch.
            record = self._store._db.execute('SELECT * FROM f02_operations WHERE scope=? AND operation_id=?',
                                              (self.scope_key, _id(effect_id))).fetchone()
            if not record:
                raise StateError('state.not_found')
            ref = self._ref(record['subject_kind'], record['subject_id'])
            self.authorize('read',subject=ref)
            if record['subject_kind'] == 'effect':
                # An intent/dispatch/reconcile command settles LOCALLY; it is not
                # the external operation's disposition. Aliases always resolve to
                # the real scoped ledger (or its specifically requested revision).
                return self._one(self._store._db, 'effect',record['subject_id'],revision)
            if revision not in {None, 1}:
                raise StateError('state.not_found')
            return {'effect_id':effect_id,'operation_id':effect_id,'scope':self.scope,'revision':1,
                    'state':'CONFIRMED','kind':'local','subject':ref,'semantic_fingerprint':record['fingerprint'],
                    'resulting_revision':json.loads(record['outcome'])['revision'],'created_at':record['created_at']}

    def _change_effect(self, effect_id: str, to_state: str, *, epoch: int | None, operation_id: str,
                       evidence: Any = None, message_id: str | None = None,
                       expected_revision: int | None = None, expected_task_revision: int | None = None,
                       attempt_id: str | None = None, reconcile: bool = False,
                       safe_retry: bool = False) -> tuple[Json, bool]:
        normal = {'INTENT':{'DISPATCHED','REJECTED'},
                  'DISPATCHED':{'UNKNOWN','CONFIRMED','REJECTED'},
                  'UNKNOWN':{'CONFIRMED','REJECTED'}}
        if to_state in {'CONFIRMED','REJECTED'} and (not isinstance(evidence, (dict,list)) or not evidence):
            raise StateError('validation.failed')
        action = 'effect.reconcile' if reconcile else 'effect.' + to_state.lower()
        data = {'to_state':to_state,'epoch':epoch,'attempt_id':attempt_id,'evidence':evidence,
                'safe_retry':safe_retry,'expected_task_revision':expected_task_revision}
        def apply(conn):
            effect = self._one(conn,'effect',effect_id)
            if expected_revision is not None:
                _check_rev(effect,expected_revision)
            if not reconcile or safe_retry:
                if epoch is None or effect['epoch'] != epoch:
                    raise StateError('executor.stale_epoch')
                task_guard = expected_task_revision
                if to_state == 'DISPATCHED' and task_guard is None:
                    task_guard = effect['task_revision']
                self._active(conn,effect['task_id'],epoch,attempt_id or effect['attempt_id'],task_guard)
            current = effect['state']
            if to_state not in normal.get(current, set()) and not (
                    safe_retry and current == 'UNKNOWN' and to_state == 'DISPATCHED'):
                raise StateError('effect.unknown' if current == 'UNKNOWN' else 'state.transition')
            if to_state == 'DISPATCHED':
                effect['dispatch_count'] += 1
            effect['state'] = to_state
            if evidence is not None:
                effect['evidence'] = evidence
            return self._put(conn,'effect',effect_id,effect,effect['revision'])
        return self._operation(action,'effect',effect_id,operation_id=operation_id,
                               message_id=message_id,expected=expected_revision,payload=data,
                               roles=(('ledger','gateway','operator') if reconcile else
                                      ('worker','domain','gateway','operator')),
                               fn=apply,event='effect.'+to_state.lower())

    def claim_dispatch(self, effect_id: str, *, epoch: int, operation_id: str, **guards) -> bool:
        """True returned only when this transaction records the first physical send.
        Lost response leaves DISPATCHED/UNKNOWN for readback; do not call provider again.
        """
        _fields(guards, {'expected_revision', 'expected_task_revision', 'attempt_id', 'message_id'})
        return self._change_effect(effect_id,'DISPATCHED',epoch=epoch,operation_id=operation_id,**guards)[1]

    def dispatch_effect(self, effect_id: str, *, epoch: int, operation_id: str, **guards) -> Json:
        _fields(guards, {'expected_revision', 'expected_task_revision', 'attempt_id', 'message_id'})
        return self._change_effect(effect_id,'DISPATCHED',epoch=epoch,operation_id=operation_id,**guards)[0]

    def mark_effect_unknown(self, effect_id: str, *, epoch: int, operation_id: str, **guards) -> Json:
        _fields(guards, {'expected_revision', 'expected_task_revision', 'attempt_id', 'message_id'})
        return self._change_effect(effect_id,'UNKNOWN',epoch=epoch,operation_id=operation_id,**guards)[0]

    def confirm_effect(self, effect_id: str, *, epoch: int, operation_id: str, evidence: Json, **guards) -> Json:
        _fields(guards, {'expected_revision', 'expected_task_revision', 'attempt_id', 'message_id'})
        return self._change_effect(effect_id,'CONFIRMED',epoch=epoch,operation_id=operation_id,
                                   evidence=evidence,**guards)[0]

    def reject_effect(self, effect_id: str, *, epoch: int, operation_id: str, evidence: Json, **guards) -> Json:
        _fields(guards, {'expected_revision', 'expected_task_revision', 'attempt_id', 'message_id'})
        return self._change_effect(effect_id,'REJECTED',epoch=epoch,operation_id=operation_id,
                                   evidence=evidence,**guards)[0]

    def reconcile_effect(self, effect_id: str, *, to_state: str, evidence: Json, operation_id: str,
                         expected_revision: int | None = None, message_id: str | None = None) -> Json:
        if to_state not in {'UNKNOWN','CONFIRMED','REJECTED'}:
            raise StateError('state.transition')
        if not isinstance(evidence, (dict,list)) or not evidence:
            raise StateError('validation.failed')
        return self._change_effect(effect_id,to_state,epoch=None,operation_id=operation_id,
                                   evidence=evidence,expected_revision=expected_revision,
                                   message_id=message_id,reconcile=True)[0]

    def retry_effect(self, effect_id: str, *, epoch: int, operation_id: str, proof: Json,
                     expected_revision: int, budget_allowed: bool) -> bool:
        """Explicit owner-only claim; an assertion 'retry=true' is NOT proof.
        Must be called by a trusted ledger/gateway after verification of the receipt
        and a live budget/admission check. Not available from the ordinary worker port.
        """
        if (budget_allowed is not True or not isinstance(proof, dict)
                or proof.get('kind') not in {'idempotent_endpoint','proved_not_applied'}):
            raise StateError('effect.unknown')
        self._version(proof.get('evidence_ref'))
        return self._change_effect(effect_id,'DISPATCHED',epoch=epoch,operation_id=operation_id,
                                   evidence=proof,expected_revision=expected_revision,
                                   reconcile=True,safe_retry=True)[1]

    def list_pending_effects(self, task_id: str | None = None) -> list[Json]:
        if task_id is not None:
            self.get_task(task_id)
        with self._store._lock:
            return [r for r in self._all(self._store._db,'effect')
                    if (task_id is None or r['task_id'] == task_id)
                    and r['state'] in {'INTENT', 'DISPATCHED','UNKNOWN'}]

    def _blocked(self, conn, task_id) -> bool:
        return bool(conn.execute('SELECT 1 FROM f02_edges WHERE scope=? AND source=? LIMIT 1',
                                 (self.scope_key,task_id)).fetchone())

    def _cycle(self, conn, source, target) -> tuple[str,...]:
        if source == target:
            return (source, target)
        # Work is bounded by vertices/edges, not by the number of possible paths.
        todo, parent = deque([target]), {target: None}
        while todo:
            node = todo.popleft()
            for (nxt,) in conn.execute('SELECT target FROM f02_edges WHERE scope=? AND source=? ORDER BY target',
                                       (self.scope_key,node)):
                if nxt in parent:
                    continue
                parent[nxt] = node
                if nxt == source:
                    path = [source]
                    while path[-1] != target:
                        path.append(parent[path[-1]])
                    return tuple([source,*reversed(path)])
                todo.append(nxt)
        return ()

    def create_requirement(self, requirement_id: str, *, source_task_id: str, target_task_id: str,
                           requester_domain: str, target_domain: str, criteria: list,
                           operation_id: str, blocking: bool = True, epoch: int | None = None,
                           attempt_id: str | None = None, expected_task_revision: int | None = None,
                           message_id: str | None = None, **metadata: Any) -> Json:
        _fields(metadata, {'origin_input_ref','parent_requirement_ref','capability_kind',
                           'typed_query','evidence_refs','baseline_refs'})
        if (type(blocking) is not bool or not isinstance(criteria,list) or not criteria
                or requester_domain == target_domain or
                (requester_domain,target_domain) not in self._store._neighbors):
            raise StateError('dependency.unsatisfied')
        _id(source_task_id); _id(target_task_id)
        self._own_domain(requester_domain)
        data = {'source_task_id':source_task_id,'target_task_id':target_task_id,
                'requester_domain':requester_domain,'target_domain':target_domain,'criteria':criteria,
                'blocking':blocking,'epoch':epoch,'attempt_id':attempt_id,
                'expected_task_revision':expected_task_revision,**metadata}
        def apply(conn):
            if epoch is not None or 'worker' in self._roles:
                if epoch is None:
                    raise StateError('executor.stale_epoch')
                self._active(conn,source_task_id,epoch,attempt_id,expected_task_revision)
            source = self._one(conn,'task',source_task_id)
            target = self._one(conn,'task',target_task_id)
            if source['owner_domain'] != requester_domain or target['owner_domain'] != target_domain:
                raise StateError('scope.denied')
            if source['state'] not in _ALLOWED:
                raise StateError('state.transition')
            if blocking:
                cycle = self._cycle(conn,source_task_id,target_task_id)
                if cycle:
                    # Diagnostics contain only own, currently readable task IDs.
                    for task_id in cycle:
                        self.authorize('read',subject=self._ref('task',task_id))
                    raise StateError('dependency.cycle',cycle=cycle)
            row = self._put(conn,'requirement',requirement_id,{
                **data,'requirement_id':requirement_id,'state':'REQUESTED',
                'resolved_artifact_refs':[], 'resolved_evidence_refs':[]},0)
            if blocking:
                conn.execute('INSERT INTO f02_edges VALUES(?,?,?,?)',
                             (self.scope_key,requirement_id,source_task_id,target_task_id))
            return row
        return self._operation('requirement.request','requirement',requirement_id,operation_id=operation_id,
                               message_id=message_id,expected=0,payload=data,
                               roles=('domain','worker','operator','scheduler'),fn=apply,
                               event='requirement.requested')[0]

    def get_requirement(self, requirement_id: str, revision: int | None = None) -> Json:
        return self._get('requirement',requirement_id,revision)

    def list_requirements(self, source_task_id: str | None = None, *, require_complete: bool = False) -> list[Json]:
        """Inventory is ACL-filtered; requester-side transitions need *every* blocking revision.

        In strict mode a hidden blocker for this specific task yields a denial, not a
        partial list or its ID. Inaccessible work for other tasks does not interfere.
        """
        if require_complete and source_task_id is None:
            raise StateError('schema.invalid')
        if source_task_id is not None:
            self.get_task(source_task_id)
        with self._store._lock:
            if not require_complete:
                return [r for r in self._all(self._store._db,'requirement')
                        if source_task_id is None or source_task_id == r['source_task_id']]
            self.authorize('read')
            cursor = self._store._db.execute(
                """SELECT h.id,h.value FROM f02_history h WHERE h.scope=? AND h.kind='requirement'
                   AND json_extract(h.value,'$.source_task_id')=?
                   AND NOT EXISTS(SELECT 1 FROM f02_history n WHERE n.scope=h.scope
                       AND n.kind=h.kind AND n.id=h.id AND n.revision>h.revision) ORDER BY h.id""",
                (self.scope_key,source_task_id))
            result = []
            for requirement_id, value in cursor:
                record = json.loads(value)
                try:
                    self.authorize('read',subject=self._ref('requirement',requirement_id))
                except StateError as err:
                    if record['blocking'] or err.code not in {'scope.denied','policy.denied'}:
                        raise
                    continue
                result.append(record)
            return result

    def transition_requirement(self, requirement_id: str, to_state: str, *, expected_revision: int,
                               operation_id: str, resolved_artifact_refs: list[Json] | None = None,
                               resolved_evidence_refs: list[Json] | None = None,
                               message_id: str | None = None, epoch: int | None = None,
                               attempt_id: str | None = None, expected_task_revision: int | None = None,
                               **metadata: Any) -> Json:
        self.require_domain(self.get_requirement(requirement_id)['target_domain'])
        _fields(metadata, {'reason_code','verification_ref'})
        data = {'to_state':to_state,'resolved_artifact_refs':resolved_artifact_refs,
                'resolved_evidence_refs':resolved_evidence_refs,'epoch':epoch,'attempt_id':attempt_id,
                'expected_task_revision':expected_task_revision,**metadata}
        def apply(conn):
            row = self._one(conn,'requirement',requirement_id)
            self.require_domain(row['target_domain'])
            if epoch is not None or 'worker' in self._roles:
                if epoch is None:
                    raise StateError('executor.stale_epoch')
                self._active(conn,row['target_task_id'],epoch,attempt_id,expected_task_revision)
            _check_rev(row,expected_revision)
            if to_state not in _REQ.get(row['state'],set()):
                raise StateError('state.transition')
            if to_state == 'SATISFIED':
                row.update(resolved_artifact_refs=self._versions(resolved_artifact_refs,nonempty=True),
                           resolved_evidence_refs=self._versions(resolved_evidence_refs,nonempty=True))
            elif resolved_artifact_refs is not None or resolved_evidence_refs is not None:
                raise StateError('schema.invalid')
            if to_state in {'BLOCKED','REJECTED'} and not metadata.get('reason_code'):
                raise StateError('schema.invalid')
            if to_state in {'SATISFIED','CANCELLED','REJECTED'}:
                conn.execute('DELETE FROM f02_edges WHERE scope=? AND requirement_id=?',
                             (self.scope_key,requirement_id))
            row.update(state=to_state,**metadata)
            return self._put(conn,'requirement',requirement_id,row,expected_revision)
        return self._operation('requirement.resolve','requirement',requirement_id,operation_id=operation_id,
                               message_id=message_id,expected=expected_revision,payload=data,
                               roles=('domain','worker','operator'),fn=apply,
                               event=('requirement.resolved' if to_state == 'SATISFIED' else
                                      'requirement.blocked' if to_state == 'BLOCKED' else 'requirement.updated'))[0]

    def cancel_requested_requirement(self, requirement_id: str, *, expected_revision: int,
                                     operation_id: str) -> Json:
        """Requester withdrawal before acceptance only; does not cancel the target task."""
        self.require_domain(self.get_requirement(requirement_id)['requester_domain'])
        if 'worker' in self._roles and not self._roles.intersection({'owner','operator'}):
            raise StateError('executor.stale_epoch')
        def apply(conn):
            row = self._one(conn,'requirement',requirement_id)
            self.require_domain(row['requester_domain'])
            _check_rev(row,expected_revision)
            if row['state'] != 'REQUESTED':
                raise StateError('state.transition')
            conn.execute('DELETE FROM f02_edges WHERE scope=? AND requirement_id=?',
                         (self.scope_key,requirement_id))
            row.update(state='CANCELLED',reason_code='requirement.requester_withdrawn')
            return self._put(conn,'requirement',requirement_id,row,expected_revision)
        return self._operation('requirement.cancel_requested','requirement',requirement_id,
                               operation_id=operation_id,message_id=None,expected=expected_revision,
                               payload={},roles=('domain','operator'),fn=apply,event='requirement.updated')[0]

    def list_outbox(self, *, pending_only: bool = False) -> list[Json]:
        self.authorize('outbox.read')
        with self._store._lock:
            sql = ('SELECT * FROM f02_outbox WHERE scope=?' +
                   (' AND published=0' if pending_only else '') + ' ORDER BY ordinal')
            result = []
            for row in self._store._db.execute(sql,(self.scope_key,)):
                ref = self._ref(row['subject_kind'],row['subject_id'])
                try:
                    self.authorize('read',subject=ref)
                except StateError as exc:
                    if exc.code not in ('scope.denied','policy.denied'):
                        raise
                    continue
                result.append({'event_id':row['event_id'],'operation_id':row['operation_id'],
                               'event_type':row['event_type'],'subject':ref,'revision':row['revision'],
                               'created_at':row['created_at'],'published':bool(row['published']),
                               'envelope':json.loads(row['envelope']) if row['envelope'] else None})
            return result

    def list_wire_outbox(self, *, limit: int = 100) -> list[Json]:
        """Authorized pending wire facts ordered by ordinal; bounded keyset pages.

        Internal entries and ACL-denied rows cannot block later eligible facts.
        Per-page database and result sizes are bounded; scanning denied rows may
        still take multiple pages. No claim/lease is implied by this read.
        """
        if type(limit) is not int or not 1 <= limit <= 1_000:
            raise StateError('schema.invalid')
        self.authorize('outbox.read')
        result, last = [], 0
        with self._store._lock:
            while len(result) < limit:
                rows = self._store._db.execute(
                    """SELECT * FROM f02_outbox WHERE scope=? AND published=0 AND envelope IS NOT NULL
                       AND ordinal>? ORDER BY ordinal LIMIT ?""",
                    (self.scope_key, last, limit)).fetchall()
                if not rows:
                    break
                for row in rows:
                    last = row['ordinal']
                    ref = self._ref(row['subject_kind'], row['subject_id'])
                    try:
                        self.authorize('read', subject=ref)
                    except StateError as exc:
                        if exc.code not in ('scope.denied', 'policy.denied'):
                            raise
                        continue
                    result.append({'event_id':row['event_id'], 'operation_id':row['operation_id'],
                                   'event_type':row['event_type'], 'subject':ref, 'revision':row['revision'],
                                   'created_at':row['created_at'], 'published':bool(row['published']),
                                   'envelope':json.loads(row['envelope'])})
                    if len(result) >= limit:
                        break
        return result

    def authorize_outbox_publish(self, event_id: str) -> None:
        """Check current authority BEFORE external delivery of an F01 envelope.

        This is not a broker receipt or claim; mark_outbox_published rechecks
        authority after delivery. Network I/O must remain outside this unit.
        """
        self.require_role('publisher', 'control', 'operator')
        with self.atomic() as conn:
            row = conn.execute(
                'SELECT subject_kind,subject_id,envelope FROM f02_outbox WHERE scope=? AND event_id=?',
                (self.scope_key, _id(event_id))).fetchone()
            if not row or row['envelope'] is None:
                raise StateError('state.not_found')
            ref = self._ref(row['subject_kind'], row['subject_id'])
            self.authorize('read', subject=ref)
            self.authorize('outbox.publish', subject=ref)

    def mark_outbox_published(self, event_id: str) -> None:
        self.require_role('publisher','control','operator')
        with self.atomic() as conn:
            row = conn.execute('SELECT subject_kind,subject_id FROM f02_outbox WHERE scope=? AND event_id=?',
                               (self.scope_key,_id(event_id))).fetchone()
            if not row:
                raise StateError('state.not_found')
            self.authorize('outbox.publish',subject=self._ref(*row))
            conn.execute('UPDATE f02_outbox SET published=1 WHERE scope=? AND event_id=?',
                         (self.scope_key,event_id))

    def recover_task(self, task_id: str) -> Json:
        """Snapshot after restart. No rescheduling, redispatch, or authority change."""
        with self.atomic():
            task = self.get_task(task_id)
            return {'task':task, 'attempt':self.get_attempt(task['active_attempt_id'])
                    if task['active_attempt_id'] else None,
                    'checkpoint':self.get_checkpoint(task_id),
                    'pending_effects':self.list_pending_effects(task_id),
                    'requirements':self.list_requirements(task_id)}
