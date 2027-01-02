"""PostgreSQL F02 durable-state adapter, with explicit versioned migrations.

F02 and colocated F04/Temporal control SQL use one transaction. SQLite is not
used as a database backend; the runtime cannot silently provision new tables.
The installation component schema is a transaction lock domain: all application
writers must use this adapter and the same schema. See POSTGRES.md.
"""
from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from hashlib import sha256
from importlib.resources import files
import os
import json
import re
import threading
from typing import Any

from .state import Json, StateError, StateSession
from .postgres_provider_sql import TABLE as _PROVIDER_TABLE, QUERIES as _PROVIDER_QUERIES, DDL_HASHES as _PROVIDER_DDL

_SCHEMA = re.compile(r'[a-z_][a-z0-9_]{0,62}\Z')
_MIGRATIONS = ((1, '001_f02.sql'), (2, '002_f04_temporal.sql'), (3, '003_wire_outbox.sql'),
               (4, '004_knowledge_feedback.sql'), (5, '005_occurrence_queue.sql'), (6, '006_occurrence_control.sql'), (7, '007_provider_egress.sql'), (8, '008_lexical_candidates.sql'), (9, '009_embedding.sql'), (10, '010_live_search.sql'), (11, '011_independent_evidence.sql'), (12, '012_independent_review_requests.sql'), (13, '013_independent_review_execution.sql'), (14, '014_agent_trace.sql'), (15, '015_occurrence_recheck.sql'), (16, '016_provisional_normalization_draft.sql'), (17, '017_provisional_taxonomy_draft.sql'), (18, '018_provisional_chain_cache.sql'), (19, '019_expired_failure_retirement.sql'))
_JSON_FIELDS = {'task_id': 'effect_task_id', 'state': 'effect_state',
                'source_task_id': 'requirement_source_task_id'}
_HISTORY_INSERT = 'INSERT INTO f02_history(scope,kind,id,revision,value) VALUES(?,?,?,?,?)'
# All supported query strings are repository-owned constants (or composed solely
# from constants); this is not a general SQLite-to-Postgres translator.
_TABLE = re.compile(r'\b(?:f02_(?:history|operations|inbox|outbox|edges)|'
                    r'f04_(?:operations|capacity|admission|route|limit|call|retired_call|projection|delivery|recheck)|'
                    r'k06_(?:cursors|feedback|occurrences|work|publications|requirements|assemblies|source_mode)|temporal_tick)\b')
_IGNORE = {
    'INSERT OR IGNORE INTO f04_capacity VALUES (?,?,?)':
        'INSERT INTO f04_capacity VALUES (?,?,?) ON CONFLICT(installation,class) DO NOTHING',
    'INSERT OR IGNORE INTO f04_retired_call VALUES(?,?,?,?)':
        'INSERT INTO f04_retired_call VALUES(?,?,?,?) ON CONFLICT(scope,call_id) DO NOTHING',
}
# Approved local constructor DDL. These exact definitions are replaced by
# migration 002, never executed by the application role. New DDL requires a migration.
_PROVISIONING = frozenset({
    '5d38eea3876346b119e710cfadf10ba1af2522d518d317df04e4b7e5e7ec376b',  # f04_operations
    '2375dae14046d97f917a1f16fc9462daf47e938447b35c3146a0fff32069958e',  # f04_capacity
    'a94699c71040f3c6f1171b6c1e434120f4453c52dd1f192968826d6015ce8356',  # f04_admission
    'c2da10f957f9949c8e7e8798ce64da55009009203bf02cecd42e48cfcec09009',  # f04_active_slot
    '4b30ba1fdd32e6589fb92cd86902304468cbca94685af4b65ecb7341bb5ff457',  # f04_route(scope
    '7bac0b7ff192bb7fd8ab83ac75434e405b485b97817368394e28278a5a8e9635',  # f04_limit(installation
    '0937ad42e1ce1c33ac8ca2454d60e41e380be0bed67a3e070384a7d420b44ea4',  # f04_call(scope
    '2407f4fa03bbd67e21189291679ed6a698721ae7d084906aee2f8f25600da481',  # f04_retired_call(scope
    '7e3f48b8f2ab0e941904ae4cf549df11c52eb9c5f938a9e6df340670abe2b015',  # f04_call_buckets
    'd9f36e0a0980b9b34e65bf2ad83a87feacf945f6565005915aa140c60a1fe557',  # f04_projection(scope
    '9f1e4102682442a3b7b3e2a3cf8a6ee61d23e02931837b809795450d8b689add',  # f04_delivery(scope
    'b342148fd403092e4a136b0f90d0b0934f586104a36b4e39e4f8a07007e9bd9c',  # f04_recheck(scope
    '868ecbb9d6d18e4910b3ce7718a01b96a3722cc22b87d95e72a94940ec30795b',  # temporal_tick
    'fb2b329fee6e551879ade8a63302fdab82536da8187f64466f1078e112f5d8d9',  # EXISTS
    '7a67daca2b271281b1f47609b4d1d19be37ebb09fa320749714c83f121c62c0a',  # k06_cursors
    'b98d8a0d79e456d7552f34079f6ed137f3da933de8f49ead35eb622955278826',  # k06_feedback
    '7d8f96832d26c1820ac0178b8644fd4988cc74d770ec411e316c4d11cbe695a6',  # k06_occurrences
    '797c1369a26a9fa631b99c45523e6bdcd3cf2beea6fe713aa444053960a0d156',  # k06_work
    '7d157b864cef63fbf8ea65be55899f73c722ced935f424c43f87f6e6a12eab36',  # k06_publications
    '01c93b772d45195beac56221a2a3ce6c1bc4a102077e81cca5a5735b6f2ef69f',  # k06_requirements
    '47a37ee93045cd70ece90db628ed2cc5a6b6d28fa52847e37e9849bd2fe4ba60',  # k06_assemblies
})



def _driver():
    try:
        import psycopg
        from psycopg import sql
    except ImportError:
        raise StateError('storage.driver_missing') from None
    return psycopg, sql


def _schema_name(schema: str) -> str:
    if (not isinstance(schema, str) or not _SCHEMA.fullmatch(schema)
            or schema.startswith('pg_') or schema in {'public', 'information_schema'}):
        raise StateError('schema.invalid')
    return schema


def _lock_key(schema: str) -> int:
    return int.from_bytes(sha256(('ares-f02:' + schema).encode()).digest()[:8],
                          byteorder='big', signed=True)


def _migration_sources() -> list[tuple[int, str, str]]:
    root = files('ares_core').joinpath('postgres_migrations')
    result = []
    for version, name in _MIGRATIONS:
        data = root.joinpath(name).read_bytes()
        result.append((version, sha256(data).hexdigest(), data.decode('utf-8')))
    return result


def _lock(db, schema: str) -> None:
    # Read committed is essential: after waiting for the schema lock, statements
    # must see the previous lock owner's committed facts, not a pre-lock snapshot.
    db.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED')
    db.execute("SET LOCAL synchronous_commit TO 'on'")
    db.execute('SELECT pg_catalog.pg_advisory_xact_lock(%s)', (_lock_key(schema),))


def _connect(dsn: str):
    psycopg, _ = _driver()
    try:
        return psycopg.connect(dsn, autocommit=True)
    except psycopg.Error:
        raise StateError('storage.unavailable') from None


def _set_search_path(db, schema: str) -> None:
    _, sql = _driver()
    # Only a trusted, dedicated component schema and the system catalog. No public
    # schema fallback or identifiers assembled from request content.
    db.execute(sql.SQL('SET search_path TO {}, pg_catalog').format(sql.Identifier(schema)))


def _verify_versions(db) -> None:
    rows = db.execute('SELECT version, checksum FROM f02_migrations ORDER BY version').fetchall()
    expected = [(version, digest) for version, digest, _ in _migration_sources()]
    if rows != expected:
        raise StateError('storage.migration_mismatch')


def migrate_postgres(dsn: str, *, schema: str = 'ares_f02') -> None:
    """Apply committed migrations atomically. Run with a dedicated migration role."""
    schema = _schema_name(schema)
    psycopg, sql = _driver()
    db = _connect(dsn)
    try:
        with db.transaction():
            _lock(db, schema)
            db.execute(sql.SQL('CREATE SCHEMA IF NOT EXISTS {}').format(sql.Identifier(schema)))
            _set_search_path(db, schema)
            db.execute("""CREATE TABLE IF NOT EXISTS f02_migrations (
                version INTEGER PRIMARY KEY, checksum TEXT NOT NULL,
                applied_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP)""")
            present = db.execute('SELECT version, checksum FROM f02_migrations ORDER BY version').fetchall()
            sources = _migration_sources()
            expected = [(v, digest) for v, digest, _ in sources]
            if present != expected[:len(present)]:
                raise StateError('storage.migration_mismatch')
            for version, checksum, statement in sources[len(present):]:
                # Migration assets are trusted fixed SQL; no external interpolation.
                db.execute(statement, prepare=False)
                db.execute('INSERT INTO f02_migrations(version, checksum) VALUES (%s,%s)',
                           (version, checksum))
            _verify_versions(db)
    except psycopg.Error:
        raise StateError('storage.migration_failed') from None
    finally:
        db.close()


class _Row(tuple):
    """Positional iteration and named indexing, matching F02's row expectations."""
    def __new__(cls, values, positions):
        row = super().__new__(cls, values)
        row.positions = positions
        return row

    def __getitem__(self, name):
        return super().__getitem__(self.positions[name] if isinstance(name, str) else name)


def _rows(cursor):
    positions = {column.name: i for i, column in enumerate(cursor.description or ())}

    def make(values):
        return _Row(values, positions)
    return make


def _query(statement: str) -> str:
    # Known F02 JSON scalar expressions become indexed typed projections.
    # Keep stored JSON as text (even escaped U+0000 is valid canonical JSON).
    if _PROVIDER_TABLE.search(statement):
        if statement not in _PROVIDER_QUERIES:
            raise StateError('storage.unsupported_statement')
        return statement.replace('?', '%s')
    if not _TABLE.search(statement) or not re.match(r'\s*(SELECT|INSERT|UPDATE|DELETE)\b', statement):
        raise StateError('storage.unsupported_statement')
    for alias in ('', 'h.'):
        for field, column in _JSON_FIELDS.items():
            statement = statement.replace(f"json_extract({alias}value,'$.{field}')",
                                          alias + column)
    if 'json_extract' in statement.lower():
        raise StateError('storage.unsupported_statement')
    statement = _IGNORE.get(statement, statement)
    if 'OR IGNORE' in statement:
        raise StateError('storage.unsupported_statement')
    return statement.replace('?', '%s')


class _F02Connection:
    def __init__(self, db):
        self._db = db

    def execute(self, statement: str, params=()):
        psycopg, _ = _driver()
        if statement.lstrip().startswith('CREATE '):
            if sha256(' '.join(statement.split()).encode()).hexdigest() not in (_PROVISIONING | _PROVIDER_DDL) or params:
                raise StateError('storage.migration_required')
            # The constructor's local provision() call is intentionally a no-op;
            # the already verified migration created exactly that table/index.
            return None
        if statement == _HISTORY_INSERT:
            # Derived scalar projections are inserted with the immutable history
            # row, never accepted independently from a command or mutable index.
            kind = params[1]
            value = json.loads(params[4])
            params = (*params,
                      value['task_id'] if kind == 'effect' else None,
                      value['state'] if kind == 'effect' else None,
                      value['source_task_id'] if kind == 'requirement' else None)
            statement = ('INSERT INTO f02_history(scope,kind,id,revision,value,'
                         'effect_task_id,effect_state,requirement_source_task_id) '
                         'VALUES(?,?,?,?,?,?,?,?)')
        if statement == "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?" and tuple(params) in (('f04_call',),('provider_egress_handoff',)):
            query = 'SELECT 1 FROM pg_catalog.pg_tables WHERE schemaname=current_schema() AND tablename=%s'
        else:
            query = _query(statement)
        try:
            return self._db.execute(query, params)
        except psycopg.Error:
            # Never include SQL, server diagnostics, DSN or document contents.
            raise StateError('storage.unavailable') from None


class _PostgreSQLSession(StateSession):
    def atomic(self):
        """Trusted F02 unit-of-work; all nested mutations use savepoints."""
        return self._store._tx()

    @contextmanager
    def _native_occurrence_atomic(self):
        """Internal P1 repository port, shares F02 lock, connection and savepoints."""
        with self.atomic() as connection:
            yield connection._db

    def get_effect(self, effect_id: str, revision: int | None = None) -> Json:
        # The alias lookup spans several reads. Serialize them with writers so a
        # concurrent intent/receipt cannot be observed in half of the lookup.
        with self.atomic():
            return super().get_effect(effect_id, revision)


    def list_wire_outbox(self, *, limit: int = 100) -> list[Json]:
        """Bounded pending wire messages (internal transitions never leave F02)."""
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise StateError('schema.invalid')
        self.authorize('outbox.read')
        result = []
        last_ordinal = 0
        # Consistent order with the write lock; page past any invisible heads
        # without suppressing unrelated authorized records further in the queue.
        with self.atomic() as conn:
            while len(result) < limit:
                page = conn.execute(
                    'SELECT * FROM f02_outbox WHERE scope=? AND published=0 AND envelope IS NOT NULL '
                    'AND ordinal>? ORDER BY ordinal LIMIT ?',
                    (self.scope_key, last_ordinal, limit)).fetchall()
                if not page:
                    break
                for row in page:
                    last_ordinal = row['ordinal']
                    ref = self._ref(row['subject_kind'], row['subject_id'])
                    try:
                        self.authorize('read', subject=ref)
                    except StateError as exc:
                        if exc.code not in {'scope.denied', 'policy.denied'}:
                            raise
                        continue
                    result.append({'event_id': row['event_id'], 'operation_id': row['operation_id'],
                                   'event_type': row['event_type'], 'subject': ref,
                                   'revision': row['revision'], 'created_at': row['created_at'],
                                   'published': False, 'envelope': json.loads(row['envelope'])})
                    if len(result) == limit:
                        break
        return result


class PostgreSQLStateStore:
    """F02 + colocated F04 implementation. One connection per store, one lock per schema.

    Separate stores/processes using the same schema share a database advisory lock.
    This favors correctness during the first pilot, not horizontal write throughput.
    """
    def __init__(self, dsn: str, *, schema: str = 'ares_f02',
                 policy: Callable[[Json, str, Json | None], bool] | None = None,
                 neighbors: set[tuple[str, str]] | None = None):
        self.schema = _schema_name(schema)
        self._lock = threading.RLock()
        self._local = threading.local()
        self._policy = policy
        self._neighbors = frozenset({('taxonomy', 'normalization'), ('normalization', 'parser')}
                                    if neighbors is None else neighbors)
        self._connection = _connect(dsn)
        psycopg, _ = _driver()
        try:
            _set_search_path(self._connection, self.schema)
            _verify_versions(self._connection)
            self._connection.row_factory = _rows
        except psycopg.Error:
            self._connection.close()
            raise StateError('storage.migration_required') from None
        except BaseException:
            self._connection.close()
            raise
        self._db = _F02Connection(self._connection)

    def session(self, scope: Mapping[str, Any], principal_id: str | Mapping[str, Any],
                *, roles: tuple[str, ...] = ('owner',), domain: str | None = None) -> StateSession:
        return _PostgreSQLSession(self, scope, principal_id, roles=roles, domain=domain)

    @contextmanager
    def _tx(self) -> Iterator[_F02Connection]:
        psycopg, _ = _driver()
        with self._lock:
            depth = getattr(self._local, 'depth', 0)
            finished = False
            try:
                with self._connection.transaction():
                    if not depth:
                        _lock(self._connection, self.schema)
                    self._local.depth = depth + 1
                    yield self._db
                    finished = True
            except psycopg.Error:
                # A disconnected client may not know if PostgreSQL committed.
                # Caller must reopen and read the same operation key, not execute
                # a fresh external operation or generate a fresh business key.
                raise StateError('storage.commit_unknown' if finished and not depth
                                 else 'storage.unavailable') from None
            finally:
                self._local.depth = depth

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def __enter__(self) -> PostgreSQLStateStore:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()


def main() -> None:
    """Explicit migration command: python -m ares_core.postgres migrate."""
    import argparse
    parser = argparse.ArgumentParser(description='ARES F02 PostgreSQL migration')
    parser.add_argument('command', choices=['migrate'])
    parser.add_argument('--schema', default='ares_f02')
    args = parser.parse_args()
    dsn = os.environ.get('ARES_POSTGRES_DSN')
    if not dsn:
        parser.exit(2, 'ARES_POSTGRES_DSN required\n')
    try:
        migrate_postgres(dsn, schema=args.schema)
    except StateError as error:
        parser.exit(1, error.code + '\n')
    print('F02 PostgreSQL migrations applied')


if __name__ == '__main__':
    main()
