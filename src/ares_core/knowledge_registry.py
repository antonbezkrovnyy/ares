"""K01 local knowledge and evidence authority.

Sessions are bound by a TRUSTED authenticated service, not a remote login/role
API. Publication is separate from staging, retrieval, export and activation.
Only a configured independent, local domain gate can publish. No network or
model capability is granted by a record, a search hit, or an evidence receipt.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import stat
import threading
from collections.abc import Mapping
from contextlib import contextmanager
from datetime import datetime, timezone
from hashlib import sha256
from importlib.resources import files
from pathlib import Path
from uuid import UUID

from .contracts import ContractError, canonical_json, content_digest, validate_contract, validate_scope
from .domains.rules import DomainError, normalization_shape, parser_shape, ref as native_ref, taxonomy_shape

_DOMAINS = frozenset(("parser", "normalization", "taxonomy"))
_KINDS = frozenset(("rule", "component", "capability", "dictionary"))
_EVIDENCE = frozenset(("observation", "controls", "evaluation", "research"))
_ROLES = frozenset(("owner", "auditor", "researcher", "publisher", "reader"))
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_VERSION = re.compile(r"(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})\Z")
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_TAG = re.compile(r"[a-z0-9][a-z0-9_.:-]{0,63}\Z")
_GATE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}\Z")
_SCHEMA = re.compile(r"[a-z_][a-z0-9_]{0,62}\Z")
_MAX_DOC = 256 * 1024
_MAX_REFS = 32
_MAX_GRAPH = 128
_MAX_GATE_BYTES = 8 * 1024 * 1024
_MAX_INT = 2**53 - 1
_MAX_SCAN = 4096
_MAX_PAGE = 128
_CHECKS = {"positive", "negative", "boundary", "regression"}
_MIGRATIONS = tuple((n, body, sha256(body.encode()).hexdigest())
    for n, name in ((1, "001_registry.sql"), (2, "002_stand_binding.sql"))
    for body in (files(__package__).joinpath("knowledge_migrations", name).read_text("utf-8"),))
_MIGRATION_DDL = "CREATE TABLE IF NOT EXISTS k01_migrations(version INTEGER PRIMARY KEY, checksum TEXT NOT NULL)"


class KnowledgeError(ValueError):
    """Stable safe code; no submitted text, DSN, SQL, evidence or provider output."""

    def __init__(self, code):
        self.code = code
        super().__init__(code)


def _need(ok, code="knowledge.invalid"):
    if not ok:
        raise KnowledgeError(code)


def _matches(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def _one(value, choices):
    return type(value) is str and value in choices


def _json(value):
    try:
        return canonical_json(value).decode("utf-8")
    except (ContractError, UnicodeError, RecursionError):
        raise KnowledgeError("knowledge.invalid") from None


def _copy(value):
    return json.loads(_json(value))


def _scope(value):
    try:
        _need(isinstance(value, Mapping))
        return validate_scope(dict(value))
    except ContractError:
        raise KnowledgeError("knowledge.invalid") from None


def _plain(value, maximum):
    return (type(value) is str and 0 < len(value) <= maximum and value == value.strip()
            and all(ch.isprintable() for ch in value))


def _doc(value, scope):
    # Cheap lower bound before serializing. An oversized Python value or huge
    # container cannot require building a huge canonical intermediate first.
    remaining = _MAX_DOC

    def preflight(item, depth):
        nonlocal remaining
        _need(depth <= 64, "knowledge.limit")
        remaining -= 1
        _need(remaining >= 0, "knowledge.limit")
        if type(item) is str:
            remaining -= len(item)
            _need(remaining >= 0, "knowledge.limit")
        elif type(item) is dict:
            _need(len(item) <= remaining, "knowledge.limit")
            if all(k in item for k in scope):
                _need(all(item[k] == v for k, v in scope.items()), "knowledge.denied")
            for key, part in item.items():
                _need(type(key) is str)
                preflight(key, depth + 1)
                if key == "scope" and type(part) is dict and any(k in part for k in scope):
                    _need(part == scope, "knowledge.denied")
                preflight(part, depth + 1)
        elif type(item) is list:
            _need(len(item) <= remaining, "knowledge.limit")
            for part in item:
                preflight(part, depth + 1)
        else:
            _need(item is None or type(item) is bool or type(item) is int and abs(item) <= _MAX_INT)

    _need(type(value) is dict)
    preflight(value, 0)
    raw = _json(value)
    _need(len(raw.encode()) <= _MAX_DOC, "knowledge.limit")
    return json.loads(raw)


def _ref(value, *, evidence=False):
    fields = {"scope", "domain", "kind", "id", "digest"} | (set() if evidence else {"version"})
    _need(type(value) is dict and set(value) == fields)
    _need(_one(value["domain"], _DOMAINS) and _one(value["kind"], _EVIDENCE if evidence else _KINDS)
          and _matches(_ID, value["id"]) and _matches(_DIGEST, value["digest"])
          and (evidence or _matches(_VERSION, value["version"])))
    return {**value, "scope": _scope(value["scope"])}


def _refs(values, *, evidence=False):
    _need(type(values) in (list, tuple) and len(values) <= _MAX_REFS)
    refs = [_ref(value, evidence=evidence) for value in values]
    _need(len({_json(r) for r in refs}) == len(refs))
    return sorted(refs, key=_json)


def _opaque(ref):
    return str(UUID(hex=content_digest(ref)[:32], version=4))


def to_version_ref(ref, *, published=False):
    """F01 identity projection, NOT authority or proof that the release exists."""
    ref = _ref(ref)
    _need(type(published) is bool)
    return {"entity": {"kind": "release" if published else "candidate",
                       "id": _opaque(ref), "scope": ref["scope"]},
            "revision": 1, "content_digest": ref["digest"]}


def _cursor(n):
    _need(type(n) is int and 0 <= n <= _MAX_INT)
    return n


def _page(limit):
    _need(type(limit) is int and 1 <= limit <= _MAX_PAGE)


def _schema_name(name):
    _need(_matches(_SCHEMA, name) and not name.startswith("pg_")
          and name not in {"public", "information_schema"}, "knowledge.schema")
    return name


def _pg():
    try:
        import psycopg
        from psycopg import sql
    except ImportError:
        raise KnowledgeError("knowledge.driver_missing") from None
    return psycopg, sql


def _install(db):
    db.execute(_MIGRATION_DDL)
    rows = db.execute("SELECT version,checksum FROM k01_migrations ORDER BY version").fetchall()
    expected = [(n,digest) for n,_,digest in _MIGRATIONS]
    _need(rows == expected[:len(rows)], "knowledge.migration_mismatch")
    for n,body,digest in _MIGRATIONS[len(rows):]:
        # Only committed migration assets are split; no request-controlled SQL.
        for statement in body.split(";"):
            if statement.strip():
                db.execute(statement)
        db.execute("INSERT INTO k01_migrations(version,checksum) VALUES(?,?)",(n,digest))
    _verify_migration(db)


def _verify_migration(db):
    _need(db.execute("SELECT version,checksum FROM k01_migrations ORDER BY version").fetchall()
          == [(n,digest) for n,_,digest in _MIGRATIONS], "knowledge.migration_mismatch")


class _PgStatements:
    def __init__(self, db):
        self.db = db

    def execute(self, statement, args=()):
        # Every statement is owned by this module. Only values are interpolated
        # by the driver, never translated as part of SQL.
        return self.db.execute(statement.replace("?", "%s"), args)


@contextmanager
def _pg_tx(dsn, schema, *, write=False, install=False):
    driver, sql = _pg()
    try:
        with driver.connect(dsn, autocommit=True) as connection, connection.transaction():
            if write:
                connection.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                connection.execute("SET LOCAL synchronous_commit TO 'on'")
                # One serial write lane per installation schema for CAS/idempotency.
                # The READ COMMITTED statements following the wait see its results.
                key = int.from_bytes(sha256(("ares-k01:" + schema).encode()).digest()[:8], "big", signed=True)
                connection.execute("SELECT pg_catalog.pg_advisory_xact_lock(%s)", (key,))
            else:
                connection.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            if install:
                connection.execute(sql.SQL("CREATE SCHEMA IF NOT EXISTS {}").format(sql.Identifier(schema)))
            connection.execute(sql.SQL("SET LOCAL search_path TO {}, pg_catalog, pg_temp").format(sql.Identifier(schema)))
            yield _PgStatements(connection)
    except driver.Error:
        raise KnowledgeError("knowledge.storage_unavailable") from None


def migrate_knowledge_postgres(dsn, *, schema="ares_knowledge"):
    """Run as migration owner. Application sessions never run DDL or fall back."""
    with _pg_tx(dsn, _schema_name(schema), write=True, install=True) as db:
        _install(db)


class _Authority:
    def _configure(self, gate, policy):
        _need((gate is None or callable(gate)) and (policy is None or callable(policy)))
        self._gate, self._policy = gate, policy

    def session(self, scope, principal_id, *, roles=("reader",), domain=None):
        """Bind only server-authenticated identity/roles. Default is metadata-only."""
        return KnowledgeSession(self, scope, principal_id, roles, domain)


class KnowledgeRegistry(_Authority):
    """Local SQLite reference. Separate processes on a file serialize in the DB."""

    def __init__(self, path: str | Path, *, gate=None, policy=None):
        self._configure(gate, policy)
        self._lock = threading.RLock()
        # Selected observations can be sensitive; do not leave a default-0644
        # DB behind. The operator owns the containing directory and DB backups.
        if str(path) != ":memory:":
            try:
                fd = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
                try:
                    info = os.fstat(fd)
                    _need(stat.S_ISREG(info.st_mode) and not (info.st_mode & 0o077)
                          and (not hasattr(os, "geteuid") or info.st_uid == os.geteuid()),
                          "knowledge.unsafe_storage")
                finally:
                    os.close(fd)
            except OSError:
                raise KnowledgeError("knowledge.unsafe_storage") from None
        try:
            self._db = sqlite3.connect(str(path), timeout=15, isolation_level=None, check_same_thread=False)
            self._db.execute("PRAGMA foreign_keys=ON")
            self._db.execute("PRAGMA synchronous=FULL")
            with self._tx(write=True) as db:
                _install(db)
        except sqlite3.Error:
            raise KnowledgeError("knowledge.storage_unavailable") from None

    @contextmanager
    def _tx(self, *, write=False):
        with self._lock:
            try:
                self._db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                try:
                    yield self._db
                    self._db.commit()
                except BaseException:
                    self._db.rollback()
                    raise
            except sqlite3.Error:
                raise KnowledgeError("knowledge.storage_unavailable") from None

    def close(self):
        with self._lock:
            self._db.close()


class PostgreSQLKnowledgeRegistry(_Authority):
    """Durable adapter using the same repository and policy semantics as SQLite."""

    def __init__(self, dsn: str, *, schema="ares_knowledge", gate=None, policy=None):
        self._configure(gate, policy)
        self._dsn, self._schema = dsn, _schema_name(schema)
        with self._tx() as db:
            _verify_migration(db)

    def _tx(self, *, write=False):
        return _pg_tx(self._dsn, self._schema, write=write)

    def _stand_binding(self, identity, *, create=False):
        # Private installation composition, not a KnowledgeSession operation.
        _need(type(identity) is dict and set(identity)=={"format","scope","source","operator_id","schema","binding_id"}
              and identity["format"]=="ares.stand.k01-backend/1" and identity["schema"]==self._schema
              and _plain(identity["source"],128), "knowledge.binding_invalid")
        scope=_scope(identity["scope"])
        key=_json(scope)
        try:
            _need(all(str(UUID(identity[k]))==identity[k] and UUID(identity[k]).version==4
                      for k in ("operator_id","binding_id")), "knowledge.binding_invalid")
        except (ValueError,TypeError,AttributeError):
            raise KnowledgeError("knowledge.binding_invalid") from None
        value=_json(identity)
        digest=sha256(value.encode()).hexdigest()
        with self._tx(write=create) as db:
            row=db.execute("SELECT digest,body FROM k01_stand_binding WHERE scope=?",(key,)).fetchone()
            if create:
                # A pending local binding may only resume before domain material exists.
                for table in ("k01_candidates","k01_evidence","k01_releases","k01_operations","k01_history"):
                    _need(db.execute("SELECT 1 FROM "+table+" WHERE scope=? LIMIT 1",(key,)).fetchone() is None,
                          "knowledge.binding_scope_not_fresh")
                if row is None:
                    db.execute("INSERT INTO k01_stand_binding(scope,digest,body) VALUES(?,?,?)",(key,digest,value))
                    row=(digest,value)
            _need(row==(digest,value),"knowledge.binding_mismatch")

    def close(self):
        pass  # Transactions create and close their own independent connections.


class KnowledgeSession:
    """Scoped research/release port. Identity, roles and scope are not wire inputs."""

    def __init__(self, registry, scope, principal_id, roles, domain):
        _need(_matches(_ID, principal_id))
        _need(type(roles) in (tuple, list) and 0 < len(roles) <= len(_ROLES)
              and all(_one(r, _ROLES) for r in roles))
        _need(domain is None or _one(domain, _DOMAINS))
        self._registry = registry
        self._sc = _json(_scope(scope))
        self._actor, self._roles, self._domain = principal_id, frozenset(roles), domain

    @property
    def scope(self):
        return json.loads(self._sc)

    @property
    def domain(self):
        return self._domain

    def _check_ref(self, value, *, evidence=False):
        ref = _ref(value, evidence=evidence)
        _need(ref["scope"] == self.scope, "knowledge.denied")
        return ref

    def _auth(self, action, target=None):
        if target is not None:
            _need(target["scope"] == self.scope, "knowledge.denied")
        own = target is not None and self.domain is not None and self.domain == target["domain"]
        owner = "owner" in self._roles
        if action in {"metadata.list", "metadata.read"}:
            allowed = True
        elif action == "content.read":
            allowed = bool(self._roles & {"owner", "publisher", "researcher", "auditor"})
        elif action in {"candidate.read", "evidence.read", "history.read"}:
            # A publisher may verify linked cross-domain control suites, not a
            # neighboring domain's unqualified raw observation or private draft.
            shared_control = (action == "evidence.read" and target["kind"] == "controls"
                              and "publisher" in self._roles)
            allowed = owner or "auditor" in self._roles or shared_control or (
                own and bool(self._roles & {"researcher", "publisher"}))
        elif action in {"candidate.stage", "evidence.record"}:
            allowed = own and (owner or "researcher" in self._roles)
        elif action == "release.publish":
            allowed = own and (owner or "publisher" in self._roles)
        else:
            allowed = False
        _need(allowed, "knowledge.denied")
        if self._registry._policy is not None:
            principal = {"scope": self.scope, "principal_id": self._actor,
                         "roles": sorted(self._roles), "domain": self.domain}
            try:
                decision = self._registry._policy(principal, action, _copy(target))
            except Exception:
                raise KnowledgeError("knowledge.denied") from None
            _need(decision is True, "knowledge.denied")

    def _opkey(self, operation_id):
        _need(self.domain is not None, "knowledge.denied")
        _need(_matches(_ID, operation_id))
        return self._sc, self.domain, operation_id

    def _prior(self, db, operation_id, fingerprint=None):
        row = db.execute("SELECT actor,action,fingerprint,outcome,result FROM k01_operations "
                         "WHERE scope=? AND domain=? AND operation_id=?", self._opkey(operation_id)).fetchone()
        if row is None:
            return None
        actor, action, fp, outcome, result = row
        _need(actor == self._actor, "knowledge.denied")
        _need(fingerprint is None or fp == fingerprint, "knowledge.operation_conflict")
        ref = json.loads(result)
        self._auth(action, ref)
        if outcome != "committed":
            raise KnowledgeError("knowledge.gate_rejected")
        return ref

    def operation(self, operation_id):
        """Lost response recovery, subject to the original current permission."""
        with self._registry._tx() as db:
            prior = self._prior(db, operation_id)
            _need(prior is not None, "knowledge.not_found")
            return prior

    def _record(self, db, operation_id, action, fp, ref, *, outcome="committed", gate=None):
        opkey = self._opkey(operation_id)
        db.execute("INSERT INTO k01_operations VALUES(?,?,?,?,?,?,?,?)",
                   (*opkey, self._actor, action, fp, outcome, _json(ref)))
        n = db.execute("SELECT COALESCE(MAX(ordinal),0)+1 FROM k01_history WHERE scope=?", (self._sc,)).fetchone()[0]
        event = {"ordinal": _cursor(n), "ref": ref, "operation_id": operation_id,
                 "action": action, "outcome": outcome, "actor": self._actor,
                 "recorded_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")}
        if gate is not None:
            event["gate_receipt"] = gate
        db.execute("INSERT INTO k01_history VALUES(?,?,?,?,?,?,?)",
                   (self._sc, n, self.domain, ref["kind"], ref["id"], operation_id, _json(event)))

    def record_evidence(self, evidence_id, *, kind, content, operation_id):
        """Commit an observation/control/evaluation/research document AND receipt atomically."""
        _need(_one(kind, _EVIDENCE) and _matches(_ID, evidence_id))
        identity = {"scope": self.scope, "domain": self.domain, "kind": kind, "id": evidence_id}
        self._auth("evidence.record", identity)
        doc = _doc(content, self.scope)
        ref = {**identity, "digest": content_digest({"identity": identity, "content": doc})}
        action = "evidence.record"
        fp = content_digest({"action": action, "ref": ref})
        with self._registry._tx(write=True) as db:
            self._auth(action, ref)
            prior = self._prior(db, operation_id, fp)
            if prior is not None:
                return prior
            row = db.execute("SELECT digest FROM k01_evidence WHERE scope=? AND domain=? AND entity_id=?",
                             (self._sc, self.domain, evidence_id)).fetchone()
            if row:
                _need(row[0] == ref["digest"], "knowledge.immutable")
                self._evidence(db, ref)
            else:
                db.execute("INSERT INTO k01_evidence VALUES(?,?,?,?,?,?)",
                           (self._sc, self.domain, evidence_id, kind, ref["digest"], _json(doc)))
            self._record(db, operation_id, action, fp, ref)
        return ref

    def _evidence(self, db, ref):
        self._auth("evidence.read", ref)
        row = db.execute("SELECT content FROM k01_evidence WHERE scope=? AND domain=? AND kind=? "
                         "AND entity_id=? AND digest=?",
                         (self._sc, ref["domain"], ref["kind"], ref["id"], ref["digest"])).fetchone()
        _need(row is not None, "knowledge.not_found")
        doc = json.loads(row[0])
        identity = {k: v for k, v in ref.items() if k != "digest"}
        _need(content_digest({"identity": identity, "content": doc}) == ref["digest"], "knowledge.corrupt")
        return {"ref": ref, "content": doc}

    def read_evidence(self, ref):
        ref = self._check_ref(ref, evidence=True)
        with self._registry._tx() as db:
            return self._evidence(db, ref)

    def evidence_metadata(self, ref):
        """Exact committed evidence identity and existing ACL, without SELECT content."""
        ref = self._check_ref(ref, evidence=True)
        self._auth("evidence.read", ref)
        with self._registry._tx() as db:
            row = db.execute("SELECT digest FROM k01_evidence WHERE scope=? AND domain=? AND kind=? "
                             "AND entity_id=? AND digest=?",
                             (self._sc, ref["domain"], ref["kind"], ref["id"], ref["digest"])).fetchone()
            _need(row is not None, "knowledge.not_found")
            self._auth("evidence.read", ref)
            return {"ref": ref}

    def _entry(self, db, ref, *, published=True, material=False):
        action = ("content.read" if material else "metadata.read") if published else "candidate.read"
        self._auth(action, ref)
        # Metadata paths never select protected content. The manifest's digest
        # includes a separate content digest so both projections can be verified.
        content_col = ", c.content" if material else ""
        join = "JOIN" if published else "LEFT JOIN"
        row = db.execute("SELECT c.manifest,r.ordinal" + content_col + " FROM k01_candidates c " + join
                         + " k01_releases r ON c.scope=r.scope AND c.digest=r.digest "
                         "WHERE c.scope=? AND c.digest=?", (self._sc, ref["digest"])).fetchone()
        _need(row is not None, "knowledge.not_found")
        manifest = json.loads(row[0])
        _need(content_digest(manifest) == ref["digest"], "knowledge.corrupt")
        _need(manifest["identity"] == {k: v for k, v in ref.items() if k != "digest"}, "knowledge.not_found")
        if published:
            self._auth("metadata.read", ref)
        for dep in manifest["dependencies"]:
            self._auth("metadata.read", dep)
        entry = {k: manifest[k] for k in ("title", "description", "tags", "dependencies")}
        entry.update(ref=ref, ordinal=row[1])
        if material:
            doc = json.loads(row[2])
            _need(content_digest(doc) == manifest["content_digest"], "knowledge.corrupt")
            entry.update(content=doc, evidence=manifest["evidence"])
        return entry

    def read(self, ref):
        ref = self._check_ref(ref)
        with self._registry._tx() as db:
            return self._entry(db, ref, material=True)

    def read_candidate(self, ref):
        ref = self._check_ref(ref)
        with self._registry._tx() as db:
            return self._entry(db, ref, published=False, material=True)

    def get_metadata(self, ref):
        ref = self._check_ref(ref)
        with self._registry._tx() as db:
            return self._entry(db, ref)

    def resolve_version(self, version_ref):
        try:
            wire = validate_contract("VersionRef", version_ref)
        except ContractError:
            raise KnowledgeError("knowledge.invalid") from None
        ent = wire["entity"]
        _need(ent["scope"] == self.scope, "knowledge.denied")
        _need(ent["kind"] in {"candidate", "release"} and wire["revision"] == 1 and "content_digest" in wire)
        published = ent["kind"] == "release"
        with self._registry._tx() as db:
            row = db.execute("SELECT domain,kind,entity_id,version,digest FROM k01_candidates WHERE "
                             "scope=? AND wire_id=? AND digest=?", (self._sc, ent["id"],
                                                                    wire["content_digest"])).fetchone()
            _need(row is not None, "knowledge.not_found")
            ref = self._row_ref(row)
            self._entry(db, ref, published=published)
            _need(wire == to_version_ref(ref, published=published), "knowledge.not_found")
            return ref

    def _row_ref(self, row):
        return {"scope": self.scope, **dict(zip(("domain", "kind", "id", "version", "digest"), row, strict=True))}

    def _head(self, db, domain, kind, entity_id):
        row = db.execute("SELECT c.domain,c.kind,c.entity_id,c.version,c.digest FROM k01_heads h "
                         "JOIN k01_candidates c ON h.scope=c.scope AND h.digest=c.digest WHERE "
                         "h.scope=? AND h.domain=? AND h.kind=? AND h.entity_id=?",
                         (self._sc, domain, kind, entity_id)).fetchone()
        return self._row_ref(row) if row else None

    def head(self, kind, id, *, domain=None):
        domain = self.domain if domain is None else domain
        _need(_one(domain, _DOMAINS) and _one(kind, _KINDS) and _matches(_ID, id))
        self._auth("metadata.list")
        with self._registry._tx() as db:
            ref = self._head(db, domain, kind, id)
            if ref is not None:
                self._entry(db, ref)
            return ref

    def _snapshot(self, db):
        return db.execute("SELECT COALESCE(MAX(ordinal),0) FROM k01_releases WHERE scope=?",
                          (self._sc,)).fetchone()[0]

    def snapshot(self):
        """Monotone scope-local publication high-water mark (no content/status grant)."""
        self._auth("metadata.list")
        with self._registry._tx() as db:
            return self._snapshot(db)

    def list_published(self, *, kind=None, domain=None, after=0, limit=50, through=None):
        _page(limit)
        _cursor(after)
        _need((kind is None or _one(kind, _KINDS)) and (domain is None or _one(domain, _DOMAINS)))
        if through is not None:
            _cursor(through)
        self._auth("metadata.list")
        query = "SELECT domain,kind,entity_id,version,digest,ordinal FROM k01_releases WHERE scope=?"
        params = [self._sc]
        for field, val in (("domain",domain), ("kind",kind)):
            if val is not None:
                query += " AND " + field + "=?"
                params.append(val)
        quote = query + " AND ordinal>? AND ordinal<=? ORDER BY ordinal LIMIT ?"
        with self._registry._tx() as db:
            upper = self._snapshot(db) if through is None else through
            result, scanned = [], 0
            while len(result) < limit:
                rows = db.execute(quote, (*params, after, upper, limit)).fetchall()
                for row in rows:
                    scanned += 1
                    _need(scanned <= _MAX_SCAN, "knowledge.visibility_limit")
                    after = row[-1]
                    try:
                        result.append(self._entry(db, self._row_ref(row[:-1])))
                    except KnowledgeError as exc:
                        if exc.code != "knowledge.denied":
                            raise
                    if len(result) == limit:
                        return result
                if len(rows) < limit:
                    break
            return result

    def stage(self, *, kind, id, version, title, description, tags, content, dependencies=(), evidence=(), operation_id):
        _need(_one(kind, _KINDS) and _matches(_ID, id) and _matches(_VERSION, version))
        identity = {"scope": self.scope, "domain": self.domain, "kind": kind, "id": id, "version": version}
        self._auth("candidate.stage", identity)
        _need(_plain(title, 160) and _plain(description, 1024))
        _need(type(tags) in (list, tuple) and len(tags) <= 24 and all(_matches(_TAG, tag) for tag in tags))
        _need(len(set(tags)) == len(tags))
        deps, proofs, doc = _refs(dependencies), _refs(evidence, evidence=True), _doc(content, self.scope)
        for target in (*deps, *proofs):
            _need(target["scope"] == self.scope, "knowledge.denied")
        _need(all(ref["domain"] == self.domain for ref in proofs), "knowledge.denied")
        manifest = {"identity": identity, "title": title, "description": description, "tags": sorted(tags),
                    "dependencies": deps, "evidence": proofs, "content_digest": content_digest(doc)}
        ref = {**identity, "digest": content_digest(manifest)}
        action = "candidate.stage"
        fp = content_digest({"action": action, "ref": ref})
        with self._registry._tx(write=True) as db:
            self._auth(action, ref)
            for proof in proofs:
                self._evidence(db, proof)
            resolved = [self._entry(db, d, material=True) for d in deps]
            # An exact dependency must be a release, not a mutable head, copied
            # string, staged object, or another version with a matching family ID.
            if kind == "rule":
                self._native(doc, ref, resolved)
            elif kind == "dictionary" and self.domain == "taxonomy":
                self._class_dictionary(doc, ref, resolved)
            prior = self._prior(db, operation_id, fp)
            if prior is not None:
                return prior
            row = db.execute("SELECT digest FROM k01_candidates WHERE scope=? AND digest=?",
                             (self._sc, ref["digest"])).fetchone()
            if row is None:
                db.execute("INSERT INTO k01_candidates VALUES(?,?,?,?,?,?,?,?,?)",
                           (self._sc, self.domain, kind, id, version, ref["digest"], _opaque(ref),
                            _json(manifest), _json(doc)))
                for dep in deps:
                    db.execute("INSERT INTO k01_edges VALUES(?,?,?)", (self._sc, ref["digest"], dep["digest"]))
            else:
                self._entry(db, ref, published=False, material=True)
            self._record(db, operation_id, action, fp, ref)
        return ref

    @staticmethod
    def _class_dictionary(doc, pin, resolved):
        from .semantic_class import CLASS_FORMAT, SOURCE_FORMAT, verify_class_dependencies, check_semantic_catalog
        rec = {"ref":pin,"content":doc,"dependencies":[r["ref"] for r in resolved]}
        try:
            if doc.get("format") == CLASS_FORMAT or pin["id"].startswith("class:"):
                _need(doc.get("format") == CLASS_FORMAT,"knowledge.class_identity")
                verify_class_dependencies(rec, resolved)
            elif doc.get("format") == SOURCE_FORMAT:
                check_semantic_catalog([rec,*resolved])
        except (DomainError, KeyError, TypeError, ValueError):
            raise KnowledgeError("knowledge.class_dependencies") from None

    @staticmethod
    def _native(doc, ref, resolved):
        domain = ref["domain"]
        try:
            {"parser": parser_shape, "normalization": normalization_shape, "taxonomy": taxonomy_shape}[domain](doc)
        except (DomainError, KeyError, ValueError, TypeError):
            raise KnowledgeError("knowledge.rule_shape") from None
        _need((doc["id"], doc["version"]) == (ref["id"], ref["version"]), "knowledge.rule_identity")
        if domain == "parser" and doc.get("format") == "ares.parser/1.1.0":
            from .parser_graph_knowledge import direct_component_pins, graph_roots
            try:
                expected = direct_component_pins(graph_roots(doc), resolved, ref["scope"])
                _need(sorted(map(_json, expected)) == sorted(map(_json, (r["ref"] for r in resolved))),
                      "knowledge.graph_dependency")
            except (ValueError, KeyError, TypeError):
                raise KnowledgeError("knowledge.graph_dependency") from None
        upstream = {"normalization": "parser", "taxonomy": "normalization"}.get(domain)
        if upstream:
            expected = doc[upstream]
            matches = [r for r in resolved if r["ref"]["kind"] == "rule" and r["ref"]["domain"] == upstream]
            _need(len(matches) == 1 and expected == native_ref(matches[0]["content"]),
                  "knowledge.native_dependency")
        if domain == "taxonomy" and doc.get("format") == "ares.taxonomy/1.1.0":
            from .downstream_checks import check_catalog
            from .semantic_class import check_source_binding
            try:
                catalogs = [r for r in resolved if r["ref"]["kind"] == "dictionary"]
                _need(len(catalogs) + 1 == len(resolved), "knowledge.module_dependencies")
                cat = check_catalog("taxonomy", catalogs)
                check_source_binding(cat, matches[0]["content"])
                cls = cat["class"]
                _need((doc["class_id"], doc["class_version"], doc["condition"], doc["core"], doc["modules"]) ==
                      (cls["id"], cls["version"], cls["condition"], cls["roles"], cls["modules"]),
                      "knowledge.module_dependencies")
                # Class dependency graph must explicitly pin the same independent
                # native module releases; no hidden body, alias, or latest lookup.
                if "semantic_class" not in cat:
                    class_record = next(r for r in catalogs if r["content"].get("family") == "class")
                    module_refs = [r["ref"] for r in catalogs if r is not class_record]
                    _need(sorted(map(_json, class_record["dependencies"])) == sorted(map(_json, module_refs)),
                          "knowledge.module_dependencies")
            except (DomainError, KeyError, ValueError, TypeError, StopIteration):
                raise KnowledgeError("knowledge.module_dependencies") from None

    def find(self, kind, id, *, domain=None, version=None):
        """Published family head or exact semantic version; never resolve by similarity."""
        domain = self.domain if domain is None else domain
        _need(_one(domain, _DOMAINS) and _one(kind, _KINDS) and _matches(_ID, id))
        _need(version is None or _matches(_VERSION, version))
        self._auth("metadata.list")
        with self._registry._tx() as db:
            if version is None:
                ref = self._head(db, domain, kind, id)
            else:
                row = db.execute("SELECT domain,kind,entity_id,version,digest FROM k01_releases "
                                 "WHERE scope=? AND domain=? AND kind=? AND entity_id=? AND version=?",
                                 (self._sc, domain, kind, id, version)).fetchone()
                ref = self._row_ref(row) if row else None
            return self._entry(db, ref) if ref else None

    def _consumers(self, db, previous):
        """Walk exact reverse edges, through historical nodes; return current consumers.

        Incomplete traversal is a blocker, not an empty impact set. All edges point to
        published, older exact versions, so a staged candidate cannot create a cycle.
        """
        if previous is None:
            return []
        todo, seen, heads = [previous["digest"]], {previous["digest"]}, {}
        while todo:
            target = todo.pop()
            rows = db.execute(
                "SELECT r.domain,r.kind,r.entity_id,r.version,r.digest,h.digest FROM k01_edges e "
                "JOIN k01_releases r ON e.scope=r.scope AND e.owner_digest=r.digest "
                "LEFT JOIN k01_heads h ON r.scope=h.scope AND r.digest=h.digest "
                "WHERE e.scope=? AND e.target_digest=? ORDER BY r.digest LIMIT ?",
                (self._sc, target, _MAX_GRAPH + 1)).fetchall()
            for row in rows:
                digest = row[4]
                if row[5] is not None:
                    heads[digest] = self._row_ref(row[:5])
                if digest not in seen:
                    seen.add(digest)
                    _need(len(seen) <= _MAX_GRAPH, "knowledge.impact_limit")
                    todo.append(digest)
        return [heads[d] for d in sorted(heads)]

    def _context(self, db, ref, expected):
        self._auth("release.publish", ref)
        current = self._head(db, ref["domain"], ref["kind"], ref["id"])
        _need(current == expected, "knowledge.head_conflict")
        if current is not None:
            old = tuple(map(int, current["version"].split(".")))
            new = tuple(map(int, ref["version"].split(".")))
            _need(old < new, "knowledge.version_conflict")
        budget, cache, evidence_cache = [0], {}, {}

        def charge(value):
            budget[0] += len(_json(value).encode())
            _need(budget[0] <= _MAX_GATE_BYTES, "knowledge.impact_limit")
            return value

        def material(r):
            if r["digest"] not in cache:
                _need(len(cache) < _MAX_GRAPH, "knowledge.impact_limit")
                cache[r["digest"]] = charge(self._entry(db, r, material=True))
            return cache[r["digest"]]

        def proof(r):
            if r["digest"] not in evidence_cache:
                _need(len(evidence_cache) < 4 * _MAX_GRAPH, "knowledge.impact_limit")
                evidence_cache[r["digest"]] = charge(self._evidence(db, r))
            return evidence_cache[r["digest"]]

        candidate = charge(self._entry(db, ref, published=False, material=True))
        _need(candidate["ordinal"] is None, "knowledge.version_conflict")
        candidate_evidence = [proof(e) for e in candidate["evidence"]]
        if ref["kind"] == "rule":
            _need(any(e["ref"]["kind"] == "controls" for e in candidate_evidence), "knowledge.no_controls")
        prev = material(current) if current is not None else None
        prev_evidence = [proof(e) for e in prev["evidence"]] if prev else []
        deps = [material(r) for r in candidate["dependencies"]]
        # Freeze all exact upstream material, including the Parser pinned by a
        # Taxonomy rule's Normalization dependency. Never replace pins with heads.
        closure = {}
        pending = list(candidate["dependencies"])
        while pending:
            d = pending.pop()
            if d["digest"] not in closure:
                # Currentness applies to the whole closure on *both* CAS passes.
                # A Normalization head still pinning an older Parser is not
                # automatically a compatible basis for a new Taxonomy release.
                _need(self._head(db, d["domain"], d["kind"], d["id"]) == d, "knowledge.dependency_stale")
                # Committing this head must not instantly stale one of its own
                # dependencies. The previous family revision is already bound by
                # expected_head; family lineage is not an executable dependency.
                _need(any(d[key] != ref[key] for key in ("domain", "kind", "id")),
                      "knowledge.dependency_cycle")
                rec = material(d)
                closure[d["digest"]] = rec
                pending.extend(rec["dependencies"])
        impacted = [material(r) for r in self._consumers(db, current)]
        peers = []
        if ref["kind"] == "rule":
            rows = db.execute("SELECT c.domain,c.kind,c.entity_id,c.version,c.digest FROM k01_heads h "
                              "JOIN k01_candidates c ON c.scope=h.scope AND c.digest=h.digest WHERE "
                              "h.scope=? AND h.domain=? AND h.kind='rule' AND h.entity_id<>? "
                              "ORDER BY c.digest LIMIT ?", (self._sc, ref["domain"], ref["id"], _MAX_GRAPH + 1)).fetchall()
            _need(len(rows) <= _MAX_GRAPH, "knowledge.impact_limit")
            peers = [material(self._row_ref(row)) for row in rows]
        elif ref["domain"] == "taxonomy" and ref["kind"] == "dictionary" and ref["id"].startswith("class:"):
            rows = db.execute("SELECT c.domain,c.kind,c.entity_id,c.version,c.digest FROM k01_heads h "
                              "JOIN k01_candidates c ON c.scope=h.scope AND c.digest=h.digest WHERE "
                              "h.scope=? AND h.domain='taxonomy' AND h.kind='dictionary' AND c.entity_id LIKE 'class:%' "
                              "AND h.entity_id<>? ORDER BY c.digest LIMIT ?", (self._sc, ref["id"], _MAX_GRAPH + 1)).fetchall()
            _need(len(rows) <= _MAX_GRAPH, "knowledge.impact_limit")
            peers = [material(self._row_ref(row)) for row in rows]
            self._class_dictionary(candidate["content"],ref,deps)
        # Related historical graph closure is an exact additive CAS binding,
        # not candidate dependencies and never resolved through current heads.
        related_closure = None
        if ref["domain"] == "parser" and ref["kind"] == "rule":
            source = candidate["content"].get("source")
            relevant = [r for r in ([prev] if prev is not None else []) + peers
                        if r["content"].get("source") == source]
            graph_version = "ares.parser/1.1.0"
            if candidate["content"].get("format") == graph_version or any(
                    r["content"].get("format") == graph_version for r in relevant):
                related_closure = {}
                pending = [d for r in relevant if r["content"].get("format") == graph_version for d in r["dependencies"]]
                while pending:
                    d = pending.pop()
                    if d["digest"] not in related_closure:
                        _need(d["domain"] == "parser" and d["kind"] == "component","knowledge.graph_dependency")
                        rec = material(d);related_closure[d["digest"]] = rec;pending.extend(rec["dependencies"])
        related = {}
        for rec in [*closure.values(), *impacted, *peers]:
            for e in rec["evidence"]:
                if e["kind"] == "controls":
                    related[e["digest"]] = proof(e)
        ctx = {"candidate": candidate, "evidence": candidate_evidence, "previous": prev,
               "previous_evidence": prev_evidence, "dependencies": deps,
               "dependency_closure": [closure[d] for d in sorted(closure)], "impacted": impacted,
               "peers": peers, "related_evidence": [related[d] for d in sorted(related)]}
        if related_closure is not None:
            ctx["related_dependency_closure"] = [related_closure[d] for d in sorted(related_closure)]
        # All content and evidence are immutable and checked on load. Only exact
        # identities go into the persisted binding fingerprint, never observation text.
        bindings = {"candidate": ref, "previous": current, "evidence": candidate["evidence"],
                    "dependencies": candidate["dependencies"], "upstream": [r["ref"] for r in ctx["dependency_closure"]],
                    "impacted": [r["ref"] for r in impacted], "peers": [r["ref"] for r in peers],
                    "related_evidence": [r["ref"] for r in ctx["related_evidence"]]}
        if related_closure is not None:
            bindings["related_upstream"] = [r["ref"] for r in ctx["related_dependency_closure"]]
        return ctx, bindings

    @staticmethod
    def _verdict(gate, context):
        _need(gate is not None, "knowledge.no_gate")
        try:
            raw = gate(context)
        except Exception:
            # Infrastructure errors may be retried and do not constitute a
            # deterministic failed validation. Never propagate local evidence text.
            raise KnowledgeError("knowledge.gate_unavailable") from None
        _need(type(raw) is dict and set(raw) == {"passed", "checks", "validator", "policy"}
              and _matches(_GATE_ID, raw["validator"]) and _matches(_GATE_ID, raw["policy"])
              and type(raw["passed"]) is bool and type(raw["checks"]) is dict
              and set(raw["checks"]) == _CHECKS and all(type(v) is bool for v in raw["checks"].values()),
              "knowledge.gate_invalid")
        result = _copy(raw)
        _need(not result["passed"] or all(result["checks"].values()), "knowledge.gate_invalid")
        return result

    def publish(self, ref, *, expected_head=None, operation_id):
        """Domain-owned, evidence-bound CAS. No caller-supplied verdict and no activation.

        Keep slow deterministic validation OUTSIDE the writer lock. Under the
        commit lock, reauthorize and recompute the exact impact/dependency context.
        A lost response can be replayed without reexecuting the gate.
        """
        ref = self._check_ref(ref)
        expected = self._check_ref(expected_head) if expected_head is not None else None
        _need(expected is None or all(expected[k] == ref[k] for k in ("domain","kind","id")))
        action = "release.publish"
        self._auth(action, ref)
        self._opkey(operation_id)
        fp = content_digest({"action": action, "ref": ref, "expected_head": expected})
        with self._registry._tx() as db:
            prior = self._prior(db, operation_id, fp)
            if prior is not None:
                return prior
            ctx, bindings = self._context(db, ref, expected)
            binding = content_digest(bindings)
        # Detach gate inputs from the CAS parameters and receipt. A trusted
        # validator may destructively consume its inputs, but cannot modify them
        # in our caller or change the candidate being committed.
        verdict = self._verdict(self._registry._gate, _copy(ctx))
        receipt = {**verdict, "candidate_digest": ref["digest"], "context_digest": binding,
                   "expected_head_digest": expected["digest"] if expected is not None else None}
        with self._registry._tx(write=True) as db:
            prior = self._prior(db, operation_id, fp)
            if prior is not None:
                return prior
            _, fresh = self._context(db, ref, expected)
            _need(content_digest(fresh) == binding, "knowledge.impact_changed")
            if verdict["passed"]:
                ordinal = _cursor(self._snapshot(db) + 1)
                db.execute("INSERT INTO k01_releases VALUES(?,?,?,?,?,?,?,?)",
                           (self._sc, self.domain, ref["kind"], ref["id"], ref["version"],
                            ref["digest"], ordinal, _json({**receipt, "inputs": fresh})))
                db.execute("INSERT INTO k01_heads VALUES(?,?,?,?,?) ON CONFLICT(scope,domain,kind,entity_id) "
                           "DO UPDATE SET digest=excluded.digest", (self._sc, self.domain, ref["kind"],
                                                                    ref["id"], ref["digest"]))
            self._record(db, operation_id, action, fp, ref,
                         outcome="committed" if verdict["passed"] else "rejected", gate=receipt)
        _need(verdict["passed"], "knowledge.gate_rejected")
        return ref

    def release_receipt(self, ref):
        """Review the exact gate outcome; not an export or runtime activation token."""
        ref = self._check_ref(ref)
        self._auth("history.read", ref)
        with self._registry._tx() as db:
            self._entry(db, ref)
            row = db.execute("SELECT gate_receipt FROM k01_releases WHERE scope=? AND digest=?",
                             (self._sc, ref["digest"])).fetchone()
            receipt = json.loads(row[0])
            inputs = receipt["inputs"]
            _need(content_digest(inputs) == receipt["context_digest"], "knowledge.corrupt")
            for key in ("dependencies", "upstream", "impacted", "peers"):
                for r in inputs[key]:
                    self._auth("metadata.read", r)
            for r in inputs.get("related_upstream", []):
                self._auth("metadata.read", r)
            for key in ("evidence", "related_evidence"):
                for r in inputs[key]:
                    self._auth("evidence.read", r)
            if inputs["previous"] is not None:
                self._auth("metadata.read", inputs["previous"])
            return receipt

    def history(self, *, kind=None, id=None, domain=None, after=0, limit=50):
        """Bounded authorized audit trail, including failed gate verdicts; no raw data."""
        _page(limit)
        _cursor(after)
        domain = self.domain if domain is None else domain
        _need(_one(domain, _DOMAINS) and (kind is None or _one(kind, _KINDS | _EVIDENCE))
              and (id is None or _matches(_ID, id)))
        self._auth("history.read", {"scope": self.scope, "domain": domain})
        query = "SELECT details,ordinal FROM k01_history WHERE scope=? AND domain=?"
        params = [self._sc, domain]
        if kind is not None:
            query += " AND kind=?"
            params.append(kind)
        if id is not None:
            query += " AND entity_id=?"
            params.append(id)
        with self._registry._tx() as db:
            result, scanned = [], 0
            while len(result) < limit:
                rows = db.execute(query + " AND ordinal>? ORDER BY ordinal LIMIT ?",
                                  (*params, after, limit)).fetchall()
                for details, after in rows:
                    scanned += 1
                    _need(scanned <= _MAX_SCAN, "knowledge.visibility_limit")
                    event = json.loads(details)
                    try:
                        self._auth("history.read", event["ref"])
                        if event["action"] == "evidence.record":
                            self._auth("evidence.read", event["ref"])
                        else:
                            self._auth("candidate.read", event["ref"])
                    except KnowledgeError as exc:
                        if exc.code == "knowledge.denied":
                            continue
                        raise
                    result.append(event)
                    if len(result) == limit:
                        return result
                if len(rows) < limit:
                    break
            return result
