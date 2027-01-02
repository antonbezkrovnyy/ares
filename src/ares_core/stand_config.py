"""Owner-local configuration ledger: desired selection is not applied state.

No executor, service/network probe, knowledge activation, or runtime rewrite.
All commands share the stand's exclusive owner lock and exact scope/source.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from dataclasses import asdict
import hashlib
import os
from pathlib import Path
import re
import sqlite3
import stat
import time

from .contracts import canonical_json, content_digest, load_json, validate_id, validate_scope
from .runtime_stand import (
    CONFIG, StandError, _decode_config, _lock, _owned_file,
    _private_dir, _read_json, discover_runtime,
)
from .stand_observability import _readonly, ObservationError

DB_NAME = "control-config.db"
FORMAT = "ares.local.config.state/1.0.0"
REVISION = "ares.local.config.revision/1.0.0"
OBSERVATION = "ares.local.config.observation/1.0.0"
_DB_VERSION = 1
_MAX = (1 << 53) - 1
_HEX = re.compile(r"[a-f0-9]{64}\Z")

_SCHEMA = (
    "CREATE TABLE meta(singleton INTEGER PRIMARY KEY CHECK(singleton=1), identity TEXT NOT NULL)",
    "CREATE TABLE revisions(id TEXT PRIMARY KEY, body TEXT NOT NULL, config_digest TEXT NOT NULL)",
    """CREATE TABLE observations(sequence INTEGER PRIMARY KEY AUTOINCREMENT, generation INTEGER NOT NULL,
       desired TEXT, actual_config_digest TEXT NOT NULL, matched TEXT, status TEXT NOT NULL, body TEXT NOT NULL, body_digest TEXT NOT NULL,
       FOREIGN KEY(desired) REFERENCES revisions(id), FOREIGN KEY(matched) REFERENCES revisions(id))""",
    """CREATE TABLE current_state(singleton INTEGER PRIMARY KEY CHECK(singleton=1), generation INTEGER NOT NULL,
       desired TEXT, last_match TEXT, latest_observation INTEGER,
       FOREIGN KEY(desired) REFERENCES revisions(id), FOREIGN KEY(last_match) REFERENCES revisions(id),
       FOREIGN KEY(latest_observation) REFERENCES observations(sequence))""",
    "CREATE TABLE operations(id TEXT PRIMARY KEY, request_digest TEXT NOT NULL, receipt TEXT NOT NULL, receipt_digest TEXT NOT NULL)",
)
_TABLES = frozenset(("meta", "revisions", "observations", "current_state", "operations"))


class ConfigError(ValueError):
    """Stable safe error; excludes local paths, file contents and raw input."""


def _need(condition, reason):
    if not condition:
        raise ConfigError("config." + reason)


def _json(value):
    return canonical_json(value).decode("utf-8")


def _digest(value):
    _need(type(value) is str and _HEX.fullmatch(value) is not None, "digest")
    return value


def _generation(value):
    _need(type(value) is int and 0 <= value <= _MAX, "generation")
    return value


def _operation_id(value):
    try:
        return validate_id(value)
    except (TypeError, ValueError):
        raise ConfigError("config.operation_id") from None


def _timestamp(clock):
    value = clock()
    _need(type(value) is int and 0 <= value <= _MAX, "clock")
    return value


def _document(value, scope, source, operator):
    try:
        actual_scope, actual_source, actual_operator, policy, digest = _decode_config(value)
        _need((actual_scope, actual_source, actual_operator) == (scope, source, operator), "scope_denied")
        # Closed and explicit local stand config model. No free-text or secret
        # fields, route credentials, active bundle, or arbitrary extensions.
        result = {
            "format": value["format"], "scope": actual_scope, "source": actual_source,
            "operator_id": actual_operator, "policy": asdict(policy), "runtime_sha256": digest,
        }
        canonical_json(result)
        return result
    except ConfigError:
        raise
    except Exception:
        raise ConfigError("config.invalid_stand_document") from None


def _observed_binary_digest(path):
    # Observe pinned executable file content, not a live process. Detect
    # replacement or modification while hashing; no executable is launched.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    def identity(st):
        return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns
    with os.fdopen(fd, "rb") as f:
        start = os.fstat(f.fileno())
        _need(stat.S_ISREG(start.st_mode) and start.st_mode & 0o111, "binary_unavailable")
        h = hashlib.sha256()
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
        _need(identity(start) == identity(os.fstat(f.fileno())) == identity(path.stat()), "binary_changed")
        return h.hexdigest()


def _approved_document(path, sha):
    _digest(sha)
    try:
        fd = _owned_file(Path(path), writable=False)
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(f.fileno())
            _need(st.st_size <= 32 * 1024, "document_size")
            raw = f.read(32 * 1024 + 1)
        _need(len(raw) <= 32 * 1024 and hashlib.sha256(raw).hexdigest() == sha, "document_digest")
        return load_json(raw)
    except ConfigError:
        raise
    except Exception:
        raise ConfigError("config.document_unavailable") from None


class StandConfig:
    """Protected, single-installation control ledger for the existing local stand.

    The explicit CLI identity plus OS-owner/root isolation is the authority here;
    this is not a distributed RBAC/identity server. No command rewrites stand.json.
    """
    def __init__(self, root, *, scope, source, operator_id, runtime_binary=None, clock=None):
        self.root = Path(root)
        try:
            self.scope = validate_scope(scope)
            self.operator_id = validate_id(operator_id)
        except (TypeError, ValueError):
            raise ConfigError("config.scope_denied") from None
        _need(type(source) is str and re.fullmatch(r"[A-Za-z0-9._-]{1,128}", source) is not None, "scope_denied")
        self.source = source
        self.runtime_binary = runtime_binary
        self.clock = clock or (lambda: int(time.time()))
        _need(callable(self.clock), "clock")
        self.identity = {"format": FORMAT, "scope": self.scope, "source": self.source, "operator_id": self.operator_id}

    @contextmanager
    def _locked(self):
        try:
            root = _private_dir(self.root)
            fd = _lock(root)
        except (OSError, StandError) as exc:
            # Preserve the known stand busy outcome; never reflect local paths.
            if isinstance(exc, StandError) and str(exc) == "stand.busy":
                raise ConfigError("config.stand_busy") from None
            raise ConfigError("config.stand_unavailable") from None
        try:
            # Authorization and exact source/scope rechecked on every operation.
            # A corrupted/foreign on-disk config cannot expose ledger content.
            actual = _document(_read_json(root / CONFIG, 32 * 1024, private=True),
                               self.scope, self.source, self.operator_id)
            yield root, actual
        except (OSError, StandError):
            raise ConfigError("config.stand_unavailable") from None
        finally:
            os.close(fd)

    @staticmethod
    def _check_files(root, *, initialize=False):
        from .sqlite_file_identity import private_sqlite_stat
        path = root / DB_NAME
        if initialize and not path.exists() and not path.is_symlink():
            os.close(_owned_file(path, create=True))
        else:
            try:
                private_sqlite_stat(path,writable=True)
            except FileNotFoundError:
                raise ConfigError("config.not_initialized") from None
        for suffix in ("-journal", "-wal", "-shm"):
            side = root / (DB_NAME + suffix)
            try:private_sqlite_stat(side,writable=True)
            except FileNotFoundError:pass
        return path

    def _verify_db(self, db):
        version = db.execute("PRAGMA user_version").fetchone()[0]
        names = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
        _need(version == _DB_VERSION and names == _TABLES, "schema")
        meta = db.execute("SELECT identity FROM meta WHERE singleton=1").fetchone()
        _need(meta is not None and load_json(meta[0]) == self.identity, "scope_denied")

    @contextmanager
    def _writer(self, *, initialize=False):
        with self._locked() as (root, actual):
            db = None
            try:
                path = self._check_files(root, initialize=initialize)
                db = sqlite3.connect(path.absolute().as_uri() + "?mode=rw", uri=True, timeout=10, isolation_level=None)
                db.row_factory = sqlite3.Row
                db.execute("PRAGMA foreign_keys=ON")
                db.execute("PRAGMA synchronous=FULL")
                db.execute("BEGIN IMMEDIATE")
                if initialize and db.execute("PRAGMA user_version").fetchone()[0] == 0:
                    names = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")}
                    _need(not names, "schema")
                    for sql in _SCHEMA:
                        db.execute(sql)
                    db.execute("INSERT INTO meta VALUES(1,?)", (_json(self.identity),))
                    db.execute("INSERT INTO current_state VALUES(1,0,NULL,NULL,NULL)")
                    db.execute("PRAGMA user_version=1")
                self._verify_db(db)
                yield db, actual
                db.commit()
                if initialize:
                    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
                    try: os.fsync(fd)
                    finally: os.close(fd)
            except (ConfigError, StandError):
                if db is not None: db.rollback()
                raise
            except (sqlite3.Error, OSError, ValueError):
                if db is not None: db.rollback()
                raise ConfigError("config.storage_unavailable") from None
            finally:
                if db is not None: db.close()

    @contextmanager
    def _reader(self):
        with self._locked() as (root, actual):
            if not (root / DB_NAME).exists() and not (root / DB_NAME).is_symlink():
                raise ConfigError("config.not_initialized")
            try:
                with _readonly(root, DB_NAME) as db:
                    self._verify_db(db)
                    yield db, actual
            except ObservationError as exc:
                if str(exc) == "observe.uncheckpointed_state":
                    raise ConfigError("config.uncheckpointed_state") from None
                raise ConfigError("config.storage_unavailable") from None
            except (sqlite3.Error, OSError, ValueError) as exc:
                if isinstance(exc, ConfigError): raise
                raise ConfigError("config.storage_unavailable") from None

    @staticmethod
    def _state(db):
        state = db.execute("SELECT * FROM current_state WHERE singleton=1").fetchone()
        _need(state is not None, "schema")
        return state

    def _revision(self, db, ref):
        _digest(ref)
        row = db.execute("SELECT body,config_digest FROM revisions WHERE id=?", (ref,)).fetchone()
        _need(row is not None, "revision_not_found")
        body = load_json(row["body"])
        _need(type(body) is dict and set(body)=={"format","scope","source","author","parent","operation_id","created_at_epoch",
              "config_digest","config","origin","approved_file_sha256"} and body["format"] == REVISION and body["scope"] == self.scope
              and body["source"] == self.source and body["author"] == self.operator_id and
              content_digest(body) == ref and body["config_digest"] == row["config_digest"]
              and content_digest(body["config"]) == row["config_digest"], "revision_integrity")
        _document(body["config"],self.scope,self.source,self.operator_id)
        _operation_id(body["operation_id"]); _generation(body["created_at_epoch"])
        if body["parent"] is not None: _digest(body["parent"])
        _need(body["origin"] in ("current_local","owner_document","approved_file") and
              (body["approved_file_sha256"] is not None)==(body["origin"]=="approved_file"), "revision_integrity")
        if body["approved_file_sha256"] is not None: _digest(body["approved_file_sha256"])
        return body

    def _observation(self, db, sequence):
        row = db.execute("SELECT * FROM observations WHERE sequence=?", (sequence,)).fetchone()
        _need(row is not None, "schema")
        body = load_json(row["body"])
        _need(type(body) is dict and set(body)=={"format","scope","source","operation_id","observed_at_epoch","generation",
              "desired_revision","observed_revision","desired_config_digest","actual_config_digest","config_matches_desired",
              "actual_runtime_digest","actual_config_runtime_digest","binary_status","status","readiness","executor_dispatched"}
              and content_digest(body)==row["body_digest"] and body["format"]==OBSERVATION and body["scope"]==self.scope
              and body["source"]==self.source and body["generation"]==row["generation"] and body["desired_revision"]==row["desired"]
              and body["observed_revision"]==row["matched"] and body["actual_config_digest"]==row["actual_config_digest"]
              and body["status"]==row["status"] and body["readiness"]=="not_probed" and body["executor_dispatched"] is False,
              "observation_integrity")
        if body["status"]=="matching":
            _need(body["desired_revision"] is not None and body["observed_revision"]==body["desired_revision"]
                  and body["config_matches_desired"] is True and body["actual_config_digest"]==body["desired_config_digest"]
                  and self._revision(db, body["desired_revision"])["config_digest"]==body["actual_config_digest"]
                  and body["binary_status"]=="matches_actual_config"
                  and body["actual_runtime_digest"]==body["actual_config_runtime_digest"], "observation_integrity")
        return {"observation_sequence": sequence, "observation_digest": row["body_digest"], **body}

    @staticmethod
    def _request(db, operation_id, action, request):
        op = _operation_id(operation_id)
        digest = content_digest({"action": action, "request": request})
        previous = db.execute("SELECT request_digest,receipt,receipt_digest FROM operations WHERE id=?", (op,)).fetchone()
        if previous is not None:
            _need(previous["request_digest"] == digest, "operation_conflict")
            stored = load_json(previous["receipt"])
            _need(content_digest(stored) == previous["receipt_digest"], "receipt_integrity")
            return op, digest, stored
        return op, digest, None

    @staticmethod
    def _record(db, op, digest, receipt):
        db.execute("INSERT INTO operations VALUES(?,?,?,?)", (op, digest, _json(receipt), content_digest(receipt)))
        return receipt

    @staticmethod
    def _cas(db, expected):
        now = StandConfig._state(db)
        _need(now["generation"] == _generation(expected), "stale_generation")
        return now

    def initialize(self, *, operation_id):
        _operation_id(operation_id)
        with self._writer(initialize=True) as (db, _):
            op, digest, prior = self._request(db, operation_id, "initialize", {})
            if prior is not None: return prior
            state = self._state(db)
            return self._record(db, op, digest, {"operation_id": op, "initialized": True,
                                                 "generation": state["generation"], "desired_revision": state["desired"]})

    def stage(self, config=None, *, expected_generation, operation_id):
        """Stage exact closed owner config or current actual config; never selects it."""
        return self._stage(config, expected_generation=expected_generation, operation_id=operation_id, approved_file_sha256=None)

    def _stage(self, config, *, expected_generation, operation_id, approved_file_sha256):
        _generation(expected_generation)
        origin = "approved_file" if approved_file_sha256 is not None else "current_local" if config is None else "owner_document"
        with self._writer() as (db, actual):
            explicit = None if config is None else _document(config, self.scope, self.source, self.operator_id)
            request = {"expected_generation": expected_generation, "config": explicit, "origin": origin, "approved_file_sha256": approved_file_sha256}
            op, digest, prior = self._request(db, operation_id, "stage", request)
            if prior is not None: return prior
            state = self._cas(db, expected_generation)
            doc = actual if explicit is None else explicit
            conf_digest = content_digest(doc)
            body = {"format": REVISION, "scope": self.scope, "source": self.source, "author": self.operator_id,
                    "parent": state["desired"], "operation_id": op, "created_at_epoch": _timestamp(self.clock),
                    "config_digest": conf_digest, "config": doc, "origin": origin, "approved_file_sha256": approved_file_sha256}
            ref = content_digest(body)
            db.execute("INSERT INTO revisions VALUES(?,?,?)", (ref, _json(body), conf_digest))
            return self._record(db, op, digest, {"operation_id": op, "revision": ref, "parent": state["desired"],
                      "config_digest": conf_digest, "generation": state["generation"], "selected": False})

    def stage_file(self, path, *, sha256, expected_generation, operation_id):
        return self._stage(_approved_document(path, sha256), expected_generation=expected_generation,
                           operation_id=operation_id, approved_file_sha256=sha256)

    def select(self, revision, *, expected_generation, operation_id, rollback=False):
        """Explicit CAS selection. Rollback selects a previously observed match."""
        _digest(revision); _generation(expected_generation); _need(type(rollback) is bool, "rollback")
        action = "rollback" if rollback else "select"
        with self._writer() as (db, _):
            op, digest, prior = self._request(db, operation_id, action, {"revision": revision, "expected_generation": expected_generation})
            if prior is not None: return prior
            state = self._cas(db, expected_generation)
            target = self._revision(db, revision)
            changed = state["desired"] != revision
            if rollback:
                proof = db.execute("SELECT sequence FROM observations WHERE desired=? AND matched=? AND status='matching' ORDER BY sequence DESC LIMIT 1", (revision, revision)).fetchone()
                _need(proof is not None, "rollback_unobserved")
                self._observation(db, proof[0])
            if changed:
                if not rollback:
                    _need(target["parent"] == state["desired"], "stale_parent")
                next_generation = _generation(state["generation"] + 1)
                updated = db.execute("UPDATE current_state SET desired=?,generation=? WHERE singleton=1 AND generation=?",
                                     (revision, next_generation, expected_generation))
                _need(updated.rowcount == 1, "stale_generation")
            else:
                next_generation = state["generation"]
            return self._record(db, op, digest, {"operation_id": op, "action": action,
                     "previous_desired_revision": state["desired"], "desired_revision": revision,
                     "generation": next_generation, "desired_changed": changed,
                     "executor_dispatched": False, "applied": False, "readiness": "not_probed"})

    def observe(self, *, expected_generation, operation_id):
        """Record an actual content/hash observation while holding the stand lock."""
        _generation(expected_generation)
        with self._writer() as (db, actual):
            op, digest, prior = self._request(db, operation_id, "observe", {"expected_generation": expected_generation})
            if prior is not None: return prior
            state = self._cas(db, expected_generation)
            actual_digest = content_digest(actual)
            runtime_digest = None
            try:
                binary = discover_runtime(self.runtime_binary)
                if binary is not None and binary.is_file() and os.access(binary, os.X_OK):
                    runtime_digest = _observed_binary_digest(binary)
            except (OSError, ValueError):
                pass
            runtime_state = "unavailable" if runtime_digest is None else "matches_actual_config" if runtime_digest == actual["runtime_sha256"] else "mismatch"
            desired = state["desired"]
            expected_digest = self._revision(db, desired)["config_digest"] if desired is not None else None
            config_equal = None if desired is None else actual_digest == expected_digest
            if desired is None:
                status = "no_desired"
            elif not config_equal:
                status = "drift"
            elif runtime_state == "unavailable":
                status = "binary_unavailable"
            elif runtime_state == "mismatch":
                status = "binary_mismatch"
            else:
                status = "matching"
            matched = desired if status == "matching" else None
            if matched is None and runtime_state == "matches_actual_config":
                # Only last previously confirmed exact content, not a guessed
                # revision among staged drafts with equal payload.
                old = db.execute("""SELECT sequence FROM observations WHERE actual_config_digest=?
                                  AND status='matching' ORDER BY sequence DESC LIMIT 1""", (actual_digest,)).fetchone()
                if old is not None: matched = self._observation(db, old[0])["observed_revision"]
            row = {"format": OBSERVATION, "scope": self.scope, "source": self.source,
                   "operation_id": op, "observed_at_epoch": _timestamp(self.clock),
                   "generation": state["generation"], "desired_revision": desired,
                   "observed_revision": matched, "desired_config_digest": expected_digest,
                   "actual_config_digest": actual_digest, "config_matches_desired": config_equal,
                   "actual_runtime_digest": runtime_digest, "actual_config_runtime_digest": actual["runtime_sha256"],
                   "binary_status": runtime_state, "status": status, "readiness": "not_probed",
                   "executor_dispatched": False}
            inserted = db.execute("""INSERT INTO observations(generation,desired,actual_config_digest,matched,status,body,body_digest)
                                     VALUES(?,?,?,?,?,?,?)""", (state["generation"], desired, actual_digest, matched, status, _json(row), content_digest(row)))
            sequence = inserted.lastrowid
            last_match = desired if status == "matching" else state["last_match"]
            updated = db.execute("UPDATE current_state SET latest_observation=?,last_match=? WHERE singleton=1 AND generation=?",
                                 (sequence, last_match, expected_generation))
            _need(updated.rowcount == 1, "stale_generation")
            return self._record(db, op, digest, {"observation_sequence": sequence,
                      "observation_digest": content_digest(row), **row})

    def operation(self, operation_id):
        with self._reader() as (db, _):
            row = db.execute("SELECT receipt,receipt_digest FROM operations WHERE id=?", (_operation_id(operation_id),)).fetchone()
            _need(row is not None, "operation_not_found")
            receipt = load_json(row["receipt"]); _need(content_digest(receipt)==row["receipt_digest"], "receipt_integrity")
            return receipt

    def revision(self, revision):
        with self._reader() as (db, _):
            return {"revision": revision, "body": self._revision(db, revision)}

    def status(self):
        """Read recorded metadata only; detect invalidated observation without mutating."""
        with self._reader() as (db, actual):
            state = self._state(db)
            desired = state["desired"]
            latest = state["latest_observation"]
            observation = None
            if latest is not None:
                observation = self._observation(db, latest)
            current_digest = content_digest(actual)
            if desired is None: status = "no_desired"
            elif observation is None: status = "not_observed"
            elif observation["generation"] != state["generation"]: status = "observation_stale"
            elif observation["actual_config_digest"] != current_digest: status = "observation_stale"
            else: status = observation["status"]
            # Binary is not rehashed by status: report recorded outcome, not
            # real-time health or readiness. Explicit observe records new facts.
            return {"format": FORMAT, "scope": self.scope, "source": self.source,
                    "generation": state["generation"], "desired_revision": desired,
                    "desired_config_digest": self._revision(db, desired)["config_digest"] if desired else None,
                    "current_config_digest": current_digest, "last_matching_revision": state["last_match"],
                    "recorded_observation": observation, "status": status, "readiness": "not_probed",
                    "observation_mode": "recorded_owner_local", "current_binary_status": "not_probed", "runtime_live_probe": "not_run",
                    "config_executor": "not_implemented", "distributed_health": "unavailable"}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument("--root", type=Path, required=True); p.add_argument("--scope-json", required=True)
    p.add_argument("--source", required=True); p.add_argument("--operator-id", required=True)
    p.add_argument("--runtime", type=Path)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    s = sub.add_parser("init"); s.add_argument("--operation-id", required=True)
    op = sub.add_parser("operation"); op.add_argument("--operation-id", required=True)
    rev = sub.add_parser("revision"); rev.add_argument("--revision", required=True)
    for name in ("stage-current", "stage-file", "select", "rollback", "observe"):
        s = sub.add_parser(name); s.add_argument("--operation-id", required=True)
        s.add_argument("--expected-generation", type=int, required=True)
        if name == "stage-file":
            s.add_argument("--config", type=Path, required=True); s.add_argument("--sha256", required=True)
        elif name in ("select", "rollback"):
            s.add_argument("--revision", required=True)
    a = p.parse_args(argv)
    try:
        config = StandConfig(a.root, scope=load_json(a.scope_json), source=a.source, operator_id=a.operator_id, runtime_binary=a.runtime)
        if a.cmd == "init": result = config.initialize(operation_id=a.operation_id)
        elif a.cmd == "status": result = config.status()
        elif a.cmd == "operation": result = config.operation(a.operation_id)
        elif a.cmd == "revision": result = config.revision(a.revision)
        else:
            kw = {"operation_id": a.operation_id, "expected_generation": a.expected_generation}
            if a.cmd == "stage-current": result = config.stage(**kw)
            elif a.cmd == "stage-file": result = config.stage_file(a.config, sha256=a.sha256, **kw)
            elif a.cmd in ("select", "rollback"): result = config.select(a.revision, rollback=a.cmd == "rollback", **kw)
            else: result = config.observe(**kw)
        print(_json(result)); return 0
    except ConfigError as exc:
        print(_json({"status": "blocked", "reason": str(exc)})); return 1
    except Exception:
        print(_json({"status": "blocked", "reason": "config.failed_closed"})); return 1


if __name__ == "__main__":
    raise SystemExit(main())
