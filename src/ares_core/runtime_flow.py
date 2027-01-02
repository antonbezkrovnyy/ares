"""F07 local single-installation durable file ingestion/output reference.

Callers supply a trusted registry pin provider and a deterministic Rust evaluator.
No control-plane, LLM, network or connector calls occur in this module.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
import hashlib
import os
from pathlib import Path
import re
import sqlite3
import stat
import tempfile
import time
from typing import Callable
from uuid import uuid4

from . import runtime_retention as retention
from . import runtime_delivery_horizon as horizon
from . import runtime_stream_guard as stream_guard
from .contracts import canonical_json, load_json, validate_id, validate_scope
from .contracts_schema import MAX_INT
from .domains.rules import token, version
from .normalization_chain import CHAIN_OUTPUT_SCHEMA,catalog_pin,pin_shape
from . import runtime_live_origin as live_origin
from . import runtime_parser_overlay as parser_overlay
from .normalization_primitives import primitive,parameter_kind

_FAILURES = {"unknown_format", "ambiguous_parser", "parser_error", "normalization_error",
             "taxonomy_error", "missing_capability", "invalid", "incomplete", "runtime_failure"}
_SCHEMA = """
CREATE TABLE IF NOT EXISTS obs(
 id TEXT PRIMARY KEY, installation TEXT NOT NULL, tenant TEXT NOT NULL, scope BLOB NOT NULL,
 source TEXT NOT NULL, upload TEXT NOT NULL, position INTEGER NOT NULL,
 digest TEXT NOT NULL, received INTEGER NOT NULL, raw BLOB, size INTEGER NOT NULL,
 expires INTEGER NOT NULL, availability TEXT NOT NULL, outcome TEXT NOT NULL,
 duplicates INTEGER NOT NULL DEFAULT 0, active_attempt INTEGER NOT NULL,
 UNIQUE(scope,source,upload,position)
);
CREATE TABLE IF NOT EXISTS attempts(
 observation TEXT NOT NULL REFERENCES obs(id), revision INTEGER NOT NULL,
 operation TEXT NOT NULL, pin BLOB NOT NULL, outcome TEXT NOT NULL, diagnostics BLOB NOT NULL,
 matches BLOB NOT NULL, completed INTEGER, event BLOB,
 PRIMARY KEY(observation,revision), UNIQUE(observation,operation)
);
CREATE TABLE IF NOT EXISTS outputs(
 scope BLOB NOT NULL, source TEXT NOT NULL, operation TEXT NOT NULL,
 manifest BLOB NOT NULL, refs BLOB NOT NULL, status TEXT NOT NULL, error TEXT,
 PRIMARY KEY(scope,source,operation)
);
CREATE INDEX IF NOT EXISTS retained_scope ON obs(installation,tenant,source,received,id)
 WHERE raw IS NOT NULL;
"""


def _provision_feedback(db):
    """Index terminal non-event attempts at *completion* in the same transaction.

    An intake row can complete behind a later row; its insertion rowid is not
    a valid consumption offset. This journal contains only an immutable link.
    """
    db.execute("BEGIN IMMEDIATE")
    try:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='research_stream'").fetchone():
            db.execute("CREATE TABLE research_stream(id TEXT PRIMARY KEY)")
            db.execute("INSERT INTO research_stream VALUES(?)", (str(uuid4()),))
            db.execute("""CREATE TABLE research_failures(
                seq INTEGER PRIMARY KEY AUTOINCREMENT, scope BLOB NOT NULL, source TEXT NOT NULL,
                observation TEXT NOT NULL, revision INTEGER NOT NULL,
                UNIQUE(observation,revision), FOREIGN KEY(observation,revision) REFERENCES attempts(observation,revision))""")
            db.execute("CREATE INDEX research_failure_scan ON research_failures(scope,source,seq)")
            db.execute("""INSERT INTO research_failures(scope,source,observation,revision)
                          SELECT o.scope,o.source,a.observation,a.revision FROM attempts a JOIN obs o ON o.id=a.observation
                          WHERE a.outcome NOT IN ('received','complete') ORDER BY a.rowid""")
            for name, event in (("insert", "INSERT"), ("update", "UPDATE OF outcome")):
                db.execute(f"""CREATE TRIGGER research_failure_{name} AFTER {event} ON attempts
                    WHEN NEW.outcome NOT IN ('received','complete') BEGIN
                    INSERT OR IGNORE INTO research_failures(scope,source,observation,revision)
                    SELECT scope,source,NEW.observation,NEW.revision FROM obs WHERE id=NEW.observation;
                    END""")
        db.commit()
    except BaseException:
        db.rollback()
        raise


class FlowError(ValueError):
    """Safe, stable reason codes; never includes raw input or private record contents."""


class FlowBusy(FlowError):
    """Transient trusted runtime/store unavailability; no terminal effect."""

class StreamProtocolFault(FlowBusy):
    """Trusted stream client received an invalid response or observed pin/IR failure."""
    def __init__(self):
        super().__init__('runtime.stream_protocol')


def sqlite_busy(exc):
    return isinstance(exc,sqlite3.OperationalError) and (getattr(exc,"sqlite_errorcode",0)&255) in (sqlite3.SQLITE_BUSY,sqlite3.SQLITE_LOCKED)


@dataclass(frozen=True)
class BufferLimit:
    count: int
    bytes: int

    def __post_init__(self):
        if type(self.count) is not int or type(self.bytes) is not int or min(self.count, self.bytes) < 1:
            raise FlowError("invalid_buffer_limit")


@dataclass(frozen=True)
class FlowPolicy:
    installation: BufferLimit = BufferLimit(1000, 4_096_000)
    tenant: BufferLimit = BufferLimit(500, 2_048_000)
    source: BufferLimit = BufferLimit(100, 409_600)
    ttl_seconds: int = 3600
    max_input_bytes: int = 4096
    overflow: str = "evict_oldest"
    max_batch: int = 100
    max_event_bytes: int = 65536
    # Optional local-stand metadata/output fences. Legacy adapters retain their
    # previous behavior when None; the operator stand always sets all three.
    # Do not silently delete observation history, exact replay keys or receipts.
    max_observations: int | None = None
    max_attempts_per_observation: int | None = None
    max_output_operations: int | None = None

    def __post_init__(self):
        for value in (self.ttl_seconds, self.max_input_bytes, self.max_batch, self.max_event_bytes):
            if type(value) is not int or value < 1:
                raise FlowError("invalid_flow_policy")
        for value in (self.max_observations, self.max_attempts_per_observation, self.max_output_operations):
            if value is not None and (type(value) is not int or not 1 <= value <= 9007199254740991):
                raise FlowError("invalid_flow_policy")
        if self.overflow not in {"evict_oldest", "backpressure"}:
            raise FlowError("unsupported_overflow_policy")
        if self.max_batch * self.max_event_bytes > 8 * 1024 * 1024:
            raise FlowError("batch_byte_limit")


def _hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _source(value: str) -> str:
    # F05 source tokens are not F01 UUIDs; this is a local fixture adapter.
    if not isinstance(value, str) or re.fullmatch(r"[A-Za-z0-9._-]{1,128}", value) is None:
        raise FlowError("invalid_source")
    return value


def _raw(raw: str) -> bytes:
    if type(raw) is not str:
        raise FlowError("input_not_text")
    try:
        return raw.encode("utf-8", "strict")
    except UnicodeError:
        raise FlowError("input_not_utf8") from None


def _safe_codes(values) -> list[str]:
    if not isinstance(values, list) or len(values) > 128 or any(
        not isinstance(v, str) or re.fullmatch(r"[A-Za-z0-9._-]{1,128}", v) is None for v in values
    ):
        raise FlowError("invalid_evaluator_diagnostics")
    return values


def _validate_ref(ref):
    if not isinstance(ref, dict) or set(ref) != {"id", "version", "digest"} or not all(
        isinstance(ref[k], str) and ref[k] for k in ("id", "version", "digest")
    ) or re.fullmatch(r"[a-f0-9]{64}", ref["digest"]) is None:
        raise FlowError("invalid_rule_ref")


def _validate_result(result, pin, scope, source, observation_id, max_bytes):
    """Validate the closed F05-shaped result and refuse any partial event."""
    if not isinstance(result, dict) or set(result) != {"outcome", "diagnostics", "matched_parsers", "event"}:
        raise FlowError("invalid_evaluator_result")
    outcome = result["outcome"]
    diagnostics = _safe_codes(result["diagnostics"])
    matches = result["matched_parsers"]
    if not isinstance(matches, list) or len(matches) > 32:
        raise FlowError("invalid_parser_matches")
    for ref in matches:
        _validate_ref(ref)
    if outcome in _FAILURES:
        if result["event"] is not None or (outcome == "unknown_format" and matches) or (
                outcome == "ambiguous_parser" and len(matches) < 2):
            raise FlowError("invalid_evaluator_failure")
        return outcome, diagnostics, matches, None
    if outcome != "complete" or len(matches) != 1:
        raise FlowError("invalid_evaluator_outcome")
    event = result["event"]
    required = {"scope", "source", "observation_id", "schema_version", "rules_digest", "parser",
                "capture_schema", "normalization", "taxonomy", "core", "class_version", "modules", "lineage"}
    if not isinstance(event, dict) or not required <= event.keys() or set(event) - required - {"bundle_id"}:
        raise FlowError("invalid_event_fields")
    if (event["scope"], event["source"], event["observation_id"]) != (scope, source, observation_id):
        raise FlowError("event_identity_mismatch")
    if event["parser"] != matches[0] or ("bundle_id" in event and event["bundle_id"] != pin["bundle_id"]):
        raise FlowError("event_bundle_mismatch")
    if "rules_digest" in pin and pin["rules_digest"] != event["rules_digest"]:
        raise FlowError("event_rules_mismatch")
    for name in ("parser", "normalization", "taxonomy"):
        _validate_ref(event[name])
    if re.fullmatch(r"[a-f0-9]{64}", event["rules_digest"]) is None:
        raise FlowError("invalid_rules_digest")
    for name in ("schema_version", "class_version", "capture_schema"):
        if not isinstance(event[name], str) or not event[name]:
            raise FlowError("invalid_event_version")
    if event["schema_version"] not in {"1.0.0","1.1.0",CHAIN_OUTPUT_SCHEMA}:
        raise FlowError("invalid_event_version")
    chain=event["schema_version"]==CHAIN_OUTPUT_SCHEMA
    multi=event["schema_version"]=="1.1.0" or (chain and type(event["modules"]) is list and
          (not event["modules"] or any(type(m) is dict and "definition_ref" in m for m in event["modules"])))
    core = event["core"]
    if not isinstance(core, dict) or set(core) != {"class", "event_time", "action", "subject", "object"} or not all(
        isinstance(v, str) and v for v in core.values()
    ):
        raise FlowError("invalid_event_core")
    modules, lineage = event["modules"], event["lineage"]
    # Versioned union discriminated per event, never by installation mode.
    # Legacy one-module output retains its old path convention. A mixed
    # bundle can emit both shapes; v1.1 permits zero applied optional modules.
    if (not isinstance(modules,list) or not isinstance(lineage,dict) or
            (not multi and len(modules)!=1) or (multi and len(modules)>32)):
        raise FlowError("invalid_event_modules")
    paths = {"core." + k for k in core}
    module_paths, module_ids = {}, []
    for module in modules:
        required={"id","version","fields"} | ({"definition_ref"} if multi else set())
        if not isinstance(module,dict) or set(module)!=required or not all(
                isinstance(module[k],str) and module[k] for k in ("id","version")
        ) or not isinstance(module["fields"],dict):
            raise FlowError("invalid_event_module")
        if multi:
            if not token(module["id"]) or not version(module["version"]) or not module["fields"]:
                raise FlowError("invalid_event_module")
            definition=module["definition_ref"]
            _validate_ref(definition)
            if (definition["id"],definition["version"])!=(module["id"],module["version"]):
                raise FlowError("invalid_event_module_ref")
            module_ids.append(module["id"])
            for field,value in module["fields"].items():
                # Slash is outside the native token alphabet. Dots in either
                # name cannot collapse the pair; repeated fields across modules
                # have distinct qualified provenance paths.
                if not token(field):
                    raise FlowError("invalid_event_module_field")
                if not (type(value) is int and 0<=value<=MAX_INT or type(value) is str and bool(value)):
                    raise FlowError("invalid_event_module_field")
                path="module/"+module["id"]+"/"+field
                if path in module_paths:
                    raise FlowError("invalid_event_lineage")
                module_paths[path]=definition
        else:
            paths.update("module." + k for k in module["fields"])
            if any(v is None or type(v) not in {str,int,bool} for v in module["fields"].values()):
                raise FlowError("invalid_event_module_field")
    if multi:
        if module_ids!=sorted(set(module_ids)) or len(module_paths)>32:
            raise FlowError("invalid_event_modules")
        paths.update(module_paths)
    if re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", core["event_time"]) is None:
        raise FlowError("invalid_event_time")
    datetime.fromisoformat(core["event_time"])
    if set(lineage) != paths:
        raise FlowError("invalid_event_lineage")
    for key,path in lineage.items():
        expected={"parser","capture","path","normalization","operation","taxonomy"}
        if key in module_paths:
            expected.add("module_definition")
        if chain:expected.add("chain")
        if not isinstance(path,dict) or set(path)!=expected:
            raise FlowError("invalid_event_lineage")
        if any(path[name]!=event[name] for name in ("parser","normalization","taxonomy")):
            raise FlowError("invalid_event_lineage")
        if key in module_paths and path["module_definition"]!=module_paths[key]:
            raise FlowError("invalid_event_module_ref")
        if not all(isinstance(path[k],str) and path[k] for k in ("capture","path","operation")):
            raise FlowError("invalid_event_lineage")
        if chain:
            try:
                c=path["chain"];steps=c.get("steps")
                if type(c) is not dict or set(c)!={"catalog","steps"} or c["catalog"]!=catalog_pin() or type(steps) is not list or not 1<=len(steps)<=32:
                    raise ValueError()
                previous=("string",None)
                for st in steps:
                    if type(st) is not dict or set(st)!={"transform","dictionary","operation"}:raise ValueError()
                    op=st["operation"];spec=primitive(op)
                    if previous!=(spec["input"]["type"],spec["input"]["unit"]):raise ValueError()
                    previous=(spec["output_type"],spec["unit"])
                    pin_shape(st["transform"],"component")
                    if st["transform"]["scope"]!=scope:raise ValueError()
                    if parameter_kind(op)=="exact-dictionary":
                        pin_shape(st["dictionary"],"dictionary")
                        if st["dictionary"]["scope"]!=scope:raise ValueError()
                    elif st["dictionary"] is not None:raise ValueError()
                if steps[-1]["operation"]!=path["operation"]:raise ValueError()
            except (ValueError,KeyError,TypeError,AttributeError):
                raise FlowError("invalid_event_chain_lineage") from None
    if len(canonical_json(event)) > max_bytes:
        raise FlowError("event_size_limit")
    return outcome, diagnostics, matches, event


class RuntimeFlow:
    """Local durable intake, explicit attempts, and versioned JSON output.

    SQLite serializes transitions; evaluation happens under the local writer
    lock, not a cluster lease. A process crash rolls back that attempt; its
    persisted original pin remains available for resume.
    """

    @classmethod
    def open_existing(cls,db_path,output_dir,pin_provider,evaluator,*,policy,busy_timeout_seconds,stream_mode=None):
        """Attach an already-provisioned F07 journal; no DDL/mkdir/migration."""
        return cls(db_path,output_dir,pin_provider,evaluator,policy=policy,existing=True,busy_timeout_seconds=busy_timeout_seconds,stream_mode=stream_mode)

    def __init__(self, db_path, output_dir, pin_provider: Callable, evaluator: Callable, *,
                 policy: FlowPolicy = FlowPolicy(), clock: Callable = time.time,
                 existing=False, busy_timeout_seconds=30,stream_mode=None,allow_unconfigured_stream=False):
        if type(existing) is not bool or type(busy_timeout_seconds) not in (int,float) or not 0<busy_timeout_seconds<float('inf'):
            raise FlowError("invalid_busy_timeout")
        self._ingress_attached=existing
        self.stream_mode=stream_mode
        self.policy,self.clock=policy,clock
        self.pin_provider,self.evaluator=pin_provider,evaluator
        self.output_dir=Path(output_dir).resolve(strict=existing)
        if existing:
            if not self.output_dir.is_dir() or os.fspath(db_path)==":memory:":raise FlowError("runtime.not_provisioned")
        else:self.output_dir.mkdir(parents=True,exist_ok=True,mode=0o700)
        self.destination_id=_hash(os.fsencode(self.output_dir))
        if existing:
            path=Path(db_path).resolve(strict=True)
            self.db=sqlite3.connect(path.as_uri()+"?mode=rw",uri=True,isolation_level=None,timeout=busy_timeout_seconds)
        else:
            if os.fspath(db_path)!=":memory:":
                try:fd=os.open(db_path,os.O_CREAT|os.O_EXCL|os.O_RDWR,0o600)
                except FileExistsError:pass
                else:os.close(fd)
            self.db=sqlite3.connect(db_path,isolation_level=None,timeout=busy_timeout_seconds)
        try:
            self.db.row_factory=sqlite3.Row
            self.db.execute("PRAGMA foreign_keys=ON")
            if existing:
                if self.db.execute("PRAGMA journal_mode").fetchone()[0]!="wal":raise FlowError("runtime.not_provisioned")
            else:self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("PRAGMA secure_delete=ON")
            if existing:
                required={(kind.lower(),name) for kind,name in re.findall(r"CREATE\s+(TABLE|INDEX|TRIGGER)\s+IF\s+NOT\s+EXISTS\s+(\w+)",_SCHEMA+retention.SCHEMA+horizon.SCHEMA,re.IGNORECASE)}
                required.update({("table","research_stream"),("table","research_failures"),("index","research_failure_scan"),("trigger","research_failure_insert"),("trigger","research_failure_update")})
                actual={tuple(row) for row in self.db.execute("SELECT type,name FROM sqlite_master")}
                if not required<=actual:raise FlowError("runtime.not_provisioned")
                streams=self.db.execute("SELECT id FROM research_stream").fetchall()
                if len(streams)!=1:raise FlowError("runtime.not_provisioned")
                validate_id(streams[0][0])
            else:
                self.db.executescript(_SCHEMA)
                self.db.executescript(retention.SCHEMA)
                self.db.executescript(horizon.SCHEMA)
                _provision_feedback(self.db)
                self.db.executescript(stream_guard.SCHEMA)
            # Old cold-only provisioned journals may lack stream tables; no
            # DDL from ordinary ingress attach. The explicit owner opt-in will
            # create the schema before committing the config marker.
            stream_guard.verify_open(self.db,self.stream_mode,allow_unconfigured=allow_unconfigured_stream and not existing)
        except BaseException:
            self.db.close();raise

    def close(self):
        self.db.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    @contextmanager
    def _tx(self):
        try:
            self.db.execute("BEGIN IMMEDIATE")
            yield
            self.db.execute("COMMIT")
        except BaseException as e:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            if self._ingress_attached and sqlite_busy(e):raise FlowBusy("runtime.sqlite_busy") from None
            raise

    def _now(self):
        return int(self.clock())

    def _now_ms(self):
        return int(self.clock()*1000)

    def _delivery_clock(self):
        """Wall/boot-time pair, durable across process restart on same Linux host.

        A supplied synthetic clock intentionally has no physical boot anchor.
        """
        wall=self._now_ms()
        if self.clock is not time.time:return wall,None,None
        try:
            if not hasattr(self,'_delivery_boot_id'):
                self._delivery_boot_id=validate_id(Path('/proc/sys/kernel/random/boot_id').read_text().strip())
            boot=self._delivery_boot_id
            mono=int(time.clock_gettime(getattr(time,'CLOCK_BOOTTIME',time.CLOCK_MONOTONIC))*1000)
            return wall,boot,mono
        except (OSError,ValueError,AttributeError):
            return wall,None,None

    def _pin(self, scope, source):
        pin = self.pin_provider(scope.copy(), source)
        if not isinstance(pin, dict) or any(not isinstance(pin.get(k), str) or
                re.fullmatch(r"[a-f0-9]{64}", pin[k]) is None for k in ("bundle_id", "artifact_digest")):
            raise FlowError("invalid_bundle_pin")
        if pin.get("scope") != scope or pin.get("source_id") != source:
            raise FlowError("bundle_scope_mismatch")
        return canonical_json(pin)

    def _expire(self, now):
        self.db.execute("UPDATE obs SET raw=NULL,availability='expired',outcome=CASE WHEN outcome='received' "
                        "THEN 'lost' ELSE outcome END WHERE raw IS NOT NULL AND expires<=?", (now,))
        self.db.execute("UPDATE attempts SET outcome='lost',diagnostics=?,completed=? WHERE outcome='received' "
                        "AND observation IN (SELECT id FROM obs WHERE availability='expired')",
                        (canonical_json(["input.expired"]), now))

    def expire(self):
        """Explicitly sweep retention; on access/intake/replay/export expiry also runs."""
        with self._tx():
            self._expire(self._now())

    def _release(self, row, reason, now):
        self.db.execute("UPDATE obs SET raw=NULL,availability=?,outcome=CASE WHEN outcome='received' THEN 'lost' "
                        "ELSE outcome END WHERE id=?", (reason, row["id"]))
        if row["outcome"] == "received":
            self.db.execute("UPDATE attempts SET outcome='lost',diagnostics=?,completed=? WHERE observation=? AND revision=?",
                            (canonical_json(["input." + reason]), now, row["id"], row["active_attempt"]))

    def _make_room(self, scope, source, size, now):
        limits = [
            ("scope=? AND source=?", (canonical_json(scope), source), self.policy.source),
            ("installation=? AND tenant=?", (scope["installation_id"], scope["tenant_id"]), self.policy.tenant),
            ("installation=?", (scope["installation_id"],), self.policy.installation),
        ]
        if any(size > limit.bytes for _, _, limit in limits):
            return "size_exceeds_buffer"
        for predicate, params, limit in limits:
            where = "raw IS NOT NULL AND " + predicate
            while True:
                count, total = self.db.execute("SELECT count(*),coalesce(sum(size),0) FROM obs WHERE " + where, params).fetchone()
                if count + 1 <= limit.count and total + size <= limit.bytes:
                    break
                if self.policy.overflow == "backpressure":
                    return "backpressure"
                row = self.db.execute("SELECT * FROM obs WHERE " + where + " ORDER BY received,rowid LIMIT 1", params).fetchone()
                self._release(row, "evicted", now)
        return None

    def _stream_mode(self,sb,source):
        try:return stream_guard.verify_mode(self.db,self.stream_mode,sb,source)
        except stream_guard.StreamGuardError as e:raise FlowBusy(str(e)) from None

    def _stream_quarantined(self,sb,source):
        self._stream_mode(sb,source)
        try:return stream_guard.quarantine(self.db,sb,source) is not None
        except stream_guard.StreamGuardError as e:raise FlowBusy(str(e)) from None

    def stream_quarantine_status(self,scope,source):
        key=canonical_json(validate_scope(scope)),_source(source)
        with self._tx():
            self._stream_mode(*key)
            return stream_guard.status(self.db,*key)

    @staticmethod
    def _stream_result(result):
        # The marker is internal only; commit F07 transaction and durable
        # quarantine *before* surfacing the protocol failure to the caller.
        if result.pop('_stream_quarantine',False):
            raise FlowBusy('runtime.stream_quarantined')
        return result

    def intake(self, scope, source, upload_id, position, raw):
        """Durably receive one file row. ACK means committed intake, not output.

        Backpressure refuses admission without an ACK or observation identity.
        An accepted duplicate returns the original observation, never a new one.
        """
        rb = _raw(raw)
        invalid = "input.size_limit" if len(rb) > self.policy.max_input_bytes else None
        return self._intake_record(scope, source, upload_id, position, rb if not invalid else None,
                                   len(rb), _hash(rb), invalid)

    def _intake_record(self, scope, source, upload_id, position, rb, size, digest, invalid, *, delivery_time_ms=None, live_context=None):
        scope, source = validate_scope(scope), _source(source)
        validate_id(upload_id)
        if type(position) is not int or not 0 <= position <= 9007199254740991:
            raise FlowError("invalid_record_position")
        now = self._now()
        sb = canonical_json(scope)
        with self._tx():
            row = self.db.execute("SELECT * FROM obs WHERE scope=? AND source=? AND upload=? AND position=?",
                                  (sb, source, upload_id, position)).fetchone()
            try:
                live_policy,refusal=horizon.gate(self.db,sb,source,upload_id,position,delivery_time_ms,self._delivery_clock,row)
            except ValueError as exc:
                code=str(exc)
                raise FlowError(code if code in {'delivery_identity_conflict','delivery.v2_required','delivery.not_configured','delivery.identity_time_mismatch'} else 'delivery.failed_closed') from None
            if refusal is not None:return refusal
            self._expire(now)
            if row:
                if row["digest"] != digest:
                    raise FlowError("delivery_identity_conflict")
                self.db.execute("UPDATE obs SET duplicates=duplicates+1 WHERE id=?", (row["id"],))
                return {"ack": True, "duplicate": True, **self._describe(row["id"])}
            try:
                retired=retention.lookup_retired(self.db,sb,source,upload_id,position,digest)
            except ValueError as exc:
                raise FlowError('delivery_identity_conflict' if str(exc)=='delivery_identity_conflict' else 'retirement.receipt_integrity') from None
            if retired is not None:
                return {'ack':True,'duplicate':True,**retired}
            try:origin=live_origin.gate_new(self.db,sb,source,self.research_stream_id,live_context,now)
            except live_origin.OriginError as e:raise FlowError(str(e)) from None
            if self._stream_quarantined(sb,source):
                return {"ack":False,"duplicate":False,"outcome":"backpressure","reason":"runtime.stream_quarantined"}
            # Count durable accepted observations separately from retained RAW.
            # Duplicate readback above still works at capacity. No fake ACK.
            if self.policy.max_observations is not None and self.db.execute(
                    "SELECT count(*) FROM obs WHERE installation=?", (scope["installation_id"],)).fetchone()[0] >= self.policy.max_observations:
                return {"ack":False,"duplicate":False,"outcome":"backpressure","reason":"storage.metadata_limit"}
            pin = self._pin(scope, source)
            pressure = None if invalid else self._make_room(scope, source, size, now)
            if pressure == "backpressure":
                return {"ack": False, "duplicate": False, "outcome": "backpressure"}
            observation = str(uuid4())
            retained = not invalid and not pressure
            outcome = "received" if retained else "invalid" if invalid else "lost"
            availability = "retained" if retained else "rejected_encoding" if invalid == "input.encoding" else "rejected_size"
            reason = invalid or ("input." + pressure if pressure else None)
            if live_policy is not None:
                self.db.execute("INSERT INTO live_delivery_epoch VALUES(?,?,?,?,?)",(sb,source,upload_id,position,delivery_time_ms))
            expires=now+self.policy.ttl_seconds
            if origin is not None:
                expires=min(expires,now+origin[0]['max_raw_ttl_seconds'],origin[0]['expires_at_epoch'])
                live_origin.record(self.db,origin,observation=observation,upload=upload_id,position=position,
                    delivery_time_ms=delivery_time_ms,input_digest=digest,received=now,expires=expires,pin=load_json(pin))
            parser_overlay.bind(self.db,sb,source,observation,load_json(pin),retained)
            self.db.execute("INSERT INTO obs VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (
                observation, scope["installation_id"], scope["tenant_id"], sb, source, upload_id, position,
                digest, now, rb if retained else None, size, expires,
                availability, outcome, 0, 1))
            self.db.execute("INSERT INTO attempts VALUES(?,?,?,?,?,?,?,?,?)", (
                observation, 1, "intake", pin, outcome, canonical_json([reason] if reason else []),
                canonical_json([]), None if retained else now, None))
            return {"ack": True, "duplicate": False, **self._describe(observation)}

    def ingest(self, scope, source, upload_id, position, raw):
        received = self.intake(scope, source, upload_id, position, raw)
        if received["outcome"] == "received":
            return {**self.process(scope, received["observation_id"]), "ack": True,
                    "duplicate": received["duplicate"]}
        return received

    def ingest_bytes(self, scope, source, upload_id, position, raw, *, delivery_time_ms=None, live_context=None):
        """One exact byte frame; record malformed encoding/size without RAW."""
        if type(raw) is not bytes:
            raise FlowError("input_not_bytes")
        invalid = "input.size_limit" if len(raw) > self.policy.max_input_bytes else None
        if invalid is None:
            try:
                raw.decode("utf-8", "strict")
            except UnicodeError:
                invalid = "input.encoding"
        received = self._intake_record(scope, source, upload_id, position,
                                       None if invalid else raw, len(raw), _hash(raw), invalid, delivery_time_ms=delivery_time_ms, live_context=live_context)
        if received["outcome"] == "received" and received["attempt"] == 1:
            # Recheck inside the same transaction that evaluates. A duplicate
            # transport delivery may never resume an operator replay attempt.
            with self._tx():
                self._expire(self._now())
                row = self._row(scope, received["observation_id"])
                attempt = self.db.execute(
                    "SELECT operation FROM attempts WHERE observation=? AND revision=1",
                    (row["id"],)).fetchone()
                if (row["outcome"] == "received" and row["active_attempt"] == 1
                        and attempt is not None and attempt["operation"] == "intake"):
                    result = self._run(row)
                else:
                    result = self._describe(row["id"])
            result=self._stream_result(result)
            return {**result, "ack": True, "duplicate": received["duplicate"]}
        return received

    def ingest_file(self, scope, source, upload_id, path):
        """Yield outcomes for LF-delimited UTF-8 rows from a reproducible file.

        Oversized or malformed rows are recorded as invalid by digest and exact
        length without reading the entire row into memory. LF framing is not
        included in the digest; CR is content, not a terminator. Stop at the
        first refused row so the caller can resubmit the same file/upload ID.
        """
        bound = self.policy.max_input_bytes + 1
        with open(path, "rb") as stream:
            position = 0
            while True:
                part = stream.readline(bound)
                if not part:
                    break
                has_lf = part.endswith(b"\n")
                raw = part[:-1] if has_lf else part
                digest = hashlib.sha256(raw)
                size = len(raw)
                too_large = size > self.policy.max_input_bytes
                while not has_lf and len(part) == bound:
                    part = stream.readline(bound)
                    if not part:
                        break
                    has_lf = part.endswith(b"\n")
                    chunk = part[:-1] if has_lf else part
                    size += len(chunk)
                    digest.update(chunk)
                    too_large = too_large or size > self.policy.max_input_bytes
                invalid = "input.size_limit" if too_large else None
                if not invalid:
                    try:
                        raw.decode("utf-8", "strict")
                    except UnicodeError:
                        invalid = "input.encoding"
                received = self._intake_record(scope, source, upload_id, position, None if invalid else raw,
                                               size, digest.hexdigest(), invalid)
                if received["outcome"] == "received":
                    received = {**self.process(scope, received["observation_id"]), "ack": True,
                                "duplicate": received["duplicate"]}
                yield {**received, "position": position}
                if not received["ack"]:
                    break
                position += 1

    def _row(self, scope, observation_id):
        validate_id(observation_id)
        row = self.db.execute("SELECT * FROM obs WHERE id=? AND scope=?", (
            observation_id, canonical_json(validate_scope(scope)))).fetchone()
        if row is None:
            if self.db.execute("SELECT 1 FROM retired_delivery WHERE scope=? AND observation=?",
                               (canonical_json(validate_scope(scope)),observation_id)).fetchone():
                raise FlowError("observation_retired")
            raise FlowError("observation_not_found")
        return row

    def _describe(self, observation_id):
        row = self.db.execute("SELECT * FROM obs WHERE id=?", (observation_id,)).fetchone()
        a = self.db.execute("SELECT * FROM attempts WHERE observation=? AND revision=?",
                            (observation_id, row["active_attempt"])).fetchone()
        result={"observation_id": observation_id, "source": row["source"], "scope": load_json(row["scope"]),
                "outcome": row["outcome"], "availability": row["availability"], "expires": row["expires"],
                "attempt": row["active_attempt"], "pin": load_json(a["pin"]),
                "diagnostics": load_json(a["diagnostics"]), "matched_parsers": load_json(a["matches"]),
                "duplicates": row["duplicates"]}
        if row["active_attempt"]==1:
            stage=parser_overlay._attempt(self.db,observation_id)
            if stage is not None:result["parser_stage"]=stage
        return result

    def status(self, scope, observation_id):
        with self._tx():
            self._expire(self._now())
            row = self._row(scope, observation_id)
            return self._describe(row["id"])

    def process(self, scope, observation_id):
        """Resume the persisted pending attempt, without acquiring a newer pin."""
        with self._tx():
            self._expire(self._now())
            row = self._row(scope, observation_id)
            if row["outcome"] != "received":
                return self._describe(observation_id)
            result=self._run(row)
        return self._stream_result(result)

    def process_pending_initial(self, scope, source, *, limit=32):
        """Resume only durable first intake attempts; never create or resume replay."""
        key = canonical_json(validate_scope(scope)), _source(source)
        if type(limit) is not int or not 1 <= limit <= 128:
            raise FlowError("feedback_page_invalid")
        processed = 0
        self.stream_recovery_deferred=False
        for _ in range(limit):
            # Select and run in the same transaction, each row committed independently.
            # Recheck retention every time; _run may expire later rows.
            try:
                with self._tx():
                    self._expire(self._now())
                    if self._stream_quarantined(*key):break
                    row = self.db.execute("""SELECT o.* FROM obs o JOIN attempts a
                        ON a.observation=o.id AND a.revision=o.active_attempt
                        WHERE o.scope=? AND o.source=? AND o.outcome='received'
                        AND o.raw IS NOT NULL AND o.availability='retained'
                        AND o.active_attempt=1 AND a.revision=1 AND a.operation='intake'
                        AND a.outcome='received' AND a.completed IS NULL
                        ORDER BY o.received,o.rowid LIMIT 1""", key).fetchone()
                    if row is None:break
                    result=self._run(row)
            except FlowBusy:
                if self.stream_mode is None:raise
                # Preserve observed count of prior committed rows, defer
                # the uncertain current row with its original pinned attempt.
                self.stream_recovery_deferred=True
                break
            if result.get('_stream_quarantine'):break
            processed += 1
        return processed

    def _run(self, row):
        a = self.db.execute("SELECT * FROM attempts WHERE observation=? AND revision=?",
                            (row["id"], row["active_attempt"])).fetchone()
        pin, scope = load_json(a["pin"]), load_json(row["scope"])
        stream_mode=self._stream_mode(row['scope'],row['source'])
        if self._stream_quarantined(row['scope'],row['source']):
            raise FlowBusy('runtime.stream_quarantined')
        def quarantine():
            # Only when mode was verified under this exact BEGIN IMMEDIATE.
            # Do NOT catch persistence failure: rollback, no ACK/cold bypass.
            if stream_mode is None:raise FlowBusy('runtime.stream_mode_required')
            stream_guard.record(self,self.stream_mode,row,pin)
            return {**self._describe(row['id']),'_stream_quarantine':True}
        try:
            if row["raw"] is None or _hash(row["raw"]) != row["digest"]:
                raise FlowError("retained_input_integrity")
            if row["active_attempt"]==1:
                try:parser_overlay.observe(self.db,row,pin,getattr(self,"parser_overlay_binary",None))
                except Exception:raise FlowBusy("parser_overlay.integrity") from None
            result = self.evaluator(pin, row["raw"].decode("utf-8"), scope, row["source"], row["id"])
            outcome, diagnostics, matches, event = _validate_result(
                result, load_json(a["pin"]), load_json(row["scope"]), row["source"], row["id"], self.policy.max_event_bytes)
        except StreamProtocolFault:
            return quarantine()
        except FlowBusy:
            raise
        except Exception:
            if stream_mode is not None:return quarantine()
            outcome, diagnostics, matches, event = "runtime_failure", ["runtime.execution_failed"], [], None
        now = self._now()
        if event is not None:
            self.db.execute("UPDATE obs SET raw=NULL,availability='released_complete',outcome=? WHERE id=?",
                            (outcome, row["id"]))
        else:
            self.db.execute("UPDATE obs SET outcome=? WHERE id=?", (outcome, row["id"]))
        self.db.execute("UPDATE attempts SET outcome=?,diagnostics=?,matches=?,completed=?,event=? "
                        "WHERE observation=? AND revision=?", (outcome, canonical_json(diagnostics),
                        canonical_json(matches), now, canonical_json(event) if event else None,
                        row["id"], row["active_attempt"]))
        self._expire(now)
        return self._describe(row["id"])

    def replay(self, scope, observation_id, operation_id, *, raw=None, expected_pin=None):
        """New durable attempt, same identity. Optional explicitly supplied
        exact raw permits historical reinterpretation without retaining the
        complete stream. A crash resumes the persisted replay pin.
        """
        validate_id(operation_id)
        with self._tx():
            now = self._now()
            self._expire(now)
            row = self._row(scope, observation_id)
            if raw is not None and _hash(_raw(raw)) != row["digest"]:
                raise FlowError("replay_input_mismatch")
            prior = self.db.execute("SELECT * FROM attempts WHERE observation=? AND operation=?",
                                    (observation_id, operation_id)).fetchone()
            if prior:
                if expected_pin is not None and load_json(prior["pin"]) != expected_pin:
                    raise FlowError("replay_pin_mismatch")
                if prior["outcome"] != "received":
                    return {"observation_id": observation_id, "attempt": prior["revision"], "outcome": prior["outcome"],
                            "pin": load_json(prior["pin"]), "diagnostics": load_json(prior["diagnostics"]),
                            "matched_parsers": load_json(prior["matches"]), "availability": row["availability"]}
            else:
                if self._stream_quarantined(row['scope'],row['source']):
                    raise FlowBusy('runtime.stream_quarantined')
                if row["outcome"] == "received":
                    raise FlowError("pending_attempt")
                if self.policy.max_attempts_per_observation is not None and row["active_attempt"] >= self.policy.max_attempts_per_observation:
                    raise FlowError("replay_attempt_limit")
                rb = row["raw"] if raw is None else _raw(raw)
                if rb is None:
                    raise FlowError("replay_input_unavailable")
                if now >= row["expires"]:
                    raise FlowError("replay_input_expired")
                pin = self._pin(load_json(row["scope"]), row["source"])
                if expected_pin is not None and load_json(pin) != expected_pin:
                    raise FlowError("replay_pin_mismatch")
                if row["raw"] is None:
                    if len(rb) > self.policy.max_input_bytes:
                        raise FlowError("replay_input_size_limit")
                    pressure = self._make_room(load_json(row["scope"]), row["source"], len(rb), now)
                    if pressure:
                        raise FlowError("replay_" + pressure)
                revision = row["active_attempt"] + 1
                # The original retention deadline is not extended by replay.
                self.db.execute("UPDATE obs SET raw=?,availability='retained',outcome='received',active_attempt=? WHERE id=?",
                                (rb, revision, observation_id))
                self.db.execute("INSERT INTO attempts VALUES(?,?,?,?,?,?,?,?,?)", (
                    observation_id, revision, operation_id, pin, "received", b"[]", b"[]", None, None))
        return self.process(scope, observation_id)

    @property
    def research_stream_id(self):
        """Identity of this local input journal, not a transferable authorization."""
        return self.db.execute("SELECT id FROM research_stream").fetchone()[0]

    def ingress_origin(self, scope, observation_id):
        """Scoped local original delivery identity; never returns RAW or an egress grant."""
        with self._tx():
            row = self._row(scope, observation_id)
            return {"scope": load_json(row["scope"]), "source": row["source"],
                    "observation_id": row["id"], "upload_id": row["upload"],
                    "position": row["position"], "input_digest": row["digest"],
                    "runtime_stream_id": self.research_stream_id}

    def research_failures(self, scope, source, *, after=0, limit=32):
        """Bounded, scoped control-plane projection. Never releases raw or event values."""
        key = canonical_json(validate_scope(scope)), _source(source)
        if type(after) is not int or not 0 <= after < 2**63 or type(limit) is not int or not 1 <= limit <= 128:
            raise FlowError("feedback_page_invalid")
        with self._tx():
            self._expire(self._now())
            rows = self.db.execute("""SELECT j.seq,o.id,o.digest,a.revision,a.outcome,a.pin,a.diagnostics,a.matches
                FROM research_failures j JOIN attempts a ON a.observation=j.observation AND a.revision=j.revision
                JOIN obs o ON o.id=j.observation WHERE j.scope=? AND j.source=? AND j.seq>?
                ORDER BY j.seq LIMIT ?""", (*key, after, limit))
            entries = []
            for r in rows:
                stored = load_json(r["pin"])
                # Do not forward any additional data a trusted local pin provider
                # might retain for itself. Feedback only needs these exact F07 pins.
                pin = {k: stored[k] for k in ("scope", "source_id", "bundle_id", "artifact_digest")}
                entries.append({"sequence": r["seq"], "observation_id": r["id"], "attempt": r["revision"],
                                "input_digest": r["digest"], "outcome": r["outcome"], "pin": pin,
                                "diagnostics_digest": _hash(r["diagnostics"]), "matches_digest": _hash(r["matches"])})
            return entries

    def research_input(self, scope, source, observation_id, attempt, expected_digest):
        """Trusted local material port; only an exact, retained failed input.

        The host must authorize purpose/recipient separately before calling
        this port. Reading never extends the retention deadline.
        """
        with self._tx():
            self._expire(self._now())
            row = self._row(scope, observation_id)
            _source(source)
            if type(attempt) is not int or attempt < 1 or row["source"] != source or row["digest"] != expected_digest:
                raise FlowError("research_input_mismatch")
            failure = self.db.execute("SELECT 1 FROM research_failures WHERE observation=? AND revision=?",
                                      (observation_id, attempt)).fetchone()
            if not failure or row["raw"] is None or row["availability"] != "retained":
                raise FlowError("research_input_unavailable")
            if _hash(row["raw"]) != expected_digest:
                raise FlowError("research_input_mismatch")
            return row["raw"].decode("utf-8", "strict")

    def interpretation_versions(self, scope, observation_id, attempt):
        """Exact lineage needed for feedback proof, without disclosing the event's fields."""
        self._row(scope, observation_id)
        if type(attempt) is not int or attempt < 1:
            raise FlowError("interpretation_unavailable")
        row = self.db.execute("""SELECT json_extract(event,'$.parser'),json_extract(event,'$.normalization'),
                                 json_extract(event,'$.taxonomy') FROM attempts
                                 WHERE observation=? AND revision=? AND outcome='complete'""",
                              (observation_id, attempt)).fetchone()
        if row is None:
            raise FlowError("interpretation_unavailable")
        return {d: load_json(v) for d, v in zip(("parser", "normalization", "taxonomy"), row)}

    def history(self, scope, observation_id):
        self._row(scope, observation_id)
        return [
            {"attempt": a["revision"], "operation_id": a["operation"], "outcome": a["outcome"],
             "pin": load_json(a["pin"]), "diagnostics": load_json(a["diagnostics"]),
             "completed": a["completed"], "event": load_json(a["event"]) if a["event"] else None}
            for a in self.db.execute("SELECT * FROM attempts WHERE observation=? ORDER BY revision", (observation_id,))
        ]

    def report(self, scope, source):
        sb, source = canonical_json(validate_scope(scope)), _source(source)
        with self._tx():
            self._expire(self._now())
            rows = self.db.execute("SELECT * FROM obs WHERE scope=? AND source=?", (sb, source)).fetchall()
            outcomes, availability, losses = {}, {}, {}
            for row in rows:
                for key, target in (("outcome", outcomes), ("availability", availability)):
                    target[row[key]] = target.get(row[key], 0) + 1
                if row["availability"] in {"evicted", "expired", "rejected_size", "rejected_encoding"}:
                    loss = losses.setdefault(row["availability"], {"count": 0, "first_received": row["received"],
                                                                  "last_received": row["received"]})
                    loss["count"] += 1
                    loss["first_received"] = min(loss["first_received"], row["received"])
                    loss["last_received"] = max(loss["last_received"], row["received"])
            outputs = self.db.execute("SELECT refs,status FROM outputs WHERE scope=? AND source=?", (sb, source)).fetchall()
            delivered = {tuple(ref) for o in outputs if o["status"] == "confirmed" for ref in load_json(o["refs"])}
            current_refs = {(r["id"], r["current_revision"]) for r in self._current(sb, source)}
            result = {"accepted": len(rows), "duplicate_deliveries": sum(r["duplicates"] for r in rows),
                    "outcomes": outcomes, "availability": availability, "unavailable_input_intervals": losses,
                    "retained_count": sum(r["raw"] is not None for r in rows),
                    "retained_bytes": sum(r["size"] for r in rows if r["raw"] is not None),
                    "current_interpretations": len(current_refs),
                    "confirmed_current": len(current_refs & delivered),
                    "output_operations": {s: sum(o["status"] == s for o in outputs)
                                          for s in ("pending", "failed", "confirmed")}}
            r=retention.status(self.db,sb,source)
            if r is not None:
                result['retirement']={**r,'accepted_lifetime':result['accepted']+r['retired_complete']+r.get('retired_pg_unknown',0),
                    'duplicate_deliveries_lifetime':result['duplicate_deliveries']+r['retired_duplicate_deliveries']+r.get('retired_pg_unknown_duplicates',0)}
            h=horizon.status(self.db,sb,source)
            if h is not None:result['delivery_horizon']=h
            return result

    def research_candidates(self, scope, source, *, limit=None):
        """Bounded, exact-content candidate signals, not LLM tasks or publication.
        Retained observation IDs remain independent; absent bytes are never
        represented as recoverable. No raw material is returned.
        """
        sb, source = canonical_json(validate_scope(scope)), _source(source)
        if limit is None:
            limit = min(100, self.policy.source.count)
        if type(limit) is not int or not 1 <= limit <= self.policy.source.count:
            raise FlowError("invalid_research_limit")
        owners = {"unknown_format": "parser", "ambiguous_parser": "parser",
                  "normalization_error": "normalization", "taxonomy_error": "taxonomy"}
        with self._tx():
            self._expire(self._now())
            rows = self.db.execute("SELECT o.id,o.digest,o.outcome,o.expires,a.pin,a.diagnostics FROM obs o "
                                   "JOIN attempts a ON a.observation=o.id AND a.revision=o.active_attempt "
                                   "WHERE o.scope=? AND o.source=? AND o.raw IS NOT NULL "
                                   "ORDER BY o.received,o.id", (sb, source)).fetchall()
            groups = {}
            for row in rows:
                owner = owners.get(row["outcome"])
                if owner is None:
                    continue
                key = (row["digest"], row["outcome"], row["pin"], row["diagnostics"])
                if key not in groups:
                    if len(groups) >= limit:
                        continue
                    groups[key] = {"owner_domain": owner, "reason": row["outcome"], "pin": load_json(row["pin"]),
                                   "input_digest": row["digest"], "diagnostics": load_json(row["diagnostics"]),
                                   "observations": [], "earliest_expiry": row["expires"]}
                item = groups[key]
                item["observations"].append(row["id"])
                item["earliest_expiry"] = min(item["earliest_expiry"], row["expires"])
            return list(groups.values())

    def _current(self, scope_bytes, source):
        return self.db.execute("SELECT o.id, max(a.revision) AS current_revision FROM obs o "
                               "JOIN attempts a ON a.observation=o.id WHERE o.scope=? AND o.source=? "
                               "AND a.outcome='complete' GROUP BY o.id ORDER BY o.id",
                               (scope_bytes, source)).fetchall()

    def _output_data(self, refs):
        events = []
        for observation, revision in refs:
            a = self.db.execute("SELECT event,pin FROM attempts WHERE observation=? AND revision=? AND outcome='complete'",
                                (observation, revision)).fetchone()
            if a is None or a["event"] is None:
                raise FlowError("output_ref_unavailable")
            event = load_json(a["event"])
            previous = self.db.execute("SELECT max(revision) FROM attempts WHERE observation=? AND revision<? "
                                       "AND outcome='complete'", (observation, revision)).fetchone()[0]
            received = self.db.execute("SELECT received FROM obs WHERE id=?", (observation,)).fetchone()[0]
            events.append({**event, "interpretation_revision": revision, "previous_interpretation_revision": previous,
                           "received_at_epoch": received, "bundle_id": load_json(a["pin"])["bundle_id"]})
        return canonical_json(events)

    def projection_snapshot(self,scope,source,*,max_events,observation_ids=None,exact_refs=None):
        """Owner-local complete typed event snapshot; no RAW access or TTL sweep."""
        sb,source=canonical_json(validate_scope(scope)),_source(source)
        if type(max_events) is not int or not 1<=max_events<=self.policy.max_batch:
            raise FlowError("projection_selection_limit")
        if observation_ids is not None and exact_refs is not None:
            raise FlowError("projection_selection_conflict")
        with self._tx():
            if exact_refs is None:
                if observation_ids is not None:
                    if type(observation_ids) not in (list,tuple) or not 1<=len(observation_ids)<=max_events:
                        raise FlowError("projection_selection_limit")
                    for oid in observation_ids:validate_id(oid)
                    if len(set(observation_ids))!=len(observation_ids):raise FlowError("projection_selection_conflict")
                    current=[]
                    for oid in sorted(observation_ids):
                        row=self.db.execute("""SELECT max(a.revision) FROM obs o JOIN attempts a ON o.id=a.observation
                            WHERE o.scope=? AND o.source=? AND o.id=? AND a.outcome='complete'""",(sb,source,oid)).fetchone()
                        if row[0] is None:raise FlowError("projection_interpretation_unavailable")
                        current.append((oid,row[0]))
                else:
                    current=list(self.db.execute("""SELECT o.id,max(a.revision) FROM obs o JOIN attempts a ON o.id=a.observation
                       WHERE o.scope=? AND o.source=? AND a.outcome='complete' GROUP BY o.id ORDER BY o.id LIMIT ?""",
                       (sb,source,max_events+1)))
            else:
                if type(exact_refs) not in (list,tuple) or not 1<=len(exact_refs)<=max_events:
                    raise FlowError("projection_selection_limit")
                current=[]
                for pair in exact_refs:
                    if type(pair) not in (list,tuple) or len(pair)!=2 or type(pair[1]) is not int or pair[1]<1:
                        raise FlowError("projection_selection_conflict")
                    current.append((validate_id(pair[0]),pair[1]))
            if not 1<=len(current)<=max_events:raise FlowError("projection_selection_limit")
            if len({r[0] for r in current})!=len(current):raise FlowError("projection_selection_conflict")
            result=[]
            for oid,rev in sorted(current,key=lambda r:r[0]):
                row=self.db.execute("""SELECT o.received,a.event,a.pin,a.diagnostics,a.matches FROM obs o JOIN attempts a
                     ON o.id=a.observation WHERE o.scope=? AND o.source=? AND o.id=? AND a.revision=? AND a.outcome='complete'""",
                     (sb,source,oid,rev)).fetchone()
                if row is None or row["event"] is None:raise FlowError("projection_interpretation_unavailable")
                pin=load_json(row["pin"]);event=load_json(row["event"])
                _validate_result({"outcome":"complete","event":event,"diagnostics":load_json(row["diagnostics"]),
                                  "matched_parsers":load_json(row["matches"])},pin,load_json(sb),source,oid,self.policy.max_event_bytes)
                prior=self.db.execute("""SELECT max(revision) FROM attempts WHERE observation=? AND revision<?
                                          AND outcome='complete'""",(oid,rev)).fetchone()[0]
                result.append({"pin":pin,"event":{**event,"interpretation_revision":rev,"previous_interpretation_revision":prior,
                              "received_at_epoch":row["received"],"bundle_id":pin["bundle_id"]}})
            return result

    def prepare_output(self, scope, source, operation_id, observation_ids=None):
        """Freeze current complete refs. Explicit selection must all be complete."""
        sb, source = canonical_json(validate_scope(scope)), _source(source)
        validate_id(operation_id)
        if observation_ids is not None:
            if not isinstance(observation_ids, (list, tuple)) or len(observation_ids) > self.policy.max_batch:
                raise FlowError("invalid_batch_selection")
            for i in observation_ids:
                validate_id(i)
            if len(set(observation_ids)) != len(observation_ids):
                raise FlowError("duplicate_batch_observation")
        requested = sorted(observation_ids) if observation_ids is not None else None
        with self._tx():
            self._expire(self._now())
            prev = self.db.execute("SELECT * FROM outputs WHERE scope=? AND source=? AND operation=?",
                                   (sb, source, operation_id)).fetchone()
            if prev:
                manifest = load_json(prev["manifest"])
                if manifest["selection"] != requested or manifest["destination_id"] != self.destination_id:
                    raise FlowError("output_operation_conflict")
                return {**manifest, "status": prev["status"], "error": prev["error"]}
            if self.policy.max_output_operations is not None and self.db.execute(
                    "SELECT count(*) FROM outputs WHERE scope=? AND source=?", (sb,source)).fetchone()[0] >= self.policy.max_output_operations:
                raise FlowError("output_operation_limit")
            rows = self._current(sb, source)
            if requested is not None:
                rows = [r for r in rows if r["id"] in requested]
                if len(rows) != len(requested):
                    raise FlowError("output_selection_not_complete")
            elif len(rows) > self.policy.max_batch:
                raise FlowError("explicit_bounded_batch_required")
            refs = [[r["id"], r["current_revision"]] for r in rows]
            body = self._output_data(refs)
            output_id = str(uuid4())
            events = load_json(body)
            manifest = {"format": "ares.runtime.output/1.0.0", "output_id": output_id,
                        "operation_id": operation_id, "scope": load_json(sb), "source": source,
                        "selection": requested, "count": len(refs), "digest": _hash(body),
                        "filename": output_id + ".json", "destination_id": self.destination_id,
                        "created_at": self._now(),
                        "schema_versions": sorted({e["schema_version"] for e in events}),
                        "bundle_ids": sorted({e["bundle_id"] for e in events}),
                        "interpretations": refs}
            self.db.execute("INSERT INTO outputs VALUES(?,?,?,?,?,?,?)", (
                sb, source, operation_id, canonical_json(manifest), canonical_json(refs), "pending", None))
            return {**manifest, "status": "pending", "error": None}

    def confirmed_output(self, scope, source, operation_id):
        """Read exact previously confirmed output bytes and manifest; never write or replay."""
        sb, source = canonical_json(validate_scope(scope)), _source(source)
        validate_id(operation_id)
        with self._tx():
            row = self.db.execute("SELECT * FROM outputs WHERE scope=? AND source=? AND operation=?",
                                  (sb,source,operation_id)).fetchone()
            if not row or row["status"] != "confirmed":
                raise FlowError("output_not_confirmed")
            manifest=load_json(row["manifest"])
            if manifest["destination_id"] != self.destination_id:
                raise FlowError("output_destination_mismatch")
            body=self._output_data(load_json(row["refs"]))
            if _hash(body)!=manifest["digest"] or manifest["filename"] != manifest["output_id"]+".json":
                raise FlowError("output_intent_integrity")
            validate_id(manifest["output_id"])
            path=self.output_dir/manifest["filename"]
            fd=os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW)
            with os.fdopen(fd,"rb") as f:
                if not stat.S_ISREG(os.fstat(f.fileno()).st_mode) or f.read(len(body)+1)!=body:
                    raise FlowError("output_destination_conflict")
            return manifest,body

    def publish_output(self, scope, source, operation_id):
        """Reconcile before write/retry; hard-link a fully fsynced temp file
        atomically with no replace. Confirm only after readback and dir fsync.
        """
        sb, source = canonical_json(validate_scope(scope)), _source(source)
        validate_id(operation_id)
        with self._tx():
            row = self.db.execute("SELECT * FROM outputs WHERE scope=? AND source=? AND operation=?",
                                  (sb, source, operation_id)).fetchone()
            if not row:
                raise FlowError("output_not_prepared")
            m = load_json(row["manifest"])
            if m["destination_id"] != self.destination_id:
                raise FlowError("output_destination_mismatch")
            body = self._output_data(load_json(row["refs"]))
            if _hash(body) != m["digest"]:
                raise FlowError("output_intent_integrity")
            try:
                self._publish_bytes(self.output_dir / m["filename"], body)
                status, error = "confirmed", None
            except (OSError, FlowError):
                status, error = "failed", "output.write_or_readback_failed"
            self.db.execute("UPDATE outputs SET status=?,error=? WHERE scope=? AND source=? AND operation=?",
                            (status, error, sb, source, operation_id))
            return {**m, "status": status, "error": error}

    def export(self, scope, source, operation_id, observation_ids=None):
        self.prepare_output(scope, source, operation_id, observation_ids)
        return self.publish_output(scope, source, operation_id)

    def _publish_bytes(self, destination, body):
        if not all(hasattr(os, option) for option in ("O_NOFOLLOW", "O_NONBLOCK", "O_DIRECTORY", "link")):
            raise FlowError("output_filesystem_unsupported")

        def readback():
            fd = os.open(destination, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
            with os.fdopen(fd, "rb") as f:
                if not stat.S_ISREG(os.fstat(f.fileno()).st_mode) or f.read(len(body) + 1) != body:
                    raise FlowError("output_destination_conflict")
                os.fsync(f.fileno())
        prefix = "." + destination.name + "."
        # No other writer for this operation can run while our SQLite writer
        # lock is held. Leftover temporary artifacts from a dead process are not outputs.
        for stale in self.output_dir.glob(prefix + "*.tmp"):
            stale.unlink()
        try:
            readback()
        except FileNotFoundError:
            fd, tmp = tempfile.mkstemp(prefix=prefix, suffix=".tmp", dir=self.output_dir)
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(body)
                    f.flush()
                    os.fsync(f.fileno())
                try:
                    os.link(tmp, destination)
                except FileExistsError:
                    pass
                readback()
            finally:
                os.unlink(tmp)
        fd = os.open(self.output_dir, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
