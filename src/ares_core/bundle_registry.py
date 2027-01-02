"""F07 local single-node durable bundle admission and active-pointer reference.

Trusted local caller and trusted Runtime gate adapter are required. SQLite is not
a production authorization/publication/distribution service.
"""
from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import json
import sqlite3

from .contracts import canonical_json, content_digest, validate_scope
from .domains import RuleSet
from .domains.rules import token, ref


class BundleError(ValueError):
    pass


def _require(ok, code):
    if not ok:
        raise BundleError(code)


def _json(value):
    return canonical_json(value).decode("utf-8")


def _digest(value):
    return type(value) is str and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _scope(scope, source_id):
    validated = validate_scope(scope)
    _require(token(source_id), "source.invalid")
    return _json(validated), source_id


class BundleRegistry:
    def __init__(self, path: str | Path, gate, *, mode="active", activation_policy=None, busy_timeout_seconds=10):
        _require(mode in {"active", "read_export"}, "registry.mode")
        _require(type(busy_timeout_seconds) in (int,float) and 0<busy_timeout_seconds<float('inf'),"registry.busy_timeout")
        self.busy_timeout_seconds=busy_timeout_seconds
        self.mode = mode
        self.activation_policy = activation_policy
        self.path = Path(path)
        self.gate = gate
        if mode == "read_export":
            _require(self.path.is_file(), "registry.not_found")
            with self._db() as db:
                db.execute("SELECT 1 FROM bundles LIMIT 1")
            return
        with self._db(write=True) as db:
            db.execute("CREATE TABLE IF NOT EXISTS suites(scope TEXT, source TEXT, digest TEXT, body TEXT NOT NULL, PRIMARY KEY(scope,source,digest))")
            db.execute("CREATE TABLE IF NOT EXISTS bundles(scope TEXT, source TEXT, id TEXT, body TEXT NOT NULL, digest TEXT NOT NULL, PRIMARY KEY(scope,source,id))")
            db.execute("CREATE TABLE IF NOT EXISTS versions(scope TEXT, id TEXT, version TEXT, digest TEXT NOT NULL, PRIMARY KEY(scope,id,version))")
            db.execute("CREATE TABLE IF NOT EXISTS active(scope TEXT, source TEXT, id TEXT NOT NULL, PRIMARY KEY(scope,source))")
            db.execute("CREATE TABLE IF NOT EXISTS operations(scope TEXT, source TEXT, id TEXT, kind TEXT NOT NULL, target TEXT NOT NULL, expected TEXT, PRIMARY KEY(scope,source,id))")

    @contextmanager
    def _db(self, write=False):
        db = (sqlite3.connect(self.path.resolve().as_uri() + "?mode=ro", uri=True, timeout=self.busy_timeout_seconds)
              if self.mode == "read_export" else sqlite3.connect(self.path, timeout=self.busy_timeout_seconds))
        try:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def freeze_examples(self, scope, source_id, examples):
        _require(self.mode == "active", "registry.read_only")
        key = _scope(scope, source_id)
        _require(type(examples) is list and 0 < len(examples) <= 256, "examples.invalid")
        _require(all(type(e) is dict and e.get("scope") == scope and e.get("source") == source_id
                     for e in examples), "examples.scope")
        body = _json(examples)
        _require(len(body.encode("utf-8")) <= 2 * 1024 * 1024, "examples.invalid")
        digest = content_digest(examples)
        with self._db(write=True) as db:
            row = db.execute("SELECT body FROM suites WHERE scope=? AND source=? AND digest=?", (*key, digest)).fetchone()
            _require(row is None or row[0] == body, "examples.immutable")
            db.execute("INSERT OR IGNORE INTO suites VALUES(?,?,?,?)", (*key, digest, body))
        return digest

    @staticmethod
    def _suite(db, key, digest):
        row = db.execute("SELECT body FROM suites WHERE scope=? AND source=? AND digest=?", (*key, digest)).fetchone()
        _require(row is not None, "examples.not_frozen")
        suite = json.loads(row[0])
        _require(content_digest(suite) == digest, "examples.corrupt")
        return suite

    @staticmethod
    def _gate_report(bundle, examples, report):
        m = bundle["manifest"]
        expected_fields = {"format", "bundle_id", "artifact_digest", "examples_digest",
                           "runtime_version", "passed", "checks"}
        _require(type(report) is dict and set(report) == expected_fields, "gate.shape")
        _require(report["format"] == "ares.ir.gate/1.0.0" and report["passed"] is True
                 and all(report[k] == m[k] for k in
                         ("bundle_id", "artifact_digest", "examples_digest", "runtime_version")),
                 "gate.rejected")
        checks = report["checks"]
        _require(type(checks) is list and len(checks) == len(examples), "gate.checks")
        by_id = {e["id"]: e for e in examples}
        _require(len(by_id) == len(examples), "gate.examples")
        for check in checks:
            _require(type(check) is dict and set(check) == {"id", "category", "expected", "actual", "passed"},
                     "gate.checks")
            e = by_id.pop(check["id"], None)
            _require(e is not None and check["category"] == e["category"] and check["passed"] is True
                     and _json(check["expected"]) == _json(e["expected"])
                     and _json(check["actual"]) == _json(e["expected"]), "gate.checks")

    @staticmethod
    def _record(db, key, bundle_id):
        from .compiler import validate_bundle
        row = db.execute("SELECT body,digest FROM bundles WHERE scope=? AND source=? AND id=?", (*key, bundle_id)).fetchone()
        _require(row is not None, "bundle.not_admitted")
        record = json.loads(row[0])
        _require(content_digest(record) == row[1], "bundle.corrupt")
        bundle = validate_bundle(record["bundle"])
        m = bundle["manifest"]
        _require(m["bundle_id"] == bundle_id and content_digest(record["rules"]) == m["rules_digest"],
                 "bundle.corrupt")
        examples = BundleRegistry._suite(db, key, m["examples_digest"])
        BundleRegistry._gate_report(bundle, examples, record["gate"])
        return record, examples

    @staticmethod
    def _pin(key, bundle):
        m = bundle["manifest"]
        return {"scope": json.loads(key[0]), "source_id": key[1], "bundle_id": m["bundle_id"],
                "artifact_digest": m["artifact_digest"], "runtime_version": m["runtime_version"]}

    def admit(self, scope, source_id, rules: RuleSet, examples_digest, previous_bundle_id=None):
        """Compile and run gate from previously persisted controls; no active effect."""
        from .compiler import compile_bundle, validate_bundle
        _require(self.mode == "active", "registry.read_only")
        key = _scope(scope, source_id)
        _require(_digest(examples_digest), "examples.digest")
        # Detached from caller mutation and constrained to a single source.
        source_rules = RuleSet.from_dict(rules.to_dict())
        _require(all(p["source"] == source_id for p in source_rules.to_dict()["parsers"]), "bundle.source")
        with self._db() as db:
            examples = self._suite(db, key, examples_digest)
            if previous_bundle_id is not None:
                _, previous = self._record(db, key, previous_bundle_id)
                by_id = {e["id"]: _json(e) for e in examples}
                _require(all(by_id.get(e["id"]) == _json(e) for e in previous), "examples.regression")
        bundle = validate_bundle(compile_bundle(source_rules, examples, previous_bundle_id=previous_bundle_id))
        _require(bundle["manifest"]["examples_digest"] == examples_digest, "gate.examples")
        # An external caller may not submit a report. The configured trusted adapter
        # runs against detached snapshots and must bind exact runtime/artifact/controls.
        report = self.gate(json.loads(_json(bundle)), json.loads(_json(examples)))
        self._gate_report(bundle, examples, report)
        record = {"bundle": bundle, "rules": source_rules.to_dict(), "gate": report}
        digest = content_digest(record)
        m = bundle["manifest"]
        with self._db(write=True) as db:
            for ruleset in source_rules.to_dict().values():
                for rule in ruleset:
                    r = ref(rule)
                    old = db.execute("SELECT digest FROM versions WHERE scope=? AND id=? AND version=?",
                                     (key[0], r["id"], r["version"])).fetchone()
                    _require(old is None or old[0] == r["digest"], "release.immutable")
                    db.execute("INSERT OR IGNORE INTO versions VALUES(?,?,?,?)",
                               (key[0], r["id"], r["version"], r["digest"]))
            old = db.execute("SELECT digest FROM bundles WHERE scope=? AND source=? AND id=?", (*key, m["bundle_id"])).fetchone()
            _require(old is None or old[0] == digest, "bundle.immutable")
            db.execute("INSERT OR IGNORE INTO bundles VALUES(?,?,?,?,?)",
                       (*key, m["bundle_id"], _json(record), digest))
        return self._pin(key, bundle)

    def _change(self, mode, scope, source_id, bundle_id, expected_bundle_id, operation_id):
        _require(self.mode == "active", "registry.read_only")
        key = _scope(scope, source_id)
        _require(type(operation_id) is str and 0 < len(operation_id) <= 128, "operation.invalid")
        with self._db(write=True) as db:
            record, _ = self._record(db, key, bundle_id)
            result = self._pin(key, record["bundle"])
            prior = db.execute("SELECT kind,target,expected FROM operations WHERE scope=? AND source=? AND id=?",
                               (*key, operation_id)).fetchone()
            if prior is not None:
                _require(prior == (mode, bundle_id, expected_bundle_id), "operation.conflict")
                return result
            row = db.execute("SELECT id FROM active WHERE scope=? AND source=?", key).fetchone()
            current = row[0] if row else None
            _require(current == expected_bundle_id and current != bundle_id, "activation.cas")
            if current is not None:
                self._record(db, key, current)
            if self.activation_policy is not None:
                _require(self.activation_policy(mode, json.loads(_json(result)), current) is True, "activation.policy")
            if mode == "activate":
                _require(record["bundle"]["manifest"]["previous_bundle_id"] == current, "activation.previous")
            else:
                _require(db.execute("SELECT 1 FROM operations WHERE scope=? AND source=? AND target=?",
                                    (*key, bundle_id)).fetchone() is not None, "rollback.not_historical")
            db.execute("INSERT INTO active VALUES(?,?,?) ON CONFLICT(scope,source) DO UPDATE SET id=excluded.id",
                       (*key, bundle_id))
            db.execute("INSERT INTO operations VALUES(?,?,?,?,?,?)",
                       (*key, operation_id, mode, bundle_id, expected_bundle_id))
            return result

    def activate(self, scope, source_id, bundle_id, expected_bundle_id, operation_id):
        return self._change("activate", scope, source_id, bundle_id, expected_bundle_id, operation_id)

    def rollback(self, scope, source_id, bundle_id, expected_bundle_id, operation_id):
        return self._change("rollback", scope, source_id, bundle_id, expected_bundle_id, operation_id)

    def activation_receipt(self, scope, source_id, operation_id):
        """Read an already committed pointer operation; never move or re-affirm an active pointer."""
        key = _scope(scope, source_id)
        _require(type(operation_id) is str and 0 < len(operation_id) <= 128, "operation.invalid")
        with self._db() as db:
            row = db.execute("SELECT kind,target,expected FROM operations WHERE scope=? AND source=? AND id=?",
                             (*key, operation_id)).fetchone()
            if row is None:
                return None
            record, _ = self._record(db, key, row[1])
            return {"kind": row[0], "expected_bundle_id": row[2], "pin": self._pin(key, record["bundle"])}

    def pin(self, scope, source_id):
        key = _scope(scope, source_id)
        with self._db() as db:
            row = db.execute("SELECT id FROM active WHERE scope=? AND source=?", key).fetchone()
            _require(row is not None, "activation.none")
            record, _ = self._record(db, key, row[0])
            return self._pin(key, record["bundle"])

    def _read_pin(self, pin):
        _require(type(pin) is dict and set(pin) == {"scope", "source_id", "bundle_id", "artifact_digest", "runtime_version"},
                 "pin.invalid")
        key = _scope(pin["scope"], pin["source_id"])
        with self._db() as db:
            record, examples = self._record(db, key, pin["bundle_id"])
            _require(pin == self._pin(key, record["bundle"]), "pin.invalid")
            return record, examples

    def artifact(self, pin):
        return self._read_pin(pin)[0]["bundle"]

    def rules(self, pin):
        return self._read_pin(pin)[0]["rules"]

    def evidence(self, pin):
        """Local evidence retrieval; not export authorization."""
        record, examples = self._read_pin(pin)
        return {"gate": record["gate"], "examples": examples, "manifest": record["bundle"]["manifest"]}
