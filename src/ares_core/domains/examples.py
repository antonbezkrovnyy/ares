"""New synthetic audit fixture and predeclared expectations (not observed output)."""
from __future__ import annotations

import json
from uuid import UUID

from .rules import Json, RuleSet, ref

SOURCE = "synthetic.audit"


def _id(n: int) -> str:
    return str(UUID(int=n, version=4))


def demo_scope() -> Json:
    return {"installation_id": _id(11), "tenant_id": _id(12), "environment_id": _id(13)}


def demo_record(**changes) -> str:
    row = {"kind": "document_access", "timestamp": "2026-03-10T11:15:00+01:00", "user": "demo-7",
           "op": "read", "object": "doc-12", "bytes": "2048"}
    row.update(changes)
    return json.dumps(row, separators=(",", ":"))


def demo_rules() -> RuleSet:
    p = {"format": "ares.parser/1.0.0", "id": "synthetic.document.parser", "version": "1.0.0",
         "source": SOURCE, "capture_schema": "1.0.0", "codec": "json-object", "max_bytes": 4096,
         "discriminators": {"kind": "document_access"},
         "captures": [{"name": k, "key": k, "required": k != "user"} for k in ("timestamp", "user", "op", "object", "bytes")]}
    fields = [
        ("event_time", "timestamp", "utc-timestamp", True, None, {}),
        ("actor", "user", "nonempty-string", False, None, {}),
        ("action", "op", "enum", True, None, {"read": "read", "list": "list"}),
        ("document", "object", "nonempty-string", True, None, {}),
        ("size_bytes", "bytes", "uint-bytes", True, "bytes", {}),
    ]
    n = {"format": "ares.normalization/1.0.0", "id": "synthetic.document.normalization", "version": "1.0.0",
         "parser": ref(p), "capture_schema": "1.0.0", "fields": [dict(zip(("name", "capture", "operation", "required", "unit", "mapping"), f)) for f in fields]}
    t = {"format": "ares.taxonomy/1.0.0", "id": "synthetic.document.taxonomy", "version": "1.0.0",
         "normalization": ref(n), "class_id": "document.read", "class_version": "1.0.0",
         "condition": {"field": "action", "equals": "read"},
         "core": {"event_time": "event_time", "action": "action", "subject": "actor", "object": "document"},
         "module": {"id": "document", "version": "1.0.0", "fields": [{"name": "size", "field": "size_bytes", "type": "integer", "unit": "bytes", "required": True}]}}
    return RuleSet([p], [n], [t])


def _complete(size: int) -> Json:
    return {"outcome": "complete", "core": {"class": "document.read", "event_time": "2026-03-10T10:15:00Z",
        "action": "read", "subject": "demo-7", "object": "doc-12"},
        "modules": [{"id": "document", "version": "1.0.0", "fields": {"size": size}}], "diagnostics": []}


def demo_examples() -> list[Json]:
    missing = json.loads(demo_record())
    del missing["user"]
    rows = [
        ("document-read", "positive", demo_record(), _complete(2048)),
        ("zero-bytes", "boundary", demo_record(bytes="0"), _complete(0)),
        ("max-bytes", "boundary", demo_record(bytes="9007199254740991"), _complete(9007199254740991)),
        ("unknown-kind", "negative", demo_record(kind="other"), {"outcome": "unknown_format", "diagnostics": ["parser.no_match"]}),
        ("trailing", "negative", demo_record() + " extra", {"outcome": "unknown_format", "diagnostics": ["parser.decode"]}),
        ("not-integer", "negative", demo_record(bytes="abc"), {"outcome": "normalization_error", "diagnostics": ["normalization.size_bytes.invalid"]}),
        ("negative-bytes", "boundary", demo_record(bytes="-1"), {"outcome": "normalization_error", "diagnostics": ["normalization.size_bytes.range"]}),
        ("overflow", "boundary", demo_record(bytes="9007199254740992"), {"outcome": "normalization_error", "diagnostics": ["normalization.size_bytes.range"]}),
        ("empty", "negative", demo_record(bytes=""), {"outcome": "normalization_error", "diagnostics": ["normalization.size_bytes.empty"]}),
        ("null", "negative", demo_record(bytes=None), {"outcome": "normalization_error", "diagnostics": ["normalization.size_bytes.null"]}),
        ("wrong-type", "negative", demo_record(bytes=0), {"outcome": "normalization_error", "diagnostics": ["normalization.size_bytes.type"]}),
        ("no-zone", "negative", demo_record(timestamp="2026-03-10T10:15:00"), {"outcome": "normalization_error", "diagnostics": ["normalization.event_time.timestamp_context_or_format"]}),
        ("missing-actor", "negative", json.dumps(missing), {"outcome": "taxonomy_error", "diagnostics": ["normalization.actor.missing", "taxonomy.missing_capability"]}),
        ("unknown-class", "negative", demo_record(op="list"), {"outcome": "taxonomy_error", "diagnostics": ["taxonomy.no_class"]}),
    ]
    return [{"id": name, "category": category, "raw": raw, "source": SOURCE, "scope": demo_scope(),
             "observation_id": _id(100 + i), "expected": expected} for i, (name, category, raw, expected) in enumerate(rows)]


def baseline_record(**changes) -> str:
    """F01 synthetic source line, reproduced exactly by default."""
    row = {"timestamp": "2026-03-10T13:15:00+03:00", "user": "demo-7", "op": "read", "object": "doc-12", "bytes": "2048"}
    row.update(changes)
    return " ".join([row["timestamp"], *(f"{k}={row[k]}" for k in ("user", "op", "object", "bytes") if row[k] is not None)])


def baseline_rules() -> RuleSet:
    """The agreed F01 ordered key=value framing, with independent version identities."""
    data = demo_rules().to_dict()
    p, n, t = data["parsers"][0], data["normalizers"][0], data["taxonomies"][0]
    for rule in (p, n, t):
        rule["id"] += ".kv"
    p.update(codec="ordered-kv", discriminators={})
    n["parser"] = ref(p)
    t["normalization"] = ref(n)
    return RuleSet.from_dict(data)


def baseline_examples() -> list[Json]:
    rows = [
        ("document-read", "positive", baseline_record(), _complete(2048)),
        ("zero-bytes", "boundary", baseline_record(bytes="0"), _complete(0)),
        ("max-bytes", "boundary", baseline_record(bytes="9007199254740991"), _complete(9007199254740991)),
        ("trailing", "negative", baseline_record() + " extra", {"outcome": "unknown_format", "diagnostics": ["parser.no_match"]}),
        ("missing-bytes", "negative", baseline_record(bytes=None), {"outcome": "unknown_format", "diagnostics": ["parser.no_match"]}),
        ("not-integer", "negative", baseline_record(bytes="abc"), {"outcome": "normalization_error", "diagnostics": ["normalization.size_bytes.invalid"]}),
        ("negative-bytes", "boundary", baseline_record(bytes="-1"), {"outcome": "normalization_error", "diagnostics": ["normalization.size_bytes.range"]}),
        ("overflow", "boundary", baseline_record(bytes="9007199254740992"), {"outcome": "normalization_error", "diagnostics": ["normalization.size_bytes.range"]}),
        ("empty", "negative", baseline_record(bytes=""), {"outcome": "normalization_error", "diagnostics": ["normalization.size_bytes.empty"]}),
        ("no-zone", "negative", baseline_record(timestamp="2026-03-10T10:15:00"), {"outcome": "normalization_error", "diagnostics": ["normalization.event_time.timestamp_context_or_format"]}),
        ("missing-actor", "negative", baseline_record(user=None), {"outcome": "taxonomy_error", "diagnostics": ["normalization.actor.missing", "taxonomy.missing_capability"]}),
        ("unknown-class", "negative", baseline_record(op="list"), {"outcome": "taxonomy_error", "diagnostics": ["taxonomy.no_class"]}),
    ]
    return [{"id": name, "category": category, "raw": raw, "source": SOURCE, "scope": demo_scope(),
             "observation_id": _id(200 + i), "expected": expected} for i, (name, category, raw, expected) in enumerate(rows)]
