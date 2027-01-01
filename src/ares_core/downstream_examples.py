"""New V2 *synthetic* document research materials.

These explicit check cases do not execute a candidate to obtain any expected value.
Only the permitted upstream owner produces actual typed observations. Not general
ground truth, not an MVP++ mapping, and not an authoring fallback for a live model.
"""
from __future__ import annotations

from copy import deepcopy
from uuid import UUID

from .domains.rules import ref
from .downstream_checks import ROLES

_SPECS = (
    ("event_time", "timestamp", "timestamp", None, True),
    ("actor", "user", "string", None, False),
    ("action", "op", "string", None, True),
    ("document", "object", "string", None, True),
    ("size_bytes", "bytes", "integer", "bytes", True),
)
_ROLE_FIELDS = dict(zip(ROLES, ("event_time", "action", "actor", "document")))
_MODULE = [{"name": "size", "field": "size_bytes", "type": "integer", "unit": "bytes", "required": True}]


def document_catalog():
    """Stage and publish separately as an explicit, trusted local demo bootstrap."""
    def entry(domain, kind, name, title, content):
        return {"domain": domain, "kind": kind, "id": "document." + name, "version": "1.0.0",
                "title": title, "description": title + " for synthetic archive activity.",
                "tags": ["document"], "content": {
                    "format": f"ares.research.{kind}/1.0.0", **content}}
    return [
        entry("normalization", "capability", "capabilities", "Normalized document field contract",
              {"family": "capabilities", "fields": [dict(zip(("name", "capture", "type", "unit", "required"), row))
                                                   for row in _SPECS]}),
        entry("normalization", "dictionary", "actions", "Document action vocabulary",
              {"family": "enum", "field": "action", "mapping": {"read": "read", "list": "list"}}),
        entry("taxonomy", "dictionary", "classes", "Document read class and roles",
              {"family": "class", "id": "document.read", "version": "1.0.0",
               "condition": {"field": "action", "equals": "read"}, "roles": deepcopy(_ROLE_FIELDS)}),
        entry("taxonomy", "dictionary", "modules", "Document module contract",
              {"family": "module", "id": "document", "version": "1.0.0", "fields": deepcopy(_MODULE)}),
    ]


def document_rule(domain, *, inspect=None, catalog=None):
    """Finite offline producer for experiments; never called by the gate or live provider.

    If observations are supplied, construct solely from the retrieved upstream
    contract/teaching observations and two pinned semantic catalogs. No expected
    answer, frozen case, prior rule, fixture mapping, or LLM is consulted.
    """
    if (inspect is None) != (catalog is None):
        raise ValueError("research.incomplete_source")
    if inspect is None:
        # Convenience for trusted, explicitly scripted unit tests without a gateway.
        up, _, contracts = domain._authorized()
    else:
        up = inspect["source_rule"]
        if not inspect["training"]:
            raise ValueError("research.no_evidence")
        contracts = catalog["contracts"]
    owner = domain.descriptor.domain_id
    rule = {"format": f"ares.{owner}/1.0.0", "id": domain.rule_id, "version": domain.version}
    if owner == "normalization":
        enum = contracts["enum"]
        captures = {f["name"] for f in up["captures"]}
        fields = []
        for f in contracts["capabilities"]["fields"]:
            if f["capture"] not in captures:
                raise ValueError("research.no_capture")
            if f["name"] == enum["field"]:
                op, mapping = "enum", deepcopy(enum["mapping"])
            else:
                op, mapping = {("string", None): "nonempty-string", ("timestamp", None): "utc-timestamp",
                               ("integer", "bytes"): "uint-bytes"}[(f["type"], f["unit"])], {}
            fields.append({k: f[k] for k in ("name", "capture", "unit", "required")} |
                          {"operation": op, "mapping": mapping})
        return {**rule, "parser": ref(up), "capture_schema": up["capture_schema"], "fields": fields}
    cls, mod = contracts["class"], contracts["module"]
    return {**rule, "normalization": ref(up), "class_id": cls["id"], "class_version": cls["version"],
            "condition": deepcopy(cls["condition"]), "core": deepcopy(cls["roles"]),
            "module": {"id": mod["id"], "version": mod["version"], "fields": deepcopy(mod["fields"])}}


def document_cases(owner, upstream_record, observe):
    """Construct scoped stage evidence over a new *synthetic* JSON family.

    observe(row: dict) executes ONLY the exact, already authorized upstream Parser
    or Parser+Normalization and returns its F05 stage. No RAW reaches this domain.
    """
    upstream_ref = upstream_record["ref"]
    def record(**changes):
        row = dict(family="archive-read", timestamp="2026-09-11T12:00:00+02:00",
                   user="doc-user", op="read", object="doc-12", bytes="2048")
        row.update(changes)
        return {k: v for k, v in row.items() if v is not _MISSING}

    def envelope(i, row):
        return {"observation_id": str(UUID(int=i, version=4)), "scope": deepcopy(upstream_ref["scope"]),
                "upstream_ref": deepcopy(upstream_ref), "stage": observe(deepcopy(row))}

    teaching = [record(user="teach-user", object="teach-22", bytes="128"),
                record(user="teach-user", op="list", object="teach-45", bytes="17")]
    training = [envelope(300 + i, row) for i, row in enumerate(teaching)]
    def normalized(size, actor="doc-user"):
        # UTC, types, units, operation and source fields are explicitly declared,
        # independent of the candidate and the interpreter.
        vals = {
            "event_time": ("2026-09-11T10:00:00Z", "timestamp", None, "timestamp", "utc-timestamp"),
            "actor": (actor, "string", None, "user", "nonempty-string"),
            "action": ("read", "string", None, "op", "enum"),
            "document": ("doc-12", "string", None, "object", "nonempty-string"),
            "size_bytes": (size, "integer", "bytes", "bytes", "uint-bytes"),
        }
        if actor is None:
            del vals["actor"]
        return {"outcome": "normalized", "diagnostics": [] if actor is not None else ["normalization.actor.missing"],
                "fields": {key: dict(zip(("value", "type", "unit", "capture", "operation"), fields))
                           for key, fields in vals.items()}}

    def classified(size):
        return {"outcome": "classified", "diagnostics": [], "class_version": "1.0.0",
                "core": {"class": "document.read", "event_time": "2026-09-11T10:00:00Z",
                         "action": "read", "subject": "doc-user", "object": "doc-12"},
                "module": {"id": "document", "version": "1.0.0", "fields": {"size": size}},
                "sources": {"core.class": "op", "core.event_time": "timestamp", "core.action": "op",
                            "core.subject": "user", "core.object": "object", "module.size": "bytes"}}

    def failure(reason):
        return {"outcome": owner + "_error", "diagnostics": [owner + "." + reason]}
    if owner == "normalization":
        rows = [
            ("valid", "positive", record(), normalized(2048)),
            ("zero", "boundary", record(bytes="0"), normalized(0)),
            ("max", "boundary", record(bytes="9007199254740991"), normalized(9007199254740991)),
            ("absent", "boundary", record(user=_MISSING), normalized(2048, actor=None)),
            ("overflow", "negative", record(bytes="9007199254740992"), failure("size_bytes.range")),
            ("empty", "negative", record(bytes=""), failure("size_bytes.empty")),
            ("null", "negative", record(bytes=None), failure("size_bytes.null")),
            ("wrong-type", "negative", record(bytes=True), failure("size_bytes.type")),
            ("unknown-enum", "negative", record(op="rename"), failure("action.unknown_enum")),
            ("no-time-zone", "negative", record(timestamp="2026-09-11T12:00:00"),
             failure("event_time.timestamp_context_or_format")),
        ]
    elif owner == "taxonomy":
        rows = [
            ("valid", "positive", record(), classified(2048)),
            ("zero", "boundary", record(bytes="0"), classified(0)),
            ("missing-role", "negative", record(user=_MISSING), failure("missing_capability")),
            ("not-in-class", "negative", record(op="list"), failure("no_class")),
        ]
    else:
        raise ValueError("domain.invalid")
    return training, [{"id": name, "category": category, "upstream": envelope(400 + i, row),
                       "expected": expected} for i, (name, category, row, expected) in enumerate(rows)]


_MISSING = object()
