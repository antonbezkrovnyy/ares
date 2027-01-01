"""Focused owner tools over the exact K04 contract, never an unscoped catalog.

All model arguments are finite selectors. The selected row, field name, actual
teaching value and candidate explanation are owner-local protected projections.
These tools do not read held-out values, create evidence claims or certify rules.
"""
from __future__ import annotations

from copy import deepcopy

from .contracts import canonical_json
from .domains.pipeline import _transform
from .domains.rules import DomainError, TYPES
from .downstream_checks import (ROLES, candidate_view, native_candidate, projection)
from .engine_types import NoEffect


def _enum(*values):
    return {"type": "string", "enum": list(values)}


def _number(maximum):
    return {"type": "integer", "minimum": 0, "maximum": maximum}


FLAG = {"type": "boolean"}
INDEX = _number(31)
SAMPLE = _number(15)
SLOT = _number(7)
COUNT = _number(64)
_KINDS = {
    "normalization": ("field", "capability", "lookup", "operation", "source", "profile"),
    "taxonomy": ("field", "class", "role", "module", "module_field", "source", "profile"),
}
_OPS = ("nonempty-string", "utc-timestamp", "syslog-year-timestamp", "uint-bytes", "uint-port", "uint-count", "enum")
_OUTCOMES = ("normalized", "classified", "normalization_error", "taxonomy_error", "incompatible")


def inspection_tools(owner):
    """Additional bounded F03 descriptor rows for the corresponding owner only."""
    kind = _enum(*_KINDS[owner])
    rows = [
        ("catalog_find", "read", {"kind": kind, "mode": _enum("all", "available", "missing")},
         {"count": COUNT, "total": COUNT, "slots": {"type": "array", "items": INDEX, "maxItems": 32}}),
        ("catalog_get", "read", {"kind": kind, "index": INDEX},
         {"found": FLAG, "available": FLAG}),
        ("case_status", "read", {"sample": SAMPLE},
         {"status": _enum("inputs_present", "needs_input", "different_class"), "present": COUNT,
          "missing_required": COUNT, "missing_optional": COUNT}),
        ("explain", "validate", {"sample": SAMPLE, "slot": SLOT},
         {"compatible": FLAG, "outcome": _enum(*_OUTCOMES), "diagnostics": COUNT}),
    ]
    if owner == "normalization":
        rows.append(("operation_preview", "validate", {"field": INDEX, "sample": SAMPLE,
                     "operation": _enum(*_OPS)},
                     {"compatible": FLAG, "passed": FLAG, "status": _enum("ok", "missing", "empty", "null",
                       "type", "range", "invalid", "unknown_enum", "timestamp_context_or_format", "unavailable")}))
    return rows


def _limit(body):
    # K05 independently enforces a 32-KiB observation ceiling. Do not leak a
    # prefix of a protected value (or imply that an oversize projection was shown).
    return body if body is None or len(canonical_json(body)) <= 24_576 else {"omitted": "size_limit"}


def _row(name, available, **detail):
    return {"name": name, "available": bool(available), **detail}


def _kind_rows(owner, kind, up, cat):
    """Return a deterministic index over **this task's exact pinned** resources."""
    if owner == "normalization":
        captures = {c["name"]: c for c in up["captures"]}
        caps, enum = cat["capabilities"]["fields"], cat["enum"]
        by_name = {f["name"]: f for f in caps}
        if kind == "field":
            return [_row(c["name"], True, capture=deepcopy(c),
                         capabilities=sorted(f["name"] for f in caps if f["capture"] == c["name"]))
                    for c in sorted(up["captures"], key=lambda r: r["name"])]
        if kind == "capability":
            return [_row(f["name"], f["capture"] in captures, spec=deepcopy(f))
                    for f in sorted(caps, key=lambda r: r["name"])]
        if kind == "lookup":
            ready = by_name[enum["field"]]["capture"] in captures
            return [_row(k, ready, field=enum["field"], canonical=v)
                    for k, v in sorted(enum["mapping"].items())]
        if kind == "operation":
            return [_row(op, bool(fields), output_type=TYPES[op],
                         unit="bytes" if op == "uint-bytes" else None, supported_fields=fields)
                    for op in _OPS for fields in [[f["name"] for f in sorted(caps, key=lambda r: r["name"])
                        if f["capture"] in captures and _compatible(f, enum, op)]]]
        if kind == "source":
            return [_row(up["id"], True, source=up["source"], version=up["version"],
                         codec=up["codec"], capture_schema=up["capture_schema"], capture_count=len(captures))]
        if kind == "profile":
            return [_row("capabilities", all(f["capture"] in captures for f in caps),
                         semantic_contract="capabilities", field_count=len(caps)),
                    _row("enum", by_name[enum["field"]]["capture"] in captures,
                         semantic_contract="enum", field=enum["field"], entry_count=len(enum["mapping"]))]
    else:
        fields = {f["name"]: f for f in up["fields"]}
        cls, mod = cat["class"], cat["module"]
        def matches(field, typ, unit):
            f = fields.get(field)
            return f is not None and TYPES[f["operation"]] == typ and f["unit"] == unit
        roles = [_row(role, matches(cls["roles"][role], "timestamp" if role == "event_time" else "string", None),
                      field=cls["roles"][role], class_id=cls["id"], class_version=cls["version"])
                 for role in ROLES]
        module_fields = [_row(f["name"], matches(f["field"], f["type"], f["unit"]),
                              spec=deepcopy(f), module_id=mod["id"], module_version=mod["version"])
                         for f in sorted(mod["fields"], key=lambda f: f["name"])]
        condition = cls["condition"]
        f = fields.get(condition["field"])
        condition_available = (f is not None and f["operation"] == "enum" and
                               condition["equals"] in f["mapping"].values())
        if kind == "field":
            return [_row(f["name"], True, capture=f["capture"], operation=f["operation"],
                         field_type=TYPES[f["operation"]], unit=f["unit"], required=f["required"])
                    for f in sorted(fields.values(), key=lambda f: f["name"])]
        if kind == "class":
            return [_row(cls["id"], condition_available and all(r["available"] for r in roles),
                         class_id=cls["id"], class_version=cls["version"], condition=deepcopy(condition),
                         condition_available=bool(condition_available), roles=deepcopy(cls["roles"]))]
        if kind == "role":
            return roles
        if kind == "module":
            return [_row(mod["id"], all(f["available"] for f in module_fields if f["spec"]["required"]),
                         module_id=mod["id"], module_version=mod["version"], field_count=len(module_fields))]
        if kind == "module_field":
            return module_fields
        if kind == "source":
            return [_row(up["id"], True, version=up["version"], parser=deepcopy(up["parser"]),
                         capture_schema=up["capture_schema"], field_count=len(fields))]
        if kind == "profile":
            return [_row("class", condition_available and all(r["available"] for r in roles),
                         class_id=cls["id"], class_version=cls["version"]),
                    _row("module", all(f["available"] for f in module_fields if f["spec"]["required"]),
                         module_id=mod["id"], module_version=mod["version"])]
    raise NoEffect("research.unregistered")


def _compatible(field, enum, op):
    if TYPES[op] != field["type"] or ("bytes" if op == "uint-bytes" else None) != field["unit"]:
        return False
    if "operation" in field:
        return op == field["operation"]
    return (op == "enum") == (field["name"] == enum["field"]) and op != "syslog-year-timestamp"


def _case(owner, stage, cat):
    if owner == "normalization":
        needs = {f["name"]: {"input": f["capture"], "required": f["required"]}
                 for f in cat["capabilities"]["fields"]}
        present = lambda field: stage["captures"].get(field, {}).get("state") == "present"
        condition = True
    else:
        cls, mod = cat["class"], cat["module"]
        needs = {"core." + k: {"input": v, "required": True} for k, v in cls["roles"].items()}
        needs.update({"module." + f["name"]: {"input": f["field"], "required": f["required"]}
                      for f in mod["fields"]})
        present = lambda field: field in stage["values"]
        control = cls["condition"]
        condition = stage["values"].get(control["field"], {}).get("value") == control["equals"]
    rows = [{"name": name, **spec, "state": "present" if present(spec["input"]) else "missing"}
            for name, spec in sorted(needs.items())]
    required = sum(r["required"] and r["state"] == "missing" for r in rows)
    optional = sum(not r["required"] and r["state"] == "missing" for r in rows)
    return ({"status": "different_class" if not condition else "needs_input" if required else "inputs_present",
             "present": len(rows)-required-optional, "missing_required": required, "missing_optional": optional},
            {"inputs": rows, "class_condition_met": condition if owner == "taxonomy" else None})


def inspect_tool(domain, call, descriptor, up, p, cat, args, tool):
    """Called by K04 only after its own task, scope, ACL and invocation checks.

These pure tools share that transaction and durable receipt path. The caller
has just re-read all exact resources and may choose to withhold all projections.
"""
    owner = domain.owner
    if tool not in {t[0] for t in inspection_tools(owner)}:
        return None
    refs = tuple(domain.task_inputs[:3])
    if tool in ("catalog_find", "catalog_get"):
        rows = _kind_rows(owner, args["kind"], up, cat)
        if len(rows) > 32:
            raise NoEffect("research.catalog_limit")
        if tool == "catalog_find":
            mode = args["mode"]
            slots = [i for i, row in enumerate(rows) if mode == "all" or row["available"] == (mode == "available")]
            data = {"count": len(slots), "total": len(rows), "slots": slots}
            material = {"kind": args["kind"], "entries": [{"index": i, "name": rows[i]["name"],
                       "available": rows[i]["available"]} for i in slots]}
        else:
            i = args["index"]
            found = i < len(rows)
            data = {"found": found, "available": found and rows[i]["available"]}
            material = {"kind": args["kind"], "index": i, "entry": rows[i]} if found else None
        return domain._receipt(call, descriptor, data, material=_limit(material), refs=refs)
    index = args["sample"]
    if index >= len(domain._training):
        raise NoEffect("research.sample_unavailable")
    envelope = domain._training[index]
    stage = envelope["stage"]
    if tool == "case_status":
        data, material = _case(owner, stage, cat)
    elif tool == "operation_preview":
        fields = sorted(cat["capabilities"]["fields"], key=lambda f: f["name"])
        if args["field"] >= len(fields):
            raise NoEffect("research.field_unavailable")
        field, enum, op = fields[args["field"]], cat["enum"], args["operation"]
        c = stage["captures"].get(field["capture"], {"state": "missing"})
        compatible = _compatible(field, enum, op)
        value = None
        pinned = field.get("operation") == op
        if op == "enum" and enum["field"] != field["name"] and not pinned:
            reason = "unavailable"   # never fabricate a dictionary for another field
        elif op == "syslog-year-timestamp" and not pinned:
            reason = "unavailable"   # no authoritative source-offset contract
        elif c["state"] == "missing":
            reason = "missing"
        else:
            mapping = field["mapping"] if pinned else enum["mapping"] if op == "enum" else {}
            value, reason = _transform(c["value"], {"operation": op, "mapping": mapping})
        data = {"status": reason or "ok", "passed": reason is None, "compatible": compatible}
        material = {"field": field["name"], "capture": field["capture"], "path": c.get("path"),
                    "operation": op, "output_type": TYPES[op], "observed_input": deepcopy(c),
                    "output": value if reason is None else None, "diagnostic": reason}
    else:
        rule = domain._draft(call.task_id, args["slot"])
        native_candidate(owner, rule, domain.rule_id, domain.version, up, p)
        try:
            view = candidate_view(owner, rule, up, p, cat)
        except DomainError:
            data = {"compatible": False, "outcome": "incompatible", "diagnostics": 1}
            material = {"reason": "candidate_contract_mismatch"}  # no exception text
        else:
            out = projection(owner, view, rule, up, p, stage)
            data = {"compatible": True, "outcome": out["outcome"], "diagnostics": len(out["diagnostics"])}
            material = {"training_projection": out}
    material = {"sample": index, **material}
    return domain._receipt(call, descriptor, data, material=_limit(material), refs=refs)
