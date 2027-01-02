"""Deterministic, local reference interpreter for the F05 rule formats."""
from __future__ import annotations

import copy
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from ..contracts import ContractError, load_json, validate_contract
from ..contracts_schema import MAX_INT
from ..normalization_primitives import maximum
from ..normalization_chain import CHAIN_RULE_FORMAT,CHAIN_OUTPUT_SCHEMA,chain_scope,step_lineage,execute_chain
from .rules import (DomainError, Json, MAX_INPUT_BYTES, RuleSet, TYPES, capture_path, ref, require, token,
                    valid_utc_offset, TAXONOMY_MULTI_FORMAT, MODULE_OUTPUT_SCHEMA, typed_module_value)
from .literal_template import decode_literal_template

STAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:Z|[+-][0-9]{2}:[0-9]{2})\Z")
UINT = re.compile(r"(?:0|[1-9][0-9]*)\Z")
_MONTHS = {m: i + 1 for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                           "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"))}
_SYSLOG_YEAR = re.compile(r"(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +([0-9]{1,2}) +"
                          r"([0-9]{4}) +([0-9]{2}):([0-9]{2}):([0-9]{2})\Z")


def _result(outcome: str, *, matched=(), diagnostics=(), event=None) -> Json:
    return {"outcome": outcome, "matched_parsers": list(matched), "diagnostics": list(diagnostics), "event": event}


def _ordered_kv(raw: str, p: Json) -> Json | None:
    """Bare first capture, then precisely ordered key=value tokens. No quotes or nesting."""
    if any(c.isspace() and c != " " for c in raw):
        return None
    parts = raw.split(" ")
    if not parts or any(not x for x in parts) or "=" in parts[0]:
        return None
    captures = p["captures"]
    result = {captures[0]["key"]: parts[0]}
    cursor = 1
    for c in captures[1:]:
        prefix = c["key"] + "="
        if cursor < len(parts) and parts[cursor].startswith(prefix):
            value = parts[cursor][len(prefix):]
            if "=" in value:
                return None
            result[c["key"]] = value
            cursor += 1
        elif c["required"]:
            return None
    return result if cursor == len(parts) else None


def parse(rules: RuleSet, raw: str, source: str) -> Json:
    """Default authoritative reference remains an exhaustive source scan."""
    require(type(raw) is str and token(source), "input.invalid")
    return _parse_snapshot(rules.to_dict(),raw,source)


def _parse_snapshot(rd: Json, raw: str, source: str, *, index=None, measurement=None, source_groups=None) -> Json:
    """Shared evaluator; optional experimental index never decides a match.

    The snapshot and index are built together by the experimental trusted host.
    No task/model supplied candidate list enters this path. Diagnostic semantics
    retain the complete original source group, even when no candidate survives.
    """
    require(type(raw) is str and token(source), "input.invalid")
    if source_groups is None:
        ps=[p for p in rd["parsers"] if p["source"]==source]
        all_json=all(p["codec"]=="json-object" for p in ps)
    else:
        ps,all_json=source_groups.get(source,((),False))
    if measurement is not None:measurement.update(source_count=len(ps),evaluated_count=0,used_index=False)
    if not ps:
        return {"outcome": "unknown_format", "matched_parsers": [], "diagnostics": ["parser.source"], "captures": None}
    try:
        raw_utf8=raw.encode("utf-8","strict")
        size=len(raw_utf8)
    except UnicodeError:
        return {"outcome": "parser_error", "matched_parsers": [], "diagnostics": ["parser.encoding"], "captures": None}
    if size > MAX_INPUT_BYTES:
        return {"outcome": "parser_error", "matched_parsers": [], "diagnostics": ["parser.resource"], "captures": None}
    try:
        json_record = load_json(raw)
    except ContractError:
        json_record = None
    candidates=ps
    if index is not None:
        selection=index.select(raw_utf8,source,json_record)
        candidates=[rd["parsers"][i]for i in selection.positions]
        # Keep original ordering and scope. The index is an optimization only.
        require(selection.source_count==len(ps) and all(p["source"]==source for p in candidates)
                and all(a<b for a,b in zip(selection.positions,selection.positions[1:])),"candidate.index.inconsistent")
        if measurement is not None:measurement["used_index"]=selection.used_index
    if measurement is not None:measurement["evaluated_count"]=len(candidates)
    hits = []
    errors = []
    for p in candidates:
        if size > p["max_bytes"]:
            errors.append("parser.resource")
            continue
        if p["codec"] == "component-graph":
            from .parser_graph import graph_program
            try:result=graph_program(p,rd.get("parser_components",[])).run(raw)
            except DomainError:errors.append("parser.graph.contract");continue
            if result["outcome"]=="unique_match":hits.append((p,result["captures"]))
            elif result["outcome"]=="parser_error":errors.extend(result["diagnostics"])
            continue
        if p["codec"] == "json-object":
            record = json_record
            if not isinstance(record, dict):
                continue
        elif p["codec"] == "ordered-kv":
            record = _ordered_kv(raw, p)
            if record is None:
                continue
        else:
            record = decode_literal_template(raw, p)
            if record is None:
                continue
        # Discriminator plus exact structural field set + mandatory captures; no trailing record.
        if any(record.get(k) != v for k, v in p["discriminators"].items()):
            continue
        allowed = set(p["discriminators"]) | {c["key"] for c in p["captures"]}
        if set(record) - allowed or any(c["required"] and c["key"] not in record for c in p["captures"]):
            continue
        if any(type(record[c["key"]]) in (dict, list) for c in p["captures"] if c["key"] in record):
            continue
        captures = {}
        for c in p["captures"]:
            key = c["key"]
            item = {"state": "present" if key in record else "missing", "path": capture_path(p["codec"], key)}
            if key in record:
                item["value"] = record[key]
            captures[c["name"]] = item
        hits.append((p, captures))
    matches = sorted((ref(p) for p, _ in hits), key=lambda x: (x["id"], x["version"]))
    base = {"matched_parsers": matches, "captures": None}
    if len(hits) > 1:
        return dict(base, outcome="ambiguous_parser", diagnostics=["parser.multiple"] + errors)
    if errors:
        return dict(base, outcome="parser_error", diagnostics=errors)
    if not hits:
        return dict(base, outcome="unknown_format", diagnostics=["parser.decode" if all_json and not isinstance(json_record, dict) else "parser.no_match"])
    p, captures = hits[0]
    return dict(base, outcome="unique_match", diagnostics=[], parser=ref(p), capture_schema=p["capture_schema"], captures=captures)


def _transform(value: Any, field: Json) -> tuple[Any, str | None]:
    if value is None:
        return None, "null"
    if value == "":
        return None, "empty"
    if type(value) is not str:
        return None, "type"
    op = field["operation"]
    if op == "nonempty-string":
        return value, None
    if op == "enum":
        return (field["mapping"][value], None) if value in field["mapping"] else (None, "unknown_enum")
    if op in ("uint-bytes", "uint-port", "uint-count"):
        if not UINT.fullmatch(value):
            return None, "range" if value.startswith("-") else "invalid"
        ceiling = maximum(op)
        if len(value) > len(str(ceiling)) or int(value) > ceiling:
            return None, "range"
        return int(value), None
    if op == "syslog-year-timestamp":
        match = _SYSLOG_YEAR.fullmatch(value)
        mapping = field.get("mapping")
        if (match is None or type(mapping) is not dict or set(mapping) != {"offset"}
                or not valid_utc_offset(mapping["offset"])):
            return None, "timestamp_context_or_format"
        month, day, year, hour, minute, second = match.groups()
        offset = mapping["offset"]
        delta = (1 if offset[0] == "+" else -1) * (int(offset[1:3]) * 60 + int(offset[4:6]))
        try:
            stamp = datetime(int(year), _MONTHS[month], int(day), int(hour), int(minute), int(second),
                             tzinfo=timezone(timedelta(minutes=delta))).astimezone(timezone.utc)
            return stamp.isoformat(timespec="seconds").replace("+00:00", "Z"), None
        except (ValueError, OverflowError):
            return None, "invalid"
    if op == "utc-timestamp":
        if not STAMP.fullmatch(value) or value.endswith("-00:00"):
            return None, "timestamp_context_or_format"
        try:
            # fromisoformat accepts noncanonical offset minutes; reject them explicitly.
            if not value.endswith("Z") and (int(value[-5:-3]) >= 24 or int(value[-2:]) >= 60):
                return None, "invalid"
            stamp = datetime.fromisoformat(value).astimezone(timezone.utc)
            return stamp.isoformat(timespec="seconds").replace("+00:00", "Z"), None
        except (ValueError, OverflowError):
            return None, "invalid"
    raise DomainError("rule.invalid")


def normalize(rules: RuleSet, parsed: Json) -> Json:
    if parsed["outcome"] != "unique_match":
        return {"outcome": "normalization_error", "diagnostics": ["normalization.unconfirmed_parser"], "values": {}}
    ns = [n for n in rules.to_dict()["normalizers"] if n["parser"] == parsed["parser"] and n["capture_schema"] == parsed["capture_schema"]]
    if len(ns) != 1:
        return {"outcome": "normalization_error", "diagnostics": ["normalization.profile_missing"], "values": {}}
    n = ns[0]
    values = {}
    diagnostics = []
    required_failure = False
    for f in n["fields"]:
        c = parsed["captures"].get(f["capture"], {"state": "missing"})
        if c["state"] == "missing":
            value, reason = None, "missing"
        else:
            value, reason = (execute_chain(n,f,c["value"]) if n["format"]==CHAIN_RULE_FORMAT else _transform(c["value"], f))
        if reason:
            diagnostics.append("normalization." + f["name"] + "." + reason)
            required_failure = required_failure or f["required"]
        else:
            values[f["name"]] = {"type": TYPES[f["operation"]], "unit": f["unit"], "value": value,
                                 "lineage": {"parser": parsed["parser"], "capture": f["capture"], "path": c["path"],
                                             "normalization": ref(n), "operation": f["operation"]}}
            if n["format"]==CHAIN_RULE_FORMAT:values[f["name"]]["lineage"]["chain"]=step_lineage(n,f)
    return {"outcome": "normalization_error" if required_failure else "normalized", "diagnostics": diagnostics,
            "normalization": ref(n), "values": values}


def module_applicability(definition: Json, binding: Json, values: Json, diagnostics: list[str]) -> str:
    """Conjunction on proven typed normalized slots. False dominates unknown.

    Missing is false for presence only when the exact upstream missing diagnostic
    proves it; absence/invalidity otherwise cannot establish a negative fact.
    """
    slots = {s["name"]: s for s in definition["slots"]}
    bound = {b["slot"]: b["field"] for b in binding["bindings"]}
    unknown = False
    for predicate in definition["applicability"]["all_of"]:
        slot = slots[predicate["slot"]]
        name = bound[predicate["slot"]]
        row = values.get(name)
        if row is None:
            if predicate["op"] == "present" and "normalization." + name + ".missing" in diagnostics:
                return "not_applicable"
            unknown = True
            continue
        if (row.get("type") != slot["type"] or row.get("unit") != slot["unit"]
                or not typed_module_value(slot["type"], row.get("value"))):
            unknown = True
            continue
        if predicate["op"] == "equals" and (type(row["value"]) is not type(predicate["value"]) or row["value"] != predicate["value"]):
            return "not_applicable"
    return "unknown" if unknown else "applicable"


def module_lineage_key(module_id: str, field: str) -> str:
    # F05 token alphabet excludes slash, so dots in either token cannot collide.
    return "module/" + module_id + "/" + field


def _classify_modules(t: Json, definitions: list[Json], normalized: Json) -> Json:
    vals = normalized["values"]
    out = []
    lineage = {"core." + k: copy.deepcopy(vals[v]["lineage"]) for k, v in t["core"].items()}
    lineage["core.class"] = copy.deepcopy(vals[t["condition"]["field"]]["lineage"])
    for binding in t["modules"]:
        definition = next(m for m in definitions if ref(m) == binding["module_ref"])
        application = module_applicability(definition, binding, vals, normalized.get("diagnostics", []))
        if application == "unknown":
            return {"outcome": "taxonomy_error", "diagnostics": ["taxonomy.module_applicability_unknown"]}
        if application == "not_applicable":
            if binding["required"]:
                return {"outcome": "taxonomy_error", "diagnostics": ["taxonomy.module_required_not_applicable"]}
            continue
        bound = {b["slot"]: b["field"] for b in binding["bindings"]}
        slots = {slot["name"]: slot for slot in definition["slots"]}
        fields = {}
        for f in definition["fields"]:
            name = bound[f["slot"]]
            row = vals.get(name)
            if row is None:
                if f["required"]:
                    return {"outcome": "taxonomy_error", "diagnostics": ["taxonomy.module_missing_capability"]}
                continue
            slot = slots[f["slot"]]
            if (row.get("type") != slot["type"] or row.get("unit") != slot["unit"]
                    or not typed_module_value(slot["type"], row.get("value"))):
                # A present but invalid value cannot become an emitted typed field.
                return {"outcome": "taxonomy_error", "diagnostics": ["taxonomy.module_missing_capability"]}
            fields[f["name"]] = row["value"]
            lineage[module_lineage_key(definition["id"], f["name"])] = {
                **copy.deepcopy(row["lineage"]), "module_definition": ref(definition)}
        if not fields:
            return {"outcome": "taxonomy_error", "diagnostics": ["taxonomy.module_empty"]}
        out.append({"id": definition["id"], "version": definition["version"],
                    "definition_ref": ref(definition), "fields": fields})
    for path in lineage.values():
        path["taxonomy"] = ref(t)
    core = {"class": t["class_id"], **{k: vals[v]["value"] for k, v in t["core"].items()}}
    return {"outcome": "classified", "diagnostics": [], "core": core, "modules": out,
            "class_version": t["class_version"], "taxonomy": ref(t), "lineage": lineage}


def classify(rules: RuleSet, normalized: Json) -> Json:
    if normalized["outcome"] != "normalized":
        return {"outcome": "taxonomy_error", "diagnostics": ["taxonomy.unconfirmed_normalization"]}
    vals = normalized["values"]
    ts = [t for t in rules.to_dict()["taxonomies"] if t["normalization"] == normalized["normalization"]
          and vals.get(t["condition"]["field"], {}).get("value") == t["condition"]["equals"]]
    if len(ts) != 1:
        return {"outcome": "taxonomy_error", "diagnostics": ["taxonomy.no_class" if not ts else "taxonomy.multiple_classes"]}
    t = ts[0]
    if t["format"] == TAXONOMY_MULTI_FORMAT:
        if any(f not in vals for f in t["core"].values()):
            return {"outcome": "taxonomy_error", "diagnostics": ["taxonomy.missing_capability"]}
        return _classify_modules(t, rules.to_dict()["module_definitions"], normalized)
    required = list(t["core"].values()) + [f["field"] for f in t["module"]["fields"] if f["required"]]
    if any(f not in vals for f in required):
        return {"outcome": "taxonomy_error", "diagnostics": ["taxonomy.missing_capability"]}
    core = {"class": t["class_id"], **{k: vals[v]["value"] for k, v in t["core"].items()}}
    module = {"id": t["module"]["id"], "version": t["module"]["version"], "fields": {
        f["name"]: vals[f["field"]]["value"] for f in t["module"]["fields"] if f["field"] in vals}}
    lineage = {"core." + k: copy.deepcopy(vals[v]["lineage"]) for k, v in t["core"].items()}
    lineage["core.class"] = copy.deepcopy(vals[t["condition"]["field"]]["lineage"])
    lineage.update({"module." + f["name"]: copy.deepcopy(vals[f["field"]]["lineage"]) for f in t["module"]["fields"] if f["field"] in vals})
    for path in lineage.values():
        path["taxonomy"] = ref(t)
    return {"outcome": "classified", "diagnostics": [], "core": core, "module": module,
            "class_version": t["class_version"], "taxonomy": ref(t), "lineage": lineage}


def evaluate(rules: RuleSet, raw: str, scope: Json, source: str, observation_id: str) -> Json:
    """Only a complete chain emits an event; all intermediate values stay local."""
    try:
        validate_contract("Scope", scope)
        validate_contract("ID", observation_id)
    except ContractError:
        raise DomainError("input.identity") from None
    p = parse(rules, raw, source)
    matched = p["matched_parsers"]
    if p["outcome"] != "unique_match":
        return _result(p["outcome"], matched=matched, diagnostics=p["diagnostics"])
    chain_rules=[r for r in rules.to_dict()["normalizers"] if r["parser"]==p["parser"] and r["format"]==CHAIN_RULE_FORMAT]
    if chain_rules and chain_scope(chain_rules[0])!=scope:
        return _result("normalization_error",matched=matched,diagnostics=["normalization.chain_scope"])
    n = normalize(rules, p)
    if n["outcome"] != "normalized":
        return _result(n["outcome"], matched=matched, diagnostics=n["diagnostics"])
    t = classify(rules, n)
    if t["outcome"] != "classified":
        return _result(t["outcome"], matched=matched, diagnostics=n["diagnostics"] + t["diagnostics"])
    new = "modules" in t
    event = {"scope": copy.deepcopy(scope), "source": source, "observation_id": observation_id,
             "schema_version": CHAIN_OUTPUT_SCHEMA if chain_rules else MODULE_OUTPUT_SCHEMA if new else "1.0.0", "rules_digest": rules.digest, "parser": p["parser"],
             "capture_schema": p["capture_schema"], "normalization": n["normalization"], "taxonomy": t["taxonomy"],
             "core": t["core"], "class_version": t["class_version"], "modules": t["modules"] if new else [t["module"]], "lineage": t["lineage"]}
    return _result("complete", matched=matched, diagnostics=n["diagnostics"], event=event)
