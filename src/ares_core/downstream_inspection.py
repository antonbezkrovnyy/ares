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
from .normalization_primitives import OPERATIONS, UNITS, primitive, native_preview
from .downstream_checks import (ROLES, candidate_view, native_candidate, projection, gaps)
from .engine_types import NoEffect
from .downstream_module_catalog import attachments, applicability, is_v11, slot_spec, slot_state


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
_OPS = OPERATIONS
_OUTCOMES = ("normalized", "classified", "normalization_error", "taxonomy_error", "incompatible")
CASE_STATUSES = ("inputs_present", "needs_input", "needs_knowledge", "invalid_input", "needs_dependency", "different_class")
OBSERVATION_BLOCKERS = (
    "interface.required_capability_missing", "observation.required_value_missing",
    "observation.required_role_missing", "observation.condition_value_missing",
    "observation.unknown_enum", "observation.invalid_value", "observation.class_mismatch",
)
GUIDANCE = ("continue", "supply_observed_value", "clarify_dictionary", "inspect_invalid_value",
            "request_upstream_capability", "defer_different_class")
PREVIEW_REASONS = ("operation_available", "wrong_capability", "owner_context_missing", "missing_input",
                   "conversion_rejected")
_BLOCKERS = {"type": "array", "items": _enum(*OBSERVATION_BLOCKERS), "maxItems": len(OBSERVATION_BLOCKERS), "uniqueItems": True}


def case_summary_fields():
    """Compact, closed, raw-free owner case assessment."""
    return {"status": _enum(*CASE_STATUSES), "present": COUNT, "missing_required": COUNT,
            "missing_optional": COUNT, "interface_gaps": COUNT, "unknown_values": COUNT,
            "blockers": _BLOCKERS, "guidance": _enum(*GUIDANCE)}


def inspection_tools(owner):
    """Additional bounded F03 descriptor rows for the corresponding owner only."""
    kind = _enum(*_KINDS[owner])
    rows = [
        ("catalog_find", "read", {"kind": kind, "mode": _enum("all", "available", "missing")},
         {"count": COUNT, "total": COUNT, "slots": {"type": "array", "items": INDEX, "maxItems": 32}}),
        ("catalog_get", "read", {"kind": kind, "index": INDEX},
         {"found": FLAG, "available": FLAG}),
        ("case_status", "read", {"sample": SAMPLE},
         case_summary_fields()),
        ("explain", "validate", {"sample": SAMPLE, "slot": SLOT},
         {"compatible": FLAG, "outcome": _enum(*_OUTCOMES), "diagnostics": COUNT,
          "case_status": _enum(*CASE_STATUSES), "blockers": _BLOCKERS, "guidance": _enum(*GUIDANCE)}),
    ]
    if owner == "normalization":
        rows.append(("operation_preview", "validate", {"field": INDEX, "sample": SAMPLE,
                     "operation": _enum(*_OPS)},
                     {"compatible": FLAG, "passed": FLAG, "status": _enum("ok", "missing", "empty", "null",
                       "type", "range", "invalid", "unknown_enum", "timestamp_context_or_format", "unavailable"),
                      "capability_index": INDEX, "availability_reason": _enum(*PREVIEW_REASONS)}))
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
        ordered = sorted(caps, key=lambda r: r["name"])
        def linked(index, field):
            return {"capability_index":index, "name":field["name"], "capture":field["capture"],
                    "operations":[op for op in _OPS if _compatible(field,enum,op)]}
        if kind == "field":
            # Raw capture and normalized capability selectors are distinct
            # namespaces. The crosswalk is exact, not a rank or inferred index.
            return [_row(c["name"], True, capture=deepcopy(c),
                         capabilities=sorted(f["name"] for f in caps if f["capture"] == c["name"]),
                         capability_selectors=[linked(i,f) for i,f in enumerate(ordered) if f["capture"]==c["name"]])
                    for c in sorted(up["captures"], key=lambda r: r["name"])]
        if kind == "capability":
            return [_row(f["name"], f["capture"] in captures, spec=deepcopy(f),
                         capability_index=i, operations=linked(i,f)["operations"])
                    for i,f in enumerate(ordered)]
        if kind == "lookup":
            ready = by_name[enum["field"]]["capture"] in captures
            return [_row(k, ready, field=enum["field"], canonical=v)
                    for k, v in sorted(enum["mapping"].items())]
        if kind == "operation":
            return [_row(op, bool(matches), output_type=TYPES[op],
                         unit=UNITS[op], primitive_contract=primitive(op),
                         supported_fields=[f["name"] for _,f in matches],
                         capability_selectors=[linked(i,f) for i,f in matches])
                    for op in _OPS for matches in [[(i,f) for i,f in enumerate(ordered)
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
        cls = cat["class"]
        def matches(field, typ, unit):
            f = fields.get(field)
            return f is not None and TYPES[f["operation"]] == typ and f["unit"] == unit
        roles = [_row(role, matches(cls["roles"][role], "timestamp" if role == "event_time" else "string", None),
                      field=cls["roles"][role], class_id=cls["id"], class_version=cls["version"])
                 for role in ROLES]
        if is_v11(cat):
            module_rows, module_fields = [], []
            for a, d in attachments(cat):
                specs = slot_spec(a, d)
                module_rows.append(_row(d["id"], all(matches(v["field"], v["type"], v["unit"])
                                                      for v in specs.values()),
                                        module_id=d["id"], module_version=d["version"],
                                        field_count=len(d["fields"]), definition=deepcopy(d),
                                        attachment=deepcopy(a)))
                for f in d["fields"]:
                    v = specs[f["slot"]]
                    module_fields.append(_row("module/" + d["id"] + "/" + f["name"],
                                              matches(v["field"], v["type"], v["unit"]),
                                              spec=deepcopy(f), slot=deepcopy(v),
                                              module_id=d["id"], module_version=d["version"],
                                              module_ref=deepcopy(a["module_ref"])))
        else:
            mod = cat["module"]
            module_fields = [_row(f["name"], matches(f["field"], f["type"], f["unit"]),
                                  spec=deepcopy(f), module_id=mod["id"], module_version=mod["version"])
                             for f in sorted(mod["fields"], key=lambda f: f["name"])]
            module_rows = [_row(mod["id"], all(f["available"] for f in module_fields if f["spec"]["required"]),
                                module_id=mod["id"], module_version=mod["version"], field_count=len(module_fields))]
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
                         condition_available=bool(condition_available), roles=deepcopy(cls["roles"]),
                         **({"semantic_class":deepcopy(cat["semantic_class"]),
                             "source_contract":{k:deepcopy(cat["source_contract"][k]) for k in ("contract_id","contract_version","source_id","normalization_ref","class_ref")}}
                            if "semantic_class" in cat else {}))]
        if kind == "role":
            return roles
        if kind == "module":
            return module_rows
        if kind == "module_field":
            return module_fields
        if kind == "source":
            return [_row(up["id"], True, version=up["version"], parser=deepcopy(up["parser"]),
                         capture_schema=up["capture_schema"], field_count=len(fields))]
        if kind == "profile":
            if is_v11(cat):
                return [_row("class", condition_available and all(r["available"] for r in roles),
                             class_id=cls["id"], class_version=cls["version"]),
                        *[_row("module/" + r["module_id"], r["available"], module_id=r["module_id"],
                               module_version=r["module_version"]) for r in module_rows]]
            return [_row("class", condition_available and all(r["available"] for r in roles),
                         class_id=cls["id"], class_version=cls["version"]),
                    _row("module", all(f["available"] for f in module_fields if f["spec"]["required"]),
                         module_id=mod["id"], module_version=mod["version"])]
    raise NoEffect("research.unregistered")


def _compatible(field, enum, op):
    if TYPES[op] != field["type"] or UNITS[op] != field["unit"]:
        return False
    if "operation" in field:
        return op == field["operation"]
    return (op == "enum") == (field["name"] == enum["field"]) and op != "syslog-year-timestamp"


def assess_case(owner, stage, up, cat):
    """Candidate-independent assessment of authorized teaching evidence."""
    structural = gaps(owner, up, cat)
    blockers = {"interface.required_capability_missing"} if structural else set()
    rows, condition, condition_state = [], True, None
    module_status = None
    if owner == "normalization":
        caps=sorted(cat["capabilities"]["fields"],key=lambda f:f["name"])
        enum=cat["enum"]
        registered={f["name"] for f in up["captures"]}
        for i,f in enumerate(caps):
            capture=stage["captures"].get(f["capture"],{"state":"missing"})
            present=capture.get("state")=="present"
            row={"name":f["name"],"input":f["capture"],"required":f["required"],
                 "state":"present" if present else "missing","registered":f["capture"] in registered,
                 "capability_index":i,"value_status":"not_checked"}
            if not row["registered"]:
                row["diagnostic_code"]="interface.required_capability_missing"
            elif not present and f["required"]:
                row["diagnostic_code"]="observation.required_value_missing"
            elif present:
                # Primary owner dictionary and any additional explicitly pinned
                # op are authoritative. Ordinary inferred type -> op is not.
                if f["name"]==enum["field"]:
                    op,mapping="enum",enum["mapping"]
                elif "operation" in f:
                    op,mapping=f["operation"],f["mapping"]
                else:
                    op,mapping=None,None
                if op:
                    _, reason=_transform(capture["value"],{"operation":op,"mapping":mapping})
                    row["value_status"]=reason or "ok"
                    row["operation"]=op
                    if reason:
                        row["diagnostic_code"]="observation.unknown_enum" if reason=="unknown_enum" else "observation.invalid_value"
            if f["required"] and row.get("diagnostic_code"):
                blockers.add(row["diagnostic_code"])
            rows.append(row)
    else:
        cls = cat["class"]
        source_fields={f["name"]:f for f in up["fields"]}
        needs = {"core." + k: {"input": v, "required": True} for k, v in cls["roles"].items()}
        if is_v11(cat):
            module_status = []
            for a, d in attachments(cat):
                specs = slot_spec(a, d)
                states = {slot: slot_state(stage, v["field"]) for slot, v in specs.items()}
                app = applicability(d, states)
                state = "applicable" if app is True else "not_applicable" if app is False else "unknown"
                module_status.append({"module_ref": a["module_ref"], "required": a["required"], "applicability": state})
                if app is False and not a["required"]:
                    continue
                if app is not True:
                    reason = "observation.required_value_missing" if app is False else "observation.condition_value_missing"
                    if app is None:
                        predicate_fields = [specs[p["slot"]]["field"] for p in d["applicability"]["all_of"]
                                            if states[p["slot"]]["state"] == "invalid"]
                        if any("normalization." + f + ".unknown_enum" in stage["diagnostics"] for f in predicate_fields):
                            reason = "observation.unknown_enum"
                        elif predicate_fields:
                            reason = "observation.invalid_value"
                    blockers.add(reason)
                    rows.append({"name":"module/" + d["id"] + "/@applicability", "input":None,
                                 "state":"missing", "required":True, "registered":True,
                                 "diagnostic_code":reason, "value_status":"unknown_enum" if reason == "observation.unknown_enum" else state})
                    continue
                for f in d["fields"]:
                    needs["module/" + d["id"] + "/" + f["name"]] = {
                        "input": specs[f["slot"]]["field"], "required": f["required"]}
                if (not any(f["required"] for f in d["fields"]) and
                    not any(states[f["slot"]]["state"] == "present" for f in d["fields"])):
                    reason = "observation.required_value_missing"
                    blockers.add(reason)
                    rows.append({"name":"module/" + d["id"] + "/@nonempty", "input":None,
                                 "state":"missing", "required":True, "registered":True,
                                 "diagnostic_code":reason})
        else:
            needs.update({"module." + f["name"]: {"input": f["field"], "required": f["required"]}
                          for f in cat["module"]["fields"]})
        for name,spec in sorted(needs.items()):
            field=spec["input"]
            registered=field in source_fields
            present=field in stage["values"]
            row={"name":name,**spec,"state":"present" if present else "missing","registered":registered}
            if registered:
                row["source_capture"]=source_fields[field]["capture"]
            if not registered:
                row["diagnostic_code"]="interface.required_capability_missing"
            elif not present and spec["required"]:
                # The field is declared by the pinned normalizer but this
                # particular observation supplied no value for the class role.
                row["diagnostic_code"]="observation.required_role_missing" if name.startswith("core.") else "observation.required_value_missing"
                # check_envelope already closed these diagnostics to exact
                # missing/invalid optional normalized fields. Protected only.
                reasons=[d for d in stage["diagnostics"] if d.startswith("normalization."+field+".")]
                if reasons:
                    row["upstream_diagnostic"]=reasons[0]
            if spec["required"] and row.get("diagnostic_code"):
                blockers.add(row["diagnostic_code"])
            rows.append(row)
        control=cls["condition"]
        if control["field"] not in stage["values"]:
            condition,condition_state=False,"missing"
            blockers.add("observation.condition_value_missing" if control["field"] in source_fields else "interface.required_capability_missing")
        else:
            condition=stage["values"][control["field"]].get("value")==control["equals"]
            condition_state="matches" if condition else "different"
            if not condition:
                blockers.add("observation.class_mismatch")
    required=sum(r["required"] and r["state"]=="missing" for r in rows)
    optional=sum(not r["required"] and r["state"]=="missing" for r in rows)
    unknown=sum(r.get("value_status")=="unknown_enum" for r in rows)
    if "interface.required_capability_missing" in blockers:
        status,guidance="needs_dependency","request_upstream_capability"
    elif "observation.class_mismatch" in blockers:
        status,guidance="different_class","defer_different_class"
    elif blockers & {"observation.required_value_missing","observation.required_role_missing","observation.condition_value_missing"}:
        status,guidance="needs_input","supply_observed_value"
    elif "observation.unknown_enum" in blockers:
        status,guidance="needs_knowledge","clarify_dictionary"
    elif "observation.invalid_value" in blockers:
        status,guidance="invalid_input","inspect_invalid_value"
    else:
        status,guidance="inputs_present","continue"
    data={"status":status,"present":len(rows)-required-optional,"missing_required":required,
          "missing_optional":optional,"interface_gaps":len(structural),"unknown_values":unknown,
          "blockers":sorted(blockers),"guidance":guidance}
    material={"availability_scope":"actual_teaching_sample","inputs":rows,"interface_gaps":structural,
              "class_condition_met":condition if owner=="taxonomy" else None,
              "condition_state":condition_state,"guidance":guidance,"blockers":sorted(blockers)}
    if module_status is not None:
        material["module_applicability"] = module_status
    return data,material



def inspect_tool(domain, call, descriptor, up, p, cat, args, tool):
    """Called by K04 only after its own task, scope, ACL and invocation checks.

These pure tools share that transaction and durable receipt path. The caller
has just re-read all exact resources and may choose to withhold all projections.
"""
    owner = domain.owner
    if tool not in {t[0] for t in inspection_tools(owner)}:
        return None
    refs = tuple(domain.task_inputs[:-1])
    if tool in ("catalog_find", "catalog_get"):
        rows = _kind_rows(owner, args["kind"], up, cat)
        if len(rows) > 32:
            raise NoEffect("research.catalog_limit")
        if tool == "catalog_find":
            mode = args["mode"]
            slots = [i for i, row in enumerate(rows) if mode == "all" or row["available"] == (mode == "available")]
            data = {"count": len(slots), "total": len(rows), "slots": slots}
            # Expose the actual selector namespace and compact crosswalk. A
            # registered definition is not a value on any teaching sample.
            material = {"kind":args["kind"],"availability_scope":"pinned_interface",
                        "operation_preview_selector":"capability" if owner=="normalization" else None,
                        "entries":[{"index":i, **{k:v for k,v in rows[i].items()
                            if k in ("name","available","capability_index","capability_selectors","operations",
                                     "supported_fields","field","condition_available")}} for i in slots]}
        else:
            i = args["index"]
            found = i < len(rows)
            data = {"found": found, "available": found and rows[i]["available"]}
            material = {"kind":args["kind"],"index":i,"availability_scope":"pinned_interface",
                        "operation_preview_selector":"capability" if owner=="normalization" else None,
                        "entry":rows[i] if found else None}
        return domain._receipt(call, descriptor, data, material=_limit(material), refs=refs)
    index = args["sample"]
    if index >= len(domain._training):
        raise NoEffect("research.sample_unavailable")
    envelope = domain._training[index]
    stage = envelope["stage"]
    if tool == "case_status":
        data, material = assess_case(owner, stage, up, cat)
    elif tool == "operation_preview":
        fields = sorted(cat["capabilities"]["fields"], key=lambda f: f["name"])
        if args["field"] >= len(fields):
            raise NoEffect("research.field_unavailable")
        field, enum, op = fields[args["field"]], cat["enum"], args["operation"]
        c = stage["captures"].get(field["capture"], {"state": "missing"})
        compatible = _compatible(field, enum, op)
        value = None
        pinned = field.get("operation") == op
        availability="operation_available"
        if op == "enum" and enum["field"] != field["name"] and not pinned:
            reason,availability = "unavailable","wrong_capability"   # dictionary is not for this selector
        elif op == "syslog-year-timestamp" and not pinned:
            reason,availability = "unavailable","owner_context_missing"
        elif c["state"] == "missing":
            reason,availability = "missing","missing_input"
        else:
            mapping = field["mapping"] if pinned else enum["mapping"] if op == "enum" else {}
            preview = native_preview(op, mapping, {"state":"present","value":c["value"]})
            value, reason = preview["value"], preview["reason"]
            if reason:
                availability="conversion_rejected"
        data = {"status": reason or "ok", "passed": reason is None, "compatible": compatible,
                "capability_index":args["field"],"availability_reason":availability}
        material = {"field": field["name"], "capture": field["capture"], "path": c.get("path"),
                    "selector_kind":"capability","capability_index":args["field"],
                    "operation": op, "output_type": TYPES[op], "primitive_contract":primitive(op), "observed_input": deepcopy(c),
                    "output": value if reason is None else None, "diagnostic": reason,"availability_reason":availability,
                    "eligible_capabilities":[{"capability_index":i,"name":f["name"],"capture":f["capture"]}
                        for i,f in enumerate(fields) if _compatible(f,enum,op)]}
    else:
        assessment, detail=assess_case(owner,stage,up,cat)
        context={"case_status":assessment["status"],"blockers":assessment["blockers"],"guidance":assessment["guidance"]}
        rule = domain._draft(call.task_id, args["slot"])
        native_candidate(owner, rule, domain.rule_id, domain.version, up, p)
        try:
            view = candidate_view(owner, rule, up, p, cat)
        except DomainError:
            data = {"compatible": False, "outcome": "incompatible", "diagnostics": 1,**context}
            material = {"reason": "candidate_contract_mismatch","observation_assessment":detail}  # no exception text
        else:
            out = projection(owner, view, rule, up, p, stage)
            data = {"compatible": True, "outcome": out["outcome"], "diagnostics": len(out["diagnostics"]),**context}
            material = {"training_projection": out,"observation_assessment":detail}
    material = {"sample": index, **material}
    return domain._receipt(call, descriptor, data, material=_limit(material), refs=refs)
