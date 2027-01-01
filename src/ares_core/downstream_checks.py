"""K04 owner-side contracts. Never parse RAW or execute a proposed program."""
from __future__ import annotations

from copy import deepcopy

from .contracts import canonical_json, content_digest, validate_contract
from .contracts_schema import MAX_INT
from .domains import classify, normalize
from .domains.rules import (TYPES, DomainError, RuleSet, normalization_shape, normalization_field_shape, parser_shape,
                            ref, require, taxonomy_shape, token, version)

from .downstream_module_catalog import (attachments, check_module_catalog, expected_module_projection,
                                        is_module_catalog, is_v11, slot_spec, RULE_FORMAT)

DOMAINS = {"normalization": "parser", "taxonomy": "normalization"}
CLASSES = {"positive", "negative", "boundary"}
ROLES = ("event_time", "action", "subject", "object")
TYPES_ALLOWED = {"timestamp", "string", "integer"}
REASONS = {"resource", "missing", "empty", "null", "type", "range", "invalid", "unknown_enum",
           "timestamp_context_or_format"}


# Stable diagnostics are an additional, bounded explanation channel, not a
# second validator. Never incorporate an exception, control value or case ID.
MAX_CANDIDATE_DIAGNOSTICS = 32
CANDIDATE_DIAGNOSTIC_CODES = frozenset({
    "candidate.fields", "candidate.field_missing", "candidate.field_extra",
    "candidate.capture", "candidate.type", "candidate.unit", "candidate.required", "candidate.operation",
    "candidate.dictionary", "candidate.class", "candidate.condition",
    "candidate.roles", "candidate.module", "candidate.module_field",
    "candidate.module_order", "candidate.invalid_contract", "candidate.incompatible",
})
CONTROL_DIAGNOSTIC_CODES = frozenset({
    "control.outcome", "control.diagnostics", "control.field_set",
    "control.type_unit", "control.canonical_value", "control.provenance",
    "control.class", "control.module", "control.projection_mismatch",
    "control.execution_failed",
})


def catalog_visible_fields(owner, cat):
    """Selectors already present in a currently authorized model-visible catalog.

    The caller must obtain this catalog through its normal owner read/egress
    fence. This function does not confer visibility on an arbitrary catalog.
    """
    if owner == "normalization":
        names = {f["name"] for f in cat["capabilities"]["fields"]}
    elif owner == "taxonomy":
        fields = ({spec["field"] for a, d in attachments(cat)
                   for spec in slot_spec(a, d).values()} if is_v11(cat) else
                  {f["name"] for f in cat["module"]["fields"]})
        names = (fields | set(cat["class"]["roles"].values()) |
                 {cat["class"]["condition"]["field"]})
    else:
        raise DomainError("catalog.owner")
    return frozenset(x for x in names if token(x))


def candidate_diagnostics(owner, rule, upstream, cat, *, visible_fields=()):
    """Explain a proposal against pinned public-interface contracts.

    Return fixed codes and, optionally, an affected name from the explicit
    currently visible catalog intersection. No model-invented field names,
    expected dictionary values, upstream sample values, or exception messages.
    Candidate validity remains exclusively the existing candidate_view gate.
    """
    findings = []
    try:
        visible = catalog_visible_fields(owner, cat) & frozenset(visible_fields)

        def add(code, field=None):
            item = {"code": code}
            if field in visible:
                item["field"] = field
            if item not in findings:
                findings.append(item)

        if owner == "normalization":
            actual = {f["name"]: f for f in rule["fields"]}
            required = {f["name"]: f for f in cat["capabilities"]["fields"]}
            enum = cat["enum"]
            if set(actual) != set(required):
                add("candidate.fields")
                if set(actual) - set(required):
                    add("candidate.field_extra")  # never echo an unrecognized name
                for name in sorted(set(required) - set(actual)):
                    add("candidate.field_missing", name)
            available = {f["name"] for f in upstream["captures"]}
            for name in sorted(set(actual) & set(required)):
                f, spec = actual[name], required[name]
                if f["capture"] not in available or f["capture"] != spec["capture"]:
                    add("candidate.capture", name)
                if TYPES.get(f["operation"]) != spec["type"]:
                    add("candidate.type", name)
                if f["unit"] != spec["unit"]:
                    add("candidate.unit", name)
                if f["required"] != spec["required"]:
                    add("candidate.required", name)
                pinned = spec.get("operation")
                if pinned is not None and f["operation"] != pinned:
                    add("candidate.operation", name)
                if pinned is not None and f["mapping"] != spec["mapping"]:
                    add("candidate.dictionary", name)
                if name == enum["field"]:
                    if f["operation"] != "enum" or f["mapping"] != enum["mapping"]:
                        add("candidate.dictionary", name)
                elif f["operation"] in {"enum", "syslog-year-timestamp"} and pinned != f["operation"]:
                    add("candidate.dictionary", name)
        elif owner == "taxonomy":
            cls = cat["class"]
            if rule["class_id"] != cls["id"] or rule["class_version"] != cls["version"]:
                add("candidate.class")
            if rule["condition"] != cls["condition"]:
                add("candidate.condition", cls["condition"]["field"])
            for role in ROLES:
                if rule["core"].get(role) != cls["roles"][role]:
                    add("candidate.roles", cls["roles"][role])
            if is_v11(cat):
                if rule.get("format") != RULE_FORMAT or rule.get("modules") != cls["modules"]:
                    add("candidate.module")
                return findings[:MAX_CANDIDATE_DIAGNOSTICS]
            mod = cat["module"]
            actual_module = rule["module"]
            if actual_module["id"] != mod["id"] or actual_module["version"] != mod["version"]:
                add("candidate.module")
            actual = {f["name"]: f for f in actual_module["fields"]}
            required = {f["name"]: f for f in mod["fields"]}
            if set(actual) - set(required):
                add("candidate.field_extra")
                add("candidate.module")
            for name in sorted(set(required) - set(actual)):
                add("candidate.module_field", name)
            for name in sorted(set(actual) & set(required)):
                f, spec = actual[name], required[name]
                if f["field"] != spec["field"]:
                    add("candidate.module_field", name)
                if f["type"] != spec["type"]:
                    add("candidate.type", name)
                if f["unit"] != spec["unit"]:
                    add("candidate.unit", name)
                if f["required"] != spec["required"]:
                    add("candidate.required", name)
            if (set(actual) == set(required) and len(actual) == len(actual_module["fields"])
                    and [f["name"] for f in actual_module["fields"]] !=
                        [f["name"] for f in mod["fields"]]):
                add("candidate.module_order")
        else:
            add("candidate.invalid_contract")
    except (DomainError, TypeError, KeyError, ValueError, AttributeError):
        # This is a diagnostic failure, not permission to accept a candidate.
        return [{"code": "candidate.invalid_contract"}]
    return findings[:MAX_CANDIDATE_DIAGNOSTICS]


def control_mismatch_codes(owner, actual, expected):
    """Coarse held-out mismatch classes; *no* field selectors or source content.

    Comparison itself remains canonical equality in the owner's _report. This
    routine explains a failure internally using only a bounded fixed vocabulary;
    nothing from actual/expected can become part of a returned string.
    """
    codes = set()

    def differ(a, b):
        return canonical_json(a) != canonical_json(b)

    def compare(a, b, key, code):
        if differ(a.get(key), b.get(key)) or (key in a) != (key in b):
            codes.add(code)

    def maps(a, b):
        if type(a) is not dict or type(b) is not dict:
            codes.add("control.projection_mismatch")
            return ()
        if set(a) != set(b):
            codes.add("control.field_set")
        return a.keys() & b.keys()

    try:
        if not differ(actual, expected):
            return []
        compare(actual, expected, "outcome", "control.outcome")
        compare(actual, expected, "diagnostics", "control.diagnostics")
        # Different outcomes do not reveal which fields or values were expected
        # for a successful held-out row.
        if "control.outcome" not in codes:
            if owner == "normalization" and ("fields" in actual or "fields" in expected):
                a, b = actual.get("fields"), expected.get("fields")
                for name in maps(a, b):
                    for key in ("type", "unit"):
                        compare(a[name], b[name], key, "control.type_unit")
                    compare(a[name], b[name], "value", "control.canonical_value")
                    for key in ("capture", "operation"):
                        compare(a[name], b[name], key, "control.provenance")
            elif owner == "taxonomy" and ("core" in actual or "core" in expected):
                compare(actual, expected, "class_version", "control.class")
                compare(actual, expected, "sources", "control.provenance")
                a, b = actual.get("core"), expected.get("core")
                for name in maps(a, b):
                    if differ(a[name], b[name]):
                        codes.add("control.class" if name == "class" else "control.canonical_value")
                if "modules" in actual or "modules" in expected:
                    compare(actual, expected, "modules", "control.module")
                    compare(actual, expected, "lineage", "control.provenance")
                    return sorted(codes or {"control.projection_mismatch"})
                a, b = actual.get("module"), expected.get("module")
                if type(a) is not dict or type(b) is not dict:
                    codes.add("control.module")
                else:
                    for key in ("id", "version"):
                        compare(a, b, key, "control.module")
                    a, b = a.get("fields"), b.get("fields")
                    for name in maps(a, b):
                        if differ(a[name], b[name]):
                            codes.add("control.canonical_value")
    except (ValueError, KeyError, TypeError, AttributeError):
        codes.add("control.projection_mismatch")
    return sorted(codes or {"control.projection_mismatch"})


def _shape(obj, *keys):
    require(type(obj) is dict and set(obj) == set(keys), "research.shape")


def _many(rows, limit=32, *, empty=False):
    require(type(rows) is list and (bool(rows) or empty) and len(rows) <= limit, "research.size")
    return rows


def _fields(fields, columns, *, owner_operations=False):
    _many(fields)
    for row in fields:
        # A generic exact operation/parameter contract is optional; existing
        # capability catalogs stay unchanged. Explicit contextual transforms
        # (including source timezone) are never inferred from type alone.
        pinned = owner_operations and type(row) is dict and "operation" in row
        _shape(row, *columns.split(), *(("operation", "mapping") if pinned else ()))
        if pinned:
            normalization_field_shape({k: row[k] for k in ("name","capture","operation","required","unit","mapping")})
            require(TYPES[row["operation"]] == row["type"], "catalog.operation")
        for key in ("field", "capture", "name"):
            if key in row:
                require(token(row[key]), "catalog.field")
        require(row["type"] in TYPES_ALLOWED and row["unit"] in (None, "bytes")
                and type(row["required"]) is bool, "catalog.type")
    require(len({x["name"] for x in fields}) == len(fields), "catalog.field")


def check_catalog(owner, docs):
    """Pinned, owner-specific S08/S09 contracts. A search hit is never a contract."""
    if owner == "taxonomy":
        from .semantic_class import is_semantic_catalog, check_semantic_catalog
        if is_semantic_catalog(docs):
            return check_semantic_catalog(docs)
    if owner == "taxonomy" and is_module_catalog(docs):
        return check_module_catalog(docs)
    require(len(docs) == 2 and len({x["content"]["family"] for x in docs}) == 2, "catalog.invalid")
    cat = {x["content"]["family"]: deepcopy(x["content"]) for x in docs}
    if owner == "normalization":
        require(set(cat) == {"capabilities", "enum"}, "catalog.invalid")
        cap, enum = cat["capabilities"], cat["enum"]
        _shape(cap, "format", "family", "fields")
        require(cap["format"] == "ares.research.capability/1.0.0", "catalog.format")
        _fields(cap["fields"], "name capture type unit required", owner_operations=True)
        _shape(enum, "format", "family", "field", "mapping")
        require(enum["format"] == "ares.research.dictionary/1.0.0"
                and enum["field"] in {f["name"] for f in cap["fields"] if f["type"] == "string"}
                and type(enum["mapping"]) is dict and 0 < len(enum["mapping"]) <= 32
                and all(type(k) is str and 0 < len(k) <= 128 and token(v)
                        for k, v in enum["mapping"].items()), "catalog.enum")
        primary = next(f for f in cap["fields"] if f["name"] == enum["field"])
        require("operation" not in primary or (primary["operation"] == "enum" and primary["mapping"] == enum["mapping"]),
                "catalog.operation")
    else:
        require(set(cat) == {"class", "module"}, "catalog.invalid")
        cls, mod = cat["class"], cat["module"]
        _shape(cls, "format", "family", "id", "version", "condition", "roles")
        _shape(mod, "format", "family", "id", "version", "fields")
        for row in (cls, mod):
            require(row["format"] == "ares.research.dictionary/1.0.0" and token(row["id"])
                    and version(row["version"]), "catalog.format")
        _shape(cls["roles"], *ROLES)
        require(all(token(x) for x in cls["roles"].values()), "catalog.role")
        _shape(cls["condition"], "field", "equals")
        require(all(token(x) for x in cls["condition"].values()), "catalog.condition")
        _fields(mod["fields"], "name field type unit required")
    expected_kind = {"capabilities": "capability", "enum": "dictionary",
                     "class": "dictionary", "module": "dictionary"}
    for doc in docs:
        require(doc["ref"]["domain"] == owner and doc["ref"]["kind"] ==
                expected_kind[doc["content"]["family"]], "catalog.owner")
        if doc["content"]["family"] in {"class", "module"}:
            require(doc["ref"]["version"] == doc["content"]["version"], "catalog.version")
    return cat


def gaps(owner, upstream, cat):
    """Deterministic deficits of the exact upstream interface, not model assertions."""
    missing = []
    if owner == "normalization":
        available = {f["name"] for f in upstream["captures"]}
        for f in cat["capabilities"]["fields"]:
            if f["capture"] not in available:
                missing.append({"kind": "capture.missing", "field": f["capture"]})
    else:
        available = {f["name"]: f for f in upstream["fields"]}
        cls = cat["class"]
        needs = [(field, "timestamp" if role == "event_time" else "string", None)
                 for role, field in cls["roles"].items()]
        if is_v11(cat):
            needs.extend((slot["field"], slot["type"], slot["unit"])
                         for a, d in attachments(cat) for slot in slot_spec(a, d).values())
        else:
            needs.extend((f["field"], f["type"], f["unit"]) for f in cat["module"]["fields"])
        for field, typ, unit in needs:
            f = available.get(field)
            reason = ("field.missing" if f is None else
                      "field.type" if TYPES[f["operation"]] != typ else
                      "field.unit" if f["unit"] != unit else None)
            if reason:
                missing.append({"kind": reason, "field": field, "type": typ, "unit": unit})
        condition = cls["condition"]
        f = available.get(condition["field"])
        if not f or f["operation"] != "enum" or condition["equals"] not in f["mapping"].values():
            missing.append({"kind": "enum.unavailable", "field": condition["field"],
                            "canonical": condition["equals"]})
    # Stable, bounded ordering is part of the control-plane gap-slot contract.
    return sorted({content_digest(m): m for m in missing}.values(), key=lambda x: (x["field"], x["kind"]))


class _Stage:
    """Private view accepted only by the restricted F05 reference interpreter."""
    def __init__(self, p, n, t=None):
        self.data = {"parsers": [p], "normalizers": [n], "taxonomies": [] if t is None else [t]}

    def to_dict(self):
        return deepcopy(self.data)


def native_candidate(owner, rule, rule_id, version_, upstream, parser):
    """Bound shape, identity, grammar and dependency checks. Does not prove quality."""
    require(type(rule) is dict and len(canonical_json(rule)) <= 64 * 1024
            and rule.get("id") == rule_id and rule.get("version") == version_, "candidate.identity")
    parser_shape(parser)
    if owner == "normalization":
        normalization_shape(rule)
        require(rule["parser"] == ref(upstream) and rule["capture_schema"] == upstream["capture_schema"],
                "dependency.parser")
    else:
        taxonomy_shape(rule)
        require(rule["normalization"] == ref(upstream), "dependency.normalization")


def candidate_view(owner, rule, upstream, parser, cat, *, parser_components=None):
    if owner == "normalization":
        require(rule["format"]=="ares.normalization/1.0.0","candidate.chain_owner_required")
        by_name = {f["name"]: f for f in rule["fields"]}
        cap, enum = cat["capabilities"], cat["enum"]
        require(set(by_name) == {f["name"] for f in cap["fields"]}, "candidate.fields")
        available = {f["name"] for f in upstream["captures"]}
        for spec in cap["fields"]:
            f = by_name[spec["name"]]
            require(f["capture"] in available and f["capture"] == spec["capture"], "candidate.capture")
            require(TYPES[f["operation"]] == spec["type"] and f["unit"] == spec["unit"]
                    and f["required"] == spec["required"], "candidate.type")
            pinned = spec.get("operation")
            if pinned is not None:
                require(f["operation"] == pinned, "candidate.operation")
                require(f["mapping"] == spec["mapping"], "candidate.dictionary")
            if f["name"] == enum["field"]:
                require(f["operation"] == "enum" and f["mapping"] == enum["mapping"], "candidate.dictionary")
            elif f["operation"] in {"enum", "syslog-year-timestamp"}:
                require(pinned == f["operation"], "candidate.dictionary")
        return _Stage(parser, rule)
    from .semantic_class import check_source_binding
    check_source_binding(cat, upstream, parser)
    cls = cat["class"]
    require(rule["class_id"] == cls["id"] and rule["class_version"] == cls["version"]
            and rule["condition"] == cls["condition"], "candidate.class")
    require(rule["core"] == cls["roles"], "candidate.roles")
    if is_v11(cat):
        require(rule["format"] == RULE_FORMAT and rule["modules"] == cls["modules"],
                "candidate.module")
        return RuleSet([parser], [upstream], [rule], module_definitions=cat["module_definitions"], parser_components=parser_components)
    require(rule["format"] != RULE_FORMAT, "candidate.module")
    mod = cat["module"]
    require(rule["module"] == {"id": mod["id"], "version": mod["version"],
                               "fields": mod["fields"]}, "candidate.module")
    return RuleSet([parser], [upstream], [rule], parser_components=parser_components)


def _path(parser, capture):
    f = next((x for x in parser["captures"] if x["name"] == capture), None)
    require(f is not None, "observation.capture")
    from .domains.rules import parser_capture_path
    return parser_capture_path(parser,f["key"])


def _value_ok(typ, value):
    if typ == "integer":
        return type(value) is int and 0 <= value <= MAX_INT
    if typ == "timestamp":
        # This is a verified normalized observation, so require canonical UTC.
        from datetime import datetime
        if type(value) is not str or len(value) != 20 or not value.endswith("Z"):
            return False
        try:
            return datetime.fromisoformat(value[:-1] + "+00:00").isoformat(timespec="seconds").replace("+00:00", "Z") == value
        except ValueError:
            return False
    return type(value) is str and bool(value)


def _normalized_view(obs, n, p):
    from .normalization_chain import CHAIN_RULE_FORMAT,step_lineage
    _shape(obs, "outcome", "diagnostics", "normalization", "values")
    require(obs["outcome"] == "normalized" and obs["normalization"] == ref(n), "observation.unconfirmed")
    fs = {f["name"]: f for f in n["fields"]}
    vals = obs["values"]
    require(type(vals) is dict and set(vals) <= set(fs) and
            all(f["name"] in vals for f in n["fields"] if f["required"]), "observation.incomplete")
    _many(obs["diagnostics"], empty=True)
    absent = set(fs) - set(vals)
    allowed = {f'normalization.{k}.{why}' for k in absent for why in REASONS}
    require(set(obs["diagnostics"]) <= allowed and len(obs["diagnostics"]) == len(absent)
            and all(any(d.startswith(f"normalization.{k}.") and
                        d[len(f"normalization.{k}."):] in REASONS for d in obs["diagnostics"])
                    for k in absent), "observation.diagnostics")
    result = {}
    for k, v in vals.items():
        f = fs[k]
        _shape(v, "value", "type", "unit", "lineage")
        lin = {"capture": f["capture"], "operation": f["operation"],
               "path": _path(p, f["capture"]), "parser": ref(p), "normalization": ref(n)}
        if n["format"]==CHAIN_RULE_FORMAT:lin["chain"]=step_lineage(n,f)
        require(v["lineage"] == lin and v["type"] == TYPES[f["operation"]] and
                v["unit"] == f["unit"] and _value_ok(v["type"], v["value"]), "observation.lineage_or_type")
        if f["operation"] == "enum":
            require(v["value"] in f["mapping"].values(), "observation.dictionary")
        if f["operation"] == "uint-port":
            require(v["value"] <= 65535, "observation.lineage_or_type")
        result[k] = {key: v[key] for key in ("value", "type", "unit")}
        result[k].update(capture=lin["capture"], operation=lin["operation"])
        if n["format"]==CHAIN_RULE_FORMAT:result[k]["chain"]=lin["chain"]
    return result


def check_envelope(owner, envelope, upstream_ref, upstream, parser):
    _shape(envelope, "scope", "upstream_ref", "observation_id", "stage")
    require(envelope["scope"] == upstream_ref["scope"] and envelope["upstream_ref"] == upstream_ref,
            "observation.scope_or_version")
    validate_contract("ID", envelope["observation_id"])
    obs = envelope["stage"]
    if owner == "normalization":
        _shape(obs, "outcome", "diagnostics", "matched_parsers", "parser", "capture_schema", "captures")
        require(obs["outcome"] == "unique_match" and obs["diagnostics"] == []
                and obs["matched_parsers"] == [ref(parser)] and obs["parser"] == ref(parser)
                and obs["capture_schema"] == parser["capture_schema"], "observation.unconfirmed")
        captures = {f["name"]: f for f in parser["captures"]}
        require(type(obs["captures"]) is dict and set(obs["captures"]) == set(captures), "observation.capture")
        for k, item in obs["captures"].items():
            if item.get("state") == "missing":
                _shape(item, "state", "path")
                require(not captures[k]["required"], "observation.capture")
            else:
                _shape(item, "state", "path", "value")
                require(item["state"] == "present" and type(item["value"]) in
                        (str, bool, int, type(None)), "observation.capture")
            require(item["path"] == _path(parser, k), "observation.lineage_or_type")
    else:
        _normalized_view(obs, upstream, parser)


def projection(owner, view, rule, upstream, parser, obs):
    out = (normalize(view, obs) if owner == "normalization" else classify(view, obs))
    result = {"outcome": out["outcome"], "diagnostics": out["diagnostics"]}
    if out["outcome"] == "normalized":
        result["fields"] = _normalized_view(out, rule, parser)
    elif out["outcome"] == "classified":
        require(out["taxonomy"] == ref(rule), "candidate.lineage")
        sources = {"core." + role: src for role, src in rule["core"].items()}
        sources["core.class"] = rule["condition"]["field"]
        if rule["format"] == RULE_FORMAT:
            # Build the independent module oracle from native pinned artifacts.
            # The owner catalog and RuleSet gate have already verified exact
            # source bindings; never derive expectations from interpreter output.
            catalog = {"class": {"modules": rule["modules"]},
                       "module_definitions": view.to_dict()["module_definitions"]}
            modules, module_sources = expected_module_projection(catalog, obs)
            require(out["modules"] == modules, "candidate.module_projection")
            require(set(out["lineage"]) == set(sources) | set(module_sources), "candidate.lineage")
            for key, field in sources.items():
                require(out["lineage"][key] == dict(obs["values"][field]["lineage"], taxonomy=ref(rule)),
                        "candidate.lineage")
            for key, (field, pin) in module_sources.items():
                require(out["lineage"][key] == dict(obs["values"][field]["lineage"],
                                                   taxonomy=ref(rule), module_definition=pin),
                        "candidate.lineage")
            lineage = {key: {k: v[k] for k in ("capture", "path", "operation", "module_definition") if k in v}
                       for key, v in out["lineage"].items()}
            result.update(core=out["core"], modules=modules, class_version=out["class_version"],
                          sources={k: v["capture"] for k, v in out["lineage"].items()}, lineage=lineage)
            return result
        sources.update({"module." + f["name"]: f["field"] for f in rule["module"]["fields"]
                        if f["field"] in obs["values"]})
        require(set(out["lineage"]) == set(sources), "candidate.lineage")
        for key, field in sources.items():
            require(out["lineage"][key] == dict(obs["values"][field]["lineage"], taxonomy=ref(rule)),
                    "candidate.lineage")
        result.update(core=out["core"], module=out["module"], class_version=out["class_version"],
                      sources={k: v["capture"] for k, v in out["lineage"].items()})
    return result


def check_samples(owner, training, frozen, upstream_ref, upstream, parser, *, catalog=None):
    if owner == "taxonomy" and catalog is not None:
        from .semantic_class import check_source_binding
        check_source_binding(catalog, upstream, parser)
    require(len(canonical_json([training, frozen])) <= 2 * 1024 * 1024, "research.size")
    _many(training, 16)
    _many(frozen, 128)
    categories = set()
    seen, names, stages = set(), set(), set()
    success = "normalized" if owner == "normalization" else "classified"
    failure = owner + "_error"
    for e in training:
        check_envelope(owner, e, upstream_ref, upstream, parser)
        require(e["observation_id"] not in seen, "examples.overlap")
        seen.add(e["observation_id"])
        stages.add(content_digest(e["stage"]))
    for row in frozen:
        _shape(row, "id", "category", "upstream", "expected")
        expected = row["expected"]
        require(token(row["id"]) and row["id"] not in names and row["category"] in CLASSES
                and type(expected) is dict and expected.get("outcome") in {success, failure}, "examples.invalid")
        names.add(row["id"])
        complete = expected["outcome"] == success
        if not complete:
            _shape(expected, "outcome", "diagnostics")
        elif owner == "normalization":
            _shape(expected, "outcome", "diagnostics", "fields")
        elif catalog is not None and is_v11(catalog):
            _shape(expected, "outcome", "diagnostics", "core", "modules", "class_version", "sources", "lineage")
        else:
            _shape(expected, "outcome", "diagnostics", "core", "module", "class_version", "sources")
        require((row["category"] != "positive" or complete)
                and (row["category"] != "negative" or not complete), "examples.invalid")
        # A successful boundary, genuine negative and positive must reach this owner's stage.
        if complete or row["category"] == "negative":
            categories.add(row["category"])
        e = row["upstream"]
        check_envelope(owner, e, upstream_ref, upstream, parser)
        stage_digest = content_digest(e["stage"])
        require(e["observation_id"] not in seen and stage_digest not in stages, "examples.overlap")
        stages.add(stage_digest)
        seen.add(e["observation_id"])
    require(categories == CLASSES, "examples.coverage")
