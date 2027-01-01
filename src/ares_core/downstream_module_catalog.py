"""K04 v1.1 owner contracts for independently published taxonomy modules.

The native module contains semantic slots, never source-specific names. An
owner-approved class/source contract chooses exact definitions and bindings.
This is not a new global class ontology or a model publication authority.
"""
from __future__ import annotations

from copy import deepcopy

from .contracts import canonical_json, content_digest
from .domains.rules import DomainError, require, ref, token, version

MODULE_FORMAT = "ares.taxonomy.module/1.0.0"
CLASS_FORMAT = "ares.research.dictionary/1.1.0"
RULE_FORMAT = "ares.taxonomy/1.1.0"
CONTROLS_FORMAT = "ares.taxonomy.module-controls/1.0.0"
ROLES = ("event_time", "action", "subject", "object")
# K01/F03 wire bounds, not a product throughput/policy assumption:
# upstream + class + definitions + frozen-controls <= 32 refs.
MAX_MODULES = 29


def _shape(obj, keys, code="catalog.shape"):
    require(type(obj) is dict and set(obj) == set(keys.split()), code)


def _def_shape(body):
    # The authoritative native/Python checker also runs at compile time.
    # Import lazily so existing 1.0 catalogs never depend on this path.
    from .domains.rules import module_definition_shape
    module_definition_shape(body)


def _native_ref(pin):
    _shape(pin, "id version digest")
    require(token(pin["id"]) and version(pin["version"]) and
            type(pin["digest"]) is str and len(pin["digest"]) == 64 and
            all(x in "0123456789abcdef" for x in pin["digest"]), "catalog.module_ref")


def is_module_catalog(docs):
    return any(type(d.get("content")) is dict and
               d["content"].get("format") in {MODULE_FORMAT, CLASS_FORMAT}
               for d in docs)


def is_v11(cat):
    return type(cat.get("class")) is dict and cat["class"].get("format") == CLASS_FORMAT


def _check_attachment(a, definition):
    _shape(a, "module_ref required bindings")
    _native_ref(a["module_ref"])
    require(a["module_ref"] == ref(definition) and type(a["required"]) is bool,
            "catalog.module_ref")
    require(type(a["bindings"]) is list and len(a["bindings"]) == len(definition["slots"]),
            "catalog.bindings")
    for b in a["bindings"]:
        _shape(b, "slot field")
        require(token(b["slot"]) and token(b["field"]), "catalog.bindings")
    require([b["slot"] for b in a["bindings"]] ==
            sorted(s["name"] for s in definition["slots"]), "catalog.bindings")


def check_module_catalog(docs):
    """Return exact owner-visible class/source contract and module definitions.

    The K01 ref digest is a manifest digest, not the native body digest.
    The registry session authenticates manifests; this function additionally
    verifies every native identity against the supplied immutable body.
    """
    require(type(docs) in (list, tuple) and 2 <= len(docs) <= MAX_MODULES + 1,
            "catalog.invalid")
    classes, defs, module_pins = [], {}, {}
    scope = docs[0]["ref"]["scope"]
    for doc in docs:
        pin, body = doc["ref"], doc["content"]
        require(pin["scope"] == scope and pin["domain"] == "taxonomy" and
                pin["kind"] == "dictionary" and type(body) is dict,
                "catalog.owner")
        if body.get("format") == CLASS_FORMAT:
            require(pin["version"] == body.get("contract_version") and
                    pin["id"] == body.get("contract_id"), "catalog.identity")
            classes.append(doc)
        elif body.get("format") == MODULE_FORMAT:
            require(pin["version"] == body.get("version") and
                    pin["id"] == body.get("id"), "catalog.identity")
            _def_shape(body)
            require(body["id"] not in defs and not doc.get("dependencies"), "catalog.duplicate_module")
            defs[body["id"]] = body
            module_pins[body["id"]] = pin
        else:
            raise DomainError("catalog.format")
    require(len(classes) == 1, "catalog.class")
    class_doc = classes[0]
    cls = class_doc["content"]
    # Pseudo-doc preflight during owner import has no dependency field; actual
    # K01 published records always have it. Validate those exact edges now,
    # before a research task can consume any model budget.
    if "dependencies" in class_doc:
        require(sorted(map(canonical_json, class_doc["dependencies"])) ==
                sorted(map(canonical_json, module_pins.values())), "catalog.module_dependencies")
    _shape(cls, "format family id version contract_id contract_version condition roles modules")
    require(cls["family"] == "class" and token(cls["id"]) and version(cls["version"])
            and token(cls["contract_id"]) and version(cls["contract_version"])
            and cls["contract_id"] not in defs, "catalog.class")
    _shape(cls["roles"], " ".join(ROLES))
    _shape(cls["condition"], "field equals")
    require(all(token(v) for v in [*cls["roles"].values(), *cls["condition"].values()]),
            "catalog.class")
    require(type(cls["modules"]) is list and 1 <= len(cls["modules"]) == len(defs) <= MAX_MODULES,
            "catalog.modules")
    seen = set()
    for a in cls["modules"]:
        _shape(a, "module_ref required bindings")
        _native_ref(a["module_ref"])
        mid = a["module_ref"]["id"]
        require(mid not in seen and mid in defs, "catalog.module_ref")
        _check_attachment(a, defs[mid])
        seen.add(mid)
    require([a["module_ref"]["id"] for a in cls["modules"]] == sorted(defs), "catalog.module_order")
    require(sum(len(d["fields"]) for d in defs.values()) <= 32, "catalog.field_limit")
    # A single F05 Normalization profile has at most 32 fields. Conflicting
    # owner bindings or an impossible number of distinct inputs cannot be a
    # valid contract, even if a currently absent upstream field hides the issue.
    typed = {}
    def add(field, typ, unit):
        require(field not in typed or typed[field] == (typ, unit), "catalog.binding_type_conflict")
        typed[field] = (typ, unit)
    for role, field in cls["roles"].items():
        add(field, "timestamp" if role == "event_time" else "string", None)
    add(cls["condition"]["field"], "string", None)
    for a in cls["modules"]:
        for spec in slot_spec(a, defs[a["module_ref"]["id"]]).values():
            add(spec["field"], spec["type"], spec["unit"])
    require(len(typed) <= 32, "catalog.field_limit")
    return {"class": deepcopy(cls), "module_definitions": [deepcopy(defs[mid]) for mid in sorted(defs)]}


def attachments(cat):
    defs = {m["id"]: m for m in cat["module_definitions"]}
    return [(a, defs[a["module_ref"]["id"]]) for a in cat["class"]["modules"]]


def slot_spec(attachment, definition):
    bound = {b["slot"]: b["field"] for b in attachment["bindings"]}
    return {s["name"]: dict(s, field=bound[s["name"]]) for s in definition["slots"]}


def slot_state(stage, field):
    """A missing diagnostic is the only proven absent value; invalid is unknown."""
    vals = stage["values"]
    if field in vals:
        return {"state": "present", "value": vals[field]["value"]}
    if "normalization." + field + ".missing" in stage["diagnostics"]:
        return {"state": "missing"}
    return {"state": "invalid"}


def applicability(definition, states):
    """Independent, bounded applicability oracle used by owner verification."""
    answers = []
    for pred in definition["applicability"]["all_of"]:
        data = states[pred["slot"]]
        state = data["state"]
        if pred["op"] == "present":
            answer = True if state == "present" else False if state == "missing" else None
        elif state != "present":
            answer = None
        else:
            actual, target = data["value"], pred["value"]
            answer = type(actual) is type(target) and actual == target
        answers.append(answer)
    return False if False in answers else None if None in answers else True


def _project(definition, states):
    applied = applicability(definition, states)
    if applied is False:
        return {"status": "not_applicable"}
    if applied is None:
        return {"status": "unknown"}
    fields = {}
    for f in definition["fields"]:
        s = states[f["slot"]]
        if s["state"] == "present":
            fields[f["name"]] = s["value"]
        elif f["required"]:
            return {"status": "missing_required"}
    if not fields:
        return {"status": "empty"}
    return {"status": "applied", "fields": fields}


def expected_module_projection(cat, obs):
    """Reconstruct exact applied modules and value sources from independently pinned inputs.

    Must be called only on validated authorized normalized observations; the
    interpreter is checked against this oracle, not the other way round.
    """
    modules, sources = [], {}
    for a, definition in attachments(cat):
        specs = slot_spec(a, definition)
        states = {name: slot_state(obs, spec["field"]) for name, spec in specs.items()}
        result = _project(definition, states)
        if result["status"] == "not_applicable" and not a["required"]:
            continue
        require(result["status"] == "applied", "candidate.module_outcome")
        pin = ref(definition)
        modules.append({"id": pin["id"], "version": pin["version"], "definition_ref": pin,
                        "fields": result["fields"]})
        for f in definition["fields"]:
            if f["name"] in result["fields"]:
                key = "module/" + pin["id"] + "/" + f["name"]
                sources[key] = (specs[f["slot"]]["field"], pin)
    return modules, sources


def _slot_value_ok(typ, v):
    # Independently validate canonical slot observations, not arbitrary payloads.
    from .downstream_checks import _value_ok
    return _value_ok(typ, v)


def validate_module_controls(semantic_slots, proof, *, scope, target):
    """Validate frozen slot cases before any candidate/model exists."""
    _shape(proof, "format scope target cases", "module.controls")
    require(proof["format"] == CONTROLS_FORMAT and proof["scope"] == scope
            and proof["target"] == target, "module.controls")
    cases = proof["cases"]
    require(type(cases) is list and 1 <= len(cases) <= 128
            and len(canonical_json(cases)) <= 256 * 1024, "module.controls")
    slots = {s["name"]: s for s in semantic_slots}
    categories = {"positive", "negative", "boundary"}
    covered, ids, inputs = set(), set(), set()
    for case in cases:
        _shape(case, "id category slots expected", "module.controls")
        cid, category, states, expected = (case[k] for k in ("id", "category", "slots", "expected"))
        require(token(cid) and cid not in ids and category in categories and type(states) is dict
                and set(states) == set(slots), "module.controls")
        ids.add(cid)
        digest = content_digest(states)
        require(digest not in inputs, "module.controls_overlap")
        inputs.add(digest)
        for key, data in states.items():
            require(type(data) is dict and data.get("state") in {"present", "missing", "invalid"},
                    "module.controls")
            _shape(data, "state value" if data["state"] == "present" else "state", "module.controls")
            if data["state"] == "present":
                require(_slot_value_ok(slots[key]["type"], data["value"]), "module.controls")
        require(type(expected) is dict and expected.get("status") in
                {"not_applicable", "unknown", "missing_required", "empty", "applied"}, "module.controls")
        _shape(expected, "status fields" if expected["status"] == "applied" else "status",
               "module.controls")
        if expected["status"] == "applied":
            require(type(expected["fields"]) is dict and bool(expected["fields"])
                    and all(token(k) and type(v) in (str, int) for k, v in expected["fields"].items()),
                    "module.controls")
        require((category != "negative" or expected["status"] != "applied")
                and (category == "negative" or expected["status"] == "applied"), "module.controls")
        covered.add(category)
    require(covered == categories, "module.controls_coverage")
    return deepcopy(cases)


def module_control_report(definition, proof, *, scope, target):
    """Compare pure module behavior to the owner's exact original goal.

    Reuse of a different module identity is only permitted by a separate
    explicit, scoped owner reuse allowlist. The proof target is not rewritten.
    K01's independent publication gate still requires its own candidate target.
    """
    cases = validate_module_controls(definition["slots"], proof, scope=scope, target=target)
    groups = {k: [] for k in ("positive", "negative", "boundary")}
    for case in cases:
        groups[case["category"]].append(
            canonical_json(_project(definition, case["slots"])) == canonical_json(case["expected"]))
    return {k: bool(v) and all(v) for k, v in groups.items()}


def _control_report(definition, proof, *, scope, expected_version):
    return module_control_report(definition, proof, scope=scope,
                                 target={"id": definition["id"], "version": expected_version})

def verify_module_definition(ctx, *, trusted_controls):
    """K01 gate: initial/reused independent module, no implicit consumer upgrade.

    Registered by a trusted publisher composition. Model-selected evidence alone
    is not trusted. Historical published releases are never changed.
    """
    checks = {k: False for k in ("positive", "negative", "boundary", "regression")}
    try:
        entry = ctx["candidate"]
        pin, definition = entry["ref"], entry["content"]
        require(pin["domain"] == "taxonomy" and pin["kind"] == "dictionary"
                and pin["id"] == definition["id"] and pin["version"] == definition["version"]
                and definition["format"] == MODULE_FORMAT and not ctx["dependencies"], "module.identity")
        _def_shape(definition)
        proofs = [p for p in ctx["evidence"] if p["ref"]["kind"] == "controls"]
        require(len(proofs) == 1 and proofs[0]["ref"] in trusted_controls, "module.controls_untrusted")
        checks.update(_control_report(definition, proofs[0]["content"], scope=pin["scope"],
                                      expected_version=pin["version"]))
        # Do not move a family head out from under consumers without an explicit
        # graph reconciliation gate. Version history remains readable.
        regression = not ctx["impacted"]
        previous = ctx["previous"]
        if previous is not None:
            old = [p for p in ctx["previous_evidence"] if p["ref"]["kind"] == "controls"]
            regression = (regression and len(old) == 1 and old[0]["ref"] in trusted_controls)
            if regression:
                regression = all(_control_report(definition, old[0]["content"], scope=pin["scope"],
                                                 expected_version=previous["ref"]["version"]).values())
        checks["regression"] = bool(regression)
    except (DomainError, ValueError, TypeError, KeyError, AttributeError):
        pass
    return {"passed": all(checks.values()), "checks": checks,
            "validator": "taxonomy-module/1.0.0", "policy": "owner-module-controls/1.0.0"}
