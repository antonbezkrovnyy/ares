"""Bounded K05 decision failure classifications, never the rejected decision.

Only fixed enums and schema-property tokens are persisted. No provider text,
exception messages, rejected values/keys, regexes, indexes, expected answers or
tool IDs are copied. These are diagnostic hints, not authorization or proof
that a request was dispatched, settled, or eligible for another decision.
"""
from __future__ import annotations

from jsonschema import Draft202012Validator

STAGES = frozenset({"response", "decision_schema", "tool_arguments",
                    "proposal_materialize", "feedback_text"})
CATEGORIES = frozenset({"invalid_shape", "invalid_json", "missing_field",
    "unexpected_field", "invalid_type", "invalid_value", "out_of_range",
    "invalid_length", "invalid_choice", "unsupported_call", "constraint_rejected"})
PATH_FIELDS = frozenset({
    "choices","message","content","decision","action","tool_id","args","rule",
    "slot","base","sample","target","mode","kind","index","hit","limit","after",
    "field","focus","reason","component","operation","feedback_slot",
    "category","problem","remedy","evidence","blocking","feedback","requested",
    "codec","max_bytes","captures","discriminators","key","name","required",
    "value","pointer","literal","template","path","prefix","suffix",
    "fields","mapping","type","unit","source","capture","transform","default",
    "semantic_slot","capture_slot","transform_slots","bindings","semantic_slots",
    "module_slot","module_slots","module_relations","slots","class","class_name",
    "class_slot","conditions","condition","roles","role","relation","relations",
    "selector","selectors","layers","layer","layer_id","component_slot",
    "component_slots","steps","input","output","format","parameters","dictionary",
    "dictionary_slot","entries","from","to","variants","canonical",
    "$field","$item",
})
MAX_PATH = 12
_SCHEMA_CATEGORY = {
    "required":"missing_field", "additionalProperties":"unexpected_field",
    "type":"invalid_type", "enum":"invalid_choice", "const":"invalid_choice",
    "minimum":"out_of_range", "maximum":"out_of_range",
    "exclusiveMinimum":"out_of_range", "exclusiveMaximum":"out_of_range",
    "minLength":"invalid_length", "maxLength":"invalid_length",
    "minItems":"invalid_length", "maxItems":"invalid_length",
    "minProperties":"invalid_length", "maxProperties":"invalid_length",
    "pattern":"invalid_value", "uniqueItems":"invalid_value", "format":"invalid_value",
}


def diagnostic(stage, category, path=()):
    path = ["$item" if type(v) is int else v if type(v) is str and v in PATH_FIELDS
            else "$field" for v in path][:MAX_PATH]
    out = {"stage":stage, "category":category, "path":path}
    if checked_diagnostic(out) is None:
        raise ValueError("diagnostic.invalid")
    return out


def checked_public_diagnostic(value):
    """Strict projection validation; never strip arbitrary extra fields."""
    if (type(value) is not dict or set(value) != {"stage","category"} or
            type(value["stage"]) is not str or value["stage"] not in STAGES or
            type(value["category"]) is not str or value["category"] not in CATEGORIES):
        return None
    return dict(value)


def checked_diagnostic(value):
    if type(value) is not dict or set(value) != {"stage","category","path"}:
        return None
    public = checked_public_diagnostic({k:value[k] for k in ("stage","category")})
    path = value["path"]
    if (public is None or type(path) is not list or len(path) > MAX_PATH or
            any(type(v) is not str or v not in PATH_FIELDS for v in path)):
        return None
    return {**public, "path":list(path)}


def invalid(stage, category, path=(), *, reason="proposal.invalid_output"):
    return {"action":"invalid", "reason":reason, "diagnostic":diagnostic(stage,category,path)}


def _matches(arm, obj, key):
    values = arm.get("properties", {}).get(key, {}).get("enum")
    return type(values) is list and key in obj and obj[key] in values


def _select(arms, obj):
    """Choose only schema arms matching trusted discriminants, never a guessed tool."""
    if type(obj) is not dict:
        return []
    selected = list(arms)
    for key in ("action","tool_id","codec","kind","type","operation"):
        matched = [a for a in selected if _matches(a,obj,key)]
        if matched:
            selected = matched
        elif any(key in a.get("properties",{}) and "enum" in a["properties"][key] for a in selected):
            return []
    # Optional finish target selects the explicitly supplied shape.
    if len(selected)>1 and "target" in obj:
        chosen = [a for a in selected if "target" in a.get("properties",{})]
        if chosen:
            selected=chosen
    return selected


def _first_error(schema, obj, path):
    # All schemas were already generated locally and validation already failed.
    # For nested unions, only interpret a uniquely matching discriminant arm.
    error = next(Draft202012Validator(schema).iter_errors(obj), None)
    if error is None:
        return "invalid_shape", path
    subpath = list(error.path)
    here = path + subpath
    if error.validator in ("anyOf","oneOf"):
        selected = _select(error.validator_value, error.instance)
        if len(selected) == 1:
            return _first_error(selected[0], error.instance, here)
        return "invalid_choice", here
    category = _SCHEMA_CATEGORY.get(error.validator, "constraint_rejected")
    if error.validator == "required" and type(error.instance) is dict:
        missing = sorted(k for k in error.validator_value if k not in error.instance)
        if len(missing) == 1:
            # Only the schema-defined missing field, never an unknown supplied key.
            here += missing
    return category, here


def schema_failure(schema, a):
    """Called only after a decision failed the full unmodified local schema.

    Classify arguments only for one registered action/tool arm, not for a
    provider-invented or privileged tool. A schema failure never becomes F03
    receipt evidence. For ambiguous union branches report the union itself.
    """
    try:
        if type(a) is not dict:
            return invalid("decision_schema","invalid_type",("decision",))
        arms = schema["properties"]["decision"]["anyOf"]
        if "action" not in a:
            return invalid("decision_schema","missing_field",("decision","action"))
        selected = [arm for arm in arms if _matches(arm,a,"action")]
        if not selected:
            return invalid("decision_schema","invalid_choice",("decision","action"))
        if any("tool_id" in arm["properties"] for arm in selected):
            if "tool_id" not in a:
                return invalid("decision_schema","missing_field",("decision","tool_id"))
            selected = [arm for arm in selected if _matches(arm,a,"tool_id")]
            if not selected:
                return invalid("decision_schema","unsupported_call",("decision","tool_id"))
        if len(selected)>1:
            target = "target" in a
            exact = [arm for arm in selected if ("target" in arm["properties"])==target]
            if exact:
                selected=exact
        if len(selected)!=1:
            return invalid("decision_schema","invalid_choice",("decision",))
        category,path = _first_error(selected[0],a,["decision"])
        stage = "tool_arguments" if path[:2] == ["decision","args"] else "decision_schema"
        return invalid(stage,category,path)
    except Exception:
        # Diagnostics can never introduce a new transport failure or expose exception details.
        return invalid("decision_schema","constraint_rejected",("decision",))
