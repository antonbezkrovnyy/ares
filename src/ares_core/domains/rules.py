"""Strict F05 local rule shapes. Immutable snapshots, exact dependency pins."""
from __future__ import annotations

import copy
import re
from datetime import datetime
from typing import Any

from ..contracts import canonical_json, content_digest
from ..contracts_schema import MAX_INT
from ..normalization_primitives import OUTPUT_TYPES, UNITS, parameter_kind, dictionary_limits

MAX_INPUT_BYTES = 4096
MAX_RULES = 32
MAX_FIELDS = 32
TEMPLATE_MODES = ("token", "uint", "ipv4", "hex", "words")
VERSION = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\Z")
TOKEN = re.compile(r"[a-z][a-z0-9_.-]{0,95}\Z")
Json = dict[str, Any]


class DomainError(ValueError):
    """Stable reason only: never embeds data values."""


def require(test: bool, code: str = "rule.invalid") -> None:
    if not test:
        raise DomainError(code)


def token(v: Any) -> bool:
    return type(v) is str and TOKEN.fullmatch(v) is not None


def version(v: Any) -> bool:
    return type(v) is str and VERSION.fullmatch(v) is not None


def shape(v: Any, keys: str) -> None:
    require(type(v) is dict and set(v) == set(keys.split()))


def items(v: Any, *, empty: bool = False) -> list:
    require(type(v) is list and (empty or len(v) > 0) and len(v) <= MAX_FIELDS)
    return v


def unique(xs: list, key: str) -> None:
    require(len({x[key] for x in xs}) == len(xs), "rule.duplicate_field")


def ref(rule: Json) -> Json:
    return {"id": rule["id"], "version": rule["version"], "digest": content_digest(rule)}


def identity(rule: Json, domain: str) -> None:
    require(rule["format"] == f"ares.{domain}/1.0.0" and token(rule["id"]) and version(rule["version"]))


def capture_path(codec: str, key: str) -> str:
    return ("/" if codec == "json-object" else "template:" if codec == "literal-template" else "token:") + key


def parser_capture_path(rule: Json, key: str) -> str:
    if rule["codec"] == "component-graph":
        from .parser_graph import graph_capture_path
        return graph_capture_path(rule,key)
    return capture_path(rule["codec"],key)


def _printable_ascii(value):
    return type(value) is str and all(" " <= ch <= "~" for ch in value)


def _template_shape(p):
    template = p["template"]
    shape(template, "parts suffix")
    parts = items(template["parts"])
    require(_printable_ascii(template["suffix"]))
    for index, part in enumerate(parts):
        shape(part, "literal key mode words")
        require(_printable_ascii(part["literal"]) and (index == 0 or bool(part["literal"]))
                and token(part["key"]) and part["mode"] in TEMPLATE_MODES
                and type(part["words"]) is int)
        if part["mode"] == "words":
            require(2 <= part["words"] <= MAX_FIELDS)
            delimiter = parts[index + 1].get("literal") if index + 1 < len(parts) and type(parts[index + 1]) is dict else template["suffix"]
            require(type(delimiter) is str and (delimiter.startswith(" ") or
                    (index + 1 == len(parts) and delimiter == "")))
        else:
            require(part["words"] == 1)
    require(sum(len(part["literal"]) for part in parts) + len(template["suffix"]) <= p["max_bytes"])
    require(not p["discriminators"]
            and [part["key"] for part in parts] == [c["key"] for c in p["captures"]]
            and all(c["required"] for c in p["captures"]))


def parser_shape(p: Json) -> None:
    require(type(p) is dict)
    if p.get("codec")=="component-graph" or p.get("format")=="ares.parser/1.1.0":
        from .parser_graph import graph_rule_shape, parser_graph_limits
        graph_rule_shape(p,parser_graph_limits(p))
        return
    shape(p, "format id version source capture_schema codec max_bytes discriminators captures"
          + (" template" if p.get("codec") == "literal-template" else ""))
    identity(p, "parser")
    require(token(p["source"]) and version(p["capture_schema"])
            and p["codec"] in ("json-object", "ordered-kv", "literal-template"))
    require(type(p["max_bytes"]) is int and 1 <= p["max_bytes"] <= MAX_INPUT_BYTES)
    require(type(p["discriminators"]) is dict and len(p["discriminators"]) <= MAX_FIELDS)
    require(all(token(k) and type(v) is str and len(v) <= 128 for k, v in p["discriminators"].items()))
    for c in items(p["captures"]):
        shape(c, "name key required")
        require(token(c["name"]) and token(c["key"]) and type(c["required"]) is bool)
    unique(p["captures"], "name")
    unique(p["captures"], "key")
    if p["codec"] == "json-object":
        require(bool(p["discriminators"]))
    elif p["codec"] == "ordered-kv":
        require(not p["discriminators"] and p["captures"][0]["required"])
    else:
        _template_shape(p)
    require(not (set(p["discriminators"]) & {c["key"] for c in p["captures"]}))


_OFFSET = re.compile(r"[+-][0-9]{2}:[0-9]{2}\Z")


def valid_utc_offset(value: Any) -> bool:
    """Explicit fixed source offset. Never derive the zone from wall-clock data."""
    return (type(value) is str and _OFFSET.fullmatch(value) is not None
            and value != "-00:00" and int(value[1:3]) < 24 and int(value[4:6]) < 60)


def normalization_field_shape(f: Json) -> None:
    shape(f, "name capture operation required unit mapping")
    require(token(f["name"]) and token(f["capture"]) and type(f["required"]) is bool)
    require(type(f["operation"]) is str and f["operation"] in TYPES)
    require(f["unit"] == UNITS[f["operation"]])
    require(type(f["mapping"]) is dict)
    if parameter_kind(f["operation"]) == "exact-dictionary":
        entries, chars = dictionary_limits(f["operation"])
        require(0 < len(f["mapping"]) <= entries and all(
            type(k) is str and 0 < len(k) <= chars and token(v) for k, v in f["mapping"].items()))
    elif parameter_kind(f["operation"]) == "fixed-utc-offset":
        require(set(f["mapping"]) == {"offset"} and valid_utc_offset(f["mapping"]["offset"]),
                "rule.timestamp_context")
    else:
        require(not f["mapping"])


def normalization_shape(n: Json) -> None:
    from ..normalization_chain import CHAIN_RULE_FORMAT,chain_rule_shape
    if n.get("format")==CHAIN_RULE_FORMAT:
        chain_rule_shape(n);return
    shape(n, "format id version parser capture_schema fields")
    identity(n, "normalization")
    require(version(n["capture_schema"]))
    for f in items(n["fields"]):
        normalization_field_shape(f)
    unique(n["fields"], "name")


TAXONOMY_MODULE_FORMAT = "ares.taxonomy.module/1.0.0"
TAXONOMY_MULTI_FORMAT = "ares.taxonomy/1.1.0"
MODULE_OUTPUT_SCHEMA = "1.1.0"
_DIGEST = re.compile(r"[a-f0-9]{64}\Z")
_UTC = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")


def reference_shape(value: Json) -> None:
    shape(value, "id version digest")
    require(token(value["id"]) and version(value["version"]) and type(value["digest"]) is str
            and _DIGEST.fullmatch(value["digest"]) is not None, "dependency.ref")


def _ordered_unique(rows, key):
    names = [row[key] for row in rows]
    require(names == sorted(set(names)), "rule.canonical_order")


def _description(value):
    return (type(value) is str and 0 < len(value) <= 512 and bool(value.strip())
            and all(ord(ch) >= 32 and ord(ch) != 127 for ch in value))


def _slot_type(typ, unit):
    return ((typ == "integer" and unit in (None, "bytes"))
            or (typ in ("string", "timestamp") and unit is None))


def typed_module_value(typ, value):
    if typ == "integer":
        return type(value) is int and 0 <= value <= MAX_INT
    if typ == "string":
        return type(value) is str and bool(value)
    if typ == "timestamp" and type(value) is str and _UTC.fullmatch(value):
        try:
            datetime.fromisoformat(value)
            return True
        except ValueError:
            pass
    return False


def module_definition_shape(module: Json) -> None:
    """Independent semantic definition, no source-specific normalized field names."""
    shape(module, "format id version description slots fields applicability")
    require(module["format"] == TAXONOMY_MODULE_FORMAT and token(module["id"])
            and version(module["version"]) and _description(module["description"]), "module.identity")
    for slot in items(module["slots"]):
        shape(slot, "name type unit")
        require(token(slot["name"]) and _slot_type(slot["type"], slot["unit"]), "module.slot")
    _ordered_unique(module["slots"], "name")
    slots = {s["name"]: s for s in module["slots"]}
    for field in items(module["fields"]):
        shape(field, "name slot required description")
        require(token(field["name"]) and token(field["slot"]) and field["slot"] in slots
                and type(field["required"]) is bool and _description(field["description"]), "module.field")
    _ordered_unique(module["fields"], "name")
    shape(module["applicability"], "all_of")
    predicates = items(module["applicability"]["all_of"], empty=True)
    for pred in predicates:
        require(type(pred) is dict and pred.get("op") in ("present", "equals"), "module.predicate")
        shape(pred, "slot op value" if pred["op"] == "equals" else "slot op")
        require(token(pred["slot"]) and pred["slot"] in slots, "module.predicate")
        if pred["op"] == "equals":
            require(typed_module_value(slots[pred["slot"]]["type"], pred["value"]), "module.predicate_type")
    _ordered_unique(predicates, "slot")


def taxonomy_module_binding_shape(binding):
    shape(binding, "module_ref required bindings")
    reference_shape(binding["module_ref"])
    require(type(binding["required"]) is bool, "module.binding")
    for b in items(binding["bindings"]):
        shape(b, "slot field")
        require(token(b["slot"]) and token(b["field"]), "module.binding")
    _ordered_unique(binding["bindings"], "slot")


def taxonomy_shape(t: Json) -> None:
    require(type(t) is dict)
    multi = t.get("format") == TAXONOMY_MULTI_FORMAT
    shape(t, "format id version normalization class_id class_version condition core " + ("modules" if multi else "module"))
    if multi:
        require(token(t["id"]) and version(t["version"]))
    else:
        identity(t, "taxonomy")
    require(token(t["class_id"]) and version(t["class_version"]))
    shape(t["condition"], "field equals")
    require(token(t["condition"]["field"]) and token(t["condition"]["equals"]))
    shape(t["core"], "event_time action subject object")
    require(all(token(s) for s in t["core"].values()))
    if multi:
        modules = items(t["modules"])
        for binding in modules:
            taxonomy_module_binding_shape(binding)
        ids = [b["module_ref"]["id"] for b in modules]
        require(ids == sorted(set(ids)), "module.canonical_order")
    else:
        shape(t["module"], "id version fields")
        require(token(t["module"]["id"]) and version(t["module"]["version"]))
        for f in items(t["module"]["fields"]):
            shape(f, "name field type unit required")
            require(token(f["name"]) and token(f["field"]) and f["type"] in ("integer", "string")
                    and f["unit"] in (None, "bytes") and type(f["required"]) is bool)
        unique(t["module"]["fields"], "name")


TYPES = OUTPUT_TYPES


class RuleSet:
    """A checked, exact snapshot; consumers cannot mutate its private JSON via accessors.

    At most one version of a rule ID in a set. Several Parser IDs may overlap.
    Every Normalization pins a Parser and every Taxonomy pins a Normalization.
    """

    __slots__ = ("__data",)

    def __init__(self, parsers: list[Json], normalizers: list[Json], taxonomies: list[Json], *, module_definitions: list[Json] | None = None, parser_components: list[Json] | None = None):
        data = copy.deepcopy({"parsers": parsers, "normalizers": normalizers, "taxonomies": taxonomies})
        if module_definitions is not None:
            data["module_definitions"] = copy.deepcopy(module_definitions)
        if parser_components is not None:data["parser_components"]=copy.deepcopy(parser_components)
        try:
            require(len(canonical_json(data)) <= 128 * 1024)
            for key, checker in (("parsers", parser_shape), ("normalizers", normalization_shape), ("taxonomies", taxonomy_shape)):
                for rule in items(data[key]):
                    checker(rule)
                unique(data[key], "id")
            graph=any(p["codec"]=="component-graph" for p in data["parsers"])
            require(graph==("parser_components" in data),"parser.graph.components_presence")
            if graph:
                from .parser_graph import graph_dispatch_plan
                graph_dispatch_plan(data["parsers"],data["parser_components"])
            multi = any(t["format"] == TAXONOMY_MULTI_FORMAT for t in data["taxonomies"])
            require(multi == ("module_definitions" in data), "module.definitions_presence")
            definitions = data.get("module_definitions", [])
            if multi:
                for definition in items(definitions):
                    module_definition_shape(definition)
                _ordered_unique(definitions, "id")
            require(len({r["id"] for rs in data.values() for r in rs}) == sum(map(len, data.values())), "rule.duplicate_id")
            used_modules = set()
            for n in data["normalizers"]:
                p = next((p for p in data["parsers"] if ref(p) == n["parser"]), None)
                require(p is not None and n["capture_schema"] == p["capture_schema"], "dependency.parser")
                require(all(f["capture"] in {c["name"] for c in p["captures"]} for f in n["fields"]), "dependency.capture")
            for t in data["taxonomies"]:
                n = next((n for n in data["normalizers"] if ref(n) == t["normalization"]), None)
                require(n is not None, "dependency.normalization")
                fs = {f["name"]: f for f in n["fields"]}
                require(all(k in fs for k in [*t["core"].values(), t["condition"]["field"]]), "dependency.semantic_field")
                require(TYPES[fs[t["core"]["event_time"]]["operation"]] == "timestamp", "dependency.type")
                require(all(TYPES[fs[t["core"][k]]["operation"]] == "string" for k in ("action", "subject", "object")), "dependency.type")
                condition = fs[t["condition"]["field"]]
                require(condition["operation"] == "enum" and t["condition"]["equals"] in condition["mapping"].values(), "dependency.condition")
                if t["format"] == TAXONOMY_MULTI_FORMAT:
                    total_fields = 0
                    for binding in t["modules"]:
                        definition = next((m for m in definitions if ref(m) == binding["module_ref"]), None)
                        require(definition is not None, "dependency.module_definition")
                        used_modules.add(definition["id"])
                        total_fields += len(definition["fields"])
                        slots = definition["slots"]
                        require([b["slot"] for b in binding["bindings"]] == [slot["name"] for slot in slots], "dependency.module_slots")
                        require(all(b["field"] in fs and TYPES[fs[b["field"]]["operation"]] == slot["type"]
                                    and fs[b["field"]]["unit"] == slot["unit"] for b, slot in zip(binding["bindings"], slots)), "dependency.module_type")
                    require(total_fields <= MAX_FIELDS, "module.field_limit")
                else:
                    require(all(f["field"] in fs for f in t["module"]["fields"]), "dependency.semantic_field")
                    require(all(TYPES[fs[f["field"]]["operation"]] == f["type"] and fs[f["field"]]["unit"] == f["unit"] for f in t["module"]["fields"]), "dependency.type")
            require(used_modules == {m["id"] for m in definitions}, "dependency.module_unused")
            # A Parser without downstream knowledge may be evaluated, but must fail closed.
            require(len({(n["parser"]["id"], n["parser"]["version"]) for n in data["normalizers"]}) == len(data["normalizers"]), "rule.normalization_conflict")
        except DomainError:
            raise
        except (TypeError, KeyError, ValueError, RecursionError):
            raise DomainError("rule.invalid") from None
        self.__data = data

    @classmethod
    def from_dict(cls, data: Json) -> RuleSet:
        require(type(data) is dict)
        shape(data, "parsers normalizers taxonomies" + (" module_definitions" if "module_definitions" in data else "") + (" parser_components" if "parser_components" in data else ""))
        if "module_definitions" in data:
            require(type(data["module_definitions"]) is list, "module.definitions_presence")
        return cls(**data)

    def to_dict(self) -> Json:
        return copy.deepcopy(self.__data)

    @property
    def digest(self) -> str:
        return content_digest(self.__data)
