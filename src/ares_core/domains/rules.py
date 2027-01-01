"""Strict F05 local rule shapes. Immutable snapshots, exact dependency pins."""
from __future__ import annotations

import copy
import re
from typing import Any

from ..contracts import canonical_json, content_digest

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
    require(f["unit"] == ("bytes" if f["operation"] == "uint-bytes" else None))
    require(type(f["mapping"]) is dict)
    if f["operation"] == "enum":
        require(0 < len(f["mapping"]) <= MAX_FIELDS and all(
            type(k) is str and 0 < len(k) <= 128 and token(v) for k, v in f["mapping"].items()))
    elif f["operation"] == "syslog-year-timestamp":
        require(set(f["mapping"]) == {"offset"} and valid_utc_offset(f["mapping"]["offset"]),
                "rule.timestamp_context")
    else:
        require(not f["mapping"])


def normalization_shape(n: Json) -> None:
    shape(n, "format id version parser capture_schema fields")
    identity(n, "normalization")
    require(version(n["capture_schema"]))
    for f in items(n["fields"]):
        normalization_field_shape(f)
    unique(n["fields"], "name")


def taxonomy_shape(t: Json) -> None:
    shape(t, "format id version normalization class_id class_version condition core module")
    identity(t, "taxonomy")
    require(token(t["class_id"]) and version(t["class_version"]))
    shape(t["condition"], "field equals")
    require(token(t["condition"]["field"]) and token(t["condition"]["equals"]))
    shape(t["core"], "event_time action subject object")
    require(all(token(s) for s in t["core"].values()))
    shape(t["module"], "id version fields")
    require(token(t["module"]["id"]) and version(t["module"]["version"]))
    for f in items(t["module"]["fields"]):
        shape(f, "name field type unit required")
        require(token(f["name"]) and token(f["field"]) and f["type"] in ("integer", "string")
                and f["unit"] in (None, "bytes") and type(f["required"]) is bool)
    unique(t["module"]["fields"], "name")


TYPES = {"nonempty-string": "string", "utc-timestamp": "timestamp", "syslog-year-timestamp": "timestamp",
         "uint-bytes": "integer", "uint-port": "integer", "uint-count": "integer", "enum": "string"}


class RuleSet:
    """A checked, exact snapshot; consumers cannot mutate its private JSON via accessors.

    At most one version of a rule ID in a set. Several Parser IDs may overlap.
    Every Normalization pins a Parser and every Taxonomy pins a Normalization.
    """

    __slots__ = ("__data",)

    def __init__(self, parsers: list[Json], normalizers: list[Json], taxonomies: list[Json]):
        data = copy.deepcopy({"parsers": parsers, "normalizers": normalizers, "taxonomies": taxonomies})
        try:
            require(len(canonical_json(data)) <= 128 * 1024)
            for key, checker in (("parsers", parser_shape), ("normalizers", normalization_shape), ("taxonomies", taxonomy_shape)):
                for rule in items(data[key]):
                    checker(rule)
                unique(data[key], "id")
            require(len({r["id"] for rs in data.values() for r in rs}) == sum(map(len, data.values())), "rule.duplicate_id")
            for n in data["normalizers"]:
                p = next((p for p in data["parsers"] if ref(p) == n["parser"]), None)
                require(p is not None and n["capture_schema"] == p["capture_schema"], "dependency.parser")
                require(all(f["capture"] in {c["name"] for c in p["captures"]} for f in n["fields"]), "dependency.capture")
            for t in data["taxonomies"]:
                n = next((n for n in data["normalizers"] if ref(n) == t["normalization"]), None)
                require(n is not None, "dependency.normalization")
                fs = {f["name"]: f for f in n["fields"]}
                require(all(k in fs for k in [*t["core"].values(), t["condition"]["field"],
                                              *(f["field"] for f in t["module"]["fields"])]), "dependency.semantic_field")
                require(TYPES[fs[t["core"]["event_time"]]["operation"]] == "timestamp", "dependency.type")
                require(all(TYPES[fs[t["core"][k]]["operation"]] == "string" for k in ("action", "subject", "object")), "dependency.type")
                condition = fs[t["condition"]["field"]]
                require(condition["operation"] == "enum" and t["condition"]["equals"] in condition["mapping"].values(), "dependency.condition")
                require(all(TYPES[fs[f["field"]]["operation"]] == f["type"] and fs[f["field"]]["unit"] == f["unit"] for f in t["module"]["fields"]), "dependency.type")
            # A Parser without downstream knowledge may be evaluated, but must fail closed.
            require(len({(n["parser"]["id"], n["parser"]["version"]) for n in data["normalizers"]}) == len(data["normalizers"]), "rule.normalization_conflict")
        except DomainError:
            raise
        except (TypeError, KeyError, ValueError, RecursionError):
            raise DomainError("rule.invalid") from None
        self.__data = data

    @classmethod
    def from_dict(cls, data: Json) -> RuleSet:
        shape(data, "parsers normalizers taxonomies")
        return cls(**data)

    def to_dict(self) -> Json:
        return copy.deepcopy(self.__data)

    @property
    def digest(self) -> str:
        return content_digest(self.__data)
