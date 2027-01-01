"""Export F05 structural schemas and synthetic fixtures. Semantic validation is in RuleSet."""
from __future__ import annotations

import json
from pathlib import Path

from ares_core.domains import baseline_rules, baseline_examples, demo_rules, demo_examples

HERE = Path(__file__).resolve().parent
TOKEN = {"type": "string", "pattern": r"^[a-z][a-z0-9_.-]{0,95}$"}
VERSION = {"type": "string", "pattern": r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$"}
BOOLEAN = {"type": "boolean"}


def obj(**properties):
    return {"type": "object", "properties": properties, "required": list(properties), "additionalProperties": False}


def array(items):
    return {"type": "array", "items": items, "minItems": 1, "maxItems": 32}


def literal(value):
    return {"const": value}


def one(*values):
    return {"enum": list(values)}


def mapping(value):
    return {"type": "object", "additionalProperties": value, "maxProperties": 32}


def reference(name):
    return {"$ref": "#/$defs/" + name}


DEFS = {"rule_ref": obj(id=TOKEN, version=VERSION, digest={"type": "string", "pattern": "^[0-9a-f]{64}$"}),
        "parser": {"oneOf": [
            obj(format=literal("ares.parser/1.0.0"), id=TOKEN, version=VERSION, source=TOKEN,
                capture_schema=VERSION, codec=one("json-object", "ordered-kv"),
                max_bytes={"type": "integer", "minimum": 1, "maximum": 4096},
                discriminators=mapping({"type": "string", "maxLength": 128}),
                captures=array(obj(name=TOKEN, key=TOKEN, required=BOOLEAN))),
            obj(format=literal("ares.parser/1.0.0"), id=TOKEN, version=VERSION, source=TOKEN,
                capture_schema=VERSION, codec=literal("literal-template"),
                max_bytes={"type": "integer", "minimum": 1, "maximum": 4096},
                discriminators={"type": "object", "maxProperties": 0},
                captures=array(obj(name=TOKEN, key=TOKEN, required=literal(True))),
                template=obj(parts=array(obj(literal={"type": "string", "pattern": "^[ -~]*$", "maxLength": 4096},
                    key=TOKEN, mode=one("token", "uint", "ipv4", "hex", "words"),
                    words={"type": "integer", "minimum": 1, "maximum": 32})),
                    suffix={"type": "string", "pattern": "^[ -~]*$", "maxLength": 4096}))
        ]},
        "normalization": obj(format=literal("ares.normalization/1.0.0"), id=TOKEN, version=VERSION,
                             parser=reference("rule_ref"), capture_schema=VERSION,
                             fields=array(obj(name=TOKEN, capture=TOKEN, operation=one("nonempty-string", "utc-timestamp", "syslog-year-timestamp", "uint-bytes", "uint-port", "uint-count", "enum"),
                                              required=BOOLEAN, unit=one(None, "bytes"),
                                              mapping={"anyOf": [mapping(TOKEN), obj(offset={"type": "string", "pattern": r"^[+-][0-9]{2}:[0-9]{2}$"})]} ))),
        "taxonomy": {"oneOf": [
            obj(format=literal("ares.taxonomy/1.0.0"), id=TOKEN, version=VERSION,
                normalization=reference("rule_ref"), class_id=TOKEN, class_version=VERSION,
                condition=obj(field=TOKEN, equals=TOKEN), core=obj(event_time=TOKEN, action=TOKEN, subject=TOKEN, object=TOKEN),
                module=obj(id=TOKEN, version=VERSION, fields=array(obj(name=TOKEN, field=TOKEN, type=one("string", "integer"), unit=one(None, "bytes"), required=BOOLEAN)))),
            obj(format=literal("ares.taxonomy/1.1.0"), id=TOKEN, version=VERSION,
                normalization=reference("rule_ref"), class_id=TOKEN, class_version=VERSION,
                condition=obj(field=TOKEN, equals=TOKEN), core=obj(event_time=TOKEN, action=TOKEN, subject=TOKEN, object=TOKEN),
                modules=array(obj(module_ref=reference("rule_ref"), required=BOOLEAN,
                                  bindings=array(obj(slot=TOKEN, field=TOKEN)))))
        ]},
        "module_definition": obj(format=literal("ares.taxonomy.module/1.0.0"), id=TOKEN, version=VERSION,
            description={"type": "string", "minLength": 1, "maxLength": 512},
            slots=array(obj(name=TOKEN, type=one("string", "integer", "timestamp"), unit=one(None, "bytes"))),
            fields=array(obj(name=TOKEN, slot=TOKEN, required=BOOLEAN,
                             description={"type": "string", "minLength": 1, "maxLength": 512})),
            applicability=obj(all_of={"type": "array", "maxItems": 32, "items": {"oneOf": [
                obj(slot=TOKEN, op=literal("present")),
                obj(slot=TOKEN, op=literal("equals"), value={"anyOf": [
                    {"type": "string", "minLength": 1}, {"type": "integer", "minimum": 0, "maximum": 9007199254740991}]})
            ]}}))}
SCHEMA = {"$schema": "https://json-schema.org/draft/2020-12/schema", "$id": "urn:ares:f05:rules:1.0.0",
          "$comment": "Structural subset only. RuleSet additionally validates constraints, exact dependency refs, uniqueness, bounds and semantic type compatibility.",
          "$defs": DEFS, "oneOf": [
              obj(parsers=array(reference("parser")), normalizers=array(reference("normalization")),
                  taxonomies=array({"allOf": [reference("taxonomy"), {"properties": {"format": literal("ares.taxonomy/1.0.0")}}]})),
              obj(parsers=array(reference("parser")), normalizers=array(reference("normalization")),
                  taxonomies=array(reference("taxonomy")), module_definitions=array(reference("module_definition")))
          ]}


def export():
    fixtures = HERE / "fixtures"
    fixtures.mkdir(exist_ok=True)
    for path, data in ((HERE / "rules.schema.json", SCHEMA), (fixtures / "baseline-rules.json", baseline_rules().to_dict()),
                       (fixtures / "baseline-examples.json", baseline_examples()), (fixtures / "json-rules.json", demo_rules().to_dict()),
                       (fixtures / "json-examples.json", demo_examples())):
        path.write_text(json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    export()
