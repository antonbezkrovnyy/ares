"""Regenerate standalone IR structural schema and synthetic compiled fixtures."""
from copy import deepcopy
import json
from pathlib import Path

from ares_core.compiler import (DOMAINS, EXTENSIONS, LIMITS, MANIFEST_FORMAT, VERSION,
                                TEMPLATE_EXTENSION, NORMALIZATION_EXTENSION, TAXONOMY_EXTENSION, PARSER_PREVIEW, compile_bundle)
from ares_core.domains.rules import RuleSet, TYPES
from ares_core.contracts import load_json

HERE = Path(__file__).resolve().parent
F05 = HERE.parent / "f05"


def closed(properties):
    return {"type": "object", "additionalProperties": False, "properties": properties,
            "required": list(properties)}


def schema():
    original = json.loads((F05 / "rules.schema.json").read_text())
    definitions = deepcopy(original["$defs"])
    for name in (*DOMAINS.values(), "module_definition"):
        definition = definitions[name]
        for rule in definition.get("oneOf", [definition]):
            for key in ("format", "id", "version"):
                rule["properties"].pop(key)
                rule["required"].remove(key)
            rule["properties"]["ref"] = {"$ref": "#/$defs/rule_ref"}
            rule["required"].append("ref")
            if name in ("parser", "normalization"):
                rule["properties"]["capture_schema"] = {"const": VERSION}
        if name == "normalization":
            field = definition["properties"]["fields"]["items"]
            field["properties"]["type"] = {"enum": sorted(set(TYPES.values()))}
            field["required"].append("type")
            field.setdefault("allOf", []).extend([
                {"if": {"properties": {"operation": {"const": op}}},
                 "then": {"properties": {"type": {"const": typ}}}}
                for op, typ in TYPES.items()
            ])
    digest = {"type": "string", "pattern": "^[0-9a-f]{64}$"}
    manifest = closed({
        "format": {"const": MANIFEST_FORMAT},
        **{key: {"const": VERSION} for key in (
            "compiler_version", "ir_version", "runtime_version", "input_schema")},
        "output_schema": {"enum": [VERSION, TAXONOMY_EXTENSION]},
        "validator_version": {"enum": [VERSION, TAXONOMY_EXTENSION]},
        **{key: digest for key in (
            "bundle_id", "rules_digest", "examples_digest", "validation_digest", "artifact_digest")},
        "previous_bundle_id": {"anyOf": [digest, {"type": "null"}]},
        "limits": {"const": LIMITS},
        "extensions": {"enum": [{**EXTENSIONS, "parser": p, "normalization": n, "taxonomy": t}
                                for p in (VERSION, TEMPLATE_EXTENSION)
                                for n in (VERSION, NORMALIZATION_EXTENSION)
                                for t in (VERSION, TAXONOMY_EXTENSION)]},
    })
    groups = {key: {"type": "array", "minItems": 1, "maxItems": 32,
                    "items": {"$ref": f"#/$defs/{domain}"}} for key, domain in DOMAINS.items()}
    artifact = {"oneOf": [closed(groups), closed({**groups, "module_definitions": {
        "type": "array", "minItems": 1, "maxItems": 32, "items": {"$ref": "#/$defs/module_definition"}}})]}
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://ares.local/schemas/f07/ir.bundle.schema.json",
        "$comment": "Structural only. validate_bundle additionally verifies exact digests, closure, canonical and resource constraints.",
        "$defs": definitions,
        **closed({"manifest": manifest, "artifact": artifact})
    }


def write(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")


def preview_schema():
    defs = schema()["$defs"]
    digest = {"type": "string", "pattern": "^[0-9a-f]{64}$"}
    return {"$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://ares.local/schemas/f07/ir.parser-preview.schema.json",
            "$comment": "Diagnostic parser-only IR. Never a deployed bundle. Runtime verifies exact pins, grammar and resource limits.",
            "$defs": {"rule_ref": defs["rule_ref"], "parser": defs["parser"]},
            **closed({"format": {"const": PARSER_PREVIEW},
                      "parser_extension": {"enum": [VERSION, TEMPLATE_EXTENSION]},
                      "rules_digest": digest, "artifact_digest": digest,
                      "parsers": {"type": "array", "minItems": 1, "maxItems": 32, "items": {"$ref": "#/$defs/parser"}}})}


if __name__ == "__main__":
    write(HERE / "ir.bundle.schema.json", schema())
    write(HERE / "ir.parser-preview.schema.json", preview_schema())
    for name in ("baseline", "json", "template", "multimodule"):
        rules = RuleSet.from_dict(load_json((F05 / "fixtures" / f"{name}-rules.json").read_bytes()))
        examples = load_json((F05 / "fixtures" / f"{name}-examples.json").read_bytes())
        write(HERE / "fixtures" / f"{name}-bundle.json", compile_bundle(rules, examples))
