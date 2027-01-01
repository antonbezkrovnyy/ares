"""F07 S14 deterministic local compiler; no publication, activation or IO in API."""
from __future__ import annotations

import argparse
import copy
import re
from pathlib import Path
from typing import Any

from .contracts import ContractError, canonical_json, content_digest, load_json
from .normalization_primitives import EXTENDED_OPERATIONS
from .normalization_chain import CHAIN_RULE_FORMAT,CHAIN_EXTENSION,CHAIN_OUTPUT_SCHEMA
from .domains.rules import (DomainError, Json, RuleSet, TYPES, parser_shape, ref, require, shape, unique,
                            TAXONOMY_MULTI_FORMAT, TAXONOMY_MODULE_FORMAT, MODULE_OUTPUT_SCHEMA)
from .domains.validation import VALIDATOR_VERSION, MULTI_VALIDATOR_VERSION, GRAPH_VALIDATOR_VERSION, validate_rules, validator_version
from .domains.parser_graph import COMPONENT_FORMAT, GRAPH_FORMAT, GRAPH_CODEC, graph_dispatch_plan

VERSION = "1.0.0"
MANIFEST_FORMAT = "ares.ir.manifest/1.0.0"
GATE_FORMAT = "ares.ir.gate/1.0.0"
MAX_BUNDLE_BYTES = 256 * 1024
DOMAINS = {"parsers": "parser", "normalizers": "normalization", "taxonomies": "taxonomy"}
LIMITS = {"max_input_bytes": 4096, "max_rules_per_domain": 32, "max_fields": 32}
EXTENSIONS = {domain: VERSION for domain in DOMAINS.values()}
TEMPLATE_EXTENSION = NORMALIZATION_EXTENSION = TAXONOMY_EXTENSION = "1.1.0"
GRAPH_EXTENSION = "1.2.0"
PARSER_PREVIEW = "ares.ir.parser-preview/1.0.0"
EXTENDED_NORMALIZATION = EXTENDED_OPERATIONS


def _parser_extension(parsers: list[Json]) -> str:
    return (GRAPH_EXTENSION if any(p["codec"] == GRAPH_CODEC for p in parsers) else
            TEMPLATE_EXTENSION if any(p["codec"] == "literal-template" for p in parsers) else VERSION)


def _extensions(artifact: Json) -> Json:
    return {**EXTENSIONS, "parser": _parser_extension(artifact["parsers"]),
            "normalization": CHAIN_EXTENSION if any("chain_policy" in n for n in artifact["normalizers"]) else NORMALIZATION_EXTENSION if any(
                f["operation"] in EXTENDED_NORMALIZATION for n in artifact["normalizers"] for f in n["fields"]
            ) else VERSION, "taxonomy": TAXONOMY_EXTENSION if "module_definitions" in artifact else VERSION}


def _lower_rule(rule: Json) -> Json:
    return {"ref": ref(rule), **{k: copy.deepcopy(v) for k, v in rule.items() if k not in ("format", "id", "version")}}


def compile_parser_preview(parsers: list[Json], *, parser_components: list[Json] | None = None) -> Json:
    """A local diagnostic IR for parser-only execution; never a bundle or admission.

    No controls are claimed, no normalization, taxonomy, activation or publication.
    Exact Parser shape and source digest remain verifiable by the Rust command.
    """
    try:
        require(type(parsers) is list and 0 < len(parsers) <= LIMITS["max_rules_per_domain"], "preview.bounds")
        source=parsers if parser_components is None else {"parsers":parsers,"parser_components":parser_components}
        require(len(canonical_json(source)) <= 128 * 1024, "preview.bounds")
        parsers = copy.deepcopy(parsers)
        for p in parsers:
            parser_shape(p)
            require(p["capture_schema"] == VERSION, "ir.capture_schema")
        unique(parsers, "id")
        artifact = [_lower_rule(p) for p in parsers]
        extension=_parser_extension(artifact)
        require((extension==GRAPH_EXTENSION)==(parser_components is not None),"preview.components_presence")
        preview={"format":PARSER_PREVIEW,"parser_extension":extension,"rules_digest":content_digest(source),
                 "artifact_digest":content_digest(artifact),"parsers":artifact}
        if parser_components is not None:
            require(type(parser_components)is list,"preview.components_presence")
            require(len({p["id"]for p in parsers}|{c["id"]for c in parser_components})==len(parsers)+len(parser_components),"rule.duplicate_id")
            dispatch=graph_dispatch_plan(parsers,parser_components)
            components=[_lower_rule(c)for c in parser_components]
            groups={"parsers":artifact,"parser_components":components,"parser_graph_dispatch":dispatch}
            preview.update(parser_components=components,parser_graph_dispatch=dispatch,artifact_digest=content_digest(groups))
        require(len(canonical_json(preview)) <= MAX_BUNDLE_BYTES, "preview.bounds")
        return preview
    except DomainError:
        raise
    except (TypeError, KeyError, ValueError, RecursionError, OverflowError, AttributeError):
        raise DomainError("preview.invalid") from None
DIGEST = re.compile(r"[0-9a-f]{64}\Z")


def _digest(value: Any) -> bool:
    return type(value) is str and DIGEST.fullmatch(value) is not None


def _predecessor(value: Any) -> bool:
    return value is None or _digest(value)


def _lower(rules: RuleSet) -> Json:
    result = {}
    for key, domain in DOMAINS.items():
        result[key] = []
        for rule in rules.to_dict()[key]:
            ir = _lower_rule(rule)
            if domain in ("parser", "normalization"):
                require(ir["capture_schema"] == VERSION, "ir.capture_schema")
            if domain == "normalization":
                for field in ir["fields"]:
                    field["type"] = TYPES[field["operation"]]
            result[key].append(ir)
    original = rules.to_dict()
    if "module_definitions" in original:
        result["module_definitions"] = [_lower_rule(m) for m in original["module_definitions"]]
    if "parser_components" in original:
        result["parser_components"] = [_lower_rule(c) for c in original["parser_components"]]
        result["parser_graph_dispatch"] = graph_dispatch_plan(original["parsers"],original["parser_components"])
    return result


def _raise_source(artifact: Json) -> RuleSet:
    """Reverse the closed v1 structural lowering solely to verify pins/semantics."""
    require(type(artifact) is dict, "ir.artifact")
    multi = "module_definitions" in artifact
    graph="parser_components" in artifact
    shape(artifact,"parsers normalizers taxonomies"+(" module_definitions" if multi else "")+(" parser_components parser_graph_dispatch" if graph else ""))
    source = {}
    groups = {**DOMAINS, **({"module_definitions": "taxonomy.module"} if multi else {}), **({"parser_components":"parser.component"} if graph else {})}
    for key, domain in groups.items():
        require(type(artifact[key]) is list and (key=="parser_components" or 0<len(artifact[key])<=LIMITS["max_rules_per_domain"]),"ir.bounds")
        source[key] = []
        for ir in artifact[key]:
            require(type(ir) is dict and "ref" in ir, "ir.rule")
            identity = ir["ref"]
            shape(identity, "id version digest")
            require(_digest(identity["digest"]), "ir.rule_digest")
            require(not ({"format", "id", "version"} & ir.keys()), "ir.rule")
            rule = copy.deepcopy({k: v for k, v in ir.items() if k != "ref"})
            fmt = (COMPONENT_FORMAT if domain=="parser.component" else GRAPH_FORMAT if domain=="parser" and ir.get("codec")==GRAPH_CODEC else
                   TAXONOMY_MULTI_FORMAT if domain == "taxonomy" and "modules" in ir else
                   TAXONOMY_MODULE_FORMAT if domain == "taxonomy.module" else
                   CHAIN_RULE_FORMAT if domain=="normalization" and "chain_policy" in ir else f"ares.{domain}/{VERSION}")
            rule.update(format=fmt, id=identity["id"], version=identity["version"])
            if domain in ("parser", "normalization"):
                require(rule["capture_schema"] == VERSION, "ir.capture_schema")
            if domain == "normalization":
                for field in rule["fields"]:
                    require(field["operation"] in TYPES and field.pop("type") == TYPES[field["operation"]], "ir.operation_type")
            require(ref(rule) == identity, "ir.rule_digest")
            source[key].append(rule)
    return RuleSet.from_dict(source)


def validate_bundle(bundle: Json) -> Json:
    """Check closed envelope, bounds, version compatibility and exact source pins.

    The detached return value has no authority; admission must replay frozen examples
    using the Runtime and apply local policy separately.
    """
    try:
        require(len(canonical_json(bundle)) <= MAX_BUNDLE_BYTES, "ir.bounds")
        shape(bundle, "manifest artifact")
        m = bundle["manifest"]
        shape(m, "format bundle_id compiler_version ir_version runtime_version input_schema output_schema rules_digest "
                 "examples_digest validation_digest validator_version artifact_digest limits extensions previous_bundle_id")
        require(m["format"] == MANIFEST_FORMAT and all(m[k] == VERSION for k in (
            "compiler_version", "ir_version", "runtime_version", "input_schema")), "ir.version")
        require(canonical_json(m["limits"]) == canonical_json(LIMITS), "ir.limits")
        require(all(_digest(m[k]) for k in ("bundle_id", "rules_digest", "examples_digest", "validation_digest", "artifact_digest"))
                and _predecessor(m["previous_bundle_id"]), "ir.digest")
        require(content_digest({k: v for k, v in m.items() if k != "bundle_id"}) == m["bundle_id"], "ir.bundle_digest")
        require(content_digest(bundle["artifact"]) == m["artifact_digest"], "ir.artifact_digest")
        rules = _raise_source(bundle["artifact"])
        exts = _extensions(bundle["artifact"])
        require(m["extensions"] == exts and m["validator_version"] == validator_version(rules)
                and m["output_schema"] == (CHAIN_OUTPUT_SCHEMA if exts["normalization"]==CHAIN_EXTENSION else MODULE_OUTPUT_SCHEMA if exts["taxonomy"] == TAXONOMY_EXTENSION else VERSION), "ir.version")
        require(rules.digest == m["rules_digest"], "ir.rules_digest")
        require(canonical_json(_lower(rules)) == canonical_json(bundle["artifact"]), "ir.artifact")
        return copy.deepcopy(bundle)
    except DomainError:
        raise
    except (TypeError, KeyError, ValueError, RecursionError, OverflowError, AttributeError):
        raise DomainError("ir.invalid") from None


def validate_bundle_examples(bundle: Json, examples: list[Json]) -> Json:
    """Verify exact frozen F05 suite and coverage report; not the Rust gate."""
    verified = validate_bundle(bundle)
    manifest = verified["manifest"]
    try:
        require(content_digest(examples) == manifest["examples_digest"], "ir.examples_digest")
        report = validate_rules(_raise_source(verified["artifact"]), examples)
        require(report["passed"], "ir.validation_failed")
        require(content_digest(report) == manifest["validation_digest"], "ir.validation_digest")
        return report
    except DomainError:
        raise
    except (TypeError, KeyError, ValueError, RecursionError, OverflowError, AttributeError):
        raise DomainError("ir.examples_invalid") from None


def compile_bundle(rules: RuleSet, examples: list[Json], *, previous_bundle_id: str | None = None) -> Json:
    """Compile a specific F05 snapshot and frozen suite, not 'latest' or a registry.

    All three domain validators must pass with exact F05 coverage. The manifest
    records that result, but compilation never admits, publishes or activates.
    Inputs retain their supplied array order (including diagnostic order).
    """
    try:
        require(isinstance(rules, RuleSet), "ir.rules")
        require(_predecessor(previous_bundle_id), "ir.previous_bundle")
        rules = RuleSet.from_dict(rules.to_dict())
        examples = copy.deepcopy(examples)
        artifact = _lower(rules)
        report = validate_rules(rules, examples)
        require(report["passed"], "ir.validation_failed")
        manifest = {
            "format": MANIFEST_FORMAT, "compiler_version": VERSION, "ir_version": VERSION,
            "runtime_version": VERSION, "input_schema": VERSION,
            "output_schema": CHAIN_OUTPUT_SCHEMA if _extensions(artifact)["normalization"]==CHAIN_EXTENSION else MODULE_OUTPUT_SCHEMA if "module_definitions" in artifact else VERSION,
            "rules_digest": rules.digest, "examples_digest": report["examples_digest"],
            "validation_digest": content_digest(report), "validator_version": validator_version(rules),
            "artifact_digest": content_digest(artifact), "limits": copy.deepcopy(LIMITS),
            "extensions": _extensions(artifact), "previous_bundle_id": previous_bundle_id,
        }
        manifest["bundle_id"] = content_digest(manifest)
        return validate_bundle({"manifest": manifest, "artifact": artifact})
    except DomainError:
        raise
    except (TypeError, KeyError, ValueError, RecursionError, OverflowError, AttributeError):
        raise DomainError("ir.invalid") from None


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rules", type=Path)
    parser.add_argument("examples", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--previous-bundle-id")
    args = parser.parse_args()
    try:
        rules = RuleSet.from_dict(load_json(args.rules.read_bytes()))
        examples = load_json(args.examples.read_bytes())
        bundle = compile_bundle(rules, examples, previous_bundle_id=args.previous_bundle_id)
        args.output.write_bytes(canonical_json(bundle) + b"\n")
    except (DomainError, ContractError, OSError) as e:
        parser.exit(1, f"Compilation failed: {e if isinstance(e, DomainError) else type(e).__name__}\n")


if __name__ == "__main__":
    main()
