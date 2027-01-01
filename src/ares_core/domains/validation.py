"""Frozen test suites and conservative transitive regression in the local reference."""
from __future__ import annotations

from ..contracts import canonical_json, content_digest
from .pipeline import evaluate, parse, normalize, module_lineage_key
from ..normalization_chain import CHAIN_RULE_FORMAT,CHAIN_OUTPUT_SCHEMA,CHAIN_VALIDATOR_VERSION
from .rules import DomainError, Json, RuleSet, ref, require, shape, token, MODULE_OUTPUT_SCHEMA, TAXONOMY_MULTI_FORMAT

VALIDATOR_VERSION = "1.0.0"
MULTI_VALIDATOR_VERSION = "1.1.0"
GRAPH_VALIDATOR_VERSION = "1.2.0"
CATEGORIES = {"positive", "negative", "boundary"}


def validator_version(rules: RuleSet) -> str:
    rd=rules.to_dict()
    return CHAIN_VALIDATOR_VERSION if any(n["format"]==CHAIN_RULE_FORMAT for n in rd["normalizers"]) else GRAPH_VALIDATOR_VERSION if "parser_components" in rd else MULTI_VALIDATOR_VERSION if "module_definitions" in rd else VALIDATOR_VERSION


def semantic_lineage(event: Json) -> Json:
    """Exact versioned held-out projection; refs validated separately from expected capture facts."""
    paths = {"core." + k: None for k in event["core"]}
    paths.update({(module_lineage_key(m["id"],f) if "definition_ref" in m else "module."+f):m.get("definition_ref") for m in event["modules"] for f in m["fields"]})
    require(set(paths) == set(event["lineage"]), "examples.lineage")
    result = {}
    for key, module_ref in paths.items():
        line = event["lineage"][key]
        shape(line, "parser capture path normalization operation taxonomy" + (" module_definition" if module_ref else "")+(" chain" if event["schema_version"]==CHAIN_OUTPUT_SCHEMA else ""))
        require(all(line[k] == event[k] for k in ("parser", "normalization", "taxonomy")), "examples.lineage")
        result[key] = {k: line[k] for k in ("capture", "path", "operation")}
        if event["schema_version"]==CHAIN_OUTPUT_SCHEMA:result[key]["chain"]=line["chain"]
        if module_ref:
            require(line["module_definition"] == module_ref, "examples.lineage")
            result[key]["module_definition"] = module_ref
    return result


def validate_rules(rules: RuleSet, examples: list[Json]) -> Json:
    """Caller supplies expectations fixed before execution. Every rule needs positives/boundaries;
    each domain must also have a predeclared negative covering its stage. Results contain no RAW.
    A full result projection is compared, not a model's claim. This is not a release authority.
    """
    require(type(examples) is list and 0 < len(examples) <= 256, "examples.invalid")
    require(len(canonical_json(examples)) <= 2 * 1024 * 1024, "examples.invalid")
    checks = []
    rd = rules.to_dict()
    coverage = {r["id"]: set() for domain in ("parsers", "normalizers", "taxonomies") for r in rd[domain]}
    module_coverage = {(t["id"], b["module_ref"]["id"]): set() for t in rd["taxonomies"]
                       if t["format"] == TAXONOMY_MULTI_FORMAT for b in t["modules"]}
    negative_domains = set()
    ids = set()
    for ex in examples:
        shape(ex, "id category raw source scope observation_id expected")
        require(token(ex["id"]) and ex["id"] not in ids and ex["category"] in CATEGORIES, "examples.invalid")
        ids.add(ex["id"])
        expected = ex["expected"]
        require(type(expected) is dict and "outcome" in expected and "diagnostics" in expected, "examples.invalid")
        parsed=parse(rules,ex["raw"],ex["source"]) if "parser_components" in rd else None
        graph=parsed is not None and parsed.get("parser") is not None and any(
            ref(p)==parsed["parser"] and p["codec"]=="component-graph" for p in rd["parsers"])
        if expected["outcome"] == "complete":
            shape(expected, "outcome diagnostics core modules" + (" lineage" if "lineage" in expected else "") + (" parser_captures" if graph else ""))
        else:
            shape(expected, "outcome diagnostics"+(" parser_captures" if graph else ""))
        require((ex["category"] != "positive" or expected["outcome"] == "complete")
                and (ex["category"] != "negative" or expected["outcome"] != "complete"), "examples.invalid")
        actual = evaluate(rules, ex["raw"], ex["scope"], ex["source"], ex["observation_id"])
        projection = {"outcome": actual["outcome"], "diagnostics": actual["diagnostics"]}
        if graph:projection["parser_captures"]=parsed["captures"]
        if actual["event"] is not None:
            projection.update(core=actual["event"]["core"], modules=actual["event"]["modules"])
            if actual["event"]["schema_version"] in (MODULE_OUTPUT_SCHEMA,CHAIN_OUTPUT_SCHEMA) or graph:
                projection["lineage"] = semantic_lineage(actual["event"])
        passed = canonical_json(projection) == canonical_json(expected)
        checks.append({"id": ex["id"], "passed": passed, "outcome": actual["outcome"]})
        if not passed:
            continue
        if actual["event"] is not None:
            for key in ("parser", "normalization", "taxonomy"):
                coverage[actual["event"][key]["id"]].add(ex["category"])
            if actual["event"]["schema_version"] in (MODULE_OUTPUT_SCHEMA,CHAIN_OUTPUT_SCHEMA):
                for module in actual["event"]["modules"]:
                    if "definition_ref" not in module:continue
                    module_coverage[(actual["event"]["taxonomy"]["id"], module["id"])].add(ex["category"])
        elif ex["category"] == "negative":
            outcome = actual["outcome"]
            if outcome in ("unknown_format", "ambiguous_parser", "parser_error"):
                negative_domains.add("parser")
                for p in rd["parsers"]:
                    if p["source"] == ex["source"]:
                        coverage[p["id"]].add("negative")
            elif outcome == "normalization_error":
                negative_domains.add("normalization")
                parsed = parse(rules, ex["raw"], ex["source"])
                for n in rd["normalizers"]:
                    if n["parser"] == parsed.get("parser"):
                        coverage[n["id"]].add("negative")
            elif outcome == "taxonomy_error":
                negative_domains.add("taxonomy")
                normalized = normalize(rules, parse(rules, ex["raw"], ex["source"]))
                for t in rd["taxonomies"]:
                    if t["normalization"] == normalized.get("normalization"):
                        coverage[t["id"]].add("negative")
    complete_coverage = (all(CATEGORIES <= c for c in coverage.values()) and
                         negative_domains == {"parser", "normalization", "taxonomy"} and
                         all({"positive", "boundary"} <= cats for cats in module_coverage.values()))
    result = {"passed": all(c["passed"] for c in checks) and complete_coverage,
              "rules_digest": rules.digest, "examples_digest": content_digest(examples), "validator_version": validator_version(rules),
              "checks": checks, "coverage": {k: sorted(v) for k, v in sorted(coverage.items())},
              "negative_domains": sorted(negative_domains), "coverage_passed": complete_coverage}
    if module_coverage:
        result["module_coverage"] = {t + "/" + m: sorted(v) for (t, m), v in sorted(module_coverage.items())}
    return result


def check_regression(baseline: RuleSet, candidate: RuleSet, frozen_examples: list[Json]) -> Json:
    """Revalidate the entire dependency closure (conservatively all rules/examples).

    No same-version overwrite. Exact changed pins force explicit dependency changes;
    compatible dependency proof without republishing is intentionally not implemented.
    """
    before = {r["id"]: r for rs in baseline.to_dict().values() for r in rs}
    after = {r["id"]: r for rs in candidate.to_dict().values() for r in rs}
    for k in before.keys() & after.keys():
        require(before[k]["version"] != after[k]["version"] or ref(before[k]) == ref(after[k]), "release.immutable")
    changed = sorted(k for k in before.keys() | after.keys() if before.get(k) != after.get(k))
    report = validate_rules(candidate, frozen_examples)
    return {**report, "baseline_digest": baseline.digest, "changed": changed,
            "affected": sorted(before.keys() | after.keys()) if changed else [], "impact_policy": "conservative-full-suite"}
