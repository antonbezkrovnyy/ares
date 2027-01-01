"""Frozen test suites and conservative transitive regression in the local reference."""
from __future__ import annotations

from ..contracts import canonical_json, content_digest
from .pipeline import evaluate, parse, normalize
from .rules import DomainError, Json, RuleSet, ref, require, shape, token

VALIDATOR_VERSION = "1.0.0"
CATEGORIES = {"positive", "negative", "boundary"}


def validate_rules(rules: RuleSet, examples: list[Json]) -> Json:
    """Caller supplies expectations fixed before execution. Every rule needs positives/boundaries;
    each domain must also have a predeclared negative covering its stage. Results contain no RAW.
    A full result projection is compared, not a model's claim. This is not a release authority.
    """
    require(type(examples) is list and 0 < len(examples) <= 256, "examples.invalid")
    require(len(canonical_json(examples)) <= 2 * 1024 * 1024, "examples.invalid")
    checks = []
    rd = rules.to_dict()
    coverage = {r["id"]: set() for rs in rd.values() for r in rs}
    negative_domains = set()
    ids = set()
    for ex in examples:
        shape(ex, "id category raw source scope observation_id expected")
        require(token(ex["id"]) and ex["id"] not in ids and ex["category"] in CATEGORIES, "examples.invalid")
        ids.add(ex["id"])
        expected = ex["expected"]
        require(type(expected) is dict and "outcome" in expected and "diagnostics" in expected, "examples.invalid")
        if expected["outcome"] == "complete":
            shape(expected, "outcome diagnostics core modules")
        else:
            shape(expected, "outcome diagnostics")
        require((ex["category"] != "positive" or expected["outcome"] == "complete")
                and (ex["category"] != "negative" or expected["outcome"] != "complete"), "examples.invalid")
        actual = evaluate(rules, ex["raw"], ex["scope"], ex["source"], ex["observation_id"])
        projection = {"outcome": actual["outcome"], "diagnostics": actual["diagnostics"]}
        if actual["event"] is not None:
            projection.update(core=actual["event"]["core"], modules=actual["event"]["modules"])
        passed = canonical_json(projection) == canonical_json(expected)
        checks.append({"id": ex["id"], "passed": passed, "outcome": actual["outcome"]})
        if not passed:
            continue
        if actual["event"] is not None:
            for key in ("parser", "normalization", "taxonomy"):
                coverage[actual["event"][key]["id"]].add(ex["category"])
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
                         negative_domains == {"parser", "normalization", "taxonomy"})
    return {"passed": all(c["passed"] for c in checks) and complete_coverage,
            "rules_digest": rules.digest, "examples_digest": content_digest(examples), "validator_version": VALIDATOR_VERSION,
            "checks": checks, "coverage": {k: sorted(v) for k, v in sorted(coverage.items())},
            "negative_domains": sorted(negative_domains), "coverage_passed": complete_coverage}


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
