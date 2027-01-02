"""Run the acceptance suite with a spawn-safe importable main and no skips."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import sys
import unittest

PLAN_FORMAT = "ares.acceptance.plan/1"
REPORT_FORMAT = "ares.acceptance.shard/1"
REPORT_PREFIX = "ARES_ACCEPTANCE_SHARD "


def _flatten(suite):
    for test in suite:
        if isinstance(test, unittest.TestSuite):
            yield from _flatten(test)
        else:
            yield test


def _digest(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=True, sort_keys=True,
                                     separators=(",", ":")).encode()).hexdigest()


def _timing_weights(timing, groups):
    if timing is None:
        return {module: len(group) for module, group in groups.items()}, None
    if (type(timing) is not dict or timing.get("format") != "ares.acceptance.historical-timing/1"
            or type(timing.get("fallback_per_case_ms")) is not int or timing["fallback_per_case_ms"] <= 0
            or type(timing.get("modules")) is not dict):
        raise ValueError("timing_fixture")
    fallback = timing["fallback_per_case_ms"]
    measured = timing["modules"]
    for module, row in measured.items():
        if (type(module) is not str or type(row) is not dict or set(row) != {"cases", "duration_ms"}
                or type(row["cases"]) is not int or row["cases"] <= 0
                or type(row["duration_ms"]) is not int or row["duration_ms"] <= 0):
            raise ValueError("timing_fixture")
    weights = {}
    for module, group in groups.items():
        previous = measured.get(module)
        if previous is None:
            weights[module] = len(group) * fallback
        else:
            # Keep the measured module cost conservatively if its count shrank;
            # estimate newly added cases with max(historical mean, observed p90).
            per_case = max(fallback, (previous["duration_ms"] + previous["cases"] - 1) // previous["cases"])
            weights[module] = previous["duration_ms"] + max(0, len(group) - previous["cases"]) * per_case
    return weights, _digest(timing)


def partition(suite, count, *, timing=None):
    """Deterministic weighted whole-module partition of exact discovery.

    All cases from the same canonical unittest module stay together, preserving
    module/class fixture affinity. Original discovery order is retained within
    a shard. A repeated imported-class case is removed only if it is the exact
    same standard unittest class/method and identical untouched instance state.
    Ambiguous duplicate IDs fail closed. Every unique test ID is retained.
    """
    if type(count) is not int or count < 2:
        raise ValueError("shard_count")
    discovered = list(_flatten(suite))
    tests, prior = [], {}
    for t in discovered:
        ident = t.id()
        if ident in prior:
            old = prior[ident]
            # Typical unittest discovery repeats a TestCase imported by a
            # second module. Never collapse parameterized/custom instances.
            if (not isinstance(t, unittest.TestCase) or type(t) is not type(old)
                    or type(t).__init__ is not unittest.TestCase.__init__
                    or t._testMethodName != old._testMethodName or vars(t) != vars(old)):
                raise ValueError("ambiguous_duplicate_test_id")
            continue
        prior[ident] = t
        tests.append(t)
    groups = defaultdict(list)
    for t in tests:
        groups[type(t).__module__].append(t)
    if count > len(groups):
        raise ValueError("shard_count_exceeds_modules")
    sizes = [0] * count
    work = [0] * count
    weights, timing_digest = _timing_weights(timing, groups)
    assignment = {}
    for module, group in sorted(groups.items(), key=lambda row: (-weights[row[0]], -len(row[1]), row[0])):
        i = min(range(count), key=lambda x: (work[x], sizes[x], x))
        assignment[module] = i
        sizes[i] += len(group)
        work[i] += weights[module]
    shards = [[] for _ in range(count)]
    for t in tests:
        shards[assignment[type(t).__module__]].append(t)
    expected = Counter(t.id() for t in tests)
    actual = Counter(t.id() for shard in shards for t in shard)
    seen = set()
    plan_rows = []
    for i, shard in enumerate(shards):
        ids = [t.id() for t in shard]
        if not ids or seen.intersection(ids):
            raise ValueError("shard_overlap_or_empty")
        seen.update(ids)
        plan_rows.append({"index": i, "count": len(ids),
                          "modules": sorted(m for m, k in assignment.items() if k == i),
                          "estimated_ms": work[i] if timing_digest else None,
                          "selection_digest": _digest(ids)})
    if actual != expected or sum(sizes) != len(tests) or sizes != [len(s) for s in shards]:
        raise ValueError("shard_coverage")
    plan = {"format": PLAN_FORMAT, "total": len(tests), "unique_ids": len(expected),
            "discovered_total": len(discovered), "duplicate_occurrences": len(discovered) - len(tests),
            "timing_digest": timing_digest, "shards": plan_rows}
    plan["digest"] = _digest(plan)
    return plan, shards


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pattern", default="test*.py")
    parser.add_argument("--expect-count", type=int, help="Require the declared partition test count")
    parser.add_argument("--class", dest="class_name", help="Exact unittest class name for an explicitly selected suite")
    parser.add_argument("--shard-count", type=int, help="Total deterministic independent shards")
    parser.add_argument("--shard-index", type=int, help="Zero-based shard index")
    parser.add_argument("--plan-only", action="store_true", help="Print complete partition metadata without running tests")
    args = parser.parse_args(argv)
    if args.expect_count is not None and args.expect_count <= 0:
        parser.error("--expect-count must be positive")
    if args.shard_count is None and (args.shard_index is not None or args.plan_only):
        parser.error("--shard-count is required")
    if args.shard_count is not None and (args.shard_count < 2 or
            (not args.plan_only and args.shard_index is None) or
            (args.shard_index is not None and not 0 <= args.shard_index < args.shard_count)):
        parser.error("invalid shard selection")
    if args.plan_only and (args.shard_index is not None or args.expect_count is not None):
        parser.error("--plan-only describes the entire partition")
    loader = unittest.TestLoader()
    suite = loader.discover("tests", pattern=args.pattern)
    if loader.errors:
        # Never treat a failed import as an executable partition case.
        for error in loader.errors:
            print(error, file=sys.stderr)
        return 1
    if args.class_name is not None:
        if args.shard_count is not None or not args.class_name.isidentifier():
            parser.error("--class requires an explicitly selected unsharded suite")
        matches = [t for t in _flatten(suite) if type(t).__name__ == args.class_name]
        if not matches or len({type(t) for t in matches}) != 1:
            print("Container acceptance class missing or ambiguous.", file=sys.stderr)
            return 1
        suite = unittest.TestSuite(matches)
    plan = None
    if args.shard_count is not None:
        try:
            timing_file = Path("tests/acceptance-timing.json")
            timing = json.loads(timing_file.read_text()) if args.pattern == "test*.py" and timing_file.is_file() else None
            plan, shards = partition(suite, args.shard_count, timing=timing)
        except ValueError as exc:
            print(f"Container acceptance invalid partition: {exc}.", file=sys.stderr)
            return 1
        if args.plan_only:
            print(json.dumps(plan, sort_keys=True))
            return 0
        suite = unittest.TestSuite(shards[args.shard_index])
    planned = suite.countTestCases()
    if planned == 0:
        print("Container acceptance found no tests.", file=sys.stderr)
        return 1
    if args.expect_count is not None and planned != args.expect_count:
        print(f"Container acceptance count mismatch: planned {planned}, expected {args.expect_count}.", file=sys.stderr)
        return 1
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if result.skipped:
        print("Container acceptance cannot skip tests:", result.skipped, file=sys.stderr)
    passed = result.wasSuccessful() and not result.skipped and result.testsRun == planned
    if plan is not None and passed:
        row = plan["shards"][args.shard_index]
        report = {"format": REPORT_FORMAT, "plan_digest": plan["digest"],
                  "shard_index": args.shard_index, "shard_count": args.shard_count,
                  "total": plan["total"], "unique_ids": plan["unique_ids"],
                  "discovered_total": plan["discovered_total"], "duplicate_occurrences": plan["duplicate_occurrences"],
                  "shard_counts": [r["count"] for r in plan["shards"]],
                  "timing_digest": plan["timing_digest"], "estimated_ms": [r["estimated_ms"] for r in plan["shards"]],
                  "selection_digests": [r["selection_digest"] for r in plan["shards"]],
                  "planned": planned, "tests_run": result.testsRun, "skipped": len(result.skipped),
                  "selection_digest": row["selection_digest"]}
        print(REPORT_PREFIX + json.dumps(report, sort_keys=True), flush=True)
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
