"""Run the acceptance suite with a spawn-safe importable main and no skips."""
import argparse
import sys
import unittest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pattern", default="test*.py")
    parser.add_argument("--expect-count", type=int, help="Require the declared partition test count")
    args = parser.parse_args(argv)
    if args.expect_count is not None and args.expect_count <= 0:
        parser.error("--expect-count must be positive")
    suite = unittest.defaultTestLoader.discover("tests", pattern=args.pattern)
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
    return 0 if result.wasSuccessful() and not result.skipped and result.testsRun == planned else 1


if __name__ == "__main__":
    raise SystemExit(main())
