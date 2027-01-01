"""Run the acceptance suite with a spawn-safe importable main and no skips."""
import argparse
import sys
import unittest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pattern", default="test*.py")
    args = parser.parse_args(argv)
    suite = unittest.defaultTestLoader.discover("tests", pattern=args.pattern)
    if suite.countTestCases() == 0:
        print("Container acceptance found no tests.", file=sys.stderr)
        return 1
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if result.skipped:
        print("Container acceptance cannot skip tests:", result.skipped, file=sys.stderr)
    return 0 if result.wasSuccessful() and not result.skipped else 1


if __name__ == "__main__":
    raise SystemExit(main())
