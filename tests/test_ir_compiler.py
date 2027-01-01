"""F07 compiler tests; Runtime execution belongs to independent gate tests."""
import copy
import json
from pathlib import Path
import unittest

from jsonschema import Draft202012Validator

from ares_core.compiler import compile_bundle, validate_bundle, validate_bundle_examples
from ares_core.contracts import canonical_json, content_digest
from ares_core.domains.examples import baseline_rules, baseline_examples, demo_rules, demo_examples
from ares_core.domains.rules import DomainError, RuleSet, ref


ROOT = Path(__file__).resolve().parents[1]


def rehash(bundle):
    m = bundle["manifest"]
    m["artifact_digest"] = content_digest(bundle["artifact"])
    m["bundle_id"] = content_digest({k: v for k, v in m.items() if k != "bundle_id"})


class CompilerTests(unittest.TestCase):
    def test_deterministic_exact_fixtures(self):
        schema = json.loads((ROOT / "schemas/f07/ir.bundle.schema.json").read_text())
        Draft202012Validator.check_schema(schema)
        validator = Draft202012Validator(schema)
        for name, rules, examples in (("baseline", baseline_rules(), baseline_examples()),
                                      ("json", demo_rules(), demo_examples())):
            with self.subTest(name=name):
                a = compile_bundle(rules, examples)
                b = compile_bundle(RuleSet.from_dict(rules.to_dict()), copy.deepcopy(examples))
                self.assertEqual(canonical_json(a), canonical_json(b))
                self.assertEqual(a, json.loads((ROOT / f"schemas/f07/fixtures/{name}-bundle.json").read_text()))
                validator.validate(a)
                self.assertEqual(a["manifest"]["rules_digest"], rules.digest)
                self.assertTrue(validate_bundle_examples(a, examples)["passed"])

    def test_detached_untrusted_input(self):
        rules, examples = baseline_rules(), baseline_examples()
        bundle = compile_bundle(rules, examples)
        detached = validate_bundle(bundle)
        detached["artifact"]["parsers"][0]["codec"] = "bogus"
        examples[0]["raw"] = "changed"
        self.assertEqual(bundle["artifact"]["parsers"][0]["codec"], "ordered-kv")
        self.assertEqual(rules.to_dict()["parsers"][0]["codec"], "ordered-kv")
        with self.assertRaisesRegex(DomainError, "ir.examples_digest"):
            validate_bundle_examples(bundle, examples)

    def test_binding_every_manifest_field(self):
        b = compile_bundle(baseline_rules(), baseline_examples())
        for key, value in (("compiler_version", "0.0.1"), ("rules_digest", "a"*64),
                           ("examples_digest", "a"*64), ("validation_digest", "a"*64),
                           ("previous_bundle_id", "a"*64)):
            with self.subTest(key=key):
                changed = copy.deepcopy(b)
                changed["manifest"][key] = value
                with self.assertRaises(DomainError):
                    validate_bundle(changed)

        forged_report = copy.deepcopy(b)
        forged_report["manifest"]["validation_digest"] = "a"*64
        rehash(forged_report)
        with self.assertRaisesRegex(DomainError, "ir.validation_digest"):
            validate_bundle_examples(forged_report, baseline_examples())

    def test_previous_identity_binds_manifest_without_changing_artifact(self):
        a = compile_bundle(baseline_rules(), baseline_examples())
        b = compile_bundle(baseline_rules(), baseline_examples(), previous_bundle_id=a["manifest"]["bundle_id"])
        self.assertEqual(a["artifact"], b["artifact"])
        self.assertEqual(a["manifest"]["artifact_digest"], b["manifest"]["artifact_digest"])
        self.assertNotEqual(a["manifest"]["bundle_id"], b["manifest"]["bundle_id"])
        self.assertEqual(b["manifest"]["previous_bundle_id"], a["manifest"]["bundle_id"])

    def test_closed_operations_even_if_attacker_rehashes(self):
        original = compile_bundle(baseline_rules(), baseline_examples())
        for key, val in (("operation", "shell"), ("type", "boolean"), ("unexpected", True)):
            with self.subTest(key=key):
                bad = copy.deepcopy(original)
                bad["artifact"]["normalizers"][0]["fields"][0][key] = val
                rehash(bad)
                with self.assertRaises(DomainError):
                    validate_bundle(bad)

    def test_payload_mutation_and_exact_dependency_pin(self):
        b = compile_bundle(baseline_rules(), baseline_examples())
        b["artifact"]["parsers"][0]["max_bytes"] = 12
        with self.assertRaisesRegex(DomainError, "ir.artifact_digest"):
            validate_bundle(b)
        rehash(b)
        with self.assertRaisesRegex(DomainError, "ir.rule_digest"):
            validate_bundle(b)

        source = baseline_rules().to_dict()
        source["normalizers"][0]["parser"]["digest"] = "a"*64
        with self.assertRaisesRegex(DomainError, "dependency.parser"):
            RuleSet.from_dict(source)

    def test_missing_coverage_and_failed_expectations(self):
        rules, examples = baseline_rules(), baseline_examples()
        with self.assertRaisesRegex(DomainError, "ir.validation_failed"):
            compile_bundle(rules, [e for e in examples if e["category"] != "boundary"])
        with self.assertRaisesRegex(DomainError, "ir.validation_failed"):
            compile_bundle(rules, [e for e in examples if e["expected"]["outcome"] != "taxonomy_error"])
        examples[0]["expected"]["modules"][0]["fields"]["size"] = 512
        with self.assertRaisesRegex(DomainError, "ir.validation_failed"):
            compile_bundle(rules, examples)

    def test_unsupported_capture_schema(self):
        s = baseline_rules().to_dict()
        p, n, t = (s[k][0] for k in ("parsers", "normalizers", "taxonomies"))
        p["capture_schema"] = n["capture_schema"] = "2.0.0"
        n["parser"] = ref(p)
        t["normalization"] = ref(n)
        with self.assertRaisesRegex(DomainError, "ir.capture_schema"):
            compile_bundle(RuleSet.from_dict(s), baseline_examples())

    def test_invalid_dependency_coverage(self):
        s = baseline_rules().to_dict()
        extra = copy.deepcopy(s["parsers"][0])
        extra.update(id="uncovered.parser", source="uncovered.source")
        s["parsers"].append(extra)
        with self.assertRaisesRegex(DomainError, "ir.validation_failed"):
            compile_bundle(RuleSet.from_dict(s), baseline_examples())

    def test_invalid_shapes(self):
        valid = compile_bundle(baseline_rules(), baseline_examples())
        for change in (None, [], {}, {"manifest": valid["manifest"], "artifact": None}):
            with self.assertRaises(DomainError):
                validate_bundle(change)
        with self.assertRaises(DomainError):
            compile_bundle(baseline_rules(), [])

    def test_combined_snapshot_both_codecs(self):
        kv, js = baseline_rules().to_dict(), demo_rules().to_dict()
        all_rules = RuleSet.from_dict({k: kv[k] + js[k] for k in kv})
        # Repeated IDs across independent suites are intentionally renamed before freezing.
        examples = baseline_examples() + [{**ex, "id": "json." + ex["id"]} for ex in demo_examples()]
        # For the JSON malformed record, mixed-codec matcher produces no_match,
        # not decode; declare the combined suite's expectation independently.
        for e in examples:
            if e["id"] == "json.trailing":
                e["expected"]["diagnostics"] = ["parser.no_match"]
        bundle = compile_bundle(all_rules, examples)
        self.assertEqual(len(bundle["artifact"]["parsers"]), 2)
        self.assertTrue(validate_bundle_examples(bundle, examples)["passed"])


if __name__ == "__main__":
    unittest.main()
