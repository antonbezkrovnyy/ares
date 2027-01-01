"""F05 deterministic local domain acceptance checks, never real audit data."""
import copy
import json
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4

from jsonschema import Draft202012Validator

from ares_core.domains import (DomainError, DomainTools, RuleSet, SOURCE, baseline_examples, baseline_record,
                              baseline_rules, check_regression, demo_examples, demo_record, demo_rules, demo_scope,
                              evaluate, parse, ref, validate_rules)
from ares_core.engine import AgentEngine
from ares_core.engine_fixture import FixturePolicy, ScriptedGateway
from ares_core.engine_types import Decision, ToolCall
from ares_core.state import SQLiteStateStore


def uid():
    return str(uuid4())


def run(rules, raw, scope=None, source=SOURCE):
    return evaluate(rules, raw, scope or demo_scope(), source, baseline_examples()[0]["observation_id"])


def rebind(data):
    n = data["normalizers"][0]
    n["parser"] = ref(data["parsers"][0])
    data["taxonomies"][0]["normalization"] = ref(n)
    return RuleSet.from_dict(data)


class DomainTests(unittest.TestCase):
    def test_f01_exact_baseline_and_frozen_suites(self):
        self.assertEqual(baseline_record(), "2026-03-10T13:15:00+03:00 user=demo-7 op=read object=doc-12 bytes=2048")
        for rules, examples in ((baseline_rules(), baseline_examples()), (demo_rules(), demo_examples())):
            report = validate_rules(rules, examples)
            self.assertTrue(report["passed"])
            self.assertTrue(all(c["passed"] for c in report["checks"]))
            self.assertTrue(all(c == ["boundary", "negative", "positive"] for c in report["coverage"].values()))

    def test_schema_and_static_fixtures(self):
        base = Path(__file__).parents[1] / "schemas" / "f05"
        schema = json.loads((base / "rules.schema.json").read_text())
        Draft202012Validator.check_schema(schema)
        for prefix, rules, examples in (("baseline", baseline_rules(), baseline_examples()), ("json", demo_rules(), demo_examples())):
            stored_rules = json.loads((base / "fixtures" / f"{prefix}-rules.json").read_text())
            stored_examples = json.loads((base / "fixtures" / f"{prefix}-examples.json").read_text())
            Draft202012Validator(schema).validate(stored_rules)
            self.assertEqual(stored_rules, rules.to_dict())
            self.assertEqual(stored_examples, examples)
            self.assertTrue(validate_rules(RuleSet.from_dict(stored_rules), stored_examples)["passed"])

    def test_parser_overlap_is_order_independent(self):
        data = baseline_rules().to_dict()
        other = copy.deepcopy(data["parsers"][0]); other["id"] += ".overlap"
        data["parsers"].append(other)
        for order in (data["parsers"], data["parsers"][::-1]):
            data["parsers"] = order
            result = run(RuleSet.from_dict(data), baseline_record())
            self.assertEqual(result["outcome"], "ambiguous_parser")
            self.assertIsNone(result["event"])
            self.assertEqual(len(result["matched_parsers"]), 2)

    def test_resource_error_cannot_prove_unique(self):
        data = baseline_rules().to_dict()
        other = copy.deepcopy(data["parsers"][0]); other["id"] += ".small"; other["max_bytes"] = 5
        data["parsers"].append(other)
        result = run(RuleSet.from_dict(data), baseline_record())
        self.assertEqual(result["outcome"], "parser_error")
        self.assertEqual(len(result["matched_parsers"]), 1)
        self.assertIsNone(result["event"])

    def test_no_partial_or_duplicate_fields(self):
        for raw in (baseline_record() + " more=x", baseline_record() + "\n", baseline_record() + " bytes=2",
                    baseline_record().replace(" op=read", "  op=read"), baseline_record(bytes=None)):
            self.assertEqual(run(baseline_rules(), raw)["outcome"], "unknown_format")
        for raw in (demo_record() + "{}", demo_record().replace('"bytes":"2048"', '"bytes":"2048","bytes":"1"'),
                    demo_record(extra="not permitted")):
            self.assertEqual(run(demo_rules(), raw)["outcome"], "unknown_format")

    def test_missing_null_empty_zero_and_overflow_distinct(self):
        cases = [(None, "null"), ("", "empty"), (0, "type"), ("-1", "range"), ("9007199254740992", "range"), ("abc", "invalid")]
        for value, why in cases:
            result = run(demo_rules(), demo_record(bytes=value))
            self.assertEqual(result["diagnostics"], ["normalization.size_bytes." + why]); self.assertIsNone(result["event"])
        zero = run(demo_rules(), demo_record(bytes="0"))
        self.assertEqual(zero["event"]["modules"][0]["fields"]["size"], 0)
        row = json.loads(demo_record()); del row["user"]
        result = run(demo_rules(), json.dumps(row)); self.assertEqual(result["outcome"], "taxonomy_error")
        self.assertIn("normalization.actor.missing", result["diagnostics"])

    def test_timestamp_offset_and_invalid_time(self):
        for stamp in ("2026-03-10T10:15:00Z", "2026-03-10T09:15:00-01:00", "2026-03-10T13:15:00+03:00"):
            self.assertEqual(run(baseline_rules(), baseline_record(timestamp=stamp))["event"]["core"]["event_time"], "2026-03-10T10:15:00Z")
        for stamp in ("2026-03-10T10:15:00", "2026-02-30T10:15:00Z", "2026-03-10T10:15:00+02:99", "2026-03-10T10:15:00-00:00"):
            self.assertEqual(run(baseline_rules(), baseline_record(timestamp=stamp))["outcome"], "normalization_error")

    def test_lineage_scope_and_exact_versions(self):
        rules = baseline_rules(); a = run(rules, baseline_record())["event"]
        b = run(rules, baseline_record(), {**demo_scope(), "tenant_id": uid()})["event"]
        self.assertNotEqual(a["scope"], b["scope"])
        self.assertEqual(a["core"], b["core"])
        for line in a["lineage"].values():
            for domain in ("parser", "normalization", "taxonomy"):
                self.assertEqual(line[domain], a[domain])
            self.assertTrue(line["path"].startswith("token:"))
        self.assertEqual(a["rules_digest"], rules.digest)
        with self.assertRaises(DomainError): run(rules, baseline_record(), {"tenant_id": "invalid"})

    def test_mutation_is_detached_and_wrong_dependency_rejected(self):
        rules = baseline_rules(); original = rules.digest
        data = rules.to_dict(); data["parsers"][0]["version"] = "2.0.0"
        self.assertEqual(rules.digest, original)
        with self.assertRaisesRegex(DomainError, "dependency.parser"):
            RuleSet.from_dict(data)
        data["normalizers"][0]["version"] = "2.0.0"; data["taxonomies"][0]["version"] = "2.0.0"
        new = rebind(data)
        self.assertNotEqual(new.digest, original)
        self.assertTrue(check_regression(rules, new, baseline_examples())["passed"])

    def test_regression_blocks_semantic_change_and_version_reuse(self):
        old = baseline_rules(); data = old.to_dict()
        n = data["normalizers"][0]; t = data["taxonomies"][0]
        next(f for f in n["fields"] if f["name"] == "document")["capture"] = "user"
        same_version = rebind(data)
        with self.assertRaisesRegex(DomainError, "release.immutable"):
            check_regression(old, same_version, baseline_examples())
        n["version"] = t["version"] = "2.0.0"
        report = check_regression(old, rebind(data), baseline_examples())
        self.assertFalse(report["passed"])
        self.assertEqual(len(report["affected"]), 3)

    def test_unresolved_capture_and_conflicting_transforms(self):
        data = baseline_rules().to_dict(); data["normalizers"][0]["fields"][0]["capture"] = "not-there"
        with self.assertRaisesRegex(DomainError, "dependency.capture"):
            rebind(data)
        data = baseline_rules().to_dict(); data["normalizers"][0]["fields"].append(data["normalizers"][0]["fields"][0])
        with self.assertRaisesRegex(DomainError, "rule.duplicate_field"):
            rebind(data)

    def test_all_example_categories_required_and_wrong_expectation_fails(self):
        rules = baseline_rules(); examples = baseline_examples()
        self.assertFalse(validate_rules(rules, [e for e in examples if e["category"] != "negative"])["passed"])
        self.assertFalse(validate_rules(rules, [e for e in examples if e["category"] != "boundary"])["passed"])
        examples[0]["expected"]["modules"][0]["fields"]["size"] = 100
        self.assertFalse(validate_rules(rules, examples)["passed"])

    def test_unknown_fields_and_unsupported_ops_rejected_before_execution(self):
        data = baseline_rules().to_dict(); data["parsers"][0]["extraction_graph"] = {"cycle": "self"}
        with self.assertRaises(DomainError): RuleSet.from_dict(data)
        data = baseline_rules().to_dict(); data["normalizers"][0]["fields"][0]["operation"] = "arbitrary-code"
        with self.assertRaises(DomainError): RuleSet.from_dict(data)

    def test_f03_real_owner_validation_all_three_domains(self):
        scope = demo_scope(); rules = baseline_rules(); examples = baseline_examples()
        with tempfile.TemporaryDirectory() as path:
            db = SQLiteStateStore(path + "/core.db")
            self.addCleanup(db.close)
            s = db.session(scope, uid()); policy = FixturePolicy(scope); policy.permissions |= {"tool.validate"}
            for owner, group in (("parser", "parsers"), ("normalization", "normalizers"), ("taxonomy", "taxonomies")):
                domain = DomainTools(scope, owner, rules.to_dict()[group][0]["id"], rules, examples)
                task = s.create_task(uid(), owner_domain=owner, kind="validate_rule", operation_id=uid(),
                                     goal_criteria=domain.goal_criteria, input_refs=domain.task_inputs)
                tid = task["task_id"]; aid = uid()
                task = s.transition_task(tid, "READY", expected_revision=task["revision"], operation_id=uid())
                task = s.start_attempt(tid, aid, expected_revision=task["revision"], operation_id=uid())
                gw = ScriptedGateway([Decision.tools(ToolCall("validate.rule", {})), Decision.finish(domain.candidate_ref)])
                result = AgentEngine(s, domain, gw, policy=policy).run(tid, aid, task["current_epoch"])
                self.assertEqual((result.state, result.model_calls, result.tool_calls), ("SUCCEEDED", 2, 1))
                self.assertEqual(result.evidence_refs[0]["entity"]["kind"], "validation_report")
                self.assertNotIn("demo-7", json.dumps(s.get_checkpoint(tid)))
                self.assertFalse(domain.validate({**task, "goal_criteria": {}}, domain.candidate_ref).passed)


if __name__ == "__main__":
    unittest.main()
