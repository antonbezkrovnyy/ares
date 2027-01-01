import json
from pathlib import Path
import tempfile
import unittest

from ares_core.bundle_registry import BundleError, BundleRegistry
from ares_core.contracts import content_digest, digest_bytes
from ares_core.domains import RuleSet, SOURCE, baseline_examples, baseline_rules, demo_scope
from ares_core.rules_export import ExportPolicy, export_rules
from test_bundle_registry import passing_report


class RulesExportTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name) / "exports"
        self.scope = demo_scope()
        self.registry = BundleRegistry(Path(tmp.name) / "registry.sqlite", passing_report)
        self.examples_digest = self.registry.freeze_examples(self.scope, SOURCE, baseline_examples())
        self.pin = self.registry.admit(self.scope, SOURCE, baseline_rules(), self.examples_digest)
        self.policy = ExportPolicy(self.scope, SOURCE, baseline_rules().digest, self.examples_digest)
        self.registry.activate(self.scope, SOURCE, self.pin["bundle_id"], None, "first")

    def test_read_export_digests_and_no_llm_or_execution(self):
        self.registry = BundleRegistry(self.registry.path, lambda *_: self.fail("Export must not invoke gate"), mode="read_export")
        with self.assertRaisesRegex(BundleError, "registry.read_only"):
            self.registry.freeze_examples(self.scope, SOURCE, baseline_examples())
        result = export_rules(self.registry, self.pin, self.policy, self.directory)
        self.assertEqual(result, export_rules(self.registry, self.pin, self.policy, self.directory))
        self.assertEqual(1, len(list(self.directory.iterdir())))
        data = Path(result["path"]).read_bytes()
        self.assertEqual(result["digest"], digest_bytes(data))
        content = json.loads(data)
        manifest = content["manifest"]
        self.assertEqual(result["export_id"], manifest.pop("export_id"))
        self.assertEqual(result["export_id"], content_digest(manifest))
        self.assertEqual(set(content), {"manifest", "source_rules", "control_examples",
                                       "format_guide", "validation_summary"})
        for name, digest in manifest["objects"].items():
            self.assertEqual(digest, content_digest(content[name]))
        self.assertEqual(baseline_rules().digest, RuleSet.from_dict(content["source_rules"]).digest)
        self.assertEqual({"positive", "negative", "boundary"},
                         {e["category"] for e in content["control_examples"]})
        self.assertEqual(baseline_examples(), content["control_examples"])
        self.assertEqual(2, len(manifest["dependencies"]))
        self.assertNotIn("raw", content["validation_summary"])

    def test_policy_denied_exact_digests_scope_mode_before_file_effect(self):
        for policy in (ExportPolicy(self.scope, SOURCE, "0" * 64, self.examples_digest),
                       ExportPolicy(self.scope, SOURCE, baseline_rules().digest, "0" * 64),
                       ExportPolicy(dict(self.scope, tenant_id="00000000-0000-4000-8000-000000000019"), SOURCE,
                                    baseline_rules().digest, self.examples_digest),
                       ExportPolicy(self.scope, SOURCE, baseline_rules().digest, self.examples_digest, "denied")):
            with self.subTest(policy=policy):
                with self.assertRaisesRegex(BundleError, "export.policy"):
                    export_rules(self.registry, self.pin, policy, self.directory)
                self.assertFalse(self.directory.exists())

    def test_existing_wrong_file_not_overwritten_or_partially_published(self):
        result = export_rules(self.registry, self.pin, self.policy, self.directory)
        path = Path(result["path"])
        path.write_bytes(b"partial")
        with self.assertRaisesRegex(BundleError, "export.conflict"):
            export_rules(self.registry, self.pin, self.policy, self.directory)
        self.assertEqual(b"partial", path.read_bytes())
        self.assertEqual(1, len(list(self.directory.iterdir())))
