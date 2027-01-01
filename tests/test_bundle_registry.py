from concurrent.futures import ThreadPoolExecutor
import sqlite3
import tempfile
import unittest
from pathlib import Path

from ares_core.bundle_registry import BundleError, BundleRegistry
from ares_core.domains import SOURCE, RuleSet, baseline_examples, baseline_rules, demo_scope, ref
from ares_core.f07_pilot import RustRuntime, runtime_binary


def revised(version):
    rules = baseline_rules().to_dict()
    p, n, t = (rules[k][0] for k in ("parsers", "normalizers", "taxonomies"))
    p["version"] = n["version"] = t["version"] = version
    n["parser"] = ref(p)
    t["normalization"] = ref(n)
    return RuleSet.from_dict(rules)


# Unit-test seam: a trusted gate adapter is injected; the real-Rust tests below
# separately verify admission through the actual executable.
def passing_report(bundle, examples):
    m = bundle["manifest"]
    return {"format": "ares.ir.gate/1.0.0", "passed": True,
            **{k: m[k] for k in ("bundle_id", "artifact_digest", "examples_digest", "runtime_version")},
            "checks": [{"id": ex["id"], "category": ex["category"], "passed": True,
                        "expected": ex["expected"], "actual": ex["expected"]} for ex in examples]}


class BundleRegistryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "registry.sqlite"
        self.scope = demo_scope()
        self.registry = BundleRegistry(self.path, passing_report)
        self.examples = baseline_examples()
        self.digest = self.registry.freeze_examples(self.scope, SOURCE, self.examples)
        self.first = self.registry.admit(self.scope, SOURCE, baseline_rules(), self.digest)

    def activate(self, pin, previous, op):
        return self.registry.activate(self.scope, SOURCE, pin["bundle_id"], previous, op)

    def test_frozen_gate_no_active_effect_and_scoped_pins(self):
        with self.assertRaisesRegex(BundleError, "activation.none"):
            self.registry.pin(self.scope, SOURCE)
        self.examples[0]["raw"] = "changed after freeze"
        self.assertEqual(baseline_examples(), self.registry.evidence(self.first)["examples"])
        self.assertEqual(self.first, self.registry.admit(self.scope, SOURCE, baseline_rules(), self.digest))
        self.activate(self.first, None, "first")
        other = dict(self.scope, tenant_id="00000000-0000-4000-8000-000000000099")
        with self.assertRaises(BundleError):
            self.registry.artifact(dict(self.first, scope=other))
        with self.assertRaisesRegex(BundleError, "pin.invalid"):
            self.registry.artifact(dict(self.first, artifact_digest="0" * 64))
        with self.assertRaisesRegex(BundleError, "examples.not_frozen"):
            self.registry.admit(self.scope, SOURCE, baseline_rules(), "0" * 64)

    def test_cas_concurrent_retries_and_rollback_preserve_pins(self):
        self.activate(self.first, None, "activate-1")
        old = self.first["bundle_id"]
        candidates = [self.registry.admit(self.scope, SOURCE, revised(v), self.digest, old)
                      for v in ("1.1.0", "1.2.0")]
        def attempt(pair):
            i, candidate = pair
            try:
                self.activate(candidate, old, f"activate-{i + 2}")
                return candidate
            except BundleError as e:
                self.assertEqual("activation.cas", str(e))
                return None
        with ThreadPoolExecutor(2) as pool:
            outcomes = list(pool.map(attempt, enumerate(candidates)))
        self.assertEqual(1, sum(x is not None for x in outcomes))
        winner = next(x for x in outcomes if x is not None)
        index = outcomes.index(winner)
        # Simulate lost ack by reopening registry and retrying same operation.
        self.registry = BundleRegistry(self.path, passing_report)
        self.assertEqual(winner, self.registry.pin(self.scope, SOURCE))
        self.assertEqual(winner, self.activate(winner, old, f"activate-{index + 2}"))
        with self.assertRaisesRegex(BundleError, "operation.conflict"):
            self.activate(self.first, None, f"activate-{index + 2}")
        self.assertEqual(self.first, self.registry.rollback(self.scope, SOURCE, old, winner["bundle_id"], "rollback"))
        self.assertEqual(self.first, self.registry.pin(self.scope, SOURCE))
        self.assertEqual(winner["bundle_id"], self.registry.artifact(winner)["manifest"]["bundle_id"])
        self.assertEqual(winner, self.activate(winner, old, f"activate-{index + 2}"))
        self.assertEqual(self.first, self.registry.pin(self.scope, SOURCE))
        self.assertEqual(old, self.registry.artifact(self.first)["manifest"]["bundle_id"])

    def test_gate_digest_report_and_suite_mismatch_never_replace_previous(self):
        self.activate(self.first, None, "first")
        old = self.first["bundle_id"]
        for mutation in ("artifact_digest", "runtime_version", "actual", "missing_check"):
            def corrupt(bundle, examples):
                report = passing_report(bundle, examples)
                if mutation == "actual":
                    report["checks"][0]["actual"] = {"outcome": "complete"}
                elif mutation == "missing_check":
                    report["checks"].pop()
                else:
                    report[mutation] = "bad"
                return report
            with self.subTest(mutation=mutation):
                registry = BundleRegistry(self.path, corrupt)
                with self.assertRaises(BundleError):
                    registry.admit(self.scope, SOURCE, revised("1.1.0"), self.digest, old)
                self.assertEqual(self.first, registry.pin(self.scope, SOURCE))
        changed = baseline_examples()
        changed[0]["raw"] = changed[0]["raw"].replace("2048", "2049")
        changed[0]["expected"]["modules"][0]["fields"]["size"] = 2049
        digest = self.registry.freeze_examples(self.scope, SOURCE, changed)
        with self.assertRaisesRegex(BundleError, "examples.regression"):
            self.registry.admit(self.scope, SOURCE, revised("1.1.0"), digest, old)

    def test_failure_between_pointer_and_audit_rolls_back(self):
        self.activate(self.first, None, "first")
        old = self.first["bundle_id"]
        candidate = self.registry.admit(self.scope, SOURCE, revised("1.1.0"), self.digest, old)
        with sqlite3.connect(self.path) as db:
            db.execute("CREATE TRIGGER injected_fault BEFORE INSERT ON operations "
                       "BEGIN SELECT RAISE(ABORT, 'injected failure'); END")
        with self.assertRaises(sqlite3.IntegrityError):
            self.activate(candidate, old, "fault")
        self.registry = BundleRegistry(self.path, passing_report)
        self.assertEqual(self.first, self.registry.pin(self.scope, SOURCE))
        with sqlite3.connect(self.path) as db:
            db.execute("DROP TRIGGER injected_fault")
        self.assertEqual(candidate, self.activate(candidate, old, "fault"))
        self.assertEqual(candidate, self.registry.pin(self.scope, SOURCE))

    def test_local_policy_can_deny_activation(self):
        denied = BundleRegistry(self.path, passing_report, activation_policy=lambda *_: False)
        with self.assertRaisesRegex(BundleError, "activation.policy"):
            denied.activate(self.scope, SOURCE, self.first["bundle_id"], None, "denied")
        with self.assertRaisesRegex(BundleError, "activation.none"):
            self.registry.pin(self.scope, SOURCE)

    def test_corruption_or_missing_pointer_does_not_return_usable_pin(self):
        self.activate(self.first, None, "first")
        # Simulate corruption (not a claim of defense against a malicious SQL writer).
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE bundles SET body='{}'")
        with self.assertRaisesRegex(BundleError, "bundle.corrupt"):
            self.registry.pin(self.scope, SOURCE)

    def test_same_release_version_changed_and_unactivated_rollback_rejected(self):
        self.activate(self.first, None, "first")
        old = self.first["bundle_id"]
        source = baseline_rules().to_dict()
        p, n, t = (source[k][0] for k in ("parsers", "normalizers", "taxonomies"))
        p["max_bytes"] = 4000
        n["parser"] = ref(p)
        t["normalization"] = ref(n)
        with self.assertRaisesRegex(BundleError, "release.immutable"):
            self.registry.admit(self.scope, SOURCE, RuleSet.from_dict(source), self.digest, old)
        candidate = self.registry.admit(self.scope, SOURCE, revised("1.1.0"), self.digest, old)
        with self.assertRaisesRegex(BundleError, "rollback.not_historical"):
            self.registry.rollback(self.scope, SOURCE, candidate["bundle_id"], old, "rollback")
        self.assertEqual(self.first, self.registry.pin(self.scope, SOURCE))


@unittest.skipUnless(runtime_binary(), "build Rust Runtime or set ARES_RUNTIME_BIN")
class RealRuntimeAdmission(unittest.TestCase):
    def test_gate_and_historical_pin(self):
        with tempfile.TemporaryDirectory() as tmp:
            runtime = RustRuntime(runtime_binary())
            registry = BundleRegistry(Path(tmp) / "db", runtime.gate)
            scope = demo_scope()
            digest = registry.freeze_examples(scope, SOURCE, baseline_examples())
            first = registry.admit(scope, SOURCE, baseline_rules(), digest)
            registry.activate(scope, SOURCE, first["bundle_id"], None, "first")
            second = registry.admit(scope, SOURCE, revised("1.1.0"), digest, first["bundle_id"])
            registry.activate(scope, SOURCE, second["bundle_id"], first["bundle_id"], "second")
            self.assertTrue(registry.evidence(second)["gate"]["passed"])
            ex = baseline_examples()[0]
            input_row = {k: ex[k] for k in ("raw", "source", "scope", "observation_id")}
            result = runtime.evaluate(registry.artifact(first), [input_row])[0]
            self.assertEqual("complete", result["outcome"])
            self.assertEqual("1.0.0", result["event"]["parser"]["version"])
            result = runtime.evaluate(registry.artifact(second), [input_row])[0]
            self.assertEqual("1.1.0", result["event"]["parser"]["version"])
