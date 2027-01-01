"""Exact owner plan validation and local actual Parser/K06 boundary tests."""
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4

from ares_core.contracts import canonical_json, content_digest
from ares_core.domains import SOURCE, baseline_examples, baseline_rules, demo_scope
from ares_core.f07_pilot import runtime_binary
from ares_core.parser_controls import evaluate_parser
from ares_core.parser_owner_plan import FORMAT, OBJECTIVE, OwnerPlanError, load_owner_plan
from ares_core.parser_research import ParserResearchDomain
from ares_core.research_reconcile import TaskPlan


def uid():
    return str(uuid4())


def sha(body):
    return hashlib.sha256(body).hexdigest()


def wire(label, family="notice"):
    return json.dumps({"family": family, "label": label}, separators=(",", ":"))


def positive(id_, category, label, provenance):
    # The synthesized test emitter and owner-declared desired interface define
    # expectations independently of any executed/candidate grammar.
    raw = wire(label)
    return {"id": id_, "category": category, "raw": raw, "provenance": provenance,
            "expected": {"outcome": "unique_match", "residual": "",
                         "captures": {"message_label": {"state": "present", "path": "/label", "value": label}}}}


def negative(id_, raw, provenance):
    return {"id": id_, "category": "negative", "raw": raw, "provenance": provenance,
            "expected": {"outcome": "unknown_format", "residual": raw, "captures": None}}


def make_plan(scope, source, actor, receipt, pin, raw):
    return {"version": FORMAT, "scope": scope, "source": source, "operator_id": actor,
            "observation_id": receipt["observation_id"], "attempt": receipt["attempt"],
            "feedback_ref": receipt["feedback_ref"], "runtime_pin": pin, "input_sha256": sha(raw.encode()),
            "classification": "synthetic_fixture", "local_research_authorized": True,
            "target": {"rule_id": "fixture.notice.parser", "version": "1.0.0", "capture_schema": "1.0.0"},
            "objective": OBJECTIVE,
            "training": [{"id": "observed", "raw": raw, "provenance": "retained_observation"},
                         {"id": "training-extra", "raw": wire("training-extra"), "provenance": "owner_training.generator"}],
            "controls": [positive("adaptive-positive", "positive", "ADAPTIVE_SECRET", "owner_validation.spec"),
                         positive("adaptive-boundary", "boundary", "", "owner_validation.empty"),
                         negative("adaptive-negative", wire("other", "wrong"), "owner_validation.other")],
            "blind_controls": [positive("blind-positive", "positive", "BLIND_SECRET", "owner_blind.spec"),
                               positive("blind-boundary", "boundary", "BLIND_LONG_" + "x"*180, "owner_blind.length"),
                               negative("blind-negative", wire("blind-other-type", "wrong"), "owner_blind.other")],
            "owner_contract": {"goal": "Recognize this independent notice class without shadowing the existing audit source.",
                               "interface": "Label is the exact message_label capture. Preserve full consumption."}}


def candidate(plan, max_bytes):
    # A test candidate authored here, not by the loader and not inferred from
    # the controls; the blind length case distinguishes a too-narrow grammar.
    return {"format": "ares.parser/1.0.0", "id": plan.rule_id, "version": plan.version,
            "source": plan.source, "capture_schema": plan.capture_schema, "codec": "json-object",
            "max_bytes": max_bytes, "discriminators": {"family": "notice"},
            "captures": [{"key": "label", "name": "message_label", "required": True}]}


class OwnerPlanTests(unittest.TestCase):
    def setUp(self):
        self.scope, self.actor, self.raw = demo_scope(), uid(), wire("TRAINING_SECRET")
        self.receipt = {"observation_id": uid(), "attempt": 1, "feedback_ref": {
            "entity": {"kind": "runtime_feedback", "id": uid(), "scope": self.scope},
            "revision": 1, "content_digest": "a" * 64},
            "owner_domain": "parser", "source": SOURCE, "outcome": "unknown_format",
            "status": "awaiting_plan", "task_ref": None}
        self.pin = {"scope": self.scope, "source_id": SOURCE, "bundle_id": "b"*64,
                    "artifact_digest": "c"*64, "runtime_version": "1.0.0"}
        self.plan = make_plan(self.scope, SOURCE, self.actor, self.receipt, self.pin, self.raw)

    def load(self, value=None, body=None, expected=None, **context):
        if body is None:
            body = canonical_json(self.plan if value is None else value)
        trusted = {"scope": self.scope, "source": SOURCE, "operator_id": self.actor,
                   "feedback": self.receipt, "runtime_pin": self.pin, "retained_raw": self.raw}
        trusted.update(context)
        return load_owner_plan(body, expected_sha256=expected if expected is not None else sha(body), **trusted)

    def test_exact_bound_plan_and_no_blind_in_domain(self):
        p = self.load()
        self.assertEqual(p.scope, self.scope)
        self.assertEqual(p.feedback_ref, self.receipt["feedback_ref"])
        self.assertEqual(p.runtime_pin, self.pin)
        self.assertEqual(p.observation_id, self.receipt["observation_id"])
        self.assertEqual(p.input_sha256, sha(self.raw.encode()))
        self.assertEqual(p.digest, sha(canonical_json(self.plan)))
        kwargs = p.domain_kwargs()
        self.assertFalse(kwargs["synthetic_authorized"])
        self.assertNotIn("blind_controls", kwargs)
        self.assertNotIn("blind_digest", kwargs)
        # Adaptive controls are protected owner tools; K03's model payload
        # contains only probe sample + owner contract, never these control rows.
        serial = canonical_json({**kwargs, "training": list(kwargs["training"])})
        self.assertNotIn(b"BLIND_SECRET", serial)
        self.assertNotIn(b"owner_blind", serial)
        for marker in ("TRAINING_SECRET", "ADAPTIVE_SECRET", "BLIND_SECRET"):
            self.assertNotIn(marker, repr(p))
            self.assertNotIn(marker.encode(), canonical_json(p.summary()))
        with TemporaryDirectory() as tmp:
            d = ParserResearchDomain(p.scope, **kwargs, store_path=Path(tmp)/"parser.db")
            try:
                self.assertEqual(TaskPlan.for_domain(d).goal_criteria["criterion"], OBJECTIVE)
                self.assertNotIn(b"BLIND_SECRET", canonical_json(d.task_inputs))
            finally:
                d.close()

    def test_approval_exact_bytes_and_strict_json(self):
        body = canonical_json(self.plan)
        with self.assertRaisesRegex(OwnerPlanError, "digest_mismatch"):
            self.load(body=body + b" ", expected=sha(body))
        second = self.load(body=body+b" ")
        self.assertNotEqual(second.digest, self.load().digest)
        self.assertEqual(second.content_digest, self.load().content_digest)
        for malformed in (b'{"version":1,"version":2}', b'{"number":1.1}', b"\xff"):
            with self.subTest(malformed=malformed), self.assertRaisesRegex(OwnerPlanError, "owner_plan.json"):
                self.load(body=malformed)
        for field, value, error in (("local_research_authorized", False, "approval_required"),
                                    ("classification", "customer", "classification"),
                                    ("objective", "publish", "objective")):
            bad = deepcopy(self.plan); bad[field] = value
            with self.assertRaisesRegex(OwnerPlanError, error):
                self.load(bad)
        bad = deepcopy(self.plan); bad["model_route_authorized"] = True
        with self.assertRaisesRegex(OwnerPlanError, "owner_plan.shape"):
            self.load(bad)

    def test_exact_scope_operator_receipt_pin_and_retained_material(self):
        for context, error in [
            ({"scope": {**self.scope, "tenant_id": uid()}}, "scope_source"),
            ({"source": "other.source"}, "scope_source"),
            ({"operator_id": uid()}, "operator"),
            ({"feedback": {**self.receipt, "attempt": 2}}, "feedback"),
            ({"feedback": {**self.receipt, "status": "resolved"}}, "feedback"),
            ({"feedback": {**self.receipt, "outcome": "normalization_error"}}, "feedback"),
            ({"feedback": {**self.receipt, "observation_id": uid()}}, "feedback"),
            ({"runtime_pin": {**self.pin, "bundle_id": "d"*64}}, "pin"),
            ({"retained_raw": wire("wrong")}, "input_mismatch")]:
            with self.subTest(error=error), self.assertRaisesRegex(OwnerPlanError, error):
                self.load(**context)
        self.assertEqual(self.load(feedback={**self.receipt, "status": "open",
            "task_ref": {"kind": "task", "id": uid(), "scope": self.scope}}).digest, self.load().digest)
        with self.assertRaisesRegex(OwnerPlanError, "feedback"):
            self.load(feedback={**self.receipt, "status": "open"})

    def test_control_sets_independent_and_complete(self):
        mutations = [
            (lambda p: p["controls"].pop(), "coverage"),
            (lambda p: p["blind_controls"].pop(), "coverage"),
            (lambda p: p["blind_controls"][0].update(raw=p["controls"][0]["raw"]), "material_overlap"),
            (lambda p: p["controls"][0].update(raw=p["training"][0]["raw"]), "material_overlap"),
            (lambda p: p["training"][1].update(id=p["controls"][0]["id"]), "duplicate_id"),
            (lambda p: p["training"][0].update(provenance="owner_training.wrong"), "retained_training_required"),
            (lambda p: p["training"][0].update(raw="wrong"), "input_mismatch"),
            (lambda p: p["controls"][0].update(provenance="owner_blind.hidden"), "provenance"),
            (lambda p: p["blind_controls"][0]["expected"].update(residual="extra"), "residual"),
            (lambda p: p["owner_contract"].update(source_notes=p["blind_controls"][0]["raw"]), "material_overlap"),
            (lambda p: p["owner_contract"].update(rule={"codec":"json-object"}), "contract"),
            (lambda p: p["target"].update(codec="json-object"), "target")
        ]
        for apply, error in mutations:
            bad = deepcopy(self.plan); apply(bad)
            with self.subTest(error=error), self.assertRaisesRegex(OwnerPlanError, error):
                self.load(bad)

    def test_blind_actual_evaluation_not_adaptive_or_target_inference(self):
        p = self.load()
        narrow = candidate(p, 128)
        self.assertTrue(evaluate_parser(narrow, p.controls)["passed"])
        rejected = p.evaluate_blind(narrow)
        self.assertFalse(rejected["passed"])
        self.assertEqual(rejected["controls_digest"], p.blind_digest)
        broad = candidate(p, 4096)
        self.assertTrue(p.evaluate_blind(broad)["passed"])
        with self.assertRaisesRegex(OwnerPlanError, "target_mismatch"):
            p.evaluate_blind({**broad, "version": "2.0.0"})
        with self.assertRaisesRegex(OwnerPlanError, "target_mismatch"):
            p.evaluate_blind({**broad, "source": "other.source"})

    def test_immutable_projections_and_separate_model_material_approval(self):
        p = self.load()
        controls = p.controls; controls[0]["raw"] = "tampered"
        p.blind_controls[0]["expected"]["residual"] = "tampered"
        p.runtime_pin["bundle_id"] = "0"*64
        self.assertEqual(p.blind_digest, self.load().blind_digest)
        self.assertEqual(p.controls_digest, self.load().controls_digest)
        self.assertEqual(p.runtime_pin, self.pin)
        self.assertTrue(p.domain_kwargs(model_material_authorized=True)["synthetic_authorized"])
        self.assertFalse(p.summary()["model_route_authorized"])
        bad = deepcopy(self.plan); bad["classification"] = "noncustomer_local_fixture"
        local = self.load(bad)
        self.assertFalse(local.domain_kwargs()["synthetic_authorized"])
        for plan, mode in ((local, True), (p, 1)):
            with self.assertRaisesRegex(OwnerPlanError, "model_material_denied"):
                plan.domain_kwargs(model_material_authorized=mode)


@unittest.skipUnless(os.name == "posix", "Local POSIX stand")
class OwnerPlanActualStandTests(unittest.TestCase):
    def test_real_runtime_awaiting_plan_exact_domain_task_binding_no_model(self):
        from ares_core.runtime_stand import RuntimeStand
        binary = runtime_binary()
        if binary is None:
            if os.getenv("ARES_RUNTIME_BIN"):
                self.fail("configured runtime unavailable")
            self.skipTest("Build the Rust runtime for actual stand proof")
        with TemporaryDirectory() as tmp:
            root = Path(tmp)/"stand"
            with RuntimeStand.create(root, SOURCE, scope=demo_scope(), runtime_binary=binary,
                                     demo_profile=True) as stand:
                bundle = stand.admit_native(baseline_rules(), baseline_examples())
                stand.activate_native(bundle["bundle_id"], None, uid())
                raw = wire("TRAINING_SECRET")
                observation = stand.ingest(uid(), 0, raw)
                self.assertEqual(observation["outcome"], "unknown_format")
                [receipt] = stand.collect()
                self.assertEqual(receipt["status"], "awaiting_plan")
                self.assertIsNone(receipt["task_ref"])
                authorize = lambda f: f == receipt
                retained = stand.read_failed_input(receipt["observation_id"], receipt["attempt"],
                                                   authorize_material=authorize)
                value = make_plan(stand.scope, stand.source, stand.operator_id, receipt, observation["pin"], retained)
                body = canonical_json(value)
                p = load_owner_plan(body, expected_sha256=sha(body), scope=stand.scope,
                                    source=stand.source, operator_id=stand.operator_id, feedback=receipt,
                                    runtime_pin=observation["pin"], retained_raw=retained)
                peers = baseline_rules().to_dict()["parsers"]
                domain = ParserResearchDomain(p.scope, **p.domain_kwargs(), competing_rules=peers)
                try:
                    task = stand.bind_parser(p.observation_id, p.attempt, domain, authorize_material=authorize)
                    self.assertEqual(task["state"], "REQUESTED")
                    self.assertEqual(task["input_refs"], domain.task_inputs)
                    self.assertEqual(task["goal_criteria"]["criterion"], OBJECTIVE)
                    self.assertEqual(task["trigger_ref"], p.feedback_ref)
                    self.assertFalse(domain._allow_synthetic)
                    self.assertTrue(p.evaluate_blind(candidate(p, 4096), competing_rules=peers)["passed"])
                    self.assertEqual(stand.status()["model_calls_added_by_command"], 0)
                finally:
                    domain.close()
