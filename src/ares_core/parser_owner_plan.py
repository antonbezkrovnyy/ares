"""Local, operator-authored K03 material for one exact K06 failed observation.

Pure validation: no file reads, registry/state writes, rule synthesis, model or
network access. A trusted stand first obtains the real scoped feedback, historical
F07 pin and owner-authorized retained observation. The owner approves exact plan
file bytes. K06 separately binds/adopts work, and F04 authorizes any model route.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib

from .contracts import (MAX_WIRE_BYTES, canonical_json, content_digest, load_json,
                        validate_contract)
from .domains.rules import token, version
from .parser_controls import CATEGORIES, MAX_CONTROLS, evaluate_parser, freeze_controls, record_bytes

FORMAT = "ares.parser.owner-plan/1"
OBJECTIVE = "exact_parser_captures_and_full_consumption"
_CLASSIFICATIONS = frozenset({"synthetic_fixture", "noncustomer_local_fixture"})
_FIELDS = frozenset({"version", "scope", "source", "operator_id", "observation_id",
                     "attempt", "feedback_ref", "runtime_pin", "input_sha256",
                     "classification", "local_research_authorized", "target",
                     "objective", "training", "controls", "blind_controls", "owner_contract"})
_PIN_FIELDS = frozenset({"scope", "source_id", "bundle_id", "artifact_digest", "runtime_version"})
_PARSER_FAILURES = frozenset({"unknown_format", "ambiguous_parser", "parser_error"})
_CONTRACT_FIELDS = frozenset({"goal", "interface", "source_notes", "success"})


class OwnerPlanError(ValueError):
    """Stable, safe reason only; no excerpts, capture values or file paths."""

    def __init__(self, code):
        self.code = code
        super().__init__(code)


def _require(ok, reason):
    if not ok:
        raise OwnerPlanError(reason)


def _sha(body):
    return hashlib.sha256(body).hexdigest()


def _contract(name, value, reason):
    try:
        return validate_contract(name, value)
    except (ValueError, TypeError, RecursionError):
        raise OwnerPlanError(reason) from None


def _shape(value, fields, reason):
    _require(type(value) is dict and set(value) == fields, reason)


def _sample(raw):
    _require(type(raw) is str, "owner_plan.sample")
    try:
        return record_bytes(raw)
    except (ValueError, TypeError, RecursionError):
        raise OwnerPlanError("owner_plan.sample") from None


def _provenance(prov, prefix):
    return type(prov) is str and prov.startswith(prefix) and token(prov[len(prefix):])


def _row_identity(row, ids, raw_digests):
    _require(token(row["id"]) and row["id"] not in ids, "owner_plan.duplicate_id")
    ids.add(row["id"])
    digest = _sha(_sample(row["raw"]))
    _require(digest not in raw_digests, "owner_plan.material_overlap")
    raw_digests.add(digest)


def _native_controls(rows):
    return [{k: row[k] for k in ("id", "category", "raw", "expected")} for row in rows]


def _suite(rows, provenance_prefix, ids, raw_digests):
    _require(type(rows) is list and 0 < len(rows) <= MAX_CONTROLS, "owner_plan.controls")
    for row in rows:
        _shape(row, {"id", "category", "raw", "expected", "provenance"}, "owner_plan.controls")
        _row_identity(row, ids, raw_digests)
        _require(_provenance(row["provenance"], provenance_prefix), "owner_plan.provenance")
    try:
        native = freeze_controls(_native_controls(rows))
    except (ValueError, TypeError, KeyError, RecursionError):
        raise OwnerPlanError("owner_plan.controls") from None
    _require({r["category"] for r in native} == set(CATEGORIES), "owner_plan.coverage")
    # K03's full-consumption objective: failed candidate cannot consume a prefix,
    # and success must consume the entire record. These are contract invariants,
    # not inferred answers or a candidate rule constructed from expectations.
    for row in native:
        expected = row["expected"]
        residual = "" if expected["outcome"] == "unique_match" else row["raw"]
        _require(expected["residual"] == residual, "owner_plan.residual")
    return native


@dataclass(frozen=True, repr=False, init=False)
class OwnerParserPlan:
    """Validated immutable private material. No public constructor or raw repr.

    Sealed JSON bytes retain the operator-authored plan exactly semantically.
    Each property returns a detached projection. K06 must persist the approved
    exact file digest and blind digest when binding the task and require them on
    restart; a new plan is not an implicit alteration of an existing task.
    """
    _sealed: bytes
    _approval_digest: str

    @classmethod
    def _validated(cls, value, approved_file_digest):
        plan = object.__new__(cls)
        object.__setattr__(plan, "_sealed", canonical_json(value))
        object.__setattr__(plan, "_approval_digest", approved_file_digest)
        return plan

    def _value(self):
        return load_json(self._sealed)

    @property
    def digest(self):
        """Approved exact file SHA-256, not a signature or a route grant."""
        return self._approval_digest

    @property
    def content_digest(self):
        return _sha(self._sealed)

    @property
    def scope(self):
        return self._value()["scope"]

    @property
    def source(self):
        return self._value()["source"]

    @property
    def operator_id(self):
        return self._value()["operator_id"]

    @property
    def observation_id(self):
        return self._value()["observation_id"]

    @property
    def attempt(self):
        return self._value()["attempt"]

    @property
    def feedback_ref(self):
        return self._value()["feedback_ref"]

    @property
    def runtime_pin(self):
        return self._value()["runtime_pin"]

    @property
    def input_sha256(self):
        return self._value()["input_sha256"]

    @property
    def classification(self):
        return self._value()["classification"]

    @property
    def rule_id(self):
        return self._value()["target"]["rule_id"]

    @property
    def version(self):
        return self._value()["target"]["version"]

    @property
    def capture_schema(self):
        return self._value()["target"]["capture_schema"]

    @property
    def owner_contract(self):
        return self._value()["owner_contract"]

    @property
    def training(self):
        return tuple(row["raw"] for row in self._value()["training"])

    @property
    def controls(self):
        return _native_controls(self._value()["controls"])

    @property
    def blind_controls(self):
        return _native_controls(self._value()["blind_controls"])

    @property
    def blind_digest(self):
        return content_digest(self.blind_controls)

    @property
    def controls_digest(self):
        return content_digest(self.controls)

    def domain_kwargs(self, *, model_material_authorized=False):
        """Only K03 research-visible inputs. No blind suite or its digest.

        A separate explicit owner authorization can permit the synthetic
        material projection in K03 *before* binding F03 inputs. This flag is
        never sourced from plan JSON and is not an F04 route/transfer approval.
        Noncustomer local fixtures may be researched locally but cannot use
        this first stand's synthetic model export path.
        """
        _require(type(model_material_authorized) is bool
                 and (not model_material_authorized or self.classification == "synthetic_fixture"),
                 "owner_plan.model_material_denied")
        p = self._value()
        return {"source": p["source"], "rule_id": p["target"]["rule_id"],
                "version": p["target"]["version"], "capture_schema": p["target"]["capture_schema"],
                "training": tuple(row["raw"] for row in p["training"]),
                "controls": _native_controls(p["controls"]), "owner_contract": p["owner_contract"],
                "synthetic_authorized": model_material_authorized}

    def summary(self):
        """Owner-side safe identity and suite counts, without values/prose."""
        p = self._value()
        return {"version": FORMAT, "plan_sha256": self.digest, "content_digest": self.content_digest,
                "scope": p["scope"], "source": p["source"], "operator_id": p["operator_id"],
                "observation_id": p["observation_id"], "attempt": p["attempt"],
                "feedback_ref": p["feedback_ref"], "runtime_pin": p["runtime_pin"],
                "input_sha256": p["input_sha256"], "classification": p["classification"],
                "objective": OBJECTIVE, "target": p["target"], "training_count": len(p["training"]),
                "controls_count": len(p["controls"]), "blind_count": len(p["blind_controls"]),
                "controls_digest": self.controls_digest, "blind_digest": self.blind_digest,
                "local_research_authorized": True, "model_route_authorized": False}

    def evaluate_blind(self, rule, *, competing_rules=()):
        """Owner terminal check, never a worker tool or candidate publication."""
        _require(type(rule) is dict and rule.get("source") == self.source
                 and rule.get("id") == self.rule_id and rule.get("version") == self.version
                 and rule.get("capture_schema") == self.capture_schema, "owner_plan.target_mismatch")
        try:
            report = evaluate_parser(rule, self.blind_controls, competing_rules=competing_rules)
        except (ValueError, TypeError, KeyError, RecursionError):
            raise OwnerPlanError("owner_plan.blind_evaluation") from None
        _require(report["controls_digest"] == self.blind_digest, "owner_plan.blind_digest")
        return report


def load_owner_plan(body: bytes, *, expected_sha256, scope, source, operator_id,
                    feedback, runtime_pin, retained_raw) -> OwnerParserPlan:
    """Validate exact approved bytes against trusted local historical evidence.

    The caller obtains these reference arguments independently (not from plan
    JSON): configured scope/source/operator; actual K06 awaiting_plan/open
    receipt; exact persisted pin for *that attempt*, not today's active pin;
    exact retained observation returned by the authorized local material port.
    This function never reads the data itself or authorizes a material transfer.
    """
    _require(type(body) is bytes and 0 < len(body) <= MAX_WIRE_BYTES, "owner_plan.size")
    _contract("Digest", expected_sha256, "owner_plan.digest")
    actual_digest = _sha(body)
    _require(actual_digest == expected_sha256, "owner_plan.digest_mismatch")
    try:
        p = load_json(body)
    except (ValueError, TypeError, RecursionError):
        raise OwnerPlanError("owner_plan.json") from None
    _shape(p, _FIELDS, "owner_plan.shape")
    _require(p["version"] == FORMAT and p["objective"] == OBJECTIVE, "owner_plan.objective")
    _require(p["local_research_authorized"] is True, "owner_plan.approval_required")
    _require(type(p["classification"]) is str and p["classification"] in _CLASSIFICATIONS,
             "owner_plan.classification")
    trusted_scope = _contract("Scope", scope, "owner_plan.scope")
    _require(_contract("Scope", p["scope"], "owner_plan.scope") == trusted_scope
             and token(source) and p["source"] == source, "owner_plan.scope_source")
    _require(_contract("ID", operator_id, "owner_plan.operator") ==
             _contract("ID", p["operator_id"], "owner_plan.operator"), "owner_plan.operator")
    _contract("ID", p["observation_id"], "owner_plan.observation")
    _require(type(p["attempt"]) is int and p["attempt"] > 0, "owner_plan.attempt")
    signal = _contract("VersionRef", p["feedback_ref"], "owner_plan.feedback")
    _require(set(signal) == {"entity", "revision", "content_digest"}
             and signal["entity"]["kind"] == "runtime_feedback" and signal["entity"]["scope"] == trusted_scope,
             "owner_plan.feedback")
    _require(type(feedback) is dict and feedback.get("feedback_ref") == signal
             and feedback.get("observation_id") == p["observation_id"]
             and type(feedback.get("attempt")) is int and feedback["attempt"] == p["attempt"]
             and feedback.get("source") == source and feedback.get("owner_domain") == "parser"
             and type(feedback.get("outcome")) is str and feedback["outcome"] in _PARSER_FAILURES
             and type(feedback.get("status")) is str and feedback["status"] in {"awaiting_plan", "open"}, "owner_plan.feedback")

    if feedback["status"] == "awaiting_plan":
        _require(feedback.get("task_ref") is None, "owner_plan.feedback")
    else:
        task = _contract("EntityRef", feedback.get("task_ref"), "owner_plan.feedback")
        _require(task["kind"] == "task" and task["scope"] == trusted_scope, "owner_plan.feedback")

    pin = p["runtime_pin"]
    _shape(pin, _PIN_FIELDS, "owner_plan.pin")
    _require(type(runtime_pin) is dict and pin == runtime_pin
             and _contract("Scope", pin["scope"], "owner_plan.pin") == trusted_scope
             and pin["source_id"] == source and version(pin["runtime_version"]), "owner_plan.pin")
    _contract("Digest", pin["bundle_id"], "owner_plan.pin")
    _contract("Digest", pin["artifact_digest"], "owner_plan.pin")
    _contract("Digest", p["input_sha256"], "owner_plan.input_digest")
    input_digest = _sha(_sample(retained_raw))
    _require(p["input_sha256"] == input_digest, "owner_plan.input_mismatch")

    target = p["target"]
    _shape(target, {"rule_id", "version", "capture_schema"}, "owner_plan.target")
    _require(token(target["rule_id"]) and version(target["version"]) and version(target["capture_schema"]),
             "owner_plan.target")
    contract = p["owner_contract"]
    _require(type(contract) is dict and {"goal", "interface"} <= set(contract) <= _CONTRACT_FIELDS
             and all(type(v) is str and v.strip() for v in contract.values())
             and len(canonical_json(contract)) <= 4096, "owner_plan.contract")

    training = p["training"]
    # K03 accepts at most 16 training observations; do not invent a different
    # limit or turn the held-out controls into visible training.
    _require(type(training) is list and 0 < len(training) <= 16, "owner_plan.training")
    ids, raw_digests = set(), set()
    origin_rows = 0
    for row in training:
        _shape(row, {"id", "raw", "provenance"}, "owner_plan.training")
        _row_identity(row, ids, raw_digests)
        if row["provenance"] == "retained_observation":
            _require(row["raw"] == retained_raw, "owner_plan.input_mismatch")
            origin_rows += 1
        else:
            _require(_provenance(row["provenance"], "owner_training."), "owner_plan.provenance")
    _require(origin_rows == 1, "owner_plan.retained_training_required")
    controls = _suite(p["controls"], "owner_validation.", ids, raw_digests)
    blind = _suite(p["blind_controls"], "owner_blind.", ids, raw_digests)
    # Catch literal row copies into visible prose. Independence beyond exact
    # disjoint bytes/provenance lanes remains an owner responsibility; do not
    # attempt semantic reconstruction of private labels.
    for row in (*controls, *blind):
        raw = row["raw"]
        _require(not raw or not any(raw == text or raw in text.splitlines() for text in contract.values()),
                 "owner_plan.material_overlap")
    return OwnerParserPlan._validated(p, actual_digest)
