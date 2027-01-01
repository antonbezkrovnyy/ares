"""F03 domain-owned validation tools; no model, publication or external access.

A caller supplies the trusted policy and task binding. The registered candidate is
one immutable rule in a pinned complete dependency snapshot and frozen example suite.
Only bounded pass/fail data crosses the control-plane tool boundary.
"""
from __future__ import annotations

import copy
from threading import RLock
from uuid import UUID

from ..contracts import content_digest, validate_contract
from ..engine_types import DomainDescriptor, EngineError, Invocation, Schema, ToolDescriptor, ToolResult, Validation
from .rules import Json, RuleSet, require
from .validation import validate_rules

DOMAINS = {"parser": "parsers", "normalization": "normalizers", "taxonomy": "taxonomies"}


def _ref(scope: Json, kind: str, data: Json) -> Json:
    digest = content_digest(data)
    # Local deterministic opaque UUID-shaped identity; no production registry claim.
    opaque = str(UUID(hex=digest[:32], version=4))
    return {"entity": {"scope": copy.deepcopy(scope), "kind": kind, "id": opaque},
            "revision": 1, "content_digest": digest}


class DomainTools:
    def __init__(self, scope: Json, owner: str, rule_id: str, rules: RuleSet, examples: list[Json]):
        self.scope = validate_contract("Scope", scope)
        require(owner in DOMAINS, "domain.invalid")
        self._rules = RuleSet.from_dict(rules.to_dict())
        self._examples = copy.deepcopy(examples)
        require(all(ex["scope"] == self.scope for ex in self._examples), "scope.denied")
        rule = next((r for r in self._rules.to_dict()[DOMAINS[owner]] if r["id"] == rule_id), None)
        require(rule is not None, "domain.rule_missing")
        self._candidate_ref = _ref(self.scope, "candidate", rule)
        self._suite_ref = _ref(self.scope, "example_suite", self._examples)
        self._snapshot_ref = _ref(self.scope, "ruleset", self._rules.to_dict())
        validator = _ref(self.scope, "validator", {"domain": owner, "version": "1.0.0"})
        definition = _ref(self.scope, "tool", {"domain": owner, "tool": "validate.rule"})
        inputs = Schema(owner + ".validate.input", "1.0.0", {"type": "object", "properties": {}, "required": [], "additionalProperties": False})
        outputs = Schema(owner + ".validate.output", "1.0.0", {"type": "object", "properties": {"passed": {"type": "boolean"}},
                          "required": ["passed"], "additionalProperties": False})
        descriptor = ToolDescriptor("validate.rule", "1.0.0", owner, "validate", ("owner", "worker", "domain"), (),
                                    "local", "readback", definition, inputs, outputs)
        self.descriptor = DomainDescriptor(owner, "1.0.0", _ref(self.scope, "descriptor", {"owner": owner, "rule_id": rule_id}),
                                           _ref(self.scope, "instruction", {"kind": "check_pinned_synthetic_rule", "owner": owner}),
                                           validator, ("validate_rule",), (descriptor,))
        self._lock = RLock()
        self._results: dict[str, ToolResult] = {}

    @property
    def candidate_ref(self) -> Json:
        return copy.deepcopy(self._candidate_ref)

    @property
    def task_inputs(self) -> list[Json]:
        return copy.deepcopy([self._candidate_ref, self._suite_ref, self._snapshot_ref])

    @property
    def goal_criteria(self) -> Json:
        return {"criterion": "validate_pinned_synthetic_rule", "owner": self.descriptor.domain_id}

    def _bound(self, task: Json) -> bool:
        return (task.get("scope") == self.scope and task.get("owner_domain") == self.descriptor.domain_id
                and task.get("kind") == "validate_rule" and task.get("goal_criteria") == self.goal_criteria
                and task.get("input_refs") == self.task_inputs)

    def _report(self) -> Json:
        return {**validate_rules(self._rules, self._examples), "candidate_ref": self.candidate_ref,
                "suite_ref": copy.deepcopy(self._suite_ref), "snapshot_ref": copy.deepcopy(self._snapshot_ref),
                "validator_ref": copy.deepcopy(self.descriptor.validator_ref)}

    def find_existing(self, task: Json) -> Json | None:
        # Do not claim an existing published release: this is a candidate validator.
        return None

    def execute(self, call: Invocation) -> ToolResult:
        if (call.scope != self.scope or call.tool_id != "validate.rule" or list(call.input_refs) != self.task_inputs):
            raise EngineError("scope.denied")
        with self._lock:
            call.reauthorize()
            report = self._report()
            output = {"passed": report["passed"]}
            typed = self.descriptor.tools[0].output.check(output, "schema.invalid")
            result_ref = {"entity": {"scope": copy.deepcopy(self.scope), "kind": "tool_result", "id": call.invocation_id},
                          "revision": 1, "content_digest": content_digest(typed)}
            result = ToolResult(output, result_ref, (_ref(self.scope, "validation_report", report),))
            self._results[call.operation_id] = copy.deepcopy(result)
            return result

    def readback(self, call: Invocation) -> ToolResult | None:
        if call.scope != self.scope or list(call.input_refs) != self.task_inputs:
            return None
        with self._lock:
            return copy.deepcopy(self._results.get(call.operation_id))

    def validate(self, task: Json, candidate_ref: Json) -> Validation:
        report = self._report()
        passed = self._bound(task) and candidate_ref == self._candidate_ref and report["passed"]
        return Validation(passed, self.candidate_ref, copy.deepcopy(self.descriptor.validator_ref),
                          (_ref(self.scope, "validation_report", report),))
