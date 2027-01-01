"""Synthetic in-process F03 adapters. No provider, network, SIEM or production registry.

Stable opaque UUIDv4-shaped fixture constants intentionally repeat across tenants to
exercise scope isolation. Durable owner storage is the production adapter's job.
"""
from __future__ import annotations

import copy
from threading import RLock
from typing import Callable
from uuid import UUID

from .contracts import content_digest
from .engine_types import (Access, Decision, DomainDescriptor, EngineError, Invocation, Json,
                           ModelContext, NoEffect, Schema, ToolDescriptor, ToolResult, Validation)


def fixture_id(n: int) -> str:
    return str(UUID(int=n, version=4))


def fixture_ref(scope: Json, kind: str, n: int, data: Json, revision: int = 1) -> Json:
    return {"entity": {"scope": copy.deepcopy(scope), "kind": kind, "id": fixture_id(n)},
            "revision": revision, "content_digest": content_digest(data)}


def _schema(name: str, fields: Json) -> Schema:
    return Schema(name, "1.0.0", {"type": "object", "properties": fields,
                                  "required": list(fields), "additionalProperties": False})


class FixturePolicy:
    def __init__(self, scope: Json):
        self.scope = copy.deepcopy(scope)
        self.role = "owner"
        self.permissions = frozenset({
            "task.run", "task.finish", "domain.find", "domain.validate", "model.call",
            "evidence.read", "effect.readback", "tool.read", "tool.publish", "tool.draft_mutation",
            "fixture.write", "fixture.release",
        })
        self.denied: set[str] = set()
        self.expired: set[str] = set()
        self.policy_ref = fixture_ref(scope, "policy", 11, {"fixture": 1})

    def authorize(self, *, task: Json, principal_id: str, action: str, refs: tuple[Json, ...]):
        if task["scope"] != self.scope or action in self.denied:
            return None
        if any(r["entity"]["scope"] != self.scope or r["entity"]["id"] in self.expired for r in refs):
            return None
        return Access(copy.deepcopy(self.policy_ref), self.role, self.permissions, frozenset({"local"}))


class FixtureDomain:
    def __init__(self, scope: Json, *, existing=False, valid=True, domain_id="fixture",
                 criterion: Callable[[Json, Json], bool] | None = None):
        self.scope = copy.deepcopy(scope)
        self.policy = FixturePolicy(scope)
        self.existing, self.valid, self.criterion = existing, valid, criterion
        self.lock = RLock()
        self.candidate_ref = fixture_ref(scope, "candidate", 100, {"candidate": 1})
        self.evidence_ref = fixture_ref(scope, "evidence", 101, {"check": "pass"})
        self.validator_ref = fixture_ref(scope, "validator", 102, {"validator": 1})
        self.report_candidate: Json | None = None   # fault injection: stale report
        self.operations: dict[str, ToolResult] = {}
        self.private_results: dict[str, Json] = {}
        self.executions: list[tuple[str, str, str]] = []
        self.completed: list[str] = []
        self.validated_tasks: list[str] = []
        self.readbacks = 0
        self.mutations = 0
        self.publications = 0
        self.before_execute: Callable[[Invocation], None] = lambda _: None
        self.after_execute: Callable[[Invocation], None] = lambda _: None
        fields = {"slot": {"type": "string", "enum": ["a", "b"]}}
        tools = []
        for n, (name, klass, permissions) in enumerate((
            ("lookup", "read", ()), ("draft", "draft_mutation", ("fixture.write",)),
            ("fail_draft", "draft_mutation", ("fixture.write",)),
            ("publish", "publish", ("fixture.release",)),
        )):
            def_ref = fixture_ref(scope, "tool", 201 + n, {"tool": name})
            tools.append(ToolDescriptor(
                name, "1.0.0", domain_id, klass, ("owner", "worker", "domain"), permissions,
                "local", "readback", def_ref, _schema(f"{name}.input", copy.deepcopy(fields)),
                _schema(f"{name}.output", copy.deepcopy(fields)),
            ))
        self.descriptor = DomainDescriptor(
            domain_id, "1.0.0", fixture_ref(scope, "descriptor", 103, {"domain": domain_id}),
            fixture_ref(scope, "instruction", 104, {"revision": 1}), self.validator_ref,
            ("investigate",), tuple(tools),
        )

    def find_existing(self, task: Json) -> Json | None:
        return copy.deepcopy(self.candidate_ref) if self.existing else None

    def publication_candidate(self, task: Json, typed_args: Json) -> Json:
        return copy.deepcopy(self.candidate_ref)

    def execute(self, call: Invocation) -> ToolResult:
        self.before_execute(call)
        with self.lock:
            call.reauthorize()
            self.executions.append((call.tool_id, call.invocation_id, call.operation_id))
            if call.operation_id in self.operations:
                raise AssertionError("duplicate physical invocation")
            if call.tool_id == "fail_draft":
                raise NoEffect("fixture.rejected")
            t = next(t for t in self.descriptor.tools if t.tool_id == call.tool_id)
            data = {"slot": call.typed_args["data"]["slot"]}
            typed = t.output.check(data, "schema.invalid")
            result_ref = {"entity": {"scope": copy.deepcopy(self.scope), "kind": "tool_result",
                                     "id": call.invocation_id}, "revision": 1,
                          "content_digest": content_digest(typed)}
            effect_ref = None
            if t.effect_class != "read":
                self.mutations += 1
                self.publications += int(t.effect_class == "publish")
                effect_ref = {"entity": {"scope": copy.deepcopy(self.scope),
                                         "kind": "release" if t.effect_class == "publish" else "candidate",
                                         "id": call.operation_id}, "revision": 1,
                              "content_digest": content_digest(data)}
            result = ToolResult(data, result_ref, (copy.deepcopy(self.evidence_ref),), effect_ref)
            self.operations[call.operation_id] = copy.deepcopy(result)
            self.private_results[call.invocation_id] = typed
            self.completed.append(call.invocation_id)
        self.after_execute(call)
        return result

    def readback(self, call: Invocation) -> ToolResult | None:
        with self.lock:
            self.readbacks += 1
            return copy.deepcopy(self.operations.get(call.operation_id))

    def validate(self, task: Json, candidate_ref: Json) -> Validation:
        self.validated_tasks.append(task["task_id"])
        ok = bool(self.valid and self.candidate_ref == candidate_ref)
        if ok and self.criterion is not None:
            ok = self.criterion(task, candidate_ref) is True
        return Validation(ok, copy.deepcopy(self.report_candidate or self.candidate_ref),
                          copy.deepcopy(self.validator_ref), (copy.deepcopy(self.evidence_ref),))


class ScriptedGateway:
    """Non-billing deterministic adapter; unknown calls are never retried by recovery."""
    def __init__(self, decisions=()):
        self.decisions = iter(decisions)
        self.contexts: list[ModelContext] = []
        self.known: dict[str, Decision] = {}

    @property
    def calls(self) -> int:
        return len(self.contexts)

    def decide(self, context: ModelContext) -> Decision:
        self.contexts.append(copy.deepcopy(context))
        if context.call_id in self.known:
            raise AssertionError("duplicate physical gateway call")
        try:
            decision = next(self.decisions)
        except StopIteration:
            raise EngineError("schema.invalid") from None
        value = decision(context) if callable(decision) else decision
        self.known[context.call_id] = copy.deepcopy(value)
        return value

    def recover(self, call_id: str) -> Decision | None:
        return copy.deepcopy(self.known.get(call_id))
