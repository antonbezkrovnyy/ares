"""F03 runtime ports. All persisted and prompt-visible values are control metadata.

No URL refs or unbounded free-text strings are supported by the local tool profile.
Larger/sensitive input and result content belongs in a separately authorized store.
"""
from __future__ import annotations

import copy
import re
from dataclasses import dataclass
from typing import Any, Callable, Literal, Protocol
from uuid import uuid4

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError

from .contracts import ContractError, canonical_json, content_digest, validate_contract
from .control_capacity import MAX_TASK_MODEL_CALLS, MAX_TASK_TOOL_CALLS, MAX_REF_KIND_CHARS, MAX_VERSION_REF_BYTES

Json = dict[str, Any]
TOKEN = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._:-]{0,95}\Z")
VERSION = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\Z")
CLASSES = frozenset({"read", "validate", "draft_mutation", "publish", "external", "human"})
PURE = frozenset({"read", "validate"})
NO_DATA = frozenset({"raw", "raw_data", "raw_event", "raw_events", "text", "body", "secret",
                     "secrets", "prompt", "password", "credentials", "authorization", "api_key",
                     "access_token", "provider_body", "raw_body"})


class EngineError(Exception):
    """Only stable reason codes, never untrusted model/domain/provider diagnostics."""
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


class EngineWait(EngineError):
    """The gateway proved there was NO dispatch; do not treat timeouts as EngineWait."""


class ModelNotDispatched(EngineError):
    """Authoritative gateway sealed this call ID as NOT sent; a late send is impossible."""
    def __init__(self):
        super().__init__("model.not_dispatched")


class OwnerFence(EngineError):
    """Trusted owner reauthorized before commit and this transaction did not apply."""


class NoEffect(EngineError):
    """The tool owner proved rejection with no effect (including via read-back)."""


def new_id() -> str:
    return str(uuid4())


def require(ok: bool, reason: str = "schema.invalid") -> None:
    if not ok:
        raise EngineError(reason)


def checked_ref(v: Any, scope: Json) -> Json:
    try:
        clean = validate_contract("VersionRef", v)
    except (ContractError, TypeError, ValueError):
        raise EngineError("schema.invalid") from None
    require(clean["entity"]["scope"] == scope, "scope.denied")
    require(isinstance(clean.get("content_digest"), str), "artifact.missing_digest")
    require(len(clean["entity"]["kind"]) <= MAX_REF_KIND_CHARS and len(canonical_json(clean)) <= MAX_VERSION_REF_BYTES,
            "schema.invalid")
    return clean


def tokens(items: tuple[str, ...], *, empty: bool = False) -> None:
    require(isinstance(items, tuple) and (empty or bool(items)) and len(items) <= 64
            and all(isinstance(t, str) and TOKEN.fullmatch(t) for t in items)
            and len(set(items)) == len(items))


def _control_schema(node: Json, depth: int = 0) -> None:
    """Offline bounded JSON Schema subset; upstream schema resolver is never reachable."""
    require(isinstance(node, dict) and depth < 10)
    typ = node.get("type")
    if typ == "object":
        require(set(node) <= {"type", "properties", "required", "additionalProperties"}
                and node.get("additionalProperties") is False and isinstance(node.get("properties"), dict))
        fields = node["properties"]
        require(len(fields) <= 32 and len(set(node.get("required", [])) - set(fields)) == 0)
        for key, child in fields.items():
            require(bool(TOKEN.fullmatch(key)) and key.lower() not in NO_DATA)
            _control_schema(child, depth + 1)
    elif typ == "array":
        require(set(node) <= {"type", "items", "maxItems", "minItems", "uniqueItems"}
                and type(node.get("maxItems")) is int and 0 <= node["maxItems"] <= 32)
        _control_schema(node.get("items"), depth + 1)
    elif typ == "string":
        # Bounded registered literals, not arbitrary free text from tools or the model.
        require(set(node) == {"type", "enum"} and isinstance(node["enum"], list)
                and 1 <= len(node["enum"]) <= 128
                and all(isinstance(t, str) and TOKEN.fullmatch(t) for t in node["enum"]))
    elif typ == "integer":
        require(not(set(node) - {"type", "minimum", "maximum", "enum"}))
    elif typ == "boolean":
        require(set(node) == {"type"})
    else:
        raise EngineError("schema.unsupported")


@dataclass(frozen=True)
class Schema:
    schema_id: str
    version: str
    body: Json

    def register(self) -> None:
        require(bool(TOKEN.fullmatch(self.schema_id)) and bool(VERSION.fullmatch(self.version)))
        require(isinstance(self.body, dict) and self.body.get("type") == "object")
        try:
            _control_schema(self.body)
            Draft202012Validator.check_schema(self.body)
        except (TypeError, ValueError, KeyError, SchemaError):
            raise EngineError("schema.invalid") from None

    def check(self, data: Any, code: str) -> Json:
        try:
            require(len(canonical_json(data)) <= 8192, code)
            require(Draft202012Validator(self.body).is_valid(data), code)
        except (ContractError, TypeError, ValueError, RecursionError):
            raise EngineError(code) from None
        return {"schema_id": self.schema_id, "schema_version": self.version,
                "data": copy.deepcopy(data)}


@dataclass(frozen=True)
class ToolDescriptor:
    tool_id: str
    version: str
    owning_domain: str
    effect_class: Literal["read", "validate", "draft_mutation", "publish", "external", "human"]
    allowed_roles: tuple[str, ...]
    permissions: tuple[str, ...]
    resource_class: str
    retry_class: str
    definition_ref: Json
    input: Schema
    output: Schema


@dataclass(frozen=True)
class DomainDescriptor:
    domain_id: str
    interface_version: str
    definition_ref: Json
    instruction_ref: Json
    validator_ref: Json
    task_types: tuple[str, ...]
    tools: tuple[ToolDescriptor, ...]


@dataclass(frozen=True)
class ToolCall:
    tool_id: str
    args: Json


@dataclass(frozen=True)
class Decision:
    kind: Literal["finish", "tools"]
    calls: tuple[ToolCall, ...] = ()
    candidate_ref: Json | None = None

    @classmethod
    def tools(cls, *calls: ToolCall) -> Decision:
        return cls("tools", tuple(calls))

    @classmethod
    def finish(cls, candidate_ref: Json) -> Decision:
        return cls("finish", candidate_ref=copy.deepcopy(candidate_ref))

    def to_wire(self) -> Json:
        if self.kind == "finish" and self.candidate_ref is not None and not self.calls:
            return {"kind": "finish", "candidate_ref": copy.deepcopy(self.candidate_ref)}
        if self.kind == "tools" and self.candidate_ref is None and 1 <= len(self.calls) <= 16:
            return {"kind": "tools", "calls": [{"tool_id": c.tool_id, "args": copy.deepcopy(c.args)}
                                               for c in self.calls]}
        raise EngineError("tool.invalid_arguments")

    @classmethod
    def from_wire(cls, wire: Any) -> Decision:
        require(isinstance(wire, dict), "tool.invalid_arguments")
        if wire.get("kind") == "finish" and set(wire) == {"kind", "candidate_ref"}:
            require(isinstance(wire["candidate_ref"], dict), "tool.invalid_arguments")
            return cls.finish(wire["candidate_ref"])
        require(wire.get("kind") == "tools" and set(wire) == {"kind", "calls"}
                and isinstance(wire["calls"], list) and 1 <= len(wire["calls"]) <= 16,
                "tool.invalid_arguments")
        calls = []
        for row in wire["calls"]:
            require(isinstance(row, dict) and set(row) == {"tool_id", "args"}
                    and isinstance(row["tool_id"], str) and isinstance(row["args"], dict),
                    "tool.invalid_arguments")
            calls.append(ToolCall(row["tool_id"], copy.deepcopy(row["args"])))
        return cls.tools(*calls)


@dataclass(frozen=True)
class ModelContext:
    scope: Json
    task_id: str
    attempt_id: str
    epoch: int
    step_id: str
    call_id: str
    instruction_ref: Json
    tools: tuple[str, ...]
    evidence_refs: tuple[Json, ...]
    results: tuple[Json, ...]
    issue_code: str | None
    task_revision: int = 1
    input_refs: tuple[Json, ...] = ()
    tool_catalog: tuple[Json, ...] = ()


@dataclass(frozen=True)
class Invocation:
    invocation_id: str
    operation_id: str
    scope: Json
    task_id: str
    attempt_id: str
    epoch: int
    step_id: str
    tool_ref: Json
    tool_id: str
    typed_args: Json
    policy_ref: Json
    input_refs: tuple[Json, ...]
    # Calls back into BOTH authority+epoch before an effect. The owner must fence its
    # own target transaction; the kernel's local check cannot make remote I/O atomic.
    reauthorize: Callable[[], None]
    precondition_refs: tuple[Json, ...] = ()
    publication_ref: Json | None = None


@dataclass(frozen=True)
class ToolResult:
    data: Json                      # not placed in checkpoints/traces/gateway
    result_ref: Json                # version owned by domain; digest covers TypedPayload
    evidence_refs: tuple[Json, ...]
    effect_ref: Json | None = None  # required for all non-read/validate operations


@dataclass(frozen=True)
class Validation:
    passed: bool
    candidate_ref: Json
    validator_ref: Json
    evidence_refs: tuple[Json, ...]


@dataclass(frozen=True)
class Access:
    policy_ref: Json
    role: str
    permissions: frozenset[str]
    resources: frozenset[str]


class Policy(Protocol):
    def authorize(self, *, task: Json, principal_id: str, action: str,
                  refs: tuple[Json, ...]) -> Access | None: ...


class Gateway(Protocol):
    def decide(self, context: ModelContext) -> Decision: ...
    def recover(self, call_id: str) -> Decision | None: ...


class Domain(Protocol):
    descriptor: DomainDescriptor

    def find_existing(self, task: Json) -> Json | None: ...
    def execute(self, call: Invocation) -> ToolResult: ...
    def readback(self, call: Invocation) -> ToolResult | None: ...
    def validate(self, task: Json, candidate_ref: Json) -> Validation: ...


@dataclass(frozen=True)
class Limits:
    max_model_calls: int = 8
    max_tool_calls: int = 16
    max_parallel_reads: int = 2
    context_results: int = 4
    context_evidence: int = 8
    max_corrections: int = 1

    def __post_init__(self) -> None:
        for v, upper in ((self.max_model_calls, MAX_TASK_MODEL_CALLS), (self.max_tool_calls, MAX_TASK_TOOL_CALLS),
                         (self.max_parallel_reads, 8), (self.context_results, 32),
                         (self.context_evidence, 64), (self.max_corrections, 4)):
            require(type(v) is int and 0 <= v <= upper, "budget.invalid")
        require(self.max_parallel_reads > 0, "budget.invalid")


@dataclass(frozen=True)
class RunResult:
    state: str
    reason_code: str | None
    evidence_refs: tuple[Json, ...]
    model_calls: int
    tool_calls: int
