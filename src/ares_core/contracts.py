"""ARES F01 control-plane contracts and wire identities (no IO or policy authority).

Wire dictionaries are detached on validation. Prefer load_json() at every wire
boundary: duplicate properties cannot be detected once another parser has dropped
them. For decimal/money use the field's string contract; never floats.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any, ClassVar, Mapping, TypedDict

from .contracts_schema import (DEFS, ERRORS, MAX_INT, MESSAGES, PAYLOADS, RESULTS,
                               WIRE_VERSION, schema_document)

MAX_DEPTH = 64
MAX_WIRE_BYTES = 8 * 1024 * 1024


class ScopeWire(TypedDict):
    installation_id: str
    tenant_id: str
    environment_id: str


class PrincipalWire(TypedDict):
    principal_id: str
    principal_kind: str
    effective_role: str
    scope: ScopeWire


class EntityRefWire(TypedDict):
    kind: str
    id: str
    scope: ScopeWire


class ContractError(ValueError):
    """A stable, safe error. Never includes offending keys, values or parser text."""

    def __init__(self, code: str = "schema.invalid", path: str = "$") -> None:
        if code not in ERRORS:
            code = "schema.invalid"
        self.code = code
        self.path = path
        self.category, self.safe_reason, self.retry_action = ERRORS[code]
        super().__init__(f"{code} at {path}")


def _bad(path: str = "$", code: str = "schema.invalid") -> None:
    raise ContractError(code, path)


def _quoted(value: str) -> str:
    # JCS disallows lone surrogate code points. Valid Unicode is not normalized.
    try:
        value.encode("utf-8", "strict")
    except UnicodeError:
        _bad()
    return json.encoder.encode_basestring(value)


def _canonical(value: Any, depth: int) -> str:
    if depth > MAX_DEPTH:
        _bad()
    t = type(value)
    if value is None:
        return "null"
    if t is bool:
        return "true" if value else "false"
    if t is int and abs(value) <= MAX_INT:
        return str(value)
    if t is str:
        return _quoted(value)
    if t is list:
        return "[" + ",".join(_canonical(v, depth + 1) for v in value) + "]"
    if t is dict:
        if any(type(k) is not str for k in value):
            _bad()
        try:
            ordered = sorted(value) if all(k.isascii() for k in value) else sorted(value, key=lambda k: k.encode("utf-16-be", "strict"))
        except UnicodeError:
            _bad()
        return "{" + ",".join(_quoted(k) + ":" + _canonical(value[k], depth + 1)
                              for k in ordered) + "}"
    _bad()


def canonical_json(value: Any) -> bytes:
    """RFC 8785 restricted profile: safe integers only, scalar Unicode, UTF-16 key order."""
    return _canonical(value, 0).encode("utf-8")


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            _bad()
        result[key] = value
    return result


def _no_number(_):
    _bad()


def _validate_json_tree(value: Any, depth: int) -> None:
    """The exact canonical profile's validity checks, without serializing.

    Decoded JSON is already built from exact builtin types. Sorting/quoting
    is necessary for fingerprints, not for checking the decoded tree; preserve
    the safe integer, scalar Unicode and depth checks used by `_canonical`.
    """
    if depth > MAX_DEPTH:
        _bad()
    t = type(value)
    if value is None or t is bool:
        return
    if t is int and abs(value) <= MAX_INT:
        return
    if t is str:
        value.encode("utf-8", "strict")
        return
    if t is list:
        for item in value:
            _validate_json_tree(item, depth + 1)
        return
    if t is dict:
        for key, item in value.items():
            if type(key) is not str:
                _bad()
            key.encode("utf-8", "strict")
            _validate_json_tree(item, depth + 1)
        return
    _bad()


def load_json(data: bytes | str) -> Any:
    """Decode strict UTF-8 once; reject duplicate keys, floats, invalid Unicode and oversized documents."""
    try:
        if type(data) is bytes:
            if len(data) > MAX_WIRE_BYTES:
                _bad()
            data = data.decode("utf-8", "strict")
        elif type(data) is str:
            if len(data.encode("utf-8", "strict")) > MAX_WIRE_BYTES:
                _bad()
        else:
            _bad()
        if data.startswith("\ufeff"):
            _bad()
        value = json.loads(data, object_pairs_hook=_pairs, parse_float=_no_number, parse_constant=_no_number)
        _validate_json_tree(value, 0)
        return value
    except ContractError:
        raise
    except (ValueError, UnicodeError, OverflowError, RecursionError):
        raise ContractError() from None


def digest_bytes(data: bytes) -> str:
    """Hash exact artifact bytes; never stringify or normalize artifact contents."""
    if type(data) is not bytes:
        _bad()
    return hashlib.sha256(data).hexdigest()


def content_digest(value: Any) -> str:
    """Hash a JSON value, not an artifact; use contract_digest for typed content."""
    return digest_bytes(canonical_json(value))


def _matches(schema, value):
    try:
        _check(schema, value, "$")
        return True
    except ContractError:
        return False


def _same(value, constant):
    return type(value) is type(constant) and value == constant


def _check(schema: dict, value: Any, path: str) -> None:
    """Only the closed set of schema vocabulary emitted in contracts_schema.

    No caller-supplied schemas, references, regexes, evaluation, or network IO.
    Standards-compliant third-party validators can consume the exported document.
    """
    if "$ref" in schema:
        name = schema["$ref"].split("/")[-1]
        _dispatch_guard(name, value, path)
        _check(DEFS[name], value, path)
        _semantic(name, value, path)
    if "type" in schema:
        t = {"array": list, "string": str, "object": dict, "integer": int, "boolean": bool}[schema["type"]]
        if type(value) is not t:
            _bad(path)
    if "const" in schema and not _same(value, schema["const"]):
        _bad(path)
    if "enum" in schema and not any(_same(value, candidate) for candidate in schema["enum"]):
        _bad(path)
    if type(value) is dict:
        props = schema.get("properties", {})
        if any(k not in value for k in schema.get("required", ())):
            _bad(path)
        if schema.get("additionalProperties") is False and any(k not in props for k in value):
            _bad(path)
        for key, sub in props.items():
            if key in value:
                # Only known, internally declared field names are ever exposed.
                _check(sub, value[key], path + "." + key)
    if type(value) is list and "items" in schema:
        if len(value) < schema.get("minItems", 0):
            _bad(path)
        for idx, part in enumerate(value):
            _check(schema["items"], part, f"{path}[{idx}]")
    if type(value) is str:
        if len(value) < schema.get("minLength", 0):
            _bad(path)
        if "pattern" in schema and re.search(schema["pattern"], value) is None:
            _bad(path)
    if type(value) is int and ("minimum" in schema and value < schema["minimum"] or
                               "maximum" in schema and value > schema["maximum"]):
        _bad(path)
    if "if" in schema:
        branch = "then" if _matches(schema["if"], value) else "else"
        if branch in schema:
            _check(schema[branch], value, path)
    if "not" in schema and _matches(schema["not"], value):
        _bad(path)
    if "anyOf" in schema and not any(_matches(s, value) for s in schema["anyOf"]):
        _bad(path)
    for sub in schema.get("allOf", ()):
        _check(sub, value, path)


def _dispatch_guard(name, v, path):
    if type(v) is not dict:
        return
    if name in ("MessageEnvelope", "TypedPayload"):
        field, catalog = ("message_type", MESSAGES) if name == "MessageEnvelope" else ("schema_id", PAYLOADS)
        if type(v.get(field)) is str and v[field] not in catalog:
            _bad(path + "." + field, "schema.unsupported")
        if type(v.get("schema_version")) is str and v["schema_version"] != WIRE_VERSION:
            _bad(path + ".schema_version", "schema.unsupported")


def _nested_scopes(v):
    if type(v) is list:
        for child in v:
            yield from _nested_scopes(child)
    elif type(v) is dict:
        for k, child in v.items():
            if k == "scope":
                yield child
            else:
                yield from _nested_scopes(child)


def _bound_ref(v, name, kind, path):
    if name in v and v[name]["entity"]["kind"] != kind:
        _bad(path + "." + name)


def _semantic(name: str, v: Any, path: str) -> None:
    if name == "Timestamp":
        try:
            datetime.fromisoformat(v)
        except ValueError:
            _bad(path)
    elif name in ("ResearchRequest", "ResearchCommandData"):
        ids = [c["criterion_id"] for c in v["criteria"]]
        if len(ids) != len(set(ids)):
            _bad(path + ".criteria")
        _bound_ref(v, "source_profile", "source_profile", path)
        if name == "ResearchRequest" and v["revision"] > 1 and v["prior_request_revision"] != v["revision"] - 1:
            _bad(path + ".prior_request_revision")
    elif name == "Observation":
        _bound_ref(v, "source_profile", "source_profile", path)
    elif name == "Interpretation":
        _bound_ref(v, "schema_ref", "schema", path)
        _bound_ref(v, "bundle_ref", "bundle", path)
        if v["fields"]["schema_id"] != "fixture.document_read":
            _bad(path + ".fields", "schema.unsupported")
    elif name == "ProcessingOutcome":
        _bound_ref(v, "bundle_ref", "bundle", path)
    elif name == "OutputStatus":
        _bound_ref(v, "interpretation_ref", "interpretation", path)
    elif name == "Candidate":
        if v["author_task_ref"]["kind"] != "task":
            _bad(path + ".author_task_ref")
        if v["content_digest"] != v["candidate_content_ref"]["version"]["content_digest"]:
            _bad(path + ".content_digest", "integrity.failed")
    elif name == "ExampleResult":
        _bound_ref(v, "example_ref", "example", path)
    elif name in ("Release", "ValidationReport"):
        _bound_ref(v, "candidate", "candidate", path)
        if name == "ValidationReport":
            _bound_ref(v, "validator", "validator", path)
            _bound_ref(v, "suite_version_ref", "suite", path)
            if (v["outcome"] == "pass") != all(r["outcome"] == "pass" for r in v["results"]):
                _bad(path + ".results")
            refs = [content_digest(r["example_ref"]) for r in v["results"]]
            if len(refs) != len(set(refs)):
                _bad(path + ".results")
        else:
            _bound_ref(v, "validation_ref", "validation_report", path)
            _bound_ref(v, "previous_release_ref", "release", path)
    elif name == "ErrorEnvelope":
        if v["error_code"] in ("scope.denied","policy.denied") and any(k in v for k in
                ("actual_revision", "expected_revision", "evidence_ref", "subject_ref")):
            _bad(path)
    elif name == "MessageEnvelope":
        typ = v["message_type"]
        data, subject = v["payload"]["data"], v["subject"]
        _, sk, mode = MESSAGES[typ]
        if mode == "create" and subject["id"] != v["operation_id"]:
            _bad(path + ".subject.id")
        if typ in ("research.create", "research.revise") and data["client_operation_id"] != v["operation_id"]:
            _bad(path + ".payload.data.client_operation_id")
        if mode in ("update", "fact"):
            key = sk + "_ref"
            if key in data:
                rr = data[key]
                revision = v["resulting_revision" if mode == "fact" else "expected_revision"]
                if rr["entity"] != subject or rr["revision"] != revision:
                    _bad(path + ".payload.data." + key)
        if typ == "requirement.request" and data["requester_domain"] == data["target_domain"]:
            _bad(path + ".payload.data.target_domain")
        if typ == "research.created" and v["resulting_revision"] != 1:
            _bad(path + ".resulting_revision")
        if typ == "research.revised" and v["resulting_revision"] < 2:
            _bad(path + ".resulting_revision")


def _as_json(data):
    return data.to_dict() if isinstance(data, _WireRecord) else data


def validate_contract(name: str, data: Any) -> Any:
    """Validate structure, exact schema version, semantic bindings, and nested scope.

    Returns a fresh detached wire value (including when the input is a model).
    Passing validation confers NO access permission.
    """
    if type(name) is not str or name not in DEFS:
        _bad("$", "schema.unsupported")
    # Snapshot before validation so no user-supplied mapping/dict methods run
    # while field checks, authorization bindings or fingerprints are calculated.
    snapshot = json.loads(canonical_json(_as_json(data)))
    _check({"$ref": "#/$defs/" + name}, snapshot, "$")
    scopes = iter(_nested_scopes(snapshot))
    good = next(scopes, None)
    if any(scope != good for scope in scopes):
        _bad("$.scope", "scope.denied")
    return snapshot


def validate_scope(data) -> ScopeWire:
    return validate_contract("Scope", data)


def validate_envelope(data) -> dict:
    return validate_contract("MessageEnvelope", data)


def validate_research_request(data) -> dict:
    return validate_contract("ResearchRequest", data)


def validate_observation(data) -> dict:
    return validate_contract("Observation", data)


def validate_id(value: str) -> str:
    return validate_contract("ID", value)


def validate_revision(value: int, *, allow_zero: bool = False) -> int:
    return validate_contract("Count" if allow_zero else "Revision", value)


def validate_timestamp(value: str) -> str:
    return validate_contract("Timestamp", value)


def validate_digest(value: str) -> str:
    return validate_contract("Digest", value)


def contract_digest(name: str, value: Any) -> str:
    return content_digest(validate_contract(name, value))


def envelope_digest(envelope: dict) -> str:
    """Integrity of the entire immutable transport envelope, including timestamps."""
    return contract_digest("MessageEnvelope", envelope)


def command_fingerprint(envelope: dict, authenticated_principal: dict) -> str:
    """Semantic command identity. Principal MUST come from trusted authentication."""
    env = validate_envelope(envelope)
    principal = validate_contract("Principal", authenticated_principal)
    if env["kind"] != "command":
        _bad("$.kind")
    if env["scope"] != principal["scope"]:
        _bad("$.scope", "scope.denied")
    document = {k: env[k] for k in ("scope", "message_type", "schema_version", "operation_id",
                                     "subject", "expected_revision", "payload")}
    document["principal"] = {k: principal[k] for k in ("principal_id", "principal_kind", "effective_role")}
    return content_digest(document)


def file_delivery_key(identity: dict) -> str:
    """File delivery key local to (scope, source_id). Digest is evidence, NOT identity."""
    v = validate_contract("FileDeliveryIdentity", identity)
    return "file:" + v["upload_id"] + ":" + str(v["record_position"])


def same_file_delivery(first: dict, second: dict) -> bool:
    """Compare two deliveries already in the same scope/source. Reject changed bytes at one position."""
    a, b = (validate_contract("FileDeliveryIdentity", i) for i in (first, second))
    if (a["upload_id"], a["record_position"]) != (b["upload_id"], b["record_position"]):
        return False
    if a["input_digest"] != b["input_digest"]:
        _bad("$.input_digest", "integrity.failed")
    return True


def check_reference(ref_type: str, value: dict, authorized_scope: dict, *, at: str | None = None) -> dict:
    """Scope/retention gate, not an ACL: owner must still check live role, category and policy at readback."""
    if ref_type not in ("EntityRef", "VersionRef", "ProtectedRef", "PolicyRef"):
        _bad("$", "schema.unsupported")
    reference = validate_contract(ref_type, value)
    scope = validate_scope(authorized_scope)
    if any(s != scope for s in _nested_scopes(reference)):
        _bad("$.scope", "scope.denied")
    if at is not None:
        now = validate_timestamp(at)
        if ref_type == "ProtectedRef" and "available_until" in reference and now >= reference["available_until"]:
            _bad("$", "input.expired")
    return reference


def safe_error(code: str, scope: dict, operation_id: str) -> dict:
    """Build a bounded public diagnostic without serializing the originating exception."""
    if type(code) is not str or code not in ERRORS:
        _bad("$.error_code", "schema.unsupported")
    category, reason, retry = ERRORS[code]
    return validate_contract("ErrorEnvelope", {"error_code":code, "category":category, "scope":scope,
                             "operation_id":operation_id, "safe_reason":reason, "retry_action":retry})


@dataclass(frozen=True, init=False, slots=True, repr=False)
class _WireRecord:
    """Immutable validated model: preserve bytes; return detached views to callers."""
    _encoded: bytes
    NAME: ClassVar[str]

    def __init__(self, mapping: Mapping | None = None, /, **fields) -> None:
        if mapping is not None and fields:
            _bad()
        object.__setattr__(self, "_encoded", canonical_json(validate_contract(
            self.NAME, fields if mapping is None else mapping)))

    @classmethod
    def from_dict(cls, mapping: Mapping):
        return cls(mapping)

    def to_dict(self) -> dict:
        return json.loads(self._encoded)

    def __getitem__(self, key: str):
        return self.to_dict()[key]


class Scope(_WireRecord):
    NAME = "Scope"


class Principal(_WireRecord):
    NAME = "Principal"


class EntityRef(_WireRecord):
    NAME = "EntityRef"


class VersionRef(_WireRecord):
    NAME = "VersionRef"


class ProtectedRef(_WireRecord):
    NAME = "ProtectedRef"


class ResearchRequest(_WireRecord):
    NAME = "ResearchRequest"


class Observation(_WireRecord):
    NAME = "Observation"


class MessageEnvelope(_WireRecord):
    NAME = "MessageEnvelope"

    def command_fingerprint(self, authenticated_principal) -> str:
        return command_fingerprint(self.to_dict(), authenticated_principal)

    def envelope_digest(self) -> str:
        return digest_bytes(self._encoded)
