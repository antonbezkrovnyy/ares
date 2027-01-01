"""F01 v1 wire catalogue. One source for runtime validation and exported JSON Schema.

The public names under $defs are stable for this wire version. The fixture-only
payloads are intentionally not a production Factory or a domain rule language.
"""
from __future__ import annotations

import copy

WIRE_VERSION = "1.0.0"
MAX_INT = (1 << 53) - 1
IMMUTABLE_KINDS = ("evidence", "candidate", "release", "schema", "bundle", "example",
                   "suite", "validator", "validation_report", "input_set", "input")
RESULTS = ("complete", "unknown_format", "ambiguous_parser", "invalid_value",
           "missing_required_field", "blocked_by_policy", "buffer_expired",
           "buffer_overflow", "runtime_failure")
TASK_STATES = ("REQUESTED", "READY", "RUNNING", "WAIT_RESOURCE", "WAIT_INPUT",
               "WAIT_RETRY", "WAIT_DEPENDENCY", "VALIDATING", "VALIDATED",
               "PAUSED", "BLOCKED", "SUCCEEDED", "FAILED", "REJECTED", "CANCELLED")
RETRY_ACTIONS = ("none", "readback", "resubmit_same", "wait_condition",
                 "recompute_new_revision", "operator")

# Public diagnostic strings are finite constants. Neither inputs nor exception
# strings from transport, providers, schemas, or storage become public reasons.
ERRORS = {
    "schema.unsupported": ("validation", "Unsupported contract or version.", "none"),
    "schema.invalid": ("validation", "The value does not satisfy its contract.", "none"),
    "scope.denied": ("policy", "The referenced scope is not permitted.", "none"),
    "policy.denied": ("policy", "The current policy does not permit this operation.", "none"),
    "operation.key_conflict": ("conflict", "The operation key is already bound.", "none"),
    "revision.conflict": ("conflict", "The expected revision did not match.", "recompute_new_revision"),
    "executor.stale_epoch": ("conflict", "The execution epoch is no longer current.", "none"),
    "artifact.stale_validation": ("conflict", "The validation snapshot is no longer current.", "recompute_new_revision"),
    "dependency.cycle": ("conflict", "The dependency would form a cycle.", "none"),
    "dependency.unsatisfied": ("conflict", "A required dependency is unresolved.", "wait_condition"),
    "resource.quota_exhausted": ("resource", "The permitted quota is exhausted.", "wait_condition"),
    "resource.unavailable": ("resource", "A required resource is unavailable.", "wait_condition"),
    "input.expired": ("validation", "The input retention interval has ended.", "wait_condition"),
    "input.unavailable": ("resource", "The required input is unavailable.", "wait_condition"),
    "tool.invalid_arguments": ("validation", "Tool arguments are not valid.", "none"),
    "tool.repeated_failed_mutation": ("conflict", "The mutation failed repeatedly.", "operator"),
    "transport.transient": ("transient", "The transport failed transiently.", "resubmit_same"),
    "effect.unknown": ("unknown_effect", "The external effect has not been confirmed.", "readback"),
    "validation.failed": ("validation", "The required validation did not pass.", "none"),
    "integrity.failed": ("fatal", "The integrity check did not pass.", "operator"),
}


def ref(name):
    return {"$ref": "#/$defs/" + name}


def enum(*values):
    return {"enum": list(values)}


def array(item, minimum=0):
    return {"type": "array", "items": ref(item) if isinstance(item, str) else item,
            "minItems": minimum}


def obj(required, optional=None):
    props = {k: ref(v) if isinstance(v, str) else v for k, v in
             {**required, **(optional or {})}.items()}
    return {"type": "object", "additionalProperties": False, "properties": props,
            "required": list(required)}


def condition(if_schema, then, otherwise=None):
    c = {"if": if_schema, "then": then}
    if otherwise is not None:
        c["else"] = otherwise
    return c


def where(field, value):
    return {"properties": {field: value}, "required": [field]}


def forbid(*fields):
    return {"not": {"anyOf": [{"required": [f]} for f in fields]}}


def rules(base, *clauses):
    return {**base, "allOf": list(clauses)}


def pattern(expr):
    # JSON Schema's regex search is not fullmatch. A plain '$' in many regex
    # engines matches before a final newline. This negative lookahead means EOF.
    return {"type": "string", "pattern": "^" + expr + r"(?![\s\S])"}


DEFS = {
    "ID": pattern(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"),
    "Timestamp": {**pattern(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z"),
                  "format": "date-time"},
    "Digest": pattern(r"[0-9a-f]{64}"),
    "SchemaVersion": pattern(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"),
    "Token": pattern(r"[A-Za-z][A-Za-z0-9._-]*"),
    "Text": {"type": "string", "minLength": 1, "pattern": r"\S"},
    "Revision": {"type": "integer", "minimum": 1, "maximum": MAX_INT},
    "Count": {"type": "integer", "minimum": 0, "maximum": MAX_INT},
    "Boolean": {"type": "boolean"},
    "Money": obj({"currency": pattern("[A-Z]{3}"),
                  "amount": pattern(r"(?:0|[1-9][0-9]*)(?:\.[0-9]+)?")}),
    "Scope": obj({"installation_id": "ID", "tenant_id": "ID", "environment_id": "ID"}),
    "Principal": obj({"principal_id": "ID", "principal_kind": enum("user", "service"),
                      "effective_role": "Token", "scope": "Scope"}),
    "EntityRef": obj({"kind": "Token", "id": "ID", "scope": "Scope"}),
    "VersionRef": rules(obj({"entity": "EntityRef", "revision": "Revision"},
                            {"content_digest": "Digest"}),
                        condition(where("entity", where("kind", enum(*IMMUTABLE_KINDS))),
                                  {"required": ["content_digest"]})),
    "ProtectedRef": rules(obj({"version": "VersionRef", "content_kind": "Token",
                               "size_bytes": "Count", "category": "Token"},
                              {"available_until": "Timestamp"}),
                          {"properties": {"version": {"required": ["content_digest"]}}}),
    "PolicyRef": rules(ref("VersionRef"),
                       {"properties": {"entity": where("kind", {"const": "policy"})}}),
    "Criterion": rules(obj({"criterion_id": "ID", "kind": "Token", "required": "Boolean",
                            "expected_outcome": "Token", "description": "Text"},
                           {"field_ref": "Text", "expected_type": "Token", "unit": "Token",
                            "evidence_ref": "ProtectedRef"}),
                       condition(where("kind", enum("field", "typed_field", "quantity")),
                                 {"required": ["field_ref"]}),
                       condition(where("kind", enum("typed_field", "quantity")),
                                 {"required": ["expected_type"]}),
                       condition(where("kind", enum("quantity")), {"required": ["unit"]})),
}
research_fields = {
    "source_id": "ID", "source_profile": "VersionRef", "input_set": "ProtectedRef",
    "input_count": "Count", "target": enum("ares", "siem", "both"),
    "criteria": array("Criterion", 1), "policy_ref": "PolicyRef", "requested_at": "Timestamp",
    "client_operation_id": "ID", "baseline_refs": array("VersionRef"),
}
research_optional = {"source_format_hint": "Token", "vendor": "Token", "vendor_version": "Text"}
vendor = condition(where("target", enum("siem", "both")),
                   {"required": ["vendor", "vendor_version"],
                    "properties": {"vendor_version": {"not": {"pattern": r"^\s*(?:[Ll][Aa][Tt][Ee][Ss][Tt]|\*)\s*$"}}}},
                   forbid("vendor", "vendor_version"))
DEFS.update({
    "ResearchCommandData": rules(obj(research_fields, research_optional), vendor),
    "ResearchRequest": rules(obj({"research_id": "ID", "revision": "Revision", "scope": "Scope",
                                  "principal": "Principal", "created_at": "Timestamp",
                                  **research_fields},
                                 {**research_optional, "prior_request_revision": "Revision"}),
                             vendor, condition(where("revision", {"minimum": 2}),
                                               {"required": ["prior_request_revision"]},
                                               forbid("prior_request_revision"))),
    "FileDeliveryIdentity": obj({"upload_id": "ID", "record_position": "Count", "input_digest": "Digest"}),
    "Observation": obj({"observation_id": "ID", "scope": "Scope", "source_id": "ID",
                        "source_profile": "VersionRef", "delivery_key": "Text", "received_at": "Timestamp",
                        "input_ref": "ProtectedRef"}),
    "ProcessingOutcome": rules(obj({"outcome_id": "ID", "observation_id": "ID",
                                    "scope": "Scope", "processing_attempt_id": "ID",
                                    "result": enum(*RESULTS), "evidence_refs": array("ProtectedRef")},
                                   {"bundle_ref": "VersionRef", "reason_code": "Token"}),
                               condition(where("result", {"const":"complete"}),
                                         {"required":["bundle_ref"], **forbid("reason_code")},
                                         {"required":["reason_code"]})),
    "Interpretation": obj({"observation_id": "ID", "interpretation_revision": "Revision",
                           "scope": "Scope", "schema_ref": "VersionRef", "bundle_ref": "VersionRef",
                           "fields": "TypedPayload", "lineage_refs": array("VersionRef", 1), "produced_at": "Timestamp"}),
    "OutputStatus": rules(obj({"output_id": "ID", "interpretation_ref": "VersionRef",
                               "operation_id": "ID", "status": enum("pending", "confirmed", "unknown", "failed")},
                              {"receipt_ref": "ProtectedRef"}),
                          condition(where("status", {"const":"confirmed"}), {"required":["receipt_ref"]})),
    "Candidate": obj({"candidate_id": "ID", "revision": "Revision", "scope": "Scope",
                      "owner_domain": "Token", "rule_id": "ID", "domain_schema_version": "SchemaVersion",
                      "candidate_content_ref": "ProtectedRef", "content_digest": "Digest",
                      "input_set_ref": "ProtectedRef", "author_task_ref": "EntityRef",
                      "baseline_refs": array("VersionRef"), "dependency_refs": array("VersionRef")}),
    "ExampleRecord": rules(obj({"example_id": "ID", "example_group": enum("positive","negative","boundary"),
                                "input_ref": "ProtectedRef", "expected_outcome":"Token", "digest":"Digest"},
                               {"expected_fields":"TypedPayload", "required_context":"TypedPayload"}),
                           condition(where("expected_outcome", enum("complete","success")),
                                     {"required":["expected_fields"]})),
    "ExampleResult": rules(obj({"example_ref":"VersionRef", "outcome":enum("pass","fail"),
                                "evidence_ref":"ProtectedRef"}, {"reason_code":"Token"}),
                           condition(where("outcome",{"const":"fail"}), {"required":["reason_code"]})),
    "ValidationReport": obj({"report_id":"ID", "candidate":"VersionRef", "suite_version_ref":"VersionRef",
                             "dependency_refs":array("VersionRef"), "validator":"VersionRef",
                             "outcome":enum("pass","fail"), "results":array("ExampleResult", 1),
                             "policy_ref":"PolicyRef", "checked_at":"Timestamp"}),
    "Release": obj({"release_id":"ID","owner_domain":"Token","rule_id":"ID",
                    "release_revision":"Revision","candidate":"VersionRef","validation_ref":"VersionRef",
                    "dependency_refs":array("VersionRef"),"policy_ref":"PolicyRef","created_at":"Timestamp"},
                   {"previous_release_ref":"VersionRef"}),
    "ErrorEnvelope": rules(obj({"error_code":enum(*ERRORS),"category":enum("validation","policy",
                                "conflict","resource","transient","unknown_effect","fatal"),
                                "scope":"Scope","operation_id":"ID","safe_reason":"Text","retry_action":enum(*RETRY_ACTIONS)},
                               {"subject_ref":"EntityRef","expected_revision":"Count","actual_revision":"Revision",
                                "evidence_ref":"ProtectedRef"}),
                           *(condition(where("error_code",{"const":code}),
                                       {"properties":{"category":{"const":cat},"safe_reason":{"const":reason}}})
                             for code,(cat,reason,_) in ERRORS.items())),
    # Namespaced test payload, NOT a stable Factory class.
    "FixtureDocRead": obj({"event_time":"Timestamp","user":"Text","op":{"const":"read"},"object":"Text","bytes":"Count"}),
    "FixtureCapabilityQuery": obj({"capability":"Token"}),
})
# Each registered message pins kind, subject, action precondition, and one
# closed payload. Ref-only messages carry the immutable input/result snapshot,
# not opaque unvalidated provider logs. Processing them is outside F01.
MESSAGES = {}
PAYLOADS = {"fixture.document_read":"FixtureDocRead", "fixture.capability_query":"FixtureCapabilityQuery"}


def add_message(name, kind, subject_kind, mode, data):
    schema = data
    if not isinstance(data, str):
        schema = "Payload_" + name.replace(".", "_")
        DEFS[schema] = data
    MESSAGES[name] = (kind, subject_kind, mode)
    PAYLOADS[name] = schema


add_message("research.create", "command", "research_intent", "create", "ResearchCommandData")
add_message("research.revise", "command", "research", "update", "ResearchCommandData")
for n in ("research.created", "research.revised"):
    add_message(n, "event", "research", "fact", obj({"research_ref":"VersionRef"}))
add_message("task.enqueue","command","task_intent","create",
            obj({"research_ref":"VersionRef","owner_domain":"Token","input_ref":"ProtectedRef","priority":"Count"}))
for n in ("task.admit", "task.resume", "task.pause", "task.cancel"):
    add_message(n, "command", "task", "update",
                obj({"task_ref":"VersionRef"}, {"reason_code":"Token","policy_ref":"PolicyRef"}))
for n in ("task.requested", "task.state_changed"):
    add_message(n, "event", "task", "fact", obj({"task_ref":"VersionRef", "state":enum(*TASK_STATES)}))
add_message("requirement.request", "command", "requirement_intent", "create",
            obj({"origin_task_ref":"EntityRef","requester_domain":"Token","target_domain":"Token",
                 "origin_input_ref":"VersionRef","capability_kind":"Token","typed_query":"TypedPayload",
                 "criteria":array("Criterion", 1),"blocking":"Boolean","baseline_refs":array("VersionRef"),
                 "evidence_refs":array("ProtectedRef")}))
add_message("requirement.resolve","command","requirement","update",
            obj({"requirement_ref":"VersionRef","artifact_refs":array("VersionRef", 1),
                 "evidence_refs":array("ProtectedRef", 1)}))
for n in ("requirement.requested","requirement.resolved","requirement.blocked"):
    add_message(n,"event","requirement","fact",
                obj({"requirement_ref":"VersionRef"}, {"reason_code":"Token"}))
add_message("candidate.submit","command","candidate_intent","create",
            obj({"task_ref":"VersionRef","candidate_content_ref":"ProtectedRef","input_set_ref":"ProtectedRef",
                 "owner_domain":"Token","rule_id":"ID","domain_schema_version":"SchemaVersion",
                 "baseline_refs":array("VersionRef"),"dependency_refs":array("VersionRef")}))
add_message("candidate.validate","command","candidate","update",
            obj({"candidate_ref":"VersionRef","suite_version_ref":"VersionRef","validator":"VersionRef",
                 "dependency_refs":array("VersionRef"),"policy_ref":"PolicyRef"}))
add_message("candidate.created","event","candidate","fact",obj({"candidate_ref":"VersionRef"}))
add_message("candidate.checked","event","candidate","fact",obj({"candidate_ref":"VersionRef","validation_ref":"VersionRef"}))
add_message("knowledge.publish","command","release_intent","create",
            obj({"candidate_ref":"VersionRef","validation_ref":"VersionRef","policy_ref":"PolicyRef"}))
add_message("knowledge.published","event","release","fact",obj({"release_ref":"VersionRef"}))
add_message("effect.reconcile","command","effect","update",obj({"effect_ref":"VersionRef"}))
add_message("effect.settled","event","effect","fact",obj({"effect_ref":"VersionRef","receipt_ref":"ProtectedRef"}))
add_message("effect.unknown","event","effect","fact",obj({"effect_ref":"VersionRef","reason_code":"Token"}))

# 'if' dispatch rather than an unconstrained data object. Binding in MessageEnvelope
# prevents a valid payload for a different command from being smuggled through.
DEFS["TypedPayload"] = rules(
    obj({"schema_id":enum(*PAYLOADS),"schema_version":{"const":WIRE_VERSION},"data":{"type":"object"}}),
    *(condition(where("schema_id",{"const":sid}),{"properties":{"data":ref(d)}}) for sid,d in PAYLOADS.items()))
DEFS["MessageEnvelope"] = rules(
    obj({"message_id":"ID","kind":enum("command","event"),"message_type":enum(*MESSAGES),
         "schema_version":{"const":WIRE_VERSION},"producer_id":"ID","scope":"Scope","occurred_at":"Timestamp",
         "correlation_id":"ID","operation_id":"ID","subject":"EntityRef","partition_key":"Text",
         "payload":"TypedPayload"},{"causation_id":"ID","expected_revision":"Count","resulting_revision":"Revision"}),
    *(condition(where("message_type",{"const":n}),
                {"properties":{"kind":{"const":k},"subject":where("kind",{"const":sk}),
                               "payload":where("schema_id",{"const":n}),
                               **({"expected_revision":{"const":0}} if m=="create" else
                                  {"expected_revision":ref("Revision")} if m=="update" else {})},
                 "required":["resulting_revision" if m=="fact" else "expected_revision"],
                 **forbid("expected_revision" if m=="fact" else "resulting_revision")})
      for n,(k,sk,m) in MESSAGES.items()))


def schema_document(name="MessageEnvelope"):
    """Self-contained draft 2020-12 document: no network or remote refs."""
    if name not in DEFS:
        raise KeyError("unknown F01 contract")
    return {"$schema":"https://json-schema.org/draft/2020-12/schema",
            "$id":"urn:ares:f01:1.0.0:" + name, "$ref":"#/$defs/"+name,
            "$comment":"Scope equality, identity binding, UTC calendar validity, precise JSON projection, and live policy are not expressible in structural JSON Schema alone.",
            "$defs":copy.deepcopy(DEFS)}
