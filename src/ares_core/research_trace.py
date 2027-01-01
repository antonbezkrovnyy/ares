"""K07 synthetic diagnostics, not a source of authority or a general log exporter.

Build a chronological, bounded trace from actual F02/F04/K05 records. The public
projection contains only closed enums, host identities/digests, counts and flags.
The optional owner envelope adds explicit bounded feedback (not hidden reasoning,
prompts, rules, samples, provider bodies or held-out examples). A separate private
volume still holds the authoritative records. See K07 for consent and routing.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import os
import re
import stat
import tempfile
from pathlib import Path
from uuid import UUID

from .contracts import MAX_WIRE_BYTES, canonical_json, content_digest, load_json
from .decision_diagnostics import checked_diagnostic, checked_public_diagnostic
from .transport_provenance import checked_provenance, checked_public_provenance

VERSION = "ares.synthetic.research.trace/1"
EXPLICIT_VERSION = "ares.synthetic.research.trace/2"
SCALABLE_VERSION = "ares.synthetic.research.trace/3"
from .experiment_admission import OWNER_EVIDENCE, REGRESSION, TRACE_CALL_LIMIT, TASK_DECISION_LIMIT, TASK_TOOL_LIMIT
PROFILE = "k06.synthetic.archive-read.v1"
PUBLIC_FILE = "trace-public.json"
OWNER_FILE = "trace-owner.enc.json"
LEGACY_MAX_PUBLIC = 192 * 1024
V2_MAX_PUBLIC = 768 * 1024
V2_MAX_PRIVATE = 1280 * 1024
V2_MAX_ENVELOPE = 1720 * 1024
MAX_DETAIL = 48 * 1024
LEGACY_MAX_CALLS = 48
V2_MAX_CALLS = 192
V2_TASK_CALLS = 64
MAX_CALLS = TRACE_CALL_LIMIT
# Fit encrypted artifact within F01's decoder limit. RSA wrapped key, nonce,
# authenticated header and JSON wrapper occupy far less than the 16 KiB reserve.
# AES-GCM adds 16 bytes and base64 rounds to groups of four.
MAX_ENVELOPE = MAX_WIRE_BYTES
MAX_PRIVATE = ((MAX_ENVELOPE - 16 * 1024) // 4) * 3 - 16
# Each explicit K09 note has at most 2*180 Unicode scalars (4 UTF-8 bytes each),
# plus IDs and bounded wrapper. Reserve detail omission markers and JSON overhead.
MAX_PRIVATE_FEEDBACK_BYTES = MAX_CALLS * (2 * 180 * 4 + 512)
MAX_PUBLIC = MAX_PRIVATE - MAX_DETAIL - MAX_PRIVATE_FEEDBACK_BYTES - MAX_CALLS * 256 - 16 * 1024


class TraceCapacityError(ValueError):
    def __init__(self):
        super().__init__("trace.capacity_exceeded")


def _scalable(run):
    experiment = run.get("experiment")
    rep = experiment.get("representation") if isinstance(experiment, dict) else None
    if not isinstance(rep, dict):
        return False
    return (rep.get("domain_model_decisions") == TASK_DECISION_LIMIT and
            rep.get("domain_tool_invocations") == TASK_TOOL_LIMIT)


def _public_limit(version):
    return {VERSION: LEGACY_MAX_PUBLIC, EXPLICIT_VERSION: V2_MAX_PUBLIC,
            SCALABLE_VERSION: MAX_PUBLIC}.get(version, 0)

DOMAINS = ("parser", "normalization", "taxonomy")
_PHASES = {
    "parser": ("search", "read", "probe", "compare_catalog", "propose", "preview", "test"),
    "normalization": ("search", "catalog", "inspect", "propose", "preview", "test", "stage"),
    "taxonomy": ("search", "catalog", "inspect", "propose", "preview", "test", "stage"),
}
_TOOLS = {
    "parser": {"search", "get", "read", "probe", "run", "evaluate", "draft", "repair", "feedback",
               "capabilities", "workspace", "inspect_format", "inspect_component", "case_status", "explain"},
    "normalization": {"search", "catalog", "inspect", "read_hit", "draft", "repair", "preview", "test", "stage", "gap", "propose_requirement", "withdraw_requirement",
                      "catalog_find", "catalog_get", "operation_preview", "case_status", "explain",
                      "asset.inspect","asset.search","asset.read","asset.draft","asset.repair","asset.preview","asset.test","asset.stage",
                      "asset.chain_find","asset.chain_read","asset.chain_preview",
                      "profile_get","profile_check","profile_materialize"},
    "taxonomy": {"search", "catalog", "inspect", "read_hit", "draft", "repair", "preview", "test", "stage", "gap", "propose_requirement", "withdraw_requirement",
                 "catalog_find", "catalog_get", "case_status", "explain"},
}
_FEEDBACK_TOOLS = {"feedback", "gap", "report_feedback", "list_open_feedback", "get_feedback"}
_ACTIONS = {"tool", "propose", "finish", "defer", "invalid", "stop", "report_feedback", "propose_requirement"}
_TASK_STATES = {"NEW", "READY", "RUNNING", "VALIDATING", "VALIDATED", "SUCCEEDED", "FAILED",
                "REJECTED", "CANCELLED", "BLOCKED", "WAIT_DEPENDENCY", "WAIT_INPUT",
                "WAIT_RESOURCE", "WAIT_RETRY"}
_CALL_STATES = {"intent", "reserved", "dispatching", "dispatched", "settled", "released", "unknown"}
_RUN_STATES = {"running", "stopped", "verified_replay_and_reuse", "admitted_not_activated", "no_network"}
_REASONS = {
    "research.missing_tool_evidence", "research.finish_unverified", "research.task_stopped",
    "research.case_deadline", "research.uncertain_activity", "research.checkpoint_capacity", "trace.capacity_exceeded", "trace.unavailable",
    "research.unsettled_effect", "research.receipt_mismatch", "research.unexpected_binding",
    "research.failed_closed", "research.incomplete", "research.finish_rejected",
    "config_or_execution_failed_closed", "accounting.reconciliation_required",
    "input.unavailable", "input.expired", "policy.denied", "scope.denied", "effect.unknown",
    "resource.quota_exhausted", "resource.unavailable", "executor.stale_epoch",
    "schema.invalid", "schema.unsupported", "integrity.failed", "artifact.stale_validation",
    "validation.failed", "artifact.missing_digest", "tool.invalid_arguments", "tool.rejected",
    "tool.repeated_failed_mutation", "proposal.invalid_output", "proposal.refused",
    "proposal.incomplete", "proposal.budget_overrun", "model.not_dispatched",
    "insufficient_information", "unsupported_format", "missing_dependency", "research.finish_incomplete",
    "trace.unavailable", "unknown",
}
_LOCAL_FEEDBACK_REJECTIONS = {"feedback.corpus_copy", "feedback.invalid_text", "feedback.binding_conflict",
                              "feedback.evidence_unavailable", "feedback.denied"}
_OBSERVATION_BLOCKERS = {"interface.required_capability_missing", "observation.required_value_missing",
                         "observation.required_role_missing", "observation.condition_value_missing",
                         "observation.unknown_enum", "observation.invalid_value", "observation.class_mismatch"}
_CASE_STATUSES = {"inputs_present","needs_input","needs_knowledge","invalid_input","needs_dependency","different_class"}
_GUIDANCE = {"continue","supply_observed_value","clarify_dictionary","inspect_invalid_value",
             "request_upstream_capability","defer_different_class"}
_PREVIEW_REASONS = {"operation_available","wrong_capability","owner_context_missing","missing_input","conversion_rejected"}
_ENUM_FIELDS = {
    "mode": {"source", "metadata", "semantic", "all", "available", "missing"},
    "target": {"draft", "catalog"},
    "kind": {"rule", "dictionary", "capability", "evidence_request", "ambiguity", "capture_review", "format_review",
             "field", "lookup", "operation", "source", "profile", "class", "role", "module", "module_field"},
    "focus": {"all", "target", "upstream", "catalog"},
    "reason": {"missing_sample", "ambiguous", "capture_gap", "unsupported_codec"},
    "format": {"ordered-kv", "json-object", "literal-template", "unsupported", "unavailable", "over_budget"},
    "codec": {"ordered-kv", "json-object", "literal-template", "csv", "cef", "kv-flex", "grok", "pipeline", "xml", "syslog-envelope", "unavailable"},
    "outcome": {"unique_match", "unknown_format", "ambiguous_parser", "parser_error",
                "normalized", "classified", "complete", "unmapped", "normalization_error",
                "taxonomy_error", "unknown_class", "incompatible"},
    "category": {"format", "capture", "normalization", "taxonomy", "knowledge", "evidence", "validation", "other", "tooling", "capability", "factory", "context", "identity", "resource", "input", "schema", "policy", "effect"},
    "problem": {"unsupported_format", "ambiguous_match", "missing_field", "invalid_value", "incompatible_type",
                "unknown_semantics", "missing_knowledge", "controls_failed", "insufficient_evidence", "other_problem", "missing_tool", "overbroad_tool", "unclear_tool_contract", "missing_context", "missing_evidence", "unsupported_transform", "validation_loop"},
    "remedy": {"inspect_source", "supply_examples", "clarify_contract", "update_upstream", "add_knowledge",
               "rerun_controls", "review_rule", "owner_review"},
    "evidence": {"task_inputs", "catalog", "observation", "validation", "draft"},
    "status": {"open", "verified", "rejected", "resolved", "requested", "recorded", "proposed", "reported", "found", "not_found",
               "inputs_present", "needs_input", "different_class", "ok", "missing", "empty", "null", "type", "range", "invalid",
               "unknown_enum", "timestamp_context_or_format", "unavailable"} | _CASE_STATUSES,
    "case_status": _CASE_STATUSES,
    "guidance": _GUIDANCE,
    "availability_reason": _PREVIEW_REASONS,
    "validation_scope": {"frozen_controls"},
    "component": {"rule", "capture", "discriminator", "literal", "atom", "composite", "pipeline"},
    "operation": {"nonempty-string", "utc-timestamp", "syslog-year-timestamp", "uint-bytes", "uint-port", "uint-count", "enum"},
    "next": {"probe", "search", "inspect", "draft", "evaluate", "repair", "finish_candidate", "request_evidence",
             "request_capability", "defer", "operator", "readback", "continue"},
    "validation": {"not_run", "passed", "failed"},
}
_ARG_NUMBERS = {"slot", "base", "hit", "sample", "index", "feedback_slot", "after", "limit", "field"}
_RESULT_NUMBERS = {"count", "fields", "captures", "matched", "bytes", "residual_bytes", "failed", "observations",
                   "entries", "deficits", "accepted", "rejected", "checks", "slot", "total", "open", "feedback_slot", "occurrences", "next_after", "max_input_bytes", "max_bytes", "max_fields", "max_rules",
                   "discriminators", "training_count", "failed_controls", "overlap_controls", "present", "missing_required", "missing_optional", "diagnostics", "interface_gaps", "unknown_values",
                   "capability_index", "training_accepted", "training_rejected"}
_RESULT_FLAGS = {"scan_complete", "published", "passed", "positive", "negative", "boundary", "compatible",
                 "complete", "found", "drafted", "repaired", "staged", "requested", "recorded", "reported",
                 "blocking", "created", "supported", "flat_only", "discriminator_required", "ordered_fields", "quoted_values",
                 "optional_fields", "present", "required", "retry_unchanged", "reusable_component_authoring", "proposed", "cancelled",
                 "pipeline_execution", "external_reference_search", "semantic_rank_available", "available", "training_fit"}
_MISMATCHES = {"outcome", "different_rule", "captures", "residual", "schema", "dependency",
               "positive", "negative", "boundary"}
# The owner implementation derives these closed reason codes, never prose.
_DIAGNOSTICS = {
    "candidate.fields", "candidate.field_missing", "candidate.field_extra", "candidate.capture",
    "candidate.type", "candidate.unit", "candidate.required", "candidate.dictionary", "candidate.operation",
    "candidate.class", "candidate.condition", "candidate.roles", "candidate.module",
    "candidate.module_field", "candidate.module_order", "candidate.invalid_contract",
    "candidate.incompatible", "control.outcome", "control.diagnostics", "control.field_set",
    "control.type_unit", "control.canonical_value", "control.provenance", "control.class",
    "control.module", "control.projection_mismatch", "control.execution_failed",
}
_REJECTIONS = {
    "parser": {"parser.sample_missing", "parser.slot_unbound", "parser.base_invalid", "parser.slot_invalid",
               "parser.stale_proposal", "parser.stale_base", "parser.stale_candidate", "parser.unsupported_signal"},
    "normalization": {"research.no_draft", "research.no_gap", "research.proposal_unbound", "research.same_slot",
                      "research.slot_taken", "research.validation_failed"},
    "taxonomy": {"research.no_draft", "research.no_gap", "research.proposal_unbound", "research.same_slot",
                 "research.slot_taken", "research.validation_failed"},
}
_DIGEST = re.compile(r"[0-9a-f]{64}")
_MONEY = re.compile(r"[0-9]{1,18}(?:\.[0-9]{1,18})?")


def _choice(value, choices):
    return value if isinstance(value, str) and value in choices else None


def _id(value):
    try:
        return value if UUID(value).version == 4 and str(UUID(value)) == value else None
    except (ValueError, TypeError, AttributeError):
        return None


def _digest(value):
    return value if isinstance(value, str) and _DIGEST.fullmatch(value) else None


def _number(value, maximum=(1 << 53) - 1):
    return value if type(value) is int and 0 <= value <= maximum else None


def _flag(value):
    return value if type(value) is bool else None


def _money(value):
    if not isinstance(value, dict):
        return None
    cur, amount = value.get("currency"), value.get("amount")
    if cur in ("USD", "EUR", "RUB", "GBP") and isinstance(amount, str) and _MONEY.fullmatch(amount):
        return {"currency": cur, "amount": amount}
    return None


_SCALABLE_REASONS = {"research.checkpoint_capacity", "trace.capacity_exceeded"}


def _reason(value, domain=None, *, scalable=False):
    if value is None:
        return None
    reasons = _REASONS if scalable else _REASONS - _SCALABLE_REASONS
    return _choice(value, reasons | _REJECTIONS.get(domain, set()) | _LOCAL_FEEDBACK_REJECTIONS | {"neighbor.proposal_rejected"}) or "unknown"


def _put(out, key, value):
    if value is not None:
        out[key] = value


def _projection(value, *, args=False, scalable=False):
    if not isinstance(value, dict):
        return {}
    out = {}
    for key, choices in _ENUM_FIELDS.items():
        _put(out, key, _choice(value.get(key), choices))
    _put(out, "code", _choice(value.get("code"), (_REASONS if scalable else _REASONS - _SCALABLE_REASONS) | _DIAGNOSTICS | _MISMATCHES |
        set.union(*_REJECTIONS.values()) | _ENUM_FIELDS["outcome"] | _ENUM_FIELDS["reason"] |
        {"parser.source", "parser.encoding", "parser.resource", "parser.decode", "parser.no_match", "parser.multiple"}))
    for key in (_ARG_NUMBERS if args else _RESULT_NUMBERS):
        _put(out, key, _number(value.get(key), 1 << 20))
    for key in ({"blocking"} if args else _RESULT_FLAGS):
        _put(out, key, _flag(value.get(key)))
    slots = value.get("slots")
    if not args and isinstance(slots, list) and len(slots) <= 32 and all(_number(x, 32) is not None for x in slots):
        out["slots"] = slots[:]
    if not args:
        blockers=value.get("blockers")
        if isinstance(blockers,list) and len(blockers)<=len(_OBSERVATION_BLOCKERS) and all(
                isinstance(x,str) and x in _OBSERVATION_BLOCKERS for x in blockers):
            out["blockers"]=sorted(set(blockers))
        for key in ("catalog_slots", "draft_slots", "free_draft_slots"):
            values = value.get(key)
            if isinstance(values, list) and len(values) <= 8 and all(_number(x, 7) is not None for x in values):
                out[key] = values[:]
        for key, allowed in (("formats", {"ordered-kv","json-object","literal-template"}),
                             ("failed_outcomes", _ENUM_FIELDS["outcome"]),
                             ("mismatch_reasons", _MISMATCHES),
                             ("control_categories", {"positive","negative","boundary"}),
                             ("observed_signals", _ENUM_FIELDS["reason"])):
            values = value.get(key)
            if isinstance(values, list) and len(values) <= 32 and all(isinstance(x,str) and x in allowed for x in values):
                out[key] = values[:]
    return out


_ASSET_CHAIN_REASONS={"ok","missing","null","empty","type","range","invalid","unknown_enum",
                      "timestamp_context_or_format","resource","type_mismatch","unsupported","incompatible"}
_ASSET_CHAIN_KINDS={"primitive","transform","dictionary","semantic"}

def _asset_args(tool, value, out):
    if not isinstance(value,dict):return out
    if tool=="normalization.asset.chain_find":
        out={}
        _put(out,"kind",_choice(value.get("kind"),_ASSET_CHAIN_KINDS))
        _put(out,"mode",_choice(value.get("mode"),{"all","terminal"}))
        _put(out,"semantic_slot",_number(value.get("semantic_slot"),15))
    elif tool=="normalization.asset.chain_read":
        out={}
        _put(out,"kind",_choice(value.get("kind"),_ASSET_CHAIN_KINDS))
        _put(out,"slot",_number(value.get("slot"),31))
    elif tool=="normalization.asset.chain_preview":
        out={}
        for key,maximum in (("sample",15),("capture_slot",31),("semantic_slot",15)):
            _put(out,key,_number(value.get(key),maximum))
        steps=value.get("transform_slots")
        if isinstance(steps,list) and 1<=len(steps)<=32 and all(_number(x,15) is not None for x in steps):
            out["transform_slots"]=steps[:]
    elif tool=="normalization.asset.search":
        out={}
        _put(out,"mode",_choice(value.get("mode"),{"approved","keyword"}))
    elif tool in {"normalization.asset.read","normalization.asset.draft","normalization.asset.repair",
                  "normalization.asset.preview","normalization.asset.test","normalization.asset.stage"}:
        out={}
        max_slot=15 if tool.rsplit(".",1)[-1] in {"read","preview","test"} else 7
        _put(out,"slot",_number(value.get("slot"),max_slot))
        if tool=="normalization.asset.repair":_put(out,"base",_number(value.get("base"),7))
        if tool in {"normalization.asset.preview","normalization.asset.test"}:
            _put(out,"target",_choice(value.get("target"),{"catalog","draft"}))
        if tool=="normalization.asset.preview":_put(out,"sample",_number(value.get("sample"),15))
    elif tool in {"normalization.asset.inspect","normalization.profile_get","normalization.profile_check","normalization.profile_materialize"}:
        out={}
    return out

def _asset_summary(tool,value,out):
    if not isinstance(value,dict):return out
    if tool=="normalization.asset.chain_preview":
        out={}
        _put(out,"compatible",_flag(value.get("compatible")))
        _put(out,"accepted",_flag(value.get("accepted")))
        _put(out,"reason",_choice(value.get("reason"),_ASSET_CHAIN_REASONS))
        _put(out,"steps",_number(value.get("steps"),32))
    elif tool in {"normalization.asset.chain_find","normalization.asset.search"}:
        out={}
        slots=value.get("slots");maximum=31 if tool.endswith("chain_find") else 15
        if isinstance(slots,list) and len(slots)<=(32 if tool.endswith("chain_find") else 8) and all(
                _number(x,maximum) is not None for x in slots) and len(set(slots))==len(slots):
            out["slots"]=slots[:]
        if tool.endswith("chain_find"):_put(out,"total",_number(value.get("total"),32))
        else:_put(out,"complete",_flag(value.get("complete")))
    elif tool in {"normalization.asset.chain_read","normalization.asset.read"}:
        out={}
        _put(out,"found",_flag(value.get("found")));_put(out,"disclosed",_flag(value.get("disclosed")))
        if tool.endswith("asset.read"):_put(out,"approved",_flag(value.get("approved")))
    elif tool=="normalization.asset.inspect":
        out={}
        for k,m in (("choices",32),("dependencies",128),("teaching",16)):_put(out,k,_number(value.get(k),m))
    elif tool=="normalization.asset.preview":
        out={}
        _put(out,"accepted",_flag(value.get("accepted")));_put(out,"diagnostics",_number(value.get("diagnostics"),256))
    elif tool=="normalization.asset.test":
        out={}
        for k in ("passed","positive","negative","boundary","training_fit","reuse_available"):_put(out,k,_flag(value.get(k)))
        _put(out,"checks",_number(value.get("checks"),256))
    elif tool in {"normalization.asset.draft","normalization.asset.repair","normalization.asset.stage"}:
        out={}
        _put(out,"slot",_number(value.get("slot"),7))
        _put(out,"staged" if tool.endswith("stage") else "drafted",_flag(value.get("staged" if tool.endswith("stage") else "drafted")))
    elif tool=="normalization.profile_get":
        out={}
        _put(out,"fields",_number(value.get("fields"),32));_put(out,"definitions",_number(value.get("definitions"),128))
    elif tool=="normalization.profile_check":
        out={}
        for k in ("passed","training_fit","binding_coverage"):_put(out,k,_flag(value.get(k)))
        _put(out,"checks",_number(value.get("checks"),256))
    elif tool=="normalization.profile_materialize":
        out={};_put(out,"staged",_flag(value.get("staged")))
    return out


def _action(name, row, *, scalable=False):
    if not isinstance(row, dict):
        return {}
    out = {}
    _put(out, "action", _choice(row.get("action"), _ACTIONS))
    tools = {name + "." + t for t in _TOOLS[name] | _FEEDBACK_TOOLS}
    _put(out, "tool_id", _choice(row.get("tool_id"), tools))
    if isinstance(row.get("args"), dict):
        out["args"] = _asset_args(out.get("tool_id"),row["args"],_projection(row["args"], args=True, scalable=scalable))
    _put(out,"slot",_number(row.get("slot"),15 if name=="normalization" and row.get("action")=="finish" and row.get("target")=="catalog" else 7))
    _put(out, "target", _choice(row.get("target"), {"catalog", "draft"}))
    _put(out, "reason", _reason(row.get("reason"), name, scalable=scalable))
    return out


def _turn(name, row, sequence, *, scalable=False):
    """Idempotent strict projection, also used by artifact validator."""
    out = {"sequence": sequence, "decision": _action(name, row.get("decision", {}), scalable=scalable)}
    for key in ("call_id", "step_id", "operation_id", "invocation_id"):
        _put(out, key, _id(row.get(key)))
    for key in ("tool_digest", "args_digest", "result_digest", "effect_digest", "decision_digest"):
        _put(out, key, _digest(row.get(key)))
    _put(out, "state", _choice(row.get("state"), _CALL_STATES))
    _put(out, "reason", _reason(row.get("reason"), name, scalable=scalable))
    _put(out, "receipt", _choice(row.get("receipt"), {"success", "rejected", "unverified", "pending", "not_applicable"}))
    # A sealed local feedback-binding denial is NOT a dispatched F03 tool
    # receipt. It is meaningful only for a settled feedback action with no
    # invocation/effect/result provenance (do not launder unknowns).
    if (out.get("state")=="settled" and out.get("decision",{}).get("action")=="report_feedback"
            and out.get("receipt")=="not_applicable" and not any(k in out for k in
                ("operation_id","invocation_id","tool_digest","args_digest","result_digest","effect_digest"))):
        _put(out,"local_rejection",_choice(row.get("local_rejection"),_LOCAL_FEEDBACK_REJECTIONS))
    if (out.get("state")=="settled" and out.get("decision",{}).get("action")=="propose_requirement"
            and name in ("normalization","taxonomy") and out.get("receipt")=="not_applicable"
            and not any(k in out for k in ("operation_id","invocation_id","tool_digest","args_digest","result_digest","effect_digest"))):
        _put(out,"local_rejection",_choice(row.get("local_rejection"),{"neighbor.proposal_rejected"}))
    if (out.get("state")=="settled" and out["decision"].get("action")=="invalid"
            and out["decision"].get("reason") in {"proposal.invalid_output","feedback.invalid_text"}
            and out.get("receipt")=="not_applicable" and "decision_digest" in out
            and not any(k in out for k in ("operation_id","invocation_id","tool_digest","args_digest","result_digest","effect_digest"))):
        d = checked_public_diagnostic(row.get("decision_diagnostic"))
        if d is not None:
            out["decision_diagnostic"] = d
    # A diagnostic never upgrades an unresolved F04 call to a verified receipt.
    if (out.get("state")=="unknown" and out.get("reason")=="effect.unknown"
            and not out["decision"] and "call_id" in out and "step_id" in out
            and row.get("receipt") in (None,"pending","unverified")
            and not any(k in row for k in ("operation_id","invocation_id","tool_digest","args_digest",
                "result_digest","effect_digest","decision_digest","actual_cost","actual_input_tokens","actual_output_tokens"))):
        d=checked_public_provenance(row.get("transport_provenance"))
        if d is not None:
            out["transport_provenance"]=d
    for key in ("reserved_input_tokens", "reserved_output_tokens", "actual_input_tokens", "actual_output_tokens", "provider_ms"):
        _put(out, key, _number(row.get(key)))
    for key in ("actual_cost", "estimated_max_cost"):
        _put(out, key, _money(row.get(key)))
    if isinstance(row.get("summary"), dict):
        out["summary"] = _asset_summary(out.get("decision",{}).get("tool_id"),row["summary"],_projection(row["summary"], scalable=scalable))
    if isinstance(row.get("diagnostic_codes"), list):
        out["diagnostic_codes"] = sorted(set(x for x in row["diagnostic_codes"] if isinstance(x, str) and x in _DIAGNOSTICS))
    if isinstance(row.get("mismatches"), list):
        out["mismatches"] = sorted(set(x for x in row["mismatches"] if isinstance(x, str) and x in _MISMATCHES))
    return out


def analyze(name, turns, state=None):
    """Deterministic actionable diagnostic, never an owner validation or publication gate."""
    basis = _PHASES[name]
    foundations = basis[:basis.index("propose")]
    global_phase, slots, early, fails, feedback = {}, {}, [], [], []
    finish, missing_finish = None, None
    for row in turns:
        action = row["decision"]
        seq, tool, args, data = row["sequence"], action.get("tool_id", "").split(".")[-1], action.get("args", {}), row.get("summary", {})
        kind = action.get("action")
        if kind == "finish":
            finish = action.get("slot")
            own = slots.get(finish, global_phase)
            missing_finish = [p for p in basis if p not in own]
            if action.get("target", "draft") != "draft":
                missing_finish = list(basis)
            continue
        if tool in _FEEDBACK_TOOLS or tool in {"propose_requirement","withdraw_requirement"} or kind in {"report_feedback", "defer"}:
            feedback.append({"sequence": seq, "context": {**args, **data},
                             "disposition": row.get("receipt", "not_applicable"), **({"reason":action["reason"]} if "reason" in action else {}),
                             **({"local_rejection":row["local_rejection"]} if "local_rejection" in row else {})})
        if row.get("receipt") != "success":
            continue
        if tool in {"evaluate", "test"} and data.get("passed") is False:
            fails.append({"sequence": seq, "slot": args.get("slot"),
                          "failed_checks": [k for k in ("positive", "negative", "boundary") if data.get(k) is False],
                          "mismatches": row.get("mismatches", []), "diagnostic_codes": row.get("diagnostic_codes", [])})
        phase = None
        if tool == "search" and (name != "parser" or bool(data.get("slots"))):
            phase = "search"
        elif name == "parser" and tool == "read" and "search" in global_phase:
            phase = "read"
        elif name == "parser" and tool == "probe" and data.get("fields", 0) > 0:
            phase = "probe"
        elif name == "parser" and tool == "run" and args.get("target") == "catalog" and "search" in global_phase and data.get("outcome") == "unknown_format":
            phase = "compare_catalog"
        elif name != "parser" and tool == "catalog" and data.get("entries", 0) > 0:
            phase = "catalog"
        elif name != "parser" and tool == "inspect" and data.get("observations", 0) > 0:
            phase = "inspect"
        if phase:
            global_phase.setdefault(phase, seq)
        slot = args.get("slot")
        if _number(slot, 7) is None:
            continue
        if tool in {"draft", "repair"} and kind == "propose":
            own = slots.setdefault(slot, dict(global_phase))
            missing = [p for p in foundations if p not in global_phase]
            if missing:
                early.append({"sequence": seq, "slot": slot, "missing": missing})
            else:
                own.setdefault("propose", seq)
        elif slot in slots:
            own = slots[slot]
            if "propose" in own and ((tool == "preview" and data.get("compatible") and data.get("accepted", 0) > 0) or
                                       (tool == "run" and args.get("target") == "draft" and data.get("outcome") == "unique_match")):
                own.setdefault("preview", seq)
            elif "preview" in own and tool in {"evaluate", "test"} and data.get("passed") is True and (name != "parser" or args.get("target") == "draft"):
                own.setdefault("test", seq)
            elif "test" in own and tool == "stage" and data.get("staged") is True:
                own.setdefault("stage", seq)
    decision_failures = [{"sequence":r["sequence"], **r["decision_diagnostic"]}
                         for r in turns if "decision_diagnostic" in r]
    transport_failures = [{"sequence":r["sequence"], **r["transport_provenance"]}
                          for r in turns if "transport_provenance" in r]
    return {
        **({"decision_failures":decision_failures} if decision_failures else {}),
        **({"transport_failures":transport_failures} if transport_failures else {}),
        "required_phases": list(basis), "verified_foundations": global_phase,
        "missing_foundations": [p for p in foundations if p not in global_phase],
        "slots": [{"slot": n, "verified": own,
                   "missing": [p for p in basis if p not in own]} for n, own in sorted(slots.items())],
        "early_proposals": early, "finish_slot": finish, "missing_at_finish": missing_finish,
        "validation_failures": fails, "feedback": feedback,
        "receipt_counts": {k: sum(r.get("receipt") == k for r in turns) for k in ("success", "rejected", "pending", "unverified")},
        "settled_calls": sum(r.get("state") == "settled" for r in turns),
        "unresolved_calls": sum(r.get("state") not in {"settled", "released"} for r in turns),
        "false_acceptance": state == "SUCCEEDED" and (finish is None or missing_finish != []),
    }


def _task(name, row, policy=None, *, scalable=False):
    turns = row.get("turns", [])
    if not isinstance(turns, list) or len(turns) > (TASK_DECISION_LIMIT if scalable else V2_TASK_CALLS if policy else LEGACY_MAX_CALLS):
        raise ValueError("trace.limit")
    turns = [_turn(name, r, i, scalable=scalable) for i, r in enumerate(turns, 1)]
    out = {"domain": name, "turns": turns}
    _put(out, "task_id", _id(row.get("task_id")))
    _put(out, "state", _choice(row.get("state"), _TASK_STATES))
    _put(out, "reason", _reason(row.get("reason"), name, scalable=scalable))
    for key in ("model_calls", "tool_calls"):
        _put(out, key, _number(row.get(key), (TASK_TOOL_LIMIT if key == "tool_calls" else TASK_DECISION_LIMIT) if scalable else V2_TASK_CALLS if policy else LEGACY_MAX_CALLS))
    out["analysis"] = analyze(name, turns, out.get("state"))
    if policy:
        out["acceptance_policy"] = policy
    note = row.get("capacity_stop")
    if scalable and isinstance(note, dict) and note.get("kind") == "checkpoint_bytes":
        out["capacity_stop"] = {"kind": "checkpoint_bytes"}
        for key in ("planned_bytes", "reserved_growth_bytes", "limit_bytes"):
            _put(out["capacity_stop"], key, _number(note.get(key)))
    if policy == OWNER_EVIDENCE:
        a = out["analysis"]
        a["reference_regression_phases"] = a.pop("required_phases")
        a["regression_missing_at_finish"] = a.pop("missing_at_finish")
        a["regression_missing_foundations"] = a.pop("missing_foundations")
        a["false_acceptance"] = None  # named regression phases are not owner acceptance criteria

    rejections = []
    for r in row.get("finish_rejection_history", []):
        if not isinstance(r, dict):
            continue
        step, slot = _id(r.get("step")), _number(r.get("slot"), 7)
        missing = [p for p in r.get("missing", []) if isinstance(p, str) and p in ({*_PHASES[name], "draft_target", "source_evidence", "owner_candidate"} if policy else {*_PHASES[name], "draft_target"})]
        if step is not None and slot is not None:
            rejections.append({"step": step, "slot": slot, "missing": missing})
    if rejections:
        out["finish_rejection_history"] = rejections[:TASK_DECISION_LIMIT if scalable else V2_TASK_CALLS if policy else LEGACY_MAX_CALLS]
    witness = row.get("witness")
    if isinstance(witness, dict):
        verified = witness.get("verified_steps", {})
        names = ("source_evidence", "proposal") if policy == OWNER_EVIDENCE else _PHASES[name]
        clean = {p: verified[p] for p in names if _id(verified.get(p))}
        if _number(witness.get("slot"), 7) is not None and _id(witness.get("finish_step")):
            out["witness"] = {"slot": witness["slot"], "finish_step": witness["finish_step"], "verified_steps": clean}
            if policy == OWNER_EVIDENCE and witness.get("owner_validation") is True:
                out["witness"]["owner_validation"] = True
    _put(out, "trace_status", _choice(row.get("trace_status"), {"trace.unavailable", "trace.capacity_exceeded"} if scalable else {"trace.unavailable"}))
    if out.get("trace_status") == "trace.capacity_exceeded":
        out["analysis"]["false_acceptance"] = None
    return out


def _run(journal):
    # No model names/base URLs/ref bodies, free text, or arbitrary nested dicts.
    out = {}
    policy = _choice(journal.get("acceptance_policy"), {REGRESSION, OWNER_EVIDENCE})
    _put(out, "status", _choice(journal.get("status"), _RUN_STATES))
    reason = _reason(journal.get("reason"), scalable=_scalable(journal))
    if policy or reason not in {"research.case_deadline", "research.uncertain_activity"}:
        _put(out, "reason", reason)
    _put(out, "http_attempts", _number(journal.get("http_attempts"), MAX_CALLS if _scalable(journal) else V2_MAX_CALLS if policy else LEGACY_MAX_CALLS))
    _put(out, "activation_policy", _choice(journal.get("activation_policy"), {"admit-only", "activate-synthetic-if-passed"}))
    if policy:
        out["acceptance_policy"] = policy
        _put(out, "case_elapsed_ms", _number(journal.get("case_elapsed_ms"), 86_400_000))
        experiment = journal.get("experiment")
        if isinstance(experiment, dict):
            projected = {}
            groups = {
                "provider_plan": ("max_concurrent", "requests_per_minute", "context_tokens", "max_completion_tokens"),
                "run": ("max_calls", "max_input_tokens_per_call", "max_output_tokens_per_call", "case_timeout_seconds",
                        "io_timeout_ms", "finish_corrections", "task_model_calls", "task_tool_calls"),
                "representation": ("domain_decisions", "domain_model_decisions", "domain_tool_invocations",
                                   "prompt_result_window", "trace_calls", "adapter_output_tokens",
                                   "sequential_case_domains"),
            }
            for group, fields in groups.items():
                src = experiment.get(group)
                if not isinstance(src, dict):
                    continue
                nums = {}
                for field in fields:
                    if not _scalable(journal) and field in {"task_model_calls","task_tool_calls",
                                                            "domain_model_decisions","domain_tool_invocations"}:
                        continue
                    v = src.get(field)
                    _put(nums, field, _number(v, (1 << 53) - 1))
                projected[group] = nums
            out["experiment"] = projected
        if _scalable(journal):
            _put(out, "trace_status", _choice(journal.get("trace_status"), {"trace.unavailable", "trace.capacity_exceeded"}))
    _put(out, "activated", _flag(journal.get("activated")))
    for key in ("admitted", "baseline"):
        _put(out, key, _flag(journal.get(key)))
    a = journal.get("accounting")
    if isinstance(a, dict):
        account = {}
        _put(account, "status", _choice(a.get("status"), {"confirmed", "unresolved", "reconciliation_required"}))
        _put(account, "unsettled_calls", _number(a.get("unsettled_calls"), MAX_CALLS if _scalable(journal) else V2_MAX_CALLS if policy else LEGACY_MAX_CALLS))
        for key in ("confirmed_cost", "known_settled_subtotal", "outstanding_reserved_cost"):
            val = a.get(key)
            if isinstance(val, str) and _MONEY.fullmatch(val):
                account[key] = val
        _put(account, "currency", _choice(a.get("currency"), {"USD", "EUR", "RUB", "GBP"}))
        out["accounting"] = account
    for key in ("gate", "replay", "reuse"):
        value = journal.get(key)
        if isinstance(value, dict):
            clean = {}
            _put(clean, "passed", _flag(value.get("passed")))
            _put(clean, "checks", _number(value.get("checks"), 8192))
            _put(clean, "engine", _choice(value.get("engine"), {"rust"}))
            _put(clean, "outcome", _choice(value.get("outcome"), _ENUM_FIELDS["outcome"]))
            for field in ("attempt", "additional_model_calls", "additional_tasks"):
                _put(clean, field, _number(value.get(field), 8192))
            for field in ("same_observation", "fresh_runtime_process"):
                _put(clean, field, _flag(value.get(field)))
            out[key] = clean
    published = journal.get("published_domains")
    if isinstance(published, list):
        out["published_domains"] = [d for d in DOMAINS if d in published]
    return out


def public_projection(payload):
    tasks = payload.get("tasks", [])
    run = _run(payload.get("run", {}))
    policy = run.get("acceptance_policy")
    scalable = _scalable(run)
    ceiling = MAX_CALLS if scalable else V2_MAX_CALLS if policy else LEGACY_MAX_CALLS
    if not isinstance(tasks, list) or len(tasks) > 3 or sum(len(t.get("turns", [])) for t in tasks) > ceiling:
        raise ValueError("trace.limit")
    names = [t.get("domain") for t in tasks]
    if len(set(names)) != len(names) or any(n not in DOMAINS for n in names):
        raise ValueError("trace.scope")
    version = SCALABLE_VERSION if scalable else EXPLICIT_VERSION if policy else VERSION
    result = {"version": version, "profile": PROFILE, "run": run,
              "tasks": [_task(t["domain"], t, policy, scalable=scalable) for t in tasks]}
    if len(canonical_json(result)) > _public_limit(version):
        raise TraceCapacityError()
    return result


def _private_feedback(action):
    # Only an explicit structured model explanation; never echo arbitrary response
    # body or raw tool material. This is encrypted for the owner, NOT made public.
    value = action.get("feedback")
    if action.get("action") != "report_feedback" or not isinstance(value, dict):
        return None
    from .research_feedback import validate_feedback_text
    try:
        return validate_feedback_text(value)
    except ValueError:
        return None


def _metadata_name(value):
    return value if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.:/-]{1,96}", value) else None


def _owner_observation(name, tool, material):
    """Minimal model-authorized metadata, no raw/sample/expected/capture values."""
    if not isinstance(material, dict):
        return {}
    out = {}
    if tool == "parser.probe":
        contract = material.get("owner_contract")
        if isinstance(contract, dict):
            _put(out, "discriminator", _metadata_name(contract.get("discriminator")))
            optional = contract.get("optional")
            if isinstance(optional, list) and len(optional) <= 32:
                out["optional"] = [x for x in optional if _metadata_name(x)]
    if tool == "parser.run":
        captures = material.get("captures")
        if isinstance(captures, dict) and len(captures) <= 32:
            out["captures"] = []
            for k, c in captures.items():
                if _metadata_name(k) and isinstance(c, dict):
                    item = {"name":k}
                    _put(item, "path", _metadata_name(c.get("path")))
                    _put(item, "state", _choice(c.get("state"), {"present","missing"}))
                    out["captures"].append(item)
    if tool == name + ".inspect":
        rule = material.get("source_rule")
        if isinstance(rule, dict):
            fields = rule.get("captures", rule.get("fields"))
            if isinstance(fields, list) and len(fields) <= 32:
                out["upstream_interface"] = []
                for f in fields:
                    if isinstance(f, dict):
                        meta = {k:v for k,v in f.items() if k in ("name","key","capture","operation","unit") and _metadata_name(v)}
                        _put(meta, "required", _flag(f.get("required")))
                        out["upstream_interface"].append(meta)
    if tool in {name + ".catalog_find", name + ".case_status"}:
        items = material.get("entries", material.get("inputs"))
        if isinstance(items, list) and len(items) <= 32:
            out["selectors"] = []
            for f in items:
                if isinstance(f, dict):
                    meta = {k:v for k,v in f.items() if k in ("name","input") and _metadata_name(v)}
                    _put(meta, "index", _number(f.get("index"),32))
                    _put(meta, "available", _flag(f.get("available")))
                    _put(meta, "required", _flag(f.get("required")))
                    _put(meta, "state", _choice(f.get("state"),{"present","missing"}))
                    _put(meta, "registered", _flag(f.get("registered")))
                    _put(meta, "capability_index", _number(f.get("capability_index"),32))
                    _put(meta, "diagnostic_code", _choice(f.get("diagnostic_code"),_OBSERVATION_BLOCKERS))
                    _put(meta, "source_capture", _metadata_name(f.get("source_capture")))
                    linked=f.get("capability_selectors")
                    if isinstance(linked,list) and len(linked)<=32:
                        meta["capability_selectors"]=[{k:v for k,v in q.items() if
                            (k=="capability_index" and _number(v,31) is not None) or
                            (k in ("name","capture") and _metadata_name(v))} for q in linked if isinstance(q,dict)]
                    out["selectors"].append(meta)
    if tool == name + ".operation_preview":
        for k in ("field","capture","path","operation","output_type"):
            _put(out, k, _metadata_name(material.get(k)))
        _put(out,"capability_index",_number(material.get("capability_index"),31))
        _put(out,"availability_reason",_choice(material.get("availability_reason"),_PREVIEW_REASONS))
    return out


def validate_recipient(pem, fingerprint):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    if not isinstance(pem, bytes) or len(pem) > 4096 or _digest(fingerprint) is None:
        raise ValueError("trace.key")
    key = serialization.load_pem_public_key(pem)
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size != 3072 or key.public_numbers().e != 65537:
        raise ValueError("trace.key")
    der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    if hashlib.sha256(der).hexdigest() != fingerprint:
        raise ValueError("trace.key")
    return key


def _header(public, fingerprint):
    return {"version": public.get("version", VERSION), "profile": PROFILE, "algorithm": "RSA-3072-OAEP-SHA256+AES-256-GCM",
            "recipient_sha256": fingerprint, "public_sha256": hashlib.sha256(canonical_json(public)).hexdigest()}


def seal(public, private, key, fingerprint):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    body = canonical_json(private)
    private_limit = MAX_PRIVATE if public.get("version") == SCALABLE_VERSION else V2_MAX_PRIVATE
    if len(body) > private_limit:
        raise TraceCapacityError()
    header = _header(public, fingerprint)
    session, nonce = AESGCM.generate_key(bit_length=256), os.urandom(12)
    wrapped = key.encrypt(session, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    cipher = AESGCM(session).encrypt(nonce, body, canonical_json(header))
    enc = lambda v: base64.b64encode(v).decode("ascii")
    return {"header": header, "wrapped_key": enc(wrapped), "nonce": enc(nonce), "ciphertext": enc(cipher)}


def _decoded(envelope, public, fingerprint):
    if set(envelope) != {"header", "wrapped_key", "nonce", "ciphertext"} or envelope["header"] != _header(public, fingerprint):
        raise ValueError("trace.envelope")
    raw = [base64.b64decode(envelope[k], validate=True) for k in ("wrapped_key", "nonce", "ciphertext")]
    if len(raw[0]) != 384 or len(raw[1]) != 12 or not 16 <= len(raw[2]) <= (MAX_PRIVATE if public.get("version") == SCALABLE_VERSION else V2_MAX_PRIVATE) + 16:
        raise ValueError("trace.envelope")
    return raw


def decrypt_owner(envelope, public, private_key, fingerprint):
    """Operator-only offline library helper (no private key exists in workflow)."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    pem = private_key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    validate_recipient(pem, fingerprint)
    wrapped, nonce, cipher = _decoded(envelope, public, fingerprint)
    key = private_key.decrypt(wrapped, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    return load_json(AESGCM(key).decrypt(nonce, cipher, canonical_json(envelope["header"])))


def _atomic(path, body, maximum):
    data = canonical_json(body)
    if len(data) > maximum:
        raise TraceCapacityError()
    fd, name = tempfile.mkstemp(prefix=".trace-", dir=path.parent)
    tmp = Path(name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()


class ResearchTrace:
    def __init__(self, directory, *, synthetic_authorized=False, public_key=None, fingerprint=None):
        self.directory = Path(directory)
        st = self.directory.stat()
        if synthetic_authorized is not True or not stat.S_ISDIR(st.st_mode) or st.st_mode & 0o077 or st.st_uid != os.getuid():
            raise ValueError("trace.scope")
        self._key = validate_recipient(public_key, fingerprint) if public_key is not None else None
        if self._key is None and fingerprint is not None:
            raise ValueError("trace.key")
        self._fingerprint = fingerprint
        self._tasks, self._feedback, self._latencies, self._details = {}, {}, {}, {}
        self._scope = None
        self.snapshot({})

    def record_latency(self, call_id, milliseconds):
        if _id(call_id) and _number(milliseconds, 3600000) is not None and len(self._latencies) < MAX_CALLS:
            self._latencies[call_id] = milliseconds

    def _capture_task_projection(self, name, row):
        return _task(name, row, self._journal.get("acceptance_policy"), scalable=_scalable(self._journal))

    def capture(self, owner, material, domain, task_ref, route, workflow, gateway):
        """Read durable records under live owner grant; no tool/model/requirement dispatch."""
        name, tid = domain.descriptor.domain_id, task_ref["id"]
        if (name not in DOMAINS or owner.scope != material.scope or task_ref["scope"] != owner.scope or
                self._scope not in (None, owner.scope)):
            raise ValueError("trace.scope")
        self._scope = owner.scope.copy()
        task = owner.get_task(tid)
        if task["owner_domain"] != name or (name in self._tasks and self._tasks[name]["task_id"] != tid):
            raise ValueError("trace.scope")
        material.grant(task_ref, route, name)
        cp = (owner.get_checkpoint(tid) or {}).get("checkpoint", {})
        outcomes = {r["step_id"]: r for r in cp.get("outcomes", [])}
        tools = {t.tool_id: t for t in domain.descriptor.tools}
        ledger = workflow.reconcile(tid)["calls"]
        if len(ledger) > MAX_CALLS:
            raise ValueError("trace.limit")
        ordered = []
        for c in ledger:
            cid = c["call_id"]
            # An earlier UNKNOWN may later reconcile; do not relabel a current
            # settled/released row or keep stale private provenance in the snapshot.
            if cid in self._details:
                self._details[cid].pop("transport_provenance",None)
                if not self._details[cid]:
                    self._details.pop(cid)
            entry = gateway.get(cid)
            if not entry or entry["scope"] != owner.scope or entry["state"] != c["state"]:
                raise ValueError("trace.ledger")
            row = {k: entry[k] for k in ("call_id", "state", "reserved_input_tokens", "reserved_output_tokens",
                                         "actual_input_tokens", "actual_output_tokens", "actual_cost",
                                         "estimated_max_cost") if k in entry}
            _put(row, "reason", entry.get("reason_code"))
            _put(row, "provider_ms", self._latencies.get(cid))
            # K05's monotonic row ordinal establishes the actual dispatch order;
            # an unresolved/F04-only call is still included, never guessed successful.
            n = 10 ** 12
            try:
                m = material._row(cid)
                b = load_json(m["binding"])
                if b["task"] != task_ref or b["route"] != route or b["call"] != cid:
                    raise ValueError("trace.scope")
                row["step_id"], n = b["step"], m["n"]
                if entry["state"]=="unknown" and not outcomes.get(b["step"]):
                    try:
                        d=checked_provenance(gateway.unknown_transport(cid,task_ref=task_ref,route=route,step_id=b["step"]))
                        if d is not None:
                            row["transport_provenance"]={k:v for k,v in d.items() if k!="stage"}
                            if self._key is not None:
                                self._details.setdefault(cid,{})["transport_provenance"]=d
                    except Exception:
                        pass  # optional readback only; absent evidence never supplies a diagnosis
                if entry["state"] == "settled":
                    binding, a = material._settled(entry, task_ref, route)
                    if binding != b:
                        raise ValueError("trace.ledger")
                    row["decision"] = a
                    row["decision_digest"] = entry["result_ref"]["version"]["content_digest"]
                    if a.get("action") == "propose" and self._key is not None:
                        # Exact *authorable* structured native hypothesis, not a raw
                        # response or owner-injected identities/hidden dependencies.
                        from .research_gateway import _script_rule
                        try:
                            hypothesis = _script_rule(a["rule"], {"view":{"domain":name}})
                            if len(canonical_json(hypothesis)) <= 8192:
                                self._details.setdefault(cid, {})["hypothesis"] = hypothesis
                            else:
                                self._details.setdefault(cid, {})["hypothesis_omitted"] = "size_limit"
                        except Exception:
                            self._details.setdefault(cid, {})["hypothesis_omitted"] = "unavailable"
                    effect = outcomes.get(b["step"])
                    if a.get("tool_id") is not None:
                        row["receipt"] = "pending" if not effect else "unverified"
                    else:
                        row["receipt"] = "not_applicable"
                    if not effect and a.get("action")=="invalid" and set(a)=={"action","reason","diagnostic"}:
                        d=checked_diagnostic(a["diagnostic"])
                        if d is not None:
                            row["decision_diagnostic"]={k:d[k] for k in ("stage","category")}
                            if self._key is not None:
                                self._details.setdefault(cid,{})["decision_diagnostic"]=d
                    # Resolve a previously settled feedback binding attempt
                    # from the trusted private K05 resolution, before any F03
                    # invocation. No effect => no invocation/result IDs.
                    if not effect and a.get("action")=="report_feedback" and m["resolved"] is not None:
                        resolved=load_json(m["resolved"])
                        if (isinstance(resolved,dict) and set(resolved)=={"feedback_rejected"} and
                                resolved["feedback_rejected"] in _LOCAL_FEEDBACK_REJECTIONS):
                            row["receipt"]="not_applicable"
                            row["local_rejection"]=resolved["feedback_rejected"]
                    if not effect and a.get("action")=="propose_requirement" and m["resolved"] is not None:
                        if load_json(m["resolved"])=={"neighbor_rejected":"neighbor.proposal_rejected"}:
                            row["receipt"]="not_applicable"
                            row["local_rejection"]="neighbor.proposal_rejected"
                    if effect:
                        desc = tools.get(a.get("tool_id"))
                        rec = owner.get_effect(effect["operation_id"])
                        typed = desc.input.check(a["args"], "schema.invalid") if desc else None
                        if (desc is not None and effect["tool_id"] == a["tool_id"] and effect["step_id"] == b["step"]
                                and rec["task_id"] == tid and rec["scope"] == owner.scope
                                and rec["request"]["tool_ref"] == desc.definition_ref
                                and rec["request"]["invocation_id"] == effect["invocation_id"]
                                and rec["request"]["args_digest"] == content_digest(typed)
                                and rec["evidence"]["outcome"] == effect
                                and (rec["state"], effect["status"]) in {("CONFIRMED", "success"), ("REJECTED", "rejected")}):
                            row.update(receipt=effect["status"], operation_id=effect["operation_id"], invocation_id=effect["invocation_id"],
                                       tool_digest=desc.definition_ref["content_digest"], args_digest=rec["request"]["args_digest"])
                            if effect["status"] == "success":
                                feedback = _private_feedback(a)
                                if feedback and self._key is not None:
                                    self._feedback[cid] = {"domain": name, "call_id": cid, "step_id": b["step"], "feedback": feedback}
                                data = domain.model_summary(tid, effect["result_ref"])
                                if content_digest(desc.output.check(data, "schema.invalid")) != effect["result_ref"]["content_digest"]:
                                    raise ValueError("trace.receipt")
                                row.update(summary=data, result_digest=effect["result_ref"]["content_digest"])
                                if effect.get("effect_ref"):
                                    row["effect_digest"] = effect["effect_ref"]["content_digest"]
                                if self._key is not None and a.get("tool_id") in {
                                    "parser.probe", "parser.run", name + ".inspect", name + ".catalog_find",
                                    name + ".case_status", name + ".operation_preview"}:
                                    try:
                                        projection = _owner_observation(name, a["tool_id"], domain.model_material(tid,effect["result_ref"]))
                                        if projection and len(canonical_json(projection)) <= 8192:
                                            self._details.setdefault(cid, {})["observation_metadata"] = projection
                                    except Exception:
                                        pass
                                if a.get("tool_id") in {"parser.evaluate", name + ".preview", name + ".test"}:
                                    try:
                                        material_projection = domain.model_material(tid, effect["result_ref"]) or {}
                                        if name == "parser":
                                            row["mismatches"] = material_projection.get("mismatches", [])
                                        else:
                                            codes = [d.get("code") for d in material_projection.get("candidate_diagnostics", []) if isinstance(d, dict)]
                                            codes += material_projection.get("control_mismatch_codes", [])
                                            row["diagnostic_codes"] = sorted({d for d in codes if isinstance(d, str) and d in _DIAGNOSTICS})
                                    except Exception:
                                        pass  # no access to protected observations is inferred
                            else:
                                row["reason"] = effect.get("reason_code")
            except Exception:
                # Preserve accounting and opaque IDs; never echo a provider or
                # protected exception or claim unverified owner evidence succeeded.
                row.pop("summary", None)
                row.pop("mismatches", None)
                row.pop("diagnostic_codes", None)
                row.pop("local_rejection", None)
                row.pop("decision_diagnostic", None)
                row.pop("transport_provenance", None)
                if cid in self._details:
                    self._details[cid].pop("decision_diagnostic",None)
                    self._details[cid].pop("transport_provenance",None)
                row["receipt"] = "unverified"
            ordered.append((n, entry.get("created_at", ""), cid, row))
        pending = cp.get("pending") or {}
        if pending.get("kind") == "model" and _id(pending.get("call_id")) and all(r[2] != pending["call_id"] for r in ordered):
            # F03 persisted this intent; a trace taken before handoff does NOT imply
            # F04 reservation, dispatch, settlement or zero cost in a later crash.
            ordered.append((10**13, "", pending["call_id"], {
                "call_id": pending["call_id"], "step_id": pending.get("step_id"), "state": "intent", "receipt": "pending"}))
        ordered.sort(key=lambda r: r[:3])
        self._tasks[name] = self._capture_task_projection(name, {
            "task_id": tid, "state": task["state"], "reason": task.get("reason_code"),
            "model_calls": cp.get("model_calls"), "tool_calls": cp.get("tool_calls"),
            "turns": [r[3] for r in ordered]})
        # Durable per-tick trace even if a later process is killed before final journal.
        self.snapshot(self._journal)

    def snapshot(self, journal):
        self._journal = journal
        run = {**journal, "admitted": bool(journal.get("admitted_bundle")),
               "baseline": bool(journal.get("baseline_bundle")),
               "published_domains": [r.get("domain") for r in journal.get("published_rule_refs", []) if isinstance(r, dict)],
               "reuse": journal.get("second_observation")}
        reported = {r.get("domain"): r for r in journal.get("tasks", []) if isinstance(r, dict)}
        tasks = []
        for name, t in self._tasks.items():
            r = reported.get(name, {})
            tasks.append({**t, **{k:r[k] for k in ("finish_rejection_history", "witness", "trace_status", "capacity_stop") if k in r}})
        public = public_projection({"run": run, "tasks": tasks})
        if self._key:
            details, budget = [], 0
            for task in public["tasks"]:
                for turn in task["turns"]:
                    cid = turn.get("call_id")
                    if cid in self._details:
                        item = {"domain":task["domain"], "call_id":cid, "detail":self._details[cid]}
                        size = len(canonical_json(item))
                        if budget + size > MAX_DETAIL:
                            item = {"domain":task["domain"],"call_id":cid,"detail_omitted":"size_limit"}
                        else:
                            budget += size
                        details.append(item)
            private = {"version": public["version"], "profile": PROFILE, "public": public, "owner_diagnostics": details,
                       "explicit_feedback": [self._feedback[c] for t in public["tasks"] for r in t["turns"]
                                             if (c := r.get("call_id")) in self._feedback]}
            _atomic(self.directory / OWNER_FILE, seal(public, private, self._key, self._fingerprint),
                    MAX_ENVELOPE if public["version"] == SCALABLE_VERSION else V2_MAX_ENVELOPE)
        _atomic(self.directory / PUBLIC_FILE, public, _public_limit(public["version"]))
        return public

    def accounting_snapshot(self, journal):
        """Minimal truthful fallback if full trace exceeds bytes; no invented evidence.

        Only current authoritative F04 rows already read into the journal can be
        reported. Preserve unresolved/unknown states and null accounting status;
        never relabel an earlier partial projection as a complete result.
        """
        run = {**journal, "trace_status": "trace.capacity_exceeded"}
        tasks = []
        calls = journal.get("accounting", {}).get("calls", [])
        for task in journal.get("tasks", []):
            tid = task.get("task_id")
            rows = [{"call_id": c.get("call_id"), "state": c.get("state"),
                     "reason": c.get("reason_code"), "decision": {}, "receipt": "unverified",
                     **{k:c[k] for k in ("actual_input_tokens", "actual_output_tokens", "actual_cost",
                                        "reserved_input_tokens", "reserved_output_tokens", "estimated_max_cost") if k in c}}
                    for c in calls if c.get("task_id") == tid]
            tasks.append({**{k: task[k] for k in ("domain", "task_id", "state", "reason", "model_calls",
                                                  "tool_calls") if k in task},
                          "trace_status": "trace.capacity_exceeded", "turns": rows})
        public = public_projection({"run": run, "tasks": tasks})
        if self._key:
            private = {"version": public["version"], "profile": PROFILE, "public": public,
                       "owner_diagnostics": [], "explicit_feedback": [], "details_omitted":"trace.capacity_exceeded"}
            _atomic(self.directory / OWNER_FILE, seal(public, private, self._key, self._fingerprint),
                    MAX_ENVELOPE if public["version"] == SCALABLE_VERSION else V2_MAX_ENVELOPE)
        _atomic(self.directory / PUBLIC_FILE, public, _public_limit(public["version"]))
        return public


def _read_file(path, maximum):
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > maximum:
            raise ValueError("trace.file")
        data = f.read(maximum + 1)
    if len(data) > maximum:
        raise ValueError("trace.limit")
    return load_json(data)


def prepare_upload(source, destination, fingerprint, *, allow_public_only=False):
    """Allowlist exactly two already-minimized files; never walk/copy a state dir."""
    source, destination = Path(source), Path(destination)
    if _digest(fingerprint) is None:
        raise ValueError("trace.key")
    public = _read_file(source / PUBLIC_FILE, MAX_PUBLIC)
    if (len(canonical_json(public)) > _public_limit(public.get("version")) or
            canonical_json(public_projection(public)) != canonical_json(public)):
        raise ValueError("trace.public_projection")
    envelope = None
    try:
        enc = _read_file(source / OWNER_FILE, MAX_ENVELOPE)
        _decoded(enc, public, fingerprint)
        envelope = enc
    except (ValueError, OSError, TypeError, KeyError):
        if not allow_public_only:
            raise
        # A kill between atomically replacing the two files may leave the earlier
        # public snapshot. Do not upload mismatched ciphertext or infer billing.
    
    destination.mkdir(mode=0o700, parents=False, exist_ok=False)
    _atomic(destination / PUBLIC_FILE, public, _public_limit(public["version"]))
    if envelope is not None:
        _atomic(destination / OWNER_FILE, envelope, MAX_ENVELOPE if public["version"] == SCALABLE_VERSION else V2_MAX_ENVELOPE)
    return envelope is not None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepare-upload", type=Path, required=True)
    parser.add_argument("--destination", type=Path, required=True)
    parser.add_argument("--fingerprint", required=True)
    parser.add_argument("--allow-public-only", action="store_true")
    args = parser.parse_args()
    try:
        complete = prepare_upload(args.prepare_upload, args.destination, args.fingerprint, allow_public_only=args.allow_public_only)
        if not complete:
            print("Encrypted owner trace incomplete; only the prior validated public snapshot is retained.")
    except Exception:
        parser.exit(1, "Trace artifact rejected by bounded projection/envelope validation. No files uploaded.\n")


if __name__ == "__main__":
    main()
