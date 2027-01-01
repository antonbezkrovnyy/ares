"""Offline analysis of *public* synthetic K07 traces only.

One archive trace is a snapshot of a synthetic research run, not a customer case or
an independently labelled corpus item. All metrics are descriptive observations.
Never read owner envelopes, raw/model payloads, or a live provider.
"""
from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path
import os
import stat

from .contracts import canonical_json, content_digest, load_json
from .contracts_schema import MAX_INT
from .research_trace import DOMAINS, MAX_PUBLIC, PUBLIC_FILE, public_projection

# Pin semantics independently of the projector's current default.
VERSION = "ares.synthetic.research.trace/1"
EXPLICIT_VERSION = "ares.synthetic.research.trace/2"
SCALABLE_VERSION = "ares.synthetic.research.trace/3"
PROFILE = "k06.synthetic.archive-read.v1"
LEGACY_PUBLIC = 192 * 1024
LEGACY_CALLS = 48
V2_PUBLIC = 768 * 1024
_V3_ONLY_REASONS = {"research.checkpoint_capacity", "trace.capacity_exceeded"}
_OMISSION = {"trace.capacity_exceeded", "trace.unavailable"}
_PUBLIC_LIMITS = {VERSION: LEGACY_PUBLIC, EXPLICIT_VERSION: V2_PUBLIC, SCALABLE_VERSION: MAX_PUBLIC}
REGRESSION = "k07-regression"
OWNER_EVIDENCE = "owner-evidence"
_V2_ONLY_REASONS = {"research.case_deadline", "research.uncertain_activity"}

METRICS_VERSION = "ares.synthetic.research.metrics/1"
MAX_TRACES = 128
_TERMINAL = {"stopped", "verified_replay_and_reuse", "admitted_not_activated", "no_network"}
_INACTIVE = {"SUCCEEDED", "FAILED", "REJECTED", "CANCELLED", "BLOCKED",
             "WAIT_DEPENDENCY", "WAIT_INPUT", "WAIT_RESOURCE", "WAIT_RETRY"}
_OPEN_CALL = {"intent", "reserved", "dispatching", "dispatched", "unknown", "missing"}
_FEEDBACK_WRITE = {"feedback", "gap", "report_feedback"}
_FEEDBACK_READ = {"list_open_feedback", "get_feedback"}
_VALIDATION = {"evaluate", "test"}
_SCOPE_NOTE = "research-run snapshots of one synthetic profile; no labelled customer corpus"
_OBSERVATION_NOTE = "descriptive observed distributions, not provider caps or a route efficiency claim"


class TraceMetricsError(ValueError):
    """Only fixed operator-safe error identifiers, never paths or source data."""


def _need(condition, reason):
    if not condition:
        raise TraceMetricsError(reason)


def _legacy_version_guard(payload, byte_count):
    # /2 enlarged the representation and added explicit owner-mode reasons.
    # Preserve the exact historical /1 field/count constraints even when the
    # shared projector is updated for /2.
    run = payload["run"]
    _need(byte_count <= LEGACY_PUBLIC, "metrics.trace_limit")
    for obj, keys in ((run, ("http_attempts",)), (run.get("accounting", {}), ("unsettled_calls",))):
        _need(all(obj.get(k, 0) <= LEGACY_CALLS for k in keys), "metrics.not_public_trace")
    _need(run.get("reason") not in _V2_ONLY_REASONS, "metrics.not_public_trace")
    for task in payload["tasks"]:
        _need(all(task.get(k, 0) <= LEGACY_CALLS for k in ("model_calls", "tool_calls"))
              and len(task.get("finish_rejection_history", [])) <= LEGACY_CALLS
              and task.get("reason") not in _V2_ONLY_REASONS,
              "metrics.not_public_trace")
        for rejection in task.get("finish_rejection_history", []):
            _need(not ({"source_evidence", "owner_candidate"} & set(rejection["missing"])),
                  "metrics.not_public_trace")
        for row in task["turns"]:
            _need(row.get("reason") not in _V2_ONLY_REASONS
                  and row["decision"].get("reason") not in _V2_ONLY_REASONS,
                  "metrics.not_public_trace")


def _pre_scalable_guard(payload):
    """The newer projector also recognizes a few /3-only fields. Do not
    retroactively allow those fields in historical /1 or /2 artifacts."""
    run = payload["run"]
    experiment = run.get("experiment", {})
    _need("trace_status" not in run
          and not (set(experiment.get("run", {})) & {"task_model_calls", "task_tool_calls"})
          and not (set(experiment.get("representation", {})) & {"domain_model_decisions", "domain_tool_invocations"})
          and run.get("reason") not in _V3_ONLY_REASONS, "metrics.not_public_trace")
    for task in payload["tasks"]:
        _need("capacity_stop" not in task and task.get("trace_status") != "trace.capacity_exceeded"
              and task.get("reason") not in _V3_ONLY_REASONS, "metrics.not_public_trace")
        for row in task["turns"]:
            action = row["decision"]
            _need(not any(v in _V3_ONLY_REASONS for v in
                          (row.get("reason"), action.get("reason"),
                           action.get("args", {}).get("code"), row.get("summary", {}).get("code"))),
                  "metrics.not_public_trace")


def validate_public_trace(payload):
    """Reject extra, nonpublic or malformed fields; projecting them away is NOT acceptance."""
    try:
        _need(type(payload) is dict and payload.get("version") in _PUBLIC_LIMITS
              and payload.get("profile") == PROFILE, "metrics.trace_version_or_profile")
        encoded = canonical_json(payload)
        _need(len(encoded) <= _PUBLIC_LIMITS[payload["version"]], "metrics.trace_limit")
        projected = public_projection(payload)
        _need(canonical_json(projected) == encoded, "metrics.not_public_trace")
        if payload["version"] != SCALABLE_VERSION:
            _pre_scalable_guard(projected)
        if payload["version"] == VERSION:
            _legacy_version_guard(projected, len(encoded))
        else:
            _need(projected["run"].get("acceptance_policy") in (REGRESSION, OWNER_EVIDENCE)
                  and all(t.get("acceptance_policy") == projected["run"]["acceptance_policy"] for t in projected["tasks"]),
                  "metrics.not_public_trace")
        return projected
    except TraceMetricsError:
        raise
    except Exception:
        raise TraceMetricsError("metrics.invalid_trace") from None


def read_public_trace(path):
    """Read exactly one explicit public-file path. No glob, directory or symlink traversal.

    Renamed copies can use trace-public-<label>.json. Refuse owner-envelope names
    and non-public naming before opening any file; structural validation follows.
    """
    p = Path(path)
    _need(p.name == PUBLIC_FILE or
          (p.name.startswith("trace-public-") and p.suffix == ".json"),
          "metrics.public_filename_required")
    try:
        fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(f.fileno())
            _need(stat.S_ISREG(st.st_mode) and 0 <= st.st_size <= MAX_PUBLIC, "metrics.trace_limit")
            body = f.read(MAX_PUBLIC + 1)
        _need(len(body) <= MAX_PUBLIC, "metrics.trace_limit")
        return validate_public_trace(load_json(body))
    except TraceMetricsError:
        raise
    except Exception:
        raise TraceMetricsError("metrics.invalid_public_file") from None


def _wire_int(n):
    # Canonical JSON admits safe integers only; large aggregate sums are exact
    # decimal strings rather than silently rounded or overflowing.
    return n if n <= MAX_INT else str(n)


def _sum(values):
    return _wire_int(sum(values))


def _counts(values):
    return dict(sorted(Counter(values).items()))


def _distribution(values):
    xs = sorted(values)
    n = len(xs)
    # Percentiles with one observation imply false precision. With >=2 they
    # are explicitly nearest-rank *sample* quantiles, never a prediction.
    def pct(percent):
        return _wire_int(xs[(n * percent + 99) // 100 - 1]) if n >= 2 else None
    return {"n": n, "sum": _sum(xs), "min": _wire_int(xs[0]) if n else None,
            "p50_nearest_rank": pct(50), "p95_nearest_rank": pct(95),
            "max": _wire_int(xs[-1]) if n else None}


def _state(turn):
    return turn.get("state", "missing")


def _kind(turn):
    return turn.get("decision", {}).get("action", "missing")


def _tool(turn):
    return turn.get("decision", {}).get("tool_id")


def _short(turn):
    return (_tool(turn) or "").split(".")[-1]


def _turns(trace):
    return [r for t in trace["tasks"] for r in t["turns"]]


def _ledger_rows_complete(rows):
    return all(_state(r) in {"settled", "released"} and "call_id" in r
               and (_state(r) == "released" or
                    all(k in r for k in ("actual_input_tokens", "actual_output_tokens")))
               for r in rows)


def _task_accounted(task):
    rows = task["turns"]
    return (task.get("state") in _INACTIVE and type(task.get("model_calls")) is int
            and task["model_calls"] <= len(rows) and "task_id" in task
            and task.get("trace_status") is None and _ledger_rows_complete(rows))


def _run_accounted(trace):
    r, rows = trace["run"], _turns(trace)
    if _trace_omitted(trace) or any(_trace_omitted(trace, task) for task in trace["tasks"]):
        return False
    a = r.get("accounting", {})
    attempts = r.get("http_attempts")
    if r.get("status") == "no_network":
        return attempts == 0 and not trace["tasks"]
    # A missing final report or missed calls is not evidence of zero spend.
    handoffs = sum(_state(t) in {"dispatching", "dispatched", "settled", "unknown"} for t in rows)
    return (r.get("status") in _TERMINAL and type(attempts) is int and attempts <= handoffs
            and a.get("status") == "confirmed" and a.get("unsettled_calls") == 0
            and _ledger_rows_complete(rows) and all(_task_accounted(t) for t in trace["tasks"]))


def _tokens(rows, accounted):
    answer = {"accounting_complete_for_observed_rows": bool(accounted),
              "settled_missing_full_usage": sum(
                  _state(r) == "settled" and not all(k in r for k in ("actual_input_tokens", "actual_output_tokens"))
                  for r in rows),
              "open_or_unknown_call_rows": sum(_state(r) in _OPEN_CALL for r in rows),
              "released_call_rows": sum(_state(r) == "released" for r in rows),
              "nonsettled_rows_claiming_actual_usage": sum(
                  _state(r) != "settled" and any(k in r for k in ("actual_input_tokens", "actual_output_tokens", "actual_cost"))
                  for r in rows)}
    for name in ("input", "output"):
        actual = "actual_" + name + "_tokens"
        reserved = "reserved_" + name + "_tokens"
        used = [r[actual] for r in rows if _state(r) == "settled" and actual in r]
        res = [r[reserved] for r in rows if reserved in r]
        outstanding = [r[reserved] for r in rows if _state(r) in _OPEN_CALL and reserved in r]
        answer[name] = {
            "observed_settled_per_call": _distribution(used),
            "known_settled_subtotal": _sum(used),
            "confirmed_total": _sum(used) if accounted else None,
            "reservation_per_observed_call": _distribution(res),
            "known_reservation_subtotal": _sum(res),
            "known_outstanding_reservation_subtotal": _sum(outstanding),
            "open_rows_missing_reservation": sum(_state(r) in _OPEN_CALL and reserved not in r for r in rows),
        }
    return answer


def _receipt_confirmed(turn):
    return (turn.get("receipt") in {"success", "rejected"}
            and all(k in turn for k in ("operation_id", "invocation_id", "tool_digest", "args_digest"))
            and (turn["receipt"] == "rejected" or "result_digest" in turn))


def _validation(rows):
    result = Counter()
    failed_checks, diagnostics = Counter(), Counter()
    for r in rows:
        if _short(r) not in _VALIDATION:
            continue
        summary = r.get("summary", {})
        p = summary.get("passed")
        if not _receipt_confirmed(r) or r["receipt"] != "success" or type(p) is not bool:
            result["unverified"] += 1
        else:
            result["passed" if p else "failed"] += 1
            if not p:
                failed_checks.update(k for k in ("positive", "negative", "boundary") if summary.get(k) is False)
                diagnostics.update(r.get("diagnostic_codes", []))
                diagnostics.update(r.get("mismatches", []))
    return {"owner_tests": {k: result[k] for k in ("passed", "failed", "unverified")},
            "failed_check_groups": dict(sorted(failed_checks.items())),
            "failure_diagnostic_codes": dict(sorted(diagnostics.items()))}


def _stats(rows, accounted, *, evidence_rows=None, coverage=None):
    # Ledger rows are not necessarily model/tool chronology. An explicit
    # accounting-only/unavailable projection makes behavioral evidence unknown.
    evidence = rows if evidence_rows is None else evidence_rows
    tool_rows = [r for r in evidence if _tool(r)]
    feedback = [r for r in evidence if _short(r) in _FEEDBACK_WRITE or _kind(r) == "report_feedback"]
    repair = [r for r in evidence if _short(r) == "repair" and _kind(r) == "propose"]
    out = {
        "turn_rows_observed": len(rows),
        "call_states": _counts(_state(r) for r in rows),
        "decision_actions": _counts(_kind(r) for r in evidence),
        "selected_tools": _counts(_tool(r) for r in tool_rows),
        "tool_receipts": _counts(r.get("receipt", "missing") for r in tool_rows),
        "receipt_confirmed_tools": _counts(_tool(r) for r in tool_rows if _receipt_confirmed(r)),
        "receipt_confirmed_tool_effects": sum(_receipt_confirmed(r) and r["receipt"] == "success" and "effect_digest" in r for r in tool_rows),
        "validation": _validation(evidence),
        "feedback": {
            "reports_or_gap_actions_selected": len(feedback),
            "reports_or_gap_receipts_success": sum(_receipt_confirmed(r) and r["receipt"] == "success" for r in feedback),
            "read_actions_selected": sum(_short(r) in _FEEDBACK_READ for r in evidence),
            "explicit_model_defers": sum(_kind(r) == "defer" and _state(r) == "settled" for r in evidence),
        },
        "repair": {"proposals_selected": len(repair),
                   "draft_receipts_success": sum(_receipt_confirmed(r) and r["receipt"] == "success" for r in repair)},
        "tokens": _tokens(rows, accounted),
        "provider_attempt_latency_ms": _distribution([r["provider_ms"] for r in evidence if "provider_ms" in r]),
        "provider_latency_rows_missing": sum("provider_ms" not in r for r in evidence),
    }
    if coverage is not None:
        out["action_evidence"] = {**coverage,
                                  "turn_rows_with_projection": len(evidence),
                                  "turn_rows_excluded": len(rows) - len(evidence)}
        if coverage["status"] == "omitted":
            # Do not report zero tools/tests/repairs for a ledger-only trace.
            for key in ("decision_actions", "selected_tools", "tool_receipts", "receipt_confirmed_tools",
                        "receipt_confirmed_tool_effects", "validation", "feedback", "repair",
                        "provider_attempt_latency_ms", "provider_latency_rows_missing"):
                out[key] = None
    return out


def _trace_omitted(trace, task=None):
    if trace["version"] != SCALABLE_VERSION:
        return False
    return (any(trace["run"].get(k) in _OMISSION for k in ("trace_status", "reason"))
            or (task is not None and any(task.get(k) in _OMISSION for k in ("trace_status", "reason"))))


def _evidence_stats(groups, accounted, *, scalable=False):
    """groups: (trace, task) pairs; count ledger rows for all, behavior only
    from projected chronology. A run-level omission may have no task rows."""
    rows = [r for _, t in groups for r in t["turns"]]
    if not scalable:
        return _stats(rows, accounted)
    usable = [t for trace, t in groups if not _trace_omitted(trace, t)]
    excluded = len(groups) - len(usable)
    evidence = [r for t in usable for r in t["turns"]]
    return _stats(rows, accounted, evidence_rows=evidence, coverage={
        "status": "partial" if excluded and usable else "omitted" if excluded else "projected" if usable else "not_observed",
        "tasks_with_projection": len(usable), "tasks_excluded": excluded})


def _run_stats(trace):
    rows = _turns(trace)
    if _trace_omitted(trace) and not trace["tasks"]:
        return _stats(rows, False, evidence_rows=[], coverage={
            "status": "omitted", "tasks_with_projection": 0, "tasks_excluded": 0})
    return _evidence_stats([(trace, task) for task in trace["tasks"]], _run_accounted(trace),
                           scalable=trace["version"] == SCALABLE_VERSION)


def _call_metrics(turn, *, omitted=False):
    # Deliberately whitelist metrics; do not copy the model action or
    # observation object as a whole, even from an already validated trace.
    out = {"sequence": turn["sequence"], "state": _state(turn),
           "actual_usage_confirmed": _state(turn) == "settled"
           and all(k in turn for k in ("actual_input_tokens", "actual_output_tokens"))}
    for k in ("call_id", "step_id", "operation_id", "invocation_id", "receipt", "reason",
              "reserved_input_tokens", "reserved_output_tokens", "provider_ms", "estimated_max_cost"):
        if k in turn:
            out[k] = turn[k]
    for k in ("reserved_input_tokens", "reserved_output_tokens", "provider_ms"):
        out.setdefault(k, None)
    # Unsettled rows don't establish actual use/cost even if an inconsistent
    # upstream document carries those numeric fields.
    for k in ("actual_input_tokens", "actual_output_tokens", "actual_cost"):
        out[k] = turn.get(k) if _state(turn) == "settled" else None
    if omitted:
        # A previously captured partial decision is not the final chronology.
        for key in ("step_id", "operation_id", "invocation_id", "receipt"):
            out.pop(key, None)
        out["provider_ms"] = None
        out["action"] = None
    else:
        if _tool(turn):
            out["tool_id"] = _tool(turn)
        out["action"] = _kind(turn)
    return out


def _task_owner_witness(task, policy):
    witness = task.get("witness", {})
    phases = set(witness.get("verified_steps", {}))
    if task.get("state") != "SUCCEEDED":
        return False
    # The public trace is not a second owner proof, but a claimed witness
    # must at least bind to the reported settled finish and receipt rows.
    receipts = {r.get("step_id"): r for r in task["turns"] if _receipt_confirmed(r)}
    if not all(step in receipts for step in witness.get("verified_steps", {}).values()):
        return False
    if not any(_state(r) == "settled" and _kind(r) == "finish"
               and r.get("step_id") == witness.get("finish_step")
               and r.get("decision", {}).get("slot") == witness.get("slot")
               for r in task["turns"]):
        return False
    if policy == OWNER_EVIDENCE:
        return witness.get("owner_validation") is True and phases == {"source_evidence", "proposal"}
    # K07 regression phases are only its *reference* admission policy.
    return (task["analysis"].get("missing_at_finish") == []
            and phases == set(task["analysis"]["required_phases"]))


def _completion(trace):
    r = trace["run"]
    policy = r.get("acceptance_policy", REGRESSION)
    if trace["version"] == SCALABLE_VERSION:
        if _trace_omitted(trace) or any(_trace_omitted(trace, task) for task in trace["tasks"]):
            return "trace_evidence_omitted"
        if (r.get("reason") == "research.checkpoint_capacity"
                or any("capacity_stop" in task for task in trace["tasks"])):
            # This is an infrastructure stop, not an evidence-supported model
            # abstention. Prior metered calls can still be fully accounted.
            if r.get("status") == "stopped":
                return "checkpoint_capacity_stop"
            if r.get("status") in _TERMINAL:
                return "terminal_claim_missing_evidence"
    owners_complete = (set(t["domain"] for t in trace["tasks"]) == set(DOMAINS)
                       and all(_task_owner_witness(t, policy) for t in trace["tasks"]))
    if r.get("status") == "verified_replay_and_reuse":
        gate, replay, reuse = (r.get(k, {}) for k in ("gate", "replay", "reuse"))
        if (owners_complete and gate.get("passed") is True and gate.get("engine") == "rust"
                and r.get("activated") is True and replay.get("outcome") == "complete"
                and replay.get("same_observation") is True and reuse.get("outcome") == "complete"
                and reuse.get("additional_model_calls") == 0 and reuse.get("additional_tasks") == 0
                and reuse.get("fresh_runtime_process") is True):
            return "verified_synthetic_complete"
        return "terminal_claim_missing_evidence"
    if r.get("status") == "admitted_not_activated":
        if (owners_complete and r.get("gate", {}).get("passed") is True
                and r.get("admitted") is True and r.get("activated") is False):
            return "admitted_only"
        return "terminal_claim_missing_evidence"
    if r.get("status") == "no_network":
        return "dry_run"
    if r.get("status") == "stopped":
        if r.get("activated") is not True and any(
                _state(t) == "settled" and _kind(t) == "defer" for t in _turns(trace)):
            return "explicit_model_defer_without_completion"
        return "stopped_without_verified_completion"
    return "incomplete_snapshot"


def _totals_distributions(stats):
    used = {name: [] for name in ("input","output")}
    for s in stats:
        for name in used:
            val = s["tokens"][name]["confirmed_total"]
            if val is not None:
                used[name].append(int(val))
    result = {name + "_tokens_per_accounted_unit": _distribution(xs) for name, xs in used.items()}
    result["observed_attempt_ms_subtotal_per_unit"] = _distribution([
        int(s["provider_attempt_latency_ms"]["sum"]) for s in stats if (s["provider_attempt_latency_ms"] or {}).get("n", 0) > 0
    ])
    return result


def _task_metrics(task, trace):
    omitted = _trace_omitted(trace, task)
    scalable = trace["version"] == SCALABLE_VERSION
    out = {"domain": task["domain"], "task_id": task.get("task_id"), "state": task.get("state", "missing"),
            "reason": task.get("reason"), "checkpoint_model_calls": task.get("model_calls"),
            "checkpoint_tool_calls": task.get("tool_calls"),
            "trace_status": task.get("trace_status"),
            "acceptance_policy": task.get("acceptance_policy", REGRESSION),
            "research_protocol_false_acceptance": None if omitted else task["analysis"]["false_acceptance"],
            "finish_rejections": None if omitted else len(task.get("finish_rejection_history", [])),
            "phase_missing_at_finish": None if omitted else task["analysis"].get("missing_at_finish"),
            "reference_regression_missing_at_finish": None if omitted else task["analysis"].get("regression_missing_at_finish"),
            "metrics": _evidence_stats([(trace, task)], not omitted and _task_accounted(task), scalable=scalable),
            "calls": [_call_metrics(row, omitted=omitted) for row in task["turns"]]}
    if scalable:
        out["capacity_stop"] = task.get("capacity_stop")
        out["action_evidence_omitted"] = omitted
    return out


def analyze_traces(payloads):
    """Deduplicate exact canonical artifacts; reject ambiguous overlapping snapshots.

    V1 does not contain a stable unique run/benchmark case ID. If two documents
    overlap a call/task ID, choose the intended single snapshot externally.
    """
    unique, duplicates, seen_calls, seen_tasks = {}, 0, set(), set()
    for i, raw in enumerate(payloads, 1):
        _need(i <= MAX_TRACES, "metrics.trace_limit")
        t = validate_public_trace(raw)
        digest = content_digest(t)
        if digest in unique:
            duplicates += 1
            continue
        task_ids = [x["task_id"] for x in t["tasks"] if "task_id" in x]
        call_ids = [x["call_id"] for x in _turns(t) if "call_id" in x]
        _need(len(set(task_ids)) == len(task_ids) and not (seen_tasks & set(task_ids)),
              "metrics.overlapping_tasks")
        _need(len(set(call_ids)) == len(call_ids) and not (seen_calls & set(call_ids)),
              "metrics.overlapping_calls")
        seen_tasks.update(task_ids)
        seen_calls.update(call_ids)
        unique[digest] = t
    _need(bool(unique), "metrics.no_traces")
    runs, domain_tasks = [], {d: [] for d in DOMAINS}
    scalable = any(t["version"] == SCALABLE_VERSION for t in unique.values())
    aggregate_groups = []
    empty_omissions = 0
    for digest, t in sorted(unique.items()):
        aggregate_groups.extend((t, task) for task in t["tasks"])
        empty_omissions += int(_trace_omitted(t) and not t["tasks"])
        task_metrics = []
        for task in t["tasks"]:
            m = _task_metrics(task, t)
            task_metrics.append(m)
            domain_tasks[task["domain"]].append((t, task, m))
        r = t["run"]
        runs.append({
            "trace_digest": digest, "source_trace_version": t["version"],
            "status": r.get("status", "missing"), "reason": r.get("reason"),
            "acceptance_policy": r.get("acceptance_policy", REGRESSION),
            "declared_experiment": r.get("experiment"), "observed_case_elapsed_ms": r.get("case_elapsed_ms"),
            "observed_completion": _completion(t), "http_attempts_reported": r.get("http_attempts"),
            "accounting": r.get("accounting", {}), "metrics": _run_stats(t),
            "gate": r.get("gate"), "activation_requested": r.get("activation_policy"),
            "activated": r.get("activated"), "replay": r.get("replay"), "reuse": r.get("reuse"),
            "published_domains": r.get("published_domains", []), "tasks": task_metrics,
        })
        if t["version"] == SCALABLE_VERSION:
            runs[-1]["trace_status"] = r.get("trace_status")
            runs[-1]["checkpoint_capacity_stops"] = sum("capacity_stop" in task for task in t["tasks"])
    domains = {}
    for domain, tasks in domain_tasks.items():
        mts = [m for _, _, m in tasks]
        stats = [m["metrics"] for m in mts]
        accounted = sum(not _trace_omitted(trace, t) and _task_accounted(t) for trace, t, _ in tasks)
        domains[domain] = {
            "tasks_observed": len(tasks), "accounted_tasks": accounted,
            "task_states": _counts(m["state"] for m in mts),
            "model_calls_reported": _distribution([m["checkpoint_model_calls"] for m in mts if m["checkpoint_model_calls"] is not None]),
            "tool_calls_reported": _distribution([m["checkpoint_tool_calls"] for m in mts if m["checkpoint_tool_calls"] is not None]),
            "research_protocol_false_acceptance_count": sum(m["research_protocol_false_acceptance"] is True for m in mts),
            "research_protocol_not_applicable_count": sum(m["research_protocol_false_acceptance"] is None and not m.get("action_evidence_omitted") for m in mts),
            "metrics": _evidence_stats([(trace, task) for trace, task, _ in tasks],
                                       bool(tasks) and accounted == len(tasks), scalable=scalable),
            "per_accounted_task": _totals_distributions(stats),
        }
        if scalable:
            domains[domain]["action_evidence_omitted_tasks"] = sum(
                bool(m.get("action_evidence_omitted")) for m in mts)
            domains[domain]["checkpoint_capacity_stops"] = sum(m.get("capacity_stop") is not None for m in mts)
    # Deliberately separate acceptance policies. Mixed data does not justify a
    # causal comparison or treating named reference phases as universal gates.
    by_policy = {}
    for policy in (REGRESSION, OWNER_EVIDENCE):
        selected = [r for r in runs if r["acceptance_policy"] == policy]
        if selected:
            by_policy[policy] = {
                "runs_observed": len(selected),
                "observed_completion_counts": _counts(r["observed_completion"] for r in selected),
                "observed_case_elapsed_ms": _distribution([r["observed_case_elapsed_ms"] for r in selected
                                                           if r["observed_case_elapsed_ms"] is not None]),
                "per_accounted_run": _totals_distributions([r["metrics"] for r in selected]),
                "reference_regression_false_acceptance_count": sum(
                    t["research_protocol_false_acceptance"] is True for r in selected for t in r["tasks"]),
                "reference_regression_not_applicable_count": sum(
                    t["research_protocol_false_acceptance"] is None and not t.get("action_evidence_omitted")
                    for r in selected for t in r["tasks"]),
            }
            if scalable:
                by_policy[policy]["reference_regression_evidence_unknown_count"] = sum(
                    bool(t.get("action_evidence_omitted")) for r in selected for t in r["tasks"])
                by_policy[policy]["action_evidence_omitted_runs"] = sum(
                    r["observed_completion"] == "trace_evidence_omitted" for r in selected)
    versions = sorted({t["version"] for t in unique.values()})
    aggregate = _evidence_stats(aggregate_groups, all(_run_accounted(t) for t in unique.values()),
                                scalable=scalable)
    if scalable:
        # A run with omitted chronology and no task rows is not a zero-action
        # run. Expose its missing denominator even in mixed-version analysis.
        coverage = aggregate["action_evidence"]
        coverage["runs_with_no_projected_task_rows_and_omission"] = empty_omissions
        if empty_omissions and not coverage["tasks_with_projection"]:
            aggregate = _stats([r for _, task in aggregate_groups for r in task["turns"]],
                               False, evidence_rows=[], coverage={**coverage, "status": "omitted"})
        elif empty_omissions:
            coverage["status"] = "partial"
    return {
        "version": METRICS_VERSION,
        "source_trace_version": versions[0] if len(versions) == 1 else None,
        "source_trace_versions": versions, "profile": PROFILE,
        "scope": _SCOPE_NOTE, "interpretation": _OBSERVATION_NOTE,
        "documents": {"unique_public_snapshots": len(unique), "exact_duplicates_ignored": duplicates,
                      "identity_limit": "v1_no_stable_run_or_case_id"},
        "outcomes": {"observed_completion_counts": _counts(r["observed_completion"] for r in runs),
                     "run_status_counts": _counts(r["status"] for r in runs),
                     "gate_status_counts": _counts(
                         "passed" if (r.get("gate") or {}).get("passed") is True else
                         "failed" if (r.get("gate") or {}).get("passed") is False else "not_observed"
                         for r in runs),
                     "semantic_correctness": "not_measured_without_preregistered_case_identity_and_ground_truth"},
        "aggregate": aggregate,
        "per_accounted_run": _totals_distributions([r["metrics"] for r in runs]),
        "by_acceptance_policy": by_policy, "domains": domains, "runs": runs,
    }


class _Cli(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid arguments. Supply explicit public trace JSON paths; see --help.\n")


def main(argv=None):
    parser = _Cli(description=__doc__, allow_abbrev=False)
    parser.add_argument("traces", nargs="+", help="trace-public.json or renamed trace-public-<label>.json files")
    args = parser.parse_args(argv)
    try:
        _need(len(args.traces) <= MAX_TRACES, "metrics.trace_limit")
        metrics = analyze_traces(read_public_trace(p) for p in args.traces)
        print(canonical_json(metrics).decode("utf-8"))
        return 0
    except TraceMetricsError as exc:
        print(str(exc))
        return 1
    except Exception:
        print("metrics.failed_closed")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
