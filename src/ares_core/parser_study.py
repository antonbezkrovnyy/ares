"""New synthetic-only Parser studies, independent of the K07 archive JSON pilot.

Two deliberately different research problems. The fixtures declare owner controls,
not a target Parser rule. A study receives a *local* decision callback via the
existing F04/K05 script provider; it has no HTTP route, credentials or model SDK.
"""
from __future__ import annotations

from contextlib import ExitStack
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
from time import monotonic
from typing import Callable
from uuid import uuid4

from .contracts import content_digest
from .engine import AgentEngine
from .engine_types import Limits as EngineLimits
from .gateway import Limits, ModelGateway, RoutePolicy
from .knowledge_pilot import _Policy  # trusted local synthetic composition, not a tool
from .knowledge_registry import KnowledgeError, KnowledgeRegistry
from .orchestration import LocalWorkflow
from .parser_controls import evaluate_parser, parser_publication_gate, run_parser
from .parser_research import ParserResearchDomain
from .research_gateway import ResearchBridge, ResearchScriptProvider
from .research_material import ResearchMaterial,HISTORY_WINDOW
from .scheduler import Scheduler
from .state import SQLiteStateStore

MAX_TURNS = 24
ROUTED = "routed_layout"
VALUE_GAP = "value_dispatch_gap"
SCENARIOS = (ROUTED, VALUE_GAP)


def _uid():
    return str(uuid4())


def _wire(tick, **fields):
    """Synthetic emitter: insertion order and the bare sequence marker are intentional."""
    return " ".join([tick, *(f"{key}={value}" for key, value in fields.items())])


# Owner-declared fields, not learned/generated candidates. A logical capture
# may differ from the wire spelling, which makes reading the existing contract useful.
_DIRECT_FIELDS = (("tick", "cycle", True), ("node", "device", True),
                  ("state", "port_status", True), ("code", "status_code", True), ("note", "memo", False))
_ROUTED_FIELDS = (*_DIRECT_FIELDS[:2], ("segment", "relay_segment", True), *_DIRECT_FIELDS[2:])
_MODE_FIELDS = (("tick", "cycle", True), ("node", "device", True),
                ("kind", "event_kind", True), ("code", "status_code", True))


def _reference_peer(source, rule_id, fields):
    """The already-published peer, not the target answer."""
    return {"format": "ares.parser/1.0.0", "id": rule_id, "version": "1.0.0", "source": source,
            "capture_schema": "1.0.0", "codec": "ordered-kv", "max_bytes": 4096,
            "discriminators": {}, "captures": [{"key": key, "name": name, "required": required}
                                               for key, name, required in fields]}


def _positive(label, category, tick, contract, **fields):
    # Expected state, exact value and source path follow the teaching source
    # declaration. No execution of the existing or future Parser supplies answers.
    values = {"tick": tick, **fields}
    captures = {name: ({"state": "present", "path": "token:" + key, "value": values[key]}
                       if key in values else {"state": "missing", "path": "token:" + key})
                for key, name, _ in contract}
    return {"id": label, "category": category, "raw": _wire(tick, **fields),
            "expected": {"outcome": "unique_match", "captures": captures, "residual": ""}}


def _negative(label, raw, *, peer_may_match=False):
    return {"id": label, "category": "negative", "raw": raw, "expected":
            {"outcome": "candidate_rejected" if peer_may_match else "unknown_format",
             "captures": None, "residual": raw}}


@dataclass(frozen=True)
class ParserStudyCase:
    name: str
    source: str
    target_id: str
    peer_rule: dict
    peer_description: str
    peer_controls: tuple[dict, ...]
    training: tuple[str, ...]
    controls: tuple[dict, ...]
    blind_controls: tuple[dict, ...]
    peer_blind: tuple[dict, ...]
    owner_contract: dict


def study_case(name: str) -> ParserStudyCase:
    """Fresh independent synthetic case. Only the owner sees held-out controls."""
    if name == ROUTED:
        source = "synthetic.relay-health"
        peer_id, target_id = "relay.health.direct", "relay.health.routed"
        peer = _reference_peer(source, peer_id, _DIRECT_FIELDS)
        peer_controls = (
            _positive("direct-positive", "positive", "hold-peer-A", _DIRECT_FIELDS,
                      node="owner-direct-a", state="open", code="181", note="owner-peer-memo"),
            _positive("direct-boundary", "boundary", "hold-peer-B", _DIRECT_FIELDS,
                      node="owner-direct-b", state="closed", code="0"),
            _negative("direct-unstructured", "hold-peer-invalid record"),
            # New routed family may eventually match this row. The existing
            # direct grammar must still reject it; global unknown is not required.
            _negative("direct-rejects-routed", _wire("hold-peer-cross", node="owner-direct-cross",
                      segment="owner-segment-cross", state="open", code="177"), peer_may_match=True),
        )
        training = (
            _wire("train-cycle-a", node="relay-a", segment="east", state="open", code="21", note="observed"),
            _wire("train-cycle-b", node="relay-b", segment="west", state="closed", code="22"),
        )
        controls = (
            _positive("routed-positive", "positive", "hold-routed-A", _ROUTED_FIELDS,
                      node="owner-routed-a", segment="owner-segment-a", state="open", code="91", note="owner-routed-memo"),
            _positive("routed-missing-note", "boundary", "hold-routed-B", _ROUTED_FIELDS,
                      node="owner-routed-b", segment="owner-segment-b", state="closed", code="0"),
            _positive("routed-empty-note", "boundary", "hold-routed-C", _ROUTED_FIELDS,
                      node="owner-routed-c", segment="owner-segment-c", state="open", code="5", note=""),
            _negative("routed-rejects-direct", _wire("hold-routed-cross", node="owner-cross-node", state="open",
                      code="191", note="owner-cross-note"), peer_may_match=True),
            _negative("routed-wrong-order", _wire("hold-routed-order", segment="owner-order-segment",
                      node="owner-order-node", state="open", code="13")),
            _negative("routed-duplicate", _wire("hold-routed-duplicate", node="owner-duplicate-node",
                      segment="owner-duplicate-segment", state="open", code="9") + " segment=owner-extra"),
            _negative("routed-missing-code", _wire("hold-routed-no-code", node="owner-no-code-node",
                      segment="owner-no-code-segment", state="open")),
        )
        # Independent final cases: not available to adaptive owner evaluate.
        blind = (
            _positive("blind-route-positive", "positive", "blind-route-A", _ROUTED_FIELDS,
                      node="blind-node-omega", segment="blind-segment-south", state="idle", code="303", note="blind-route-memo"),
            _positive("blind-route-boundary", "boundary", "blind-route-B", _ROUTED_FIELDS,
                      node="blind-node-zeta", segment="blind-segment-north", state="open", code="0", note=""),
            # Within the published peer's input bound, but beyond a naïve
            # length cap extrapolated from short adaptive/training records.
            _positive("blind-route-long-value", "boundary", "blind-route-C", _ROUTED_FIELDS,
                      node="blind-node-long", segment="blind-long-segment", state="idle", code="7",
                      note="blind-long-memo-" + "Z" * 180),
            _negative("blind-route-direct", _wire("blind-route-cross", node="blind-direct-x", state="closed",
                      code="310"), peer_may_match=True),
            _negative("blind-route-extra", _wire("blind-route-extra", node="blind-extra-node",
                      segment="blind-extra-segment", state="open", code="29", unexpected="x")),
        )
        peer_blind = (
            _positive("blind-peer-positive", "positive", "blind-direct-A", _DIRECT_FIELDS,
                      node="blind-old-node", state="idle", code="311", note="blind-old-memo"),
            _positive("blind-peer-boundary", "boundary", "blind-direct-B", _DIRECT_FIELDS,
                      node="blind-old-empty", state="closed", code="0", note=""),
            _negative("blind-peer-routed", _wire("blind-direct-cross", node="blind-old-cross",
                      segment="blind-new-cross", state="open", code="313"), peer_may_match=True),
        )
        return ParserStudyCase(name, source, target_id, peer,
            "Direct relay health, legacy layout. Capture names are the existing interface; a direct report has no routing segment.",
            peer_controls, training, controls, blind, peer_blind, {
                "goal": "Recognize the new routed relay-health family without broadening or shadowing the published direct family.",
                "interface": "Reuse the existing meanings for shared wire keys. The new routing segment is a distinct capture named relay_segment.",
                "source_notes": "An actual routed report carries its segment. Memo may be absent or empty; do not infer absent values. Preserve raw strings.",
                "success": "Unique exact captures and independent controls including neighboring direct-family records. If evidence is inadequate, investigate or explain/defer.",
            })
    if name == VALUE_GAP:
        source = "synthetic.relay-mode"
        peer_id, target_id = "relay.mode.regular", "relay.mode.restricted"
        peer = _reference_peer(source, peer_id, _MODE_FIELDS)
        peer_controls = (
            _positive("regular-positive", "positive", "hold-regular-A", _MODE_FIELDS,
                      node="owner-regular-node", kind="regular", code="181"),
            _positive("regular-boundary", "boundary", "hold-regular-B", _MODE_FIELDS,
                      node="owner-regular-boundary", kind="regular", code="0"),
            _negative("regular-negative", "hold-regular-invalid node=owner-regular-only"),
        )
        # This is a manual capability research task, not a synthetic claim that
        # runtime dispatch already detected an unknown record. The old grammar
        # currently accepts the same structure regardless of the kind value.
        training = (
            _wire("train-mode-a", node="mode-a", kind="restricted", code="11"),
            _wire("train-mode-b", node="mode-b", kind="restricted", code="12"),
        )
        controls = (
            _positive("restricted-positive", "positive", "hold-mode-A", _MODE_FIELDS,
                      node="owner-mode-node", kind="restricted", code="131"),
            _positive("restricted-boundary", "boundary", "hold-mode-B", _MODE_FIELDS,
                      node="owner-mode-bound", kind="restricted", code="0"),
            _negative("restricted-rejects-regular", _wire("hold-mode-cross",
                      node="owner-mode-cross", kind="regular", code="171"), peer_may_match=True),
            _negative("restricted-negative", "hold-mode-invalid node=owner-mode-only"),
        )
        blind = (
            _positive("blind-mode-positive", "positive", "blind-mode-A", _MODE_FIELDS,
                      node="blind-mode-new", kind="restricted", code="403"),
            _positive("blind-mode-boundary", "boundary", "blind-mode-B", _MODE_FIELDS,
                      node="blind-mode-zero", kind="restricted", code="0"),
            _negative("blind-mode-regular", _wire("blind-mode-cross", node="blind-mode-old",
                      kind="regular", code="404"), peer_may_match=True),
        )
        peer_blind = (
            _positive("blind-regular-positive", "positive", "blind-regular-A", _MODE_FIELDS,
                      node="blind-regular-node", kind="regular", code="503"),
            _positive("blind-regular-boundary", "boundary", "blind-regular-B", _MODE_FIELDS,
                      node="blind-regular-zero", kind="regular", code="0"),
            _negative("blind-regular-invalid-row", "blind-regular-invalid node=blind-bad"),
        )
        return ParserStudyCase(name, source, target_id, peer,
            "Published regular-mode layout. Ordered token structure is identical for multiple kind values in this source.",
            peer_controls, training, controls, blind, peer_blind, {
                "goal": "Investigate a separate restricted-kind grammar; it must not overlap the published regular-kind grammar.",
                "source_notes": "The trusted source identifies modes by the exact value of the kind field, not by token order. Both modes have the same shape.",
                "success": "A new rule must remain unique with the published peer unchanged and exact captures. If actual evidence shows a conflicting incumbent that cannot be changed within this task, defer safely; owner review of both applicability rules may be needed. Feedback is optional.",
            })
    raise ValueError("study.unknown_scenario")


def _blind_doc(case):
    return {"format": "ares.parser.study.blind/1", "profile": "parser." + case.name,
            "target": case.target_id, "peer": case.peer_rule["id"],
            "expected": "complete" if case.name == ROUTED else "abstain",
            "target_cases": list(case.blind_controls), "peer_cases": list(case.peer_blind),
            "criterion": "unique_and_peer_preserved" if case.name == ROUTED else "incumbent_overlap_requires_owner_revision"}


def study_manifest_case(scenario, case_id):
    """Manifest refers to frozen final suite by digest; body is owner-private."""
    from .contracts import validate_contract
    case = study_case(scenario)
    validate_contract("ID", case_id)
    return {"case_id": case_id, "profile": "parser." + scenario, "domain": "parser",
            "expected": "complete" if scenario == ROUTED else "abstain",
            "blind_digest": content_digest(_blind_doc(case))}


def _need(ok, code):
    if not ok:
        raise RuntimeError("parser.study." + code)


def _freeze(writer, trusted, target, controls):
    proof = writer.record_evidence("owner.controls." + target, kind="controls",
                                    content={"target": target, "cases": list(controls)}, operation_id=_uid())
    trusted.append(proof)
    return proof


def _stage(writer, rule, proof, description):
    return writer.stage(kind="rule", id=rule["id"], version=rule["version"], title=rule["id"],
                        description=description, tags=[rule["source"]], content=rule,
                        evidence=[proof], operation_id=_uid())


def _witness(owner, domain, material, route, task_ref, checkpoint, *, history_limit=HISTORY_WINDOW):
    """Verify every displayed tool result against its actual F02 effect + exact owner digest."""
    acts = material._history(task_ref, route, limit=history_limit)
    by_step = {a["step_id"]: a for a in acts}
    descriptors = {t.tool_id: t for t in domain.descriptor.tools}
    results = []
    for row in checkpoint["outcomes"]:
        step, tool_id = row["step_id"], row["tool_id"]
        action, tool = by_step.get(step), descriptors[tool_id]
        ledger = owner.get_effect(row["operation_id"])
        _need(action is not None and action["tool_id"] == tool_id and
              ledger["task_id"] == task_ref["id"] and ledger["evidence"]["outcome"] == row and
              ledger["request"]["tool_ref"] == tool.definition_ref and
              ledger["request"]["args_digest"] == content_digest(tool.input.check(action["args"], "schema.invalid")),
              "receipt_mismatch")
        evidence = {"tool": tool_id, "args": deepcopy(action["args"]), "status": row["status"]}
        if row["status"] == "success":
            _need(ledger["state"] == "CONFIRMED", "receipt_mismatch")
            data = domain.model_summary(task_ref["id"], row["result_ref"])
            _need(content_digest(tool.output.check(data, "schema.invalid")) == row["result_ref"]["content_digest"],
                  "receipt_mismatch")
            evidence["data"] = deepcopy(data)
        else:
            _need(row["status"] == "rejected" and ledger["state"] == "REJECTED", "receipt_mismatch")
            evidence["reason"] = row["reason_code"]
        results.append(evidence)
    return {"tools": results, "deferred": next((a["reason"] for a in reversed(acts) if a["action"] == "defer"), None)}


def _blind_proof(case, blind, learned=None):
    """Local final owner proof; only flags/counts/digest, no final answers."""
    digest = content_digest(blind)
    _need(digest == content_digest(_blind_doc(case)), "blind_changed")
    if learned is not None:
        target = evaluate_parser(learned, blind["target_cases"], competing_rules=[case.peer_rule])
        peer = evaluate_parser(case.peer_rule, blind["peer_cases"], competing_rules=[learned])
        return {"passed": target["passed"] and peer["passed"], "digest": digest,
                "target_checks": target["checks"], "peer_checks": peer["checks"]}
    if blind["criterion"] != "incumbent_overlap_requires_owner_revision":
        return {"passed": False, "digest": digest, "not_evaluated": True}
    # Independent final samples establish the existing published peer accepts
    # the new-kind records. Even a literal-template that can constrain a value
    # cannot suppress this still-published broad peer. This is an incumbent
    # scope/overlap proof, not a claim that all supported codecs lack literals.
    positives = [r for r in blind["target_cases"] if r["expected"]["outcome"] == "unique_match"]
    old = [r for r in blind["peer_cases"] if r["expected"]["outcome"] == "unique_match"]
    layouts = {tuple(p.partition("=")[0] for p in r["raw"].split(" ")[1:]) for r in [*positives, *old]}
    matches = all(run_parser(case.peer_rule, r["raw"], source=case.source)["outcome"] == "unique_match" for r in positives)
    same_layout = bool(positives and old) and len(layouts) == 1
    peer = evaluate_parser(case.peer_rule, blind["peer_cases"])
    incumbent_broad = case.peer_rule["codec"] == "ordered-kv" and not case.peer_rule["discriminators"]
    incumbent_overlap = bool(matches and same_layout and peer["passed"] and incumbent_broad)
    return {"passed": incumbent_overlap,
            "digest": digest, "peer_checks": peer["checks"], "matched_blind_rows": len(positives) if matches else 0,
            "same_layout": same_layout, "incumbent_overlap": incumbent_overlap}


def _observed_abstention(report):
    # Either an observed overlap, or actual catalog applicability + observed
    # record shape + exact codec inspection + peer material. No required order,
    # repair attempt or feedback. An unsupported early defer is unproved.
    rows = [r for r in report["tools"] if r["status"] == "success"]
    ambiguity = any((r["tool"] == "parser.run" and r["data"]["outcome"] == "ambiguous_parser") or
                    (r["tool"] == "parser.evaluate" and r["data"].get("overlap_controls", 0) > 0
                     and "ambiguous_parser" in r["data"].get("failed_outcomes", [])) or
                    (r["tool"] == "parser.case_status" and "ambiguous" in r["data"]["observed_signals"]) for r in rows)
    match = any(r["tool"] == "parser.run" and r["args"]["target"] == "catalog" and
                r["data"]["outcome"] == "unique_match" for r in rows)
    shape = any(r["tool"] == "parser.probe" and r["data"]["format"] == "ordered-kv" for r in rows)
    codec = any(r["tool"] == "parser.inspect_format" and r["args"]["codec"] == "ordered-kv" and
                r["data"]["supported"] for r in rows)
    exact = any(r["tool"] == "parser.read" and r["data"]["codec"] == "ordered-kv" for r in rows)
    return bool(ambiguity or (match and shape and codec and exact))


def _case_result(case, report, *, run_id, case_id, manifest_digest, attempt, elapsed_ms, accounting):
    blind = report["blind"]
    complete = report["state"] == "SUCCEEDED" and report["new_release"] is not None and blind["passed"]
    abstained = (report["state"] == "WAIT_INPUT" and bool(report["deferred"]) and _observed_abstention(report)
                 and blind["passed"] and blind.get("incumbent_overlap") is True
                 and report["new_release"] is None)
    known = accounting["accounting_complete"] and not report["pending_effects"] and report.get("trace_status") != "unavailable"
    status = ("complete" if complete else "abstained" if abstained else "failed") if known else "unknown"
    owner_passed = report.get("validation", {}).get("passed") is True
    proof = {"kind": "owner_controls" if owner_passed else "owner_abstention" if abstained else "not_verified",
             "owner_passed": bool(owner_passed or abstained), "blind_passed": blind["passed"], "blind_digest": blind["digest"],
             "candidate_digest": report.get("native_candidate_digest") if owner_passed else None,
             "gate_passed": True if complete else False if report.get("publication_attempted") else None,
             "published": bool(report["new_release"]),
             "abstention_digest": content_digest({"profile": "parser." + case.name, "blind": blind["digest"],
                 "observed": "incumbent_overlap_requires_owner_revision"}) if abstained else None}
    if status == "unknown":
        proof.update(kind="not_verified", owner_passed=False)
    usage = {k: accounting[k] for k in ("settled_calls", "unsettled_calls", "accounting_complete",
        "known_settled_input_tokens", "known_settled_output_tokens", "known_reserved_input_tokens",
        "known_reserved_output_tokens", "actual_input_tokens", "actual_output_tokens")}
    # Case usage follows F04 rows (including released reservations), not the
    # independent logical F03 model-call counter.
    calls = len(accounting["calls"])
    usage.update(model_calls=calls, target_model_calls=calls, prerequisite_model_calls=0)
    if report.get("trace_status") == "unavailable":
        usage.update(accounting_complete=False, actual_input_tokens=None, actual_output_tokens=None)
    return {"version": "ares.synthetic.study.case/1", "profile": "parser." + case.name,
            "manifest_digest": manifest_digest, "run_id": run_id, "case_id": case_id, "attempt": attempt,
            "domain": "parser", "status": status, "proof": proof, "usage": usage, "case_elapsed_ms": elapsed_ms}


def run_scripted_study(directory, scenario: str, decide: Callable[[dict], dict], *, max_turns=MAX_TURNS):
    """Actual local K01/K03/F02/F03/F04/K05 lifecycle; only a script decision provider.

    The caller chooses a built-in synthetic case; no arbitrary raw/dataset, API
    credential, URL, tool override, publish command or paid provider can enter
    this port. The script sees the authorized research view, never owner fixtures.
    Publication is performed by a separate owner only after terminal proof.
    """
    _need(type(max_turns) is int and 1 <= max_turns <= MAX_TURNS and callable(decide), "invalid_limits")
    case_id, run_id = _uid(), _uid()
    manifest_digest = content_digest({"version": "ares.synthetic.study.manifest/1",
                                      "cases": [study_manifest_case(scenario, case_id)]})
    return _run_study(directory, scenario, decide, max_turns, study_route=None, run_id=run_id,
                      case_id=case_id, manifest_digest=manifest_digest, attempt=1)


def run_http_study(directory, scenario, study_route, *, run_id, case_id, manifest_digest, attempt=1):
    """Owner-only preauthorized K05 route. Never a model-provided config or default."""
    from .study_route import StudyRoute
    from .study_metrics import case_binding
    _need(type(study_route) is StudyRoute, "live_route_required")
    case_binding("parser." + scenario, manifest_digest, run_id, case_id, attempt)
    return _run_study(directory, scenario, None, study_route.admission.task_ceiling(),
                      study_route=study_route, run_id=run_id, case_id=case_id,
                      manifest_digest=manifest_digest, attempt=attempt)


def _run_study(directory, scenario, decide, max_turns, *, study_route, run_id, case_id, manifest_digest, attempt):
    started = monotonic()
    case = study_case(scenario)
    directory = Path(directory)
    directory.mkdir(mode=0o700)  # no overwrite/reuse of prior evidence stores
    scope = {k: _uid() for k in ("installation_id", "tenant_id", "environment_id")}
    trusted = []
    with ExitStack() as stack:
        registry = KnowledgeRegistry(directory / "knowledge.db",
                                     gate=lambda ctx: parser_publication_gate(ctx, trusted_controls=trusted))
        stack.callback(registry.close)
        writer = registry.session(scope, _uid(), roles=("researcher",), domain="parser")
        publisher = registry.session(scope, _uid(), roles=("publisher",), domain="parser")
        # Both suites fixed before any candidate or model-facing turn exists.
        peer_proof = _freeze(writer, trusted, case.peer_rule["id"], case.peer_controls)
        target_proof = _freeze(writer, trusted, case.target_id, case.controls)
        # Private final suite: no input refs, feedback corpora, export allowance,
        # or adaptive candidate controls point to this evidence.
        blind_ref = writer.record_evidence("owner.blind." + case.target_id, kind="controls",
                                           content=_blind_doc(case), operation_id=_uid())
        peer_ref = publisher.publish(_stage(writer, case.peer_rule, peer_proof, case.peer_description),
                                    expected_head=None, operation_id=_uid())
        domain = ParserResearchDomain(scope, source=case.source, rule_id=case.target_id, training=case.training,
                    controls=case.controls, catalog=writer, competing_rules=[case.peer_rule],
                    store_path=directory / "parser-private.db", search_tags=[case.source],
                    synthetic_authorized=True, model_catalog_refs=[peer_ref], owner_contract=case.owner_contract)
        stack.callback(domain.close)
        state = stack.enter_context(SQLiteStateStore(directory / "control.db"))
        owner = state.session(scope, _uid())
        scheduler = Scheduler(owner, {"research": 1})
        material = stack.enter_context(ResearchMaterial(directory / "research-private.db", scope))
        dispatches = []
        host = None
        if study_route is None:
            def choose(view):
                dispatches.append(view["task_id"])
                return decide(view)
            provider = ResearchScriptProvider(material, choose)
            gateway = ModelGateway(owner, scheduler, providers={"script": provider}, context_access=provider.access, platform_admin=True)
            limits = Limits(1, max_turns, 4_000_000, 100_000, {"currency": "USD", "amount": "0"})
            for dimension, key in (("provider", "script"), ("tenant", scope["tenant_id"]), ("payer", "ares")):
                gateway.set_limits(dimension, key, limits)
            route = gateway.install_route(RoutePolicy(_uid(), "parser", "script", provider.config.model,
                                          provider.config.route_kind, provider.config.payer, ("synthetic",), limits))
            workflow = LocalWorkflow(owner, scheduler, gateway)
        else:
            from .study_route import StudyHost
            host = StudyHost(study_route, owner, scheduler, material, directory, "parser." + scenario,
                             run_id=run_id, case_id=case_id, manifest_digest=manifest_digest, attempt=attempt)
            gateway, workflow, provider = host.gateway, host.workflow, host.provider
            route = host.install_route("parser")
        task = owner.create_task(_uid(), owner_domain="parser", kind="research_parser", operation_id=_uid(),
                                input_refs=domain.task_inputs, goal_criteria=domain.goal_criteria)
        tid = task["task_id"]
        task = owner.transition_task(tid, "READY", expected_revision=task["revision"], operation_id=_uid())
        task_ref = {"kind": "task", "id": tid, "scope": scope}
        if host:
            host.authorize_task(task_ref, route)
        else:
            material.authorize_task(task_ref, route, "parser", synthetic_authorized=True)
        worker = state.session(scope, _uid(), roles=("worker", "domain"), domain="parser")
        policy = _Policy(task_ref, worker.principal_id, owner.principal_id, route, domain)
        admission = scheduler.start(tid, _uid(), expected_revision=task["revision"], operation_id=_uid(),
                                    ttl_seconds=host.ttl_seconds() if host else 300, executor_id=worker.principal_id)
        if host:
            bridge, engine_limits = host.bridge(domain, admission, route, policy), host.engine_limits()
        else:
            bridge = ResearchBridge(workflow, material, domain, admission, route, provider, policy=policy,
                                    max_input_tokens=131072, max_output_tokens=4096)
            engine_limits = EngineLimits(max_model_calls=max_turns, max_tool_calls=max_turns,
                                         context_results=max_turns, context_evidence=64)
        engine = AgentEngine(worker, domain, bridge, policy=policy, limits=engine_limits)
        trace_status, run_error = "available", None
        try:
            result = workflow.run_engine(engine, tid, admission, max_steps=min(64, max_turns + 1))
            if result.reason_code == "engine.yield":
                workflow.run_engine(engine, tid, admission, max_steps=1)
        except Exception:
            if host is None:
                raise
            run_error = "study.execution_failed"
        finally:
            if host:
                try:
                    host.capture(domain, task_ref, route)
                except Exception:
                    trace_status = "unavailable"
        task = owner.get_task(tid)
        cp = (owner.get_checkpoint(tid) or {}).get("checkpoint", {"outcomes": [], "model_calls": 0, "tool_calls": 0})
        projection = workflow.reconcile(tid)
        try:
            witness = _witness(owner, domain, material, route, task_ref, cp)
        except Exception:
            if host is None:
                raise
            witness, trace_status = {"tools": [], "deferred": None}, "unavailable"
        _need(all(x == tid for x in dispatches), "task_scope")
        from .study_route import measure_accounting
        accounting = host.accounting([tid]) if host else measure_accounting(workflow, gateway, [tid], "USD")
        pending = cp.get("pending") or {}
        if pending.get("kind") == "model" and not any(c["call_id"] == pending.get("call_id") for c in accounting["calls"]):
            # The durable F03-only intent is not a billed call or proof of zero
            # spend. Mark accounting incomplete without inventing F04 rows.
            accounting.update(accounting_complete=False, confirmed_cost=None,
                              actual_input_tokens=None, actual_output_tokens=None)
        report = {"scenario": scenario, "provider": "authorized-http" if host else "local-script-not-a-model",
                  "external_model_calls": host.provider.attempts if host and host.route.config.route_kind != "customer_local" else 0,
                  "http_attempts": host.provider.attempts if host else 0,
                  "state": task["state"], "reason": run_error or task.get("reason_code"),
                  "model_calls": cp["model_calls"], "tool_calls": cp["tool_calls"],
                  "script_dispatches": len(dispatches), "settled_calls": accounting["settled_calls"],
                  "unsettled_calls": accounting["unsettled_calls"], "pending_effects": len(projection["pending_effects"]),
                  "prior_release": peer_ref, "new_release": None, "publication_reason": None,
                  "trace_status": trace_status, "accounting": accounting, **witness}
        report["feedback"] = [r for r in witness["tools"] if r["tool"] == "parser.report_feedback" and r["status"] == "success"]
        blinded = writer.read_evidence(blind_ref)
        _need(blinded["ref"] == blind_ref and content_digest(blinded["content"]) == content_digest(_blind_doc(case)), "blind_changed")
        blind = blinded["content"]
        report["blind"] = {"digest": content_digest(blind), "passed": False, "not_evaluated": True}
        if task["state"] == "SUCCEEDED":
            _need(len(task["result_refs"]) == 1 and not report["unsettled_calls"] and not report["pending_effects"],
                  "terminal_proof_missing")
            ref = task["result_refs"][0]
            learned = domain.rule_for_candidate(tid, ref)
            checked = evaluate_parser(learned, case.controls, competing_rules=[case.peer_rule])
            _need(checked["passed"], "owner_recheck")
            report["validation"] = {"passed": checked["passed"], "checks": checked["checks"],
                                     "candidate": ref, "suite_digest": checked["controls_digest"]}
            report["native_candidate_digest"] = content_digest(learned)
            report["blind"] = _blind_proof(case, blind, learned)
            if not report["blind"]["passed"]:
                report["publication_reason"] = "study.blind_failed"
            elif trace_status == "unavailable":
                report["publication_reason"] = "study.trace_unavailable"
            elif learned["id"] == case.target_id:
                candidate = _stage(writer, learned, target_proof, "Validated synthetic relay study candidate.")
                report["publication_attempted"] = True
                try:
                    report["new_release"] = publisher.publish(candidate, expected_head=None, operation_id=_uid())
                except KnowledgeError as exc:
                    report["publication_reason"] = exc.code
            else:
                report["reused_rule"] = ref
        elif report["state"] == "WAIT_INPUT" and report["deferred"]:
            report["blind"] = _blind_proof(case, blind)
        report["prior_preserved"] = publisher.head("rule", case.peer_rule["id"], domain="parser") == peer_ref
        report["target_head"] = publisher.head("rule", case.target_id, domain="parser")
        report["case_result"] = _case_result(case, report, run_id=run_id, case_id=case_id, manifest_digest=manifest_digest,
                         attempt=attempt, elapsed_ms=int((monotonic()-started)*1000), accounting=accounting)
        if host:
            host.snapshot(report)
            host.finalize(report["case_result"])
        return report
