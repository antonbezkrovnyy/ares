"""Opt-in K07: one bounded, synthetic-only, three-domain research experiment.

Run as a dedicated process: python -m ares_core.knowledge_live. Without --execute
there is no provider, key lookup, database, Rust process, or network access.
"""
from __future__ import annotations

import argparse
import json
import os
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import timedelta
from decimal import Decimal, localcontext
from pathlib import Path
from time import monotonic
from urllib.parse import urlsplit

from ._f04 import timestamp, uid
from .contracts import canonical_json, content_digest, validate_contract
from .engine import AgentEngine
from .engine_types import EngineError, EngineWait, Limits as EngineLimits, require
from .f07_pilot import runtime_binary
from .experiment_admission import (AdmissionError, CaseClock, CONFIRMED_CHAT_PLAN, CONTEXT_RESULT_LIMIT,
                                   ExperimentAdmission, OWNER_EVIDENCE, ProviderPlan, REGRESSION,
                                   TASK_DECISION_LIMIT, TASK_TOOL_LIMIT, TRACE_CALL_LIMIT)
from .gateway import Limits, ModelGateway, RoutePolicy
from .knowledge_pilot import _Policy, _ResearchHost, _exercise_synthetic
from .llm_provider import ProviderConfig
from .orchestration import LocalWorkflow
from .research_gateway import OpenAIResearchProvider, ResearchBridge, ResearchProviderConfig
from .research_trace import ResearchTrace, TraceCapacityError, validate_recipient
from .temporal_adapter import ActivityBackend, Binding


KEY_ENV = "ARES_MODEL_API_KEY"
PROFILE = "k06.synthetic.archive-read.v1"
ACTIVATE = "activate-synthetic-if-passed"
ADMIT_ONLY = "admit-only"
_BASIS = {
    "parser": ("search", "read", "probe", "compare_catalog", "propose", "preview", "test"),
    "normalization": ("search", "catalog", "inspect", "propose", "preview", "test", "stage"),
    "taxonomy": ("search", "catalog", "inspect", "propose", "preview", "test", "stage"),
}
_GOAL = {
    "parser": (
        "This is a new observation under an existing source. Search this local source for parser rules, "
        "read a returned catalog slot and run it on training sample 0 to establish whether it fits. "
        "Probe training sample 0. To propose a new rule use the observed discriminator and source interface; "
        "preserve other observed field names, including fields declared optional. Run the exact draft on 0, "
        "then evaluate it. Finish the passing draft slot. The owner stages and publishes separately."
    ),
    "normalization": (
        "Call normalization.search (rule or dictionary), normalization.inspect on the pinned upstream and training "
        "observations, and normalization.catalog for the semantic catalog. Bind fields to its exact vocabulary. "
        "Propose a new draft, preview it, test it and stage the passing slot before finish."
    ),
    "taxonomy": (
        "Call taxonomy.search (rule or dictionary), taxonomy.inspect on the pinned upstream and training "
        "observations, and taxonomy.catalog for the class and module catalog. Use the documented roles and "
        "units. Propose a new draft, preview it, test it and stage the passing slot before finish."
    ),
}


class _Stop(Exception):
    """Only fixed operator-safe reason codes from this entrypoint."""


def _need(ok, code):
    if not ok:
        raise _Stop(code)


class _SafeCli(argparse.ArgumentParser):
    def error(self, _message):
        self.exit(2, "Invalid arguments. Use --help. Never pass a credential on the command line.\n")


@dataclass(frozen=True)
class _Budget:
    cfg: ProviderConfig
    calls: int
    inputs: int
    outputs: int
    total_cost: dict
    call_cost: dict
    admission: ExperimentAdmission

    def limits(self, calls, *, concurrent=1):
        return Limits(concurrent, calls, self.inputs * calls, self.outputs * calls, self.total_cost)


def _budget(args):
    endpoint, model = args.endpoint, args.model
    included = args.github_confirmed_chat_plan
    if included:
        # A narrowly named, explicitly selected installation profile. The GitHub
        # workflow authenticates/authorizes its owner; these local context checks
        # catch accidental misuse, not malicious control of the host environment.
        required_env = {"GITHUB_REPOSITORY": "antonbezkrovnyy/ares", "GITHUB_REF": "refs/heads/main",
                        "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ATTEMPT": "1",
                        "GITHUB_ACTOR": "antonbezkrovnyy", "GITHUB_ACTIONS": "true"}
        _need(all(os.getenv(k) == v for k, v in required_env.items()) and
              os.getenv("ARES_INCLUDED_CHAT_CONFIRMED") == "true" and endpoint is None and model is None and
              args.route == "customer_provider" and args.payer == "customer" and args.currency == "RUB" and
              all(v == "0" for v in (args.input_rate, args.output_rate, args.max_call_cost, args.max_cost))
              and not args.allow_loopback_http, "config.included_plan_not_authorized")
        base, model = os.getenv("ARES_APPROVED_CHAT_BASE_URL"), os.getenv("ARES_APPROVED_CHAT_MODEL")
        _need(base and model and base.startswith("https://"), "config.included_route_missing")
        endpoint = base.rstrip("/") + "/chat/completions"
    required = (endpoint, model, args.route, args.payer, args.currency, args.input_rate,
                args.output_rate, args.max_cost, args.max_call_cost, args.max_input_tokens,
                args.max_output_tokens, args.max_calls, args.state_dir, args.activation_policy,
                args.case_timeout_seconds, args.timeout_seconds, args.finish_corrections, args.acceptance_policy,
                args.provider_max_concurrent, args.provider_requests_per_minute, args.provider_context_tokens,
                args.provider_max_output_tokens, args.task_model_calls, args.task_tool_calls)
    _need(all(x is not None for x in required), "config.explicit_options_required")
    try:
        plan = ProviderPlan(args.provider_max_concurrent, args.provider_requests_per_minute,
                            args.provider_context_tokens, args.provider_max_output_tokens)
        admission = ExperimentAdmission(plan, args.max_calls, args.max_input_tokens, args.max_output_tokens,
                                        args.case_timeout_seconds, args.timeout_seconds, args.finish_corrections,
                                        args.acceptance_policy, args.task_model_calls, args.task_tool_calls)
        _need(not included or plan == CONFIRMED_CHAT_PLAN, "config.included_plan_limit_exceeded")
    except AdmissionError as e:
        raise _Stop(str(e)) from None
    cfg = ResearchProviderConfig(endpoint, model, KEY_ENV, args.route, args.payer, args.currency,
                         args.input_rate, args.output_rate, args.timeout_seconds, args.allow_loopback_http)
    u = urlsplit(endpoint)
    numeric_loopback = u.hostname in ("127.0.0.1", "::1")
    _need(not args.allow_loopback_http or (u.scheme == "http" and numeric_loopback), "config.loopback_only")
    _need(cfg.route_kind != "customer_local" or numeric_loopback, "config.local_route_requires_loopback")
    for rate in (cfg.input_rate, cfg.output_rate):
        # Normal external routes must not silently price themselves as free.
        _need(cfg.route_kind == "customer_local" or included or Decimal(rate) > 0, "config.billing_rates_required")
    def money(amount):
        _need(len(amount) <= 32, "config.invalid_limits")
        return validate_contract("Money", {"currency": cfg.currency, "amount": amount})
    total, per_call = money(args.max_cost), money(args.max_call_cost)
    worst = cfg.cost(args.max_input_tokens, args.max_output_tokens)
    _need(Decimal(worst["amount"]) <= Decimal(per_call["amount"]) <= Decimal(total["amount"]),
          "config.inconsistent_cost_limits")
    return _Budget(cfg, args.max_calls, args.max_input_tokens, args.max_output_tokens, total, per_call, admission)


class _LiveProvider(OpenAIResearchProvider):
    """Exactly one HTTP route. Count handoff attempts, not inferred model success."""
    def __init__(self, budget, material, credential, journal, trace, case_clock):
        super().__init__(budget.cfg, material, allowed_endpoints=(budget.cfg.endpoint,))
        self._secret, self._journal, self._trace = credential, journal, trace
        self.attempts = 0
        self.acceptance_policy = budget.admission.acceptance_policy
        self.case_clock = case_clock

    def _credential(self):
        return self._secret[0]

    def _payload(self, context, max_output):
        payload = super()._payload(context, max_output)
        view = context["view"]
        progress = view["owner_progress"]
        if self.acceptance_policy == REGRESSION:
            payload["messages"][0]["content"] += (
                "\nK07 original regression task (not a general research sequence): " + _GOAL[view["domain"]] +
                " The regression witnesses distinct search, inspection, preview and test phases for its exact slot. "
                "Complete the prerequisites before proposing; an early proposal cannot gain the missing prerequisite "
                "retroactively. Only attempt finish on a slot in finish_slots."
            )
        else:
            payload["messages"][0]["content"] += (
                "\nResearch the actual authorized source and owner knowledge. Choose tools and order according to "
                "observations. No fixed sequence, required number of calls, or obligation to draft a rule. "
                "For a newly authored rule show genuine evidence from the source or its typed observation "
                "and an owner-bound candidate; use the domain's independent checks. The owner independently "
                "validates finish and alone decides release. Do not count feedback as validation evidence."
            )
        payload["messages"][0]["content"] += (
            " Each step is a new metered call. Use only authorized slots. New private drafts use action=propose. "
            "Use observations to repair a hypothesis or defer truthfully when information is missing; "
            "the feedback or gap tools are available at any point. Never invent a result to finish. "
            "No retries of an uncertain transport or malformed wire response. "
            "Host progress is readiness information, not proof that a rule passes independent checks."
            "\nHost-verified research progress: " + canonical_json(progress).decode()
        )
        # Some compatible peers use response_format purely for constrained decoding;
        # preserve the action/rule grammar in the model-visible task as well. Same
        # exact schema, no example answers; estimated_input charges the full payload.
        schema = payload["response_format"]["json_schema"]["schema"]
        payload["messages"][0]["content"] += "\nClosed wire schema: " + canonical_json(schema).decode()
        return payload

    def __call__(self, request):
        started = monotonic()
        try:
            return super().__call__(request)
        finally:
            self._trace.record_latency(request.call_id, int((monotonic() - started) * 1000))

    def _send(self, payload, key, timeout, *, before_send=None):
        self.case_clock.on_handoff()
        self.attempts += 1
        self._journal["http_attempts"] = self.attempts
        return super()._send(payload, key, timeout, before_send=before_send)


def _evidence(name, actions):
    """One chronological evidence contract for both guidance and final owner check.

    Inputs are owner-verified observations, not provider self-reported progress.
    Inspection and search may occur in any relative order (catalog slots still
    come from search). A successful proposal snapshots the prerequisites for
    that immutable slot. Later observations cannot retroactively qualify it.
    """
    basis = _BASIS[name]
    prerequisites = basis[:basis.index("propose")]
    common, drafts = {}, {}
    for a in actions:
        obs = a.get("observation", {})
        if obs.get("status") != "success":
            continue
        tool, args, data = a["tool_id"].split(".", 1)[1], a["args"], obs["data"]
        step = a["step_id"]
        if tool == "search" and (name != "parser" or bool(data["slots"])):
            common.setdefault("search", step)
        elif name == "parser" and tool == "read" and "search" in common:
            common.setdefault("read", step)
        elif name == "parser" and tool == "probe" and data["fields"] > 0:
            common.setdefault("probe", step)
        elif (name == "parser" and tool == "run" and args["target"] == "catalog" and
              "search" in common and data["outcome"] == "unknown_format"):
            common.setdefault("compare_catalog", step)
        elif name != "parser" and tool == "catalog" and data["entries"] > 0:
            common.setdefault("catalog", step)
        elif name != "parser" and tool == "inspect" and data["observations"] > 0:
            common.setdefault("inspect", step)
        elif tool in ("draft", "repair") and a["action"] == "propose":
            evidence = dict(common)
            if all(k in evidence for k in prerequisites):
                evidence["propose"] = step
            # A successful draft/repair is immutable in the owner vault.
            drafts.setdefault(args["slot"], evidence)
        elif args.get("slot") in drafts:
            evidence = drafts[args["slot"]]
            if "propose" in evidence and (tool == "preview" and data["compatible"] and data["accepted"] or
                    tool == "run" and args["target"] == "draft" and data["outcome"] == "unique_match"):
                evidence.setdefault("preview", step)
            elif "preview" in evidence and tool in ("evaluate", "test") and data["passed"]:
                if name != "parser" or args["target"] == "draft":
                    evidence.setdefault("test", step)
            elif "test" in evidence and tool == "stage" and data["staged"]:
                evidence.setdefault("stage", step)
    return common, drafts


def _progress(name, actions):
    common, drafts = _evidence(name, actions)
    basis = _BASIS[name]
    prerequisites = basis[:basis.index("propose")]
    return {"prerequisites_missing": [k for k in prerequisites if k not in common],
            "unused_slots": [i for i in range(8) if i not in drafts],
            "draft_slots": [{"slot": slot, "missing": [k for k in basis if k not in evidence],
                             "must_use_fresh_slot": "propose" not in evidence}
                            for slot, evidence in sorted(drafts.items())],
            "finish_slots": [slot for slot, evidence in sorted(drafts.items()) if all(k in evidence for k in basis)]}


def _verified_history(owner, material, domain, task_ref, route, cp, *, read_observation=None):
    """Read exact action/receipt/arguments/result bindings from F02, K05, domain owner."""
    tid = task_ref["id"]
    tools = {t.tool_id: t for t in domain.descriptor.tools}
    actions = material._history(task_ref, route, limit=TASK_DECISION_LIMIT)
    outcomes = {r["step_id"]: r for r in cp["outcomes"]}
    for a in actions:
        row = outcomes.get(a["step_id"])
        if not row or row["status"] != "success":
            continue
        tool_id, args = a.get("tool_id"), a.get("args", {})
        desc = tools.get(tool_id)
        _need(desc is not None and row["tool_id"] == tool_id, "research.receipt_mismatch")
        ledger = owner.get_effect(row["operation_id"])
        _need(ledger["task_id"] == tid and ledger["state"] == "CONFIRMED" and
              ledger["evidence"]["outcome"] == row and ledger["request"]["tool_ref"] == desc.definition_ref and
              ledger["request"]["args_digest"] == content_digest(desc.input.check(args, "schema.invalid")),
              "research.receipt_mismatch")
        data = domain.model_summary(tid, row["result_ref"])
        _need(content_digest(desc.output.check(data, "schema.invalid")) == row["result_ref"]["content_digest"],
              "research.receipt_mismatch")
        private = domain.model_material(tid, row["result_ref"]) if read_observation is None else read_observation(row).get("material")
        # Classify the actual owner projection, not a named sequence or arbitrary
        # model claim. A catalog entry, feedback note or static capability hint
        # alone is not a source observation. No protected payload is copied here.
        material_keys = set(private) if isinstance(private, dict) else set()
        source = bool(material_keys.intersection({"sample", "captures", "training", "training_feedback",
                                                   "training_projection"}))
        source = source and desc.effect_class in ("read", "validate")
        a["observation"] = {"status": "success", "data": data, "source_evidence": source}
    return actions


def _acceptance_progress(name, actions, policy, candidate_at):
    if policy == REGRESSION:
        return _progress(name, actions)
    sources, authored = [], {}
    for a in actions:
        obs = a.get("observation", {})
        if obs.get("status") != "success":
            continue
        if obs.get("source_evidence"):
            sources.append(a["step_id"])
        if a["action"] == "propose":
            authored.setdefault(a["args"]["slot"], a["step_id"])
    candidates = [{"slot": slot, "authored_step": step, "owner_candidate_available": candidate_at(slot) is not None}
                  for slot, step in sorted(authored.items())]
    return {"observed_turns": len(actions), "source_evidence_steps": sources, "candidate_slots": candidates,
            "unused_slots": [i for i in range(8) if i not in authored],
            "finish_slots": [r["slot"] for r in candidates if sources and r["owner_candidate_available"]]}


def _missing_for(name, progress, slot):
    existing = next((r for r in progress["draft_slots"] if r["slot"] == slot), None)
    if existing is not None:
        return existing["missing"]
    steps = _BASIS[name]
    return progress["prerequisites_missing"] + list(steps[steps.index("propose"):])


class _LiveBridge(ResearchBridge):
    """K07-only semantic finish correction; never retries malformed/unknown outputs."""
    def __init__(self, *args, task_report, trace, case_clock, acceptance_policy, **kwargs):
        super().__init__(*args, **kwargs)
        self.task_report, self.trace = task_report, trace
        self.case_clock, self.acceptance_policy = case_clock, acceptance_policy

    def _owner_progress(self):
        cp = (self.w.session.get_checkpoint(self.task["id"]) or {}).get("checkpoint", {"outcomes":[]})
        def current(row):
            t = self.tools[row["tool_id"]]
            self._grant_action("tool." + t.effect_class, [t.definition_ref], t)
            return self._read_observation(row)[1]
        actions = _verified_history(self.w.session, self.store, self.domain, self.task, self.route, cp,
                                    read_observation=current)
        return _acceptance_progress(self.owner, actions, self.acceptance_policy,
                                    lambda slot: self.domain.candidate_for_slot(self.task["id"], slot))

    def _prepare(self, ctx):
        try:
            self.case_clock.before_intent()
        except AdmissionError:
            self.task_report["budget_stop"] = "research.case_deadline"
            raise EngineWait("resource.quota_exhausted") from None
        # Snapshot prior confirmed steps and the next intent before any new handoff.
        try:
            self.trace.capture(self.w.session, self.store, self.domain, self.task, self.route, self.w, self.w.gateway)
        except TraceCapacityError:
            self.task_report["trace_status"] = "trace.capacity_exceeded"
            raise EngineWait("resource.quota_exhausted") from None
        except Exception:
            self.task_report["trace_status"] = "trace.unavailable"
            raise EngineError("integrity.failed") from None
        request, admission = super()._prepare(ctx)
        remaining = self.case_clock.remaining()
        if remaining <= 0:
            self.task_report["budget_stop"] = "research.case_deadline"
            raise EngineWait("resource.quota_exhausted")
        deadline = timestamp(self.w.gateway.clock() + timedelta(seconds=remaining))
        return replace(request, deadline=min(request.deadline, deadline)), admission

    def _resolve_current(self, entry, ctx):
        self._bound(ctx)
        binding, action = self.store._settled(entry, self.task, self.route)
        require((binding["call"], binding["step"]) == (ctx.call_id, ctx.step_id), "scope.denied")
        self.w.session.authorize("gateway.read_result", subject=entry["result_ref"]["version"]["entity"])
        if action["action"] == "finish":
            cp = self.w.session.get_checkpoint(ctx.task_id)["checkpoint"]
            try:
                actions = _verified_history(self.w.session, self.store, self.domain, self.task, self.route, cp)
                progress = _acceptance_progress(self.owner, actions, self.acceptance_policy,
                                                lambda slot: self.domain.candidate_for_slot(ctx.task_id, slot))
            except _Stop as e:
                self.task_report["witness_issue"] = str(e)
                raise EngineError("integrity.failed") from None
            slot = action["slot"]
            if action.get("target", "draft") != "draft" or slot not in progress["finish_slots"]:
                if self.acceptance_policy == REGRESSION:
                    missing = _missing_for(self.owner, progress, slot)
                else:
                    missing = ([] if progress["source_evidence_steps"] else ["source_evidence"]) + (
                        [] if any(r["slot"] == slot and r["owner_candidate_available"]
                                  for r in progress["candidate_slots"]) else ["owner_candidate"])
                if action.get("target", "draft") != "draft":
                    missing = ["draft_target"] + missing
                self.task_report["missing_phases"] = missing
                self.task_report["witness_issue"] = "research.missing_tool_evidence"
                rejections = self.task_report.setdefault("finish_rejection_history", [])
                if not any(r["step"] == ctx.step_id for r in rejections):
                    rejections.append({"step": ctx.step_id, "slot": slot, "missing": missing})
                self.task_report["finish_rejections"] = len(rejections)
                self.store._record_resolution(ctx.call_id, {})
                return {}  # only this known-valid incomplete finish uses explicit correction allowance
        # Missing evidence history remains useful after subsequent work; don't
        # mislabel a later independent invalid-wire or transport failure.
        self.task_report.pop("missing_phases", None)
        self.task_report.pop("witness_issue", None)
        decision = super()._resolve_current(entry, ctx)
        if isinstance(decision, dict) and not decision:
            # The generic bridge's empty result also represents malformed or
            # unbound proposals. The K07 correction does NOT apply to those.
            raise EngineError("tool.invalid_arguments")
        return decision


def _witness(owner, material, domain, task_ref, route, cp, result, task_report, policy):
    """Independently recheck exact terminal candidate and chronological owner evidence."""
    name, tid = domain.descriptor.domain_id, task_ref["id"]
    actions = _verified_history(owner, material, domain, task_ref, route, cp)
    _need(bool(actions) and actions[-1]["action"] == "finish", "research.finish_unverified")
    finish = actions[-1]
    slot = finish["slot"]
    _need(finish.get("target", "draft") == "draft" and
          result.get("result_refs") == [domain.candidate_for_slot(tid, slot)], "research.finish_unverified")
    if policy == OWNER_EVIDENCE:
        p = _acceptance_progress(name, actions, policy, lambda n: domain.candidate_for_slot(tid, n))
        _need(slot in p["finish_slots"] and bool(cp.get("validation_refs")), "research.missing_tool_evidence")
        selected = next(r for r in p["candidate_slots"] if r["slot"] == slot)
        return {"slot": slot, "finish_step": finish["step_id"], "owner_validation": True,
                "verified_steps": {"source_evidence": p["source_evidence_steps"][0],
                                   "proposal": selected["authored_step"]}}
    _, drafts = _evidence(name, actions)
    evidence = drafts.get(slot, {})
    missing = [k for k in _BASIS[name] if k not in evidence]
    if missing:
        task_report.update(missing_phases=missing, witness_issue="research.missing_tool_evidence")
    _need(not missing, "research.missing_tool_evidence")
    return {"slot": slot, "verified_steps": evidence, "finish_step": finish["step_id"]}


def _account(journal, workflow, gateway, tid):
    """Owner reads of durable F04 state, even when F03 stops or has an unknown call."""
    saved = journal["accounting"]["calls"]
    seen = {c["call_id"] for c in saved}
    for row in workflow.reconcile(tid)["calls"]:
        c = gateway.get(row["call_id"])
        item = {"task_id": tid, **{k: c[k] for k in ("call_id", "state", "estimated_max_cost",
                "reserved_input_tokens", "reserved_output_tokens", "actual_cost", "actual_input_tokens",
                "actual_output_tokens", "reason_code") if k in c}}
        if c["call_id"] not in seen:
            saved.append(item)
        else:
            saved[next(i for i, r in enumerate(saved) if r["call_id"] == c["call_id"])] = item
    with localcontext() as ctx:
        ctx.prec = 100
        total = sum((Decimal(r["actual_cost"]["amount"]) for r in saved if r["state"] == "settled"), Decimal(0))
        pending = [r for r in saved if r["state"] not in ("settled", "released")]
        reserved = sum((Decimal(r["estimated_max_cost"]["amount"]) for r in pending), Decimal(0))
    journal["accounting"].update(confirmed_cost=None if pending else format(total, "f"), known_settled_subtotal=format(total, "f"),
                                 outstanding_reserved_cost=format(reserved, "f"),
                                 unsettled_calls=len(pending), status="unresolved" if pending else "confirmed")


def _drive_live(backend, task_ref, case_clock):
    admitted = False
    while True:
        observed = backend.observe(task_ref)
        if observed["state"] == "READY":
            _need(not admitted, "research.unexpected_binding")  # never auto-retry a prior admission
            case_clock.check()
            backend.admit({"task_ref": task_ref, "revision": observed["revision"], "attempt_id": uid(),
                           "operation_id": uid()})
            admitted = True
        elif observed["runnable"]:
            receipt = backend.tick({"task_ref": task_ref, "revision": observed["revision"], "epoch": observed["epoch"],
                                    "attempt_id": observed["attempt_id"], "operation_id": uid()})
            _need(receipt == "completed", "research.uncertain_activity")
        else:
            return observed["state"]


def _host(budget, credential, journal, owner, scheduler, material, store, snapshot, trace, case_clock):
    provider = _LiveProvider(budget, material, credential, journal, trace, case_clock)
    scope, cfg = owner.scope, budget.cfg
    gw = ModelGateway(owner, scheduler, providers={"selected": provider}, context_access=provider.access,
                      lease_seconds=int(cfg.timeout_seconds) + 20, platform_admin=True)
    for dim, key in (("provider", "selected"), ("payer", cfg.payer), ("tenant", scope["tenant_id"])):
        gw.set_limits(dim, key, budget.limits(budget.calls, concurrent=budget.admission.plan.max_concurrent if dim == "provider" else 1))
    wf = LocalWorkflow(owner, scheduler, gw)
    tasks = journal["tasks"]
    def research(task, domain):
        tid, name = task["task_id"], domain.descriptor.domain_id
        _need(task["state"] == "READY" and name in _BASIS, "research.unexpected_binding")
        record = {"domain": name, "task_id": tid, "state": "READY", "acceptance_policy": budget.admission.acceptance_policy}
        tasks.append(record)
        # If the process or the ledger reader dies after handoff, a prior subtotal
        # is not the cost of this task. Persist this warning BEFORE any possible send.
        a = journal["accounting"]
        a.update(known_settled_subtotal=a["confirmed_cost"], confirmed_cost=None,
                 outstanding_reserved_cost=None, unsettled_calls=None, status="reconciliation_required")
        snapshot()
        task_ref = {"kind": "task", "scope": scope, "id": tid}
        limit = budget.admission.task_ceiling()
        route = gw.install_route(RoutePolicy(uid(), name, "selected", cfg.model, cfg.route_kind, cfg.payer,
                    ("synthetic",), budget.limits(limit), customer_authorized=cfg.payer == "customer"))
        ttl = int(case_clock.remaining()) + 150
        material.authorize_task(task_ref, route, name, synthetic_authorized=True,
                                research_id=task["trigger_ref"]["entity"]["id"],
                                available_until=timestamp(gw.clock() + timedelta(seconds=ttl)))
        worker_id = uid()
        worker = store.session(scope, worker_id, roles=("worker", "domain"), domain=name)
        policy = _Policy(task_ref, worker_id, owner.principal_id, route, domain)
        def engine_for(current, admission):
            _need(current["task_id"] == tid, "research.unexpected_binding")
            bridge = _LiveBridge(wf, material, domain, admission, route, provider, policy=policy,
                                 max_input_tokens=budget.inputs, max_output_tokens=budget.outputs, task_report=record, trace=trace,
                                 case_clock=case_clock, acceptance_policy=budget.admission.acceptance_policy)
            return AgentEngine(worker, domain, bridge, policy=policy, limits=EngineLimits(
                max_model_calls=limit, max_tool_calls=budget.admission.task_tool_ceiling(),
                context_results=min(budget.admission.task_tool_ceiling(), CONTEXT_RESULT_LIMIT), max_corrections=budget.admission.finish_corrections))
        @contextmanager
        def bind(t):
            _need(t == task_ref, "research.unexpected_binding")
            yield Binding(wf, engine_for, worker_id, ttl_seconds=ttl)
        try:
            state = _drive_live(ActivityBackend(bind), task_ref, case_clock)
            result = owner.get_task(tid)
            record.update(state=state, reason=result.get("reason_code"))
            checkpoint = owner.get_checkpoint(tid)
            cp = checkpoint["checkpoint"] if checkpoint else None
            if cp:
                record.update(model_calls=cp["model_calls"], tool_calls=cp["tool_calls"])
                if state == "WAIT_RESOURCE" and cp.get("capacity_stop"):
                    record["capacity_stop"] = cp["capacity_stop"]
                    record["budget_stop"] = "research.checkpoint_capacity"
                try:
                    actions = _verified_history(owner, material, domain, task_ref, route, cp)
                    record["progress"] = _acceptance_progress(name, actions, budget.admission.acceptance_policy,
                                                                   lambda slot: domain.candidate_for_slot(tid, slot))
                    # Retain only typed, owner-confirmed diagnostic signals here.
                    # The separate trace exporter can retain safe chronology.
                    record["feedback"] = [
                        {"tool": a["tool_id"], "step": a["step_id"],
                         "args": a["args"], "result": a["observation"]["data"]}
                        for a in actions if a.get("tool_id") in ("parser.feedback", name + ".gap")
                        and a.get("observation", {}).get("status") == "success"] + [
                        {"tool": a["tool_id"], "step": a["step_id"], "args": a["args"]}
                        for a in actions if a.get("tool_id") == name + ".report_feedback"
                        and a.get("observation", {}).get("status") == "success"]
                    record["deferred"] = next((a["reason"] for a in reversed(actions) if a["action"] == "defer"), None)
                except Exception:
                    record["progress_status"] = "unverified"
                    if state == "SUCCEEDED":
                        raise _Stop("research.receipt_mismatch") from None
            if record.get("budget_stop"):
                raise _Stop(record["budget_stop"])
            if state != "SUCCEEDED" and record.get("witness_issue"):
                raise _Stop(record["witness_issue"])
            _need(state == "SUCCEEDED", "research.task_stopped")
            _need(cp is not None, "research.unsettled_effect")
            ledger = wf.reconcile(tid)["calls"]
            _need(len(ledger) == cp["model_calls"] > 0 and all(c["state"] == "settled" for c in ledger)
                  and not owner.list_pending_effects(tid), "research.unsettled_effect")
            record["witness"] = _witness(owner, material, domain, task_ref, route, cp, result, record, budget.admission.acceptance_policy)
            return result
        finally:
            # Record the monetary outcome before revoking access, not the prompt/response.
            try:
                trace.capture(owner, material, domain, task_ref, route, wf, gw)
            except TraceCapacityError:
                record["trace_status"] = "trace.capacity_exceeded"
            except Exception:
                record["trace_status"] = "trace.unavailable"
            try:
                _account(journal, wf, gw, tid)
            except Exception:
                # Some rows may have been read. Never infer a zero/open ceiling from them.
                raise _Stop("accounting.reconciliation_required") from None
            finally:
                material.revoke_task(tid)
                snapshot()
            _need(record.get("trace_status") is None, record.get("trace_status", "trace.unavailable"))

    def disable():
        credential[0] = None
        case_clock.check()
        gw.providers.clear()
        gw.context_access = None
    return _ResearchHost(wf, research, tasks, lambda: provider.attempts, disable,
                         lambda: {"model": cfg.model, "provider_http_attempts": provider.attempts})


def _run(args, journal):
    b = _budget(args)
    case_clock = CaseClock(b.admission)
    binary = runtime_binary(args.runtime)
    _need(binary is not None and os.access(binary, os.X_OK), "config.rust_runtime_required")
    _need((args.trace_public_key is None) == (args.trace_key_sha256 is None), "config.trace_recipient_required")
    _need(not args.github_confirmed_chat_plan or args.trace_public_key is not None, "config.trace_recipient_required")
    pem = None
    if args.trace_public_key is not None:
        try:
            with args.trace_public_key.open("rb") as f:
                pem = f.read(4097)
            validate_recipient(pem, args.trace_key_sha256)
        except Exception:
            raise _Stop("config.trace_recipient_invalid") from None
    # Dedicated CLI: consume this process's env key once, before spawning ANY Rust
    # process or multiprocessing worker. The remaining private supplier is never in argv,
    # sqlite, a prompt or a child environment. This process never restores the key.
    credential = [os.environ.pop(KEY_ENV, None)]
    _need(credential[0] and len(credential[0]) <= 4096 and
          all(33 <= ord(ch) <= 126 for ch in credential[0]), "config.key_missing_or_invalid")
    # This command is deliberately process-scoped, not a library for embedding in
    # a long-running application. Do not pass any other shell secrets, proxies,
    # hook variables, or user-selected modules to Rust or the spawned reader.
    system_root = os.environ.get("SYSTEMROOT") if os.name == "nt" else None
    os.environ.clear()
    os.environ.update(PATH=os.defpath, LANG="C.UTF-8", LC_ALL="C.UTF-8")
    if system_root:
        os.environ["SYSTEMROOT"] = system_root
    try:
        args.state_dir.mkdir(mode=0o700, exist_ok=False)
    except OSError:
        raise _Stop("config.new_private_state_directory_required") from None
    trace = ResearchTrace(args.state_dir, synthetic_authorized=True, public_key=pem, fingerprint=args.trace_key_sha256)
    journal.update(profile=PROFILE, activation_policy=args.activation_policy, acceptance_policy=b.admission.acceptance_policy,
                   experiment=b.admission.report(),
                   billing_profile="owner_confirmed_included_chat" if args.github_confirmed_chat_plan else "unit_rates",
                   model=b.cfg.model,
                   route=b.cfg.route_kind, payer=b.cfg.payer,
                   endpoint_digest=content_digest(b.cfg.endpoint),
                   budget={"max_calls": b.calls, "task_model_ceiling": b.admission.task_ceiling(), "task_tool_ceiling": b.admission.task_tool_ceiling(),
                           "max_input_tokens_per_call": b.inputs, "max_output_tokens_per_call": b.outputs,
                           "max_cost_per_call": b.call_cost, "max_cost_total": b.total_cost,
                           "input_rate_per_million": b.cfg.input_rate, "output_rate_per_million": b.cfg.output_rate},
                   accounting={"currency": b.cfg.currency, "calls": [], "confirmed_cost": "0",
                               "outstanding_reserved_cost": "0", "unsettled_calls": 0, "status": "confirmed"})
    def snapshot():
        # Never persist a successful business report ahead of its required trace.
        # If trace storage overflows/fails after F04 settles, preserve the exact
        # monetary journal and actual business milestones, but stop the study.
        error = None
        try:
            trace.snapshot(journal)
        except TraceCapacityError:
            error = "trace.capacity_exceeded"
        except Exception:
            error = "trace.unavailable"
        if error:
            journal.update(trace_status=error, status="stopped", passed=False)
            # Unknown/unreadable F04 state must not be overwritten by trace logic.
            if journal["accounting"].get("status") == "reconciliation_required":
                journal["reason"] = "accounting.reconciliation_required"
            else:
                journal["reason"] = error
            if error == "trace.capacity_exceeded":
                try:
                    trace.accounting_snapshot(journal)
                except Exception:
                    journal["trace_status"] = "trace.unavailable"
        path = args.state_dir / ".report.tmp"
        path.write_bytes(canonical_json(journal))
        os.replace(path, args.state_dir / "report.json")
        if error:
            raise _Stop(journal["reason"])
    def milestone(name, value):
        if name == "published":
            journal["published_rule_refs"].append(value)
        elif name == "activated":
            journal.update(activated=True, active_bundle=value)
        elif name == "admitted":
            journal["admitted_bundle"] = value
        elif name == "baseline":
            journal.update(baseline_bundle=value, active_bundle=value)
        elif name == "replayed":
            journal["replay_attempt"] = value
        snapshot()
    def factory(owner, scheduler, material, store):
        return _host(b, credential, journal, owner, scheduler, material, store, snapshot, trace, case_clock)
    try:
        journal.update(status="running")
        snapshot()
        result = _exercise_synthetic(binary, args.state_dir / "installation", research_factory=factory,
                     activate=args.activation_policy == ACTIVATE, mode="synthetic-http-research", milestone=milestone)
        journal.update(result)
        journal["status"] = "verified_replay_and_reuse" if result["activated"] else "admitted_not_activated"
        _need(journal["accounting"]["unsettled_calls"] == 0, "research.unsettled_effect")
    except (_Stop, AdmissionError) as e:
        journal.update(status="stopped", passed=False, reason=str(e))
    except Exception:
        journal.update(status="stopped", passed=False, reason="research.failed_closed")
    finally:
        credential[0] = None
        journal["case_elapsed_ms"] = int((monotonic() - case_clock.started) * 1000)
        snapshot()


def main(argv=None):
    parser = _SafeCli(description=__doc__, allow_abbrev=False)
    parser.add_argument("--github-confirmed-chat-plan", action="store_true", help=(
        "only the owner-confirmed included chat plan on the approved main/manual workflow; "
        "use repository-provisioned HTTPS base/model rather than endpoint/model CLI overrides"))
    parser.add_argument("--execute", action="store_true", help="authorize just this metered synthetic study")
    parser.add_argument("--endpoint", help="exact approved HTTPS Chat Completions endpoint")
    parser.add_argument("--allow-loopback-http", action="store_true", help="test only: numeric loopback HTTP")
    parser.add_argument("--model", help="pinned requested model; must match the model reported by the peer")
    parser.add_argument("--route", choices=("community_hosted", "customer_provider", "customer_local"))
    parser.add_argument("--payer", choices=("ares", "customer"))
    parser.add_argument("--currency", help="accounting currency, e.g. USD")
    parser.add_argument("--input-rate", help="verified upper input price per million tokens")
    parser.add_argument("--output-rate", help="verified upper output price per million tokens")
    parser.add_argument("--max-cost", help="total run budget")
    parser.add_argument("--max-call-cost", help="per-call upper cost in the same currency")
    parser.add_argument("--max-calls", type=int, help="explicit global run model calls (three-task representation max 360)")
    parser.add_argument("--task-model-calls", type=int, help="explicit model call allowance for each task (representation max 120)")
    parser.add_argument("--task-tool-calls", type=int, help="explicit tool allowance for each task (representation max 240)")
    parser.add_argument("--max-input-tokens", type=int, help="per-call input cap (conservative byte estimate)")
    parser.add_argument("--max-output-tokens", type=int, help="explicit per-call output bound, provider context and adapter apply")
    parser.add_argument("--timeout-seconds", type=float, help="explicit per-call I/O timeout, must fit the enclosing case deadline")
    parser.add_argument("--provider-max-concurrent", type=int, help="operator-confirmed provider concurrent limit")
    parser.add_argument("--provider-requests-per-minute", type=int, help="operator-confirmed provider RPM")
    parser.add_argument("--provider-context-tokens", type=int, help="operator-confirmed total context length")
    parser.add_argument("--provider-max-output-tokens", type=int, help="operator-confirmed completion limit")
    parser.add_argument("--case-timeout-seconds", type=int, help="explicit deadline for this entire case")
    parser.add_argument("--finish-corrections", type=int, help="explicit number of known-valid incomplete finish corrections (0–4)")
    parser.add_argument("--acceptance-policy", choices=(OWNER_EVIDENCE, REGRESSION),
                        help="independent owner evidence, or original named K07 regression only")
    parser.add_argument("--activation-policy", choices=(ADMIT_ONLY, ACTIVATE),
                        help="local studied bundle only; never install into another environment")
    parser.add_argument("--state-dir", type=Path, help="new private run directory, not an existing run")
    parser.add_argument("--trace-public-key", type=Path, help="owner RSA-3072 public PEM; mandatory on the included-plan workflow")
    parser.add_argument("--trace-key-sha256", help="pinned recipient SPKI SHA-256 digest")
    parser.add_argument("--runtime", type=Path, help="trusted local Rust executable; no download")
    args = parser.parse_args(argv)
    journal = {"mode": "execute" if args.execute else "dry_run", "status": "no_network",
               "data": "built_in_synthetic_only", "profile": PROFILE, "http_attempts": 0,
               "tasks": [], "published_rule_refs": [], "activated": False, "replay": None,
               "second_observation": None}
    if args.execute:
        try:
            _run(args, journal)
        except _Stop as e:
            journal.update(status="stopped", passed=False, reason=str(e))
        except Exception:
            journal.update(status="stopped", passed=False, reason="config_or_execution_failed_closed")
    print(json.dumps(journal, sort_keys=True, separators=(",", ":")))
    return 0 if journal["status"] in ("no_network", "verified_replay_and_reuse", "admitted_not_activated") else 1


if __name__ == "__main__":
    raise SystemExit(main())
