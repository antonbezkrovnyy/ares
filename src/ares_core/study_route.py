"""Trusted host injection port for explicitly budgeted synthetic research studies.

No endpoint, credential, payer, budget, route, synthetic grant or trace recipient
may come from a task or model tool. No default route and no implicit retries.
The caller is the authenticated owner/composition root, not a remote API.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, field, replace
from datetime import timedelta
from decimal import Decimal, localcontext
from pathlib import Path
from time import monotonic
from typing import Callable, Protocol
from urllib.parse import urlsplit

from ._f04 import timestamp, uid
from .contracts import canonical_json, validate_contract
from .engine_types import EngineError, EngineWait, Limits as EngineLimits
from .experiment_admission import (AdmissionError, CaseClock, CONTEXT_RESULT_LIMIT,
                                   ExperimentAdmission, OWNER_EVIDENCE)
from .gateway import Limits, ModelGateway, RoutePolicy
from .llm_provider import ProviderConfig
from .orchestration import LocalWorkflow
from .research_gateway import OpenAIResearchProvider, ResearchBridge, ResearchProviderConfig, ResearchTransportUnknown
from .transport_provenance import provenance
from .research_trace import validate_recipient
from .study_trace import MAX_STUDY_TURNS, STUDY_V1_TASK_MODELS, STUDY_V1_TASK_TOOLS


def _need(ok, reason):
    if not ok:
        raise ValueError("study.route." + reason)


class SharedRateGate(Protocol):
    """One trusted run-level rate window, shared across sequential case hosts.

    Wait only before F04 reserve/dispatch. on_handoff merely records a send,
    never waits, retries or changes the approved payer.
    """
    def remaining(self) -> float: ...
    def before_intent(self, case_remaining: float) -> None: ...
    def on_handoff(self) -> None: ...


def _validate_route(route, admission_type, representation_guard):
    """Shared explicit route contract; each exact caller owns its representation guard."""
    self = route
    c, a = self.config, self.admission
    _need(type(c) in (ProviderConfig, ResearchProviderConfig) and type(a) is admission_type and
          self.synthetic_authorized is True and type(self.customer_authorized) is bool and
          type(self.included_plan_authorized) is bool and self.allowed_endpoint == c.endpoint and
          a.acceptance_policy == OWNER_EVIDENCE and a.io_timeout_seconds == c.timeout_seconds,
          "authorization")
    representation_guard(a)
    _need(all(type(n) is int and 1 <= n <= (1 << 53) - 1 for n in (self.max_input_total, self.max_output_total)),
          "token_totals")
    _need(self.credential is None or callable(self.credential), "credential")
    _need(self.run_rate_gate is None or (callable(getattr(self.run_rate_gate, "before_intent", None)) and
          callable(getattr(self.run_rate_gate, "on_handoff", None)) and
          callable(getattr(self.run_rate_gate, "remaining", None))), "rate_gate")
    _need(c.payer != "customer" or self.customer_authorized, "customer_not_authorized")
    u = urlsplit(c.endpoint)
    loopback = u.hostname in {"127.0.0.1", "::1"}
    _need(not c.allow_loopback_http or (loopback and u.scheme == "http"), "endpoint")
    _need(c.route_kind != "customer_local" or loopback, "endpoint")
    total, per = validate_contract("Money", self.max_cost), validate_contract("Money", self.max_call_cost)
    _need(total["currency"] == per["currency"] == c.currency and
          Decimal(c.cost(a.input_tokens, a.output_tokens)["amount"]) <= Decimal(per["amount"]) <= Decimal(total["amount"]),
          "cost")
    if self.included_plan_authorized:
        _need(c.route_kind == "customer_provider" and c.payer == "customer" and u.scheme == "https" and
              not c.allow_loopback_http and all(Decimal(x) == 0 for x in (
                  c.input_rate, c.output_rate, total["amount"], per["amount"])), "included_plan")
    else:
        _need(c.route_kind == "customer_local" or all(Decimal(x) > 0 for x in (c.input_rate, c.output_rate)),
              "explicit_prices")
    if self.owner_public_key is None:
        _need(self.owner_fingerprint is None, "trace_recipient")
    else:
        _need(self.owner_fingerprint is not None, "trace_recipient")
        validate_recipient(self.owner_public_key, self.owner_fingerprint)
    object.__setattr__(self, "max_cost", deepcopy(total))
    object.__setattr__(self, "max_call_cost", deepcopy(per))


def _legacy_study_representation(a):
    # A scalable F03 does not silently enlarge an existing study/1 artifact
    # or accounting denominator. A future study trace version can opt in.
    _need(a.calls <= MAX_STUDY_TURNS and
          (a.task_model_calls is None or a.task_model_calls <= STUDY_V1_TASK_MODELS) and
          (a.task_tool_calls is None or a.task_tool_calls <= STUDY_V1_TASK_TOOLS),
          "trace_v1_capacity")


@dataclass(frozen=True)
class StudyRoute:
    """Explicit, owner-attested one-profile route, cost policy and trace recipient.

    The included-plan flag is accepted only from the authenticated installation
    admission that established its zero billable rates; it is not an alternative
    to that authorization. The host must use a fresh private state directory.
    """
    config: ProviderConfig
    admission: ExperimentAdmission
    allowed_endpoint: str
    max_cost: dict
    max_call_cost: dict
    max_input_total: int
    max_output_total: int
    synthetic_authorized: bool
    customer_authorized: bool
    included_plan_authorized: bool
    owner_public_key: bytes | None
    owner_fingerprint: str | None
    credential: Callable[[], str] | None = field(repr=False, compare=False)
    run_rate_gate: SharedRateGate | None = field(repr=False, compare=False)

    def __post_init__(self):
        _validate_route(self, ExperimentAdmission, _legacy_study_representation)

    def study_model_ceiling(self):
        a = self.admission
        return min(a.task_ceiling(), STUDY_V1_TASK_MODELS)

    def study_tool_ceiling(self):
        a = self.admission
        return (min(self.study_model_ceiling(), STUDY_V1_TASK_TOOLS) if a.task_tool_calls is None
                else min(a.task_tool_ceiling(), STUDY_V1_TASK_TOOLS))

    def limits(self, calls=None):
        n = self.admission.calls if calls is None else calls
        _need(type(n) is int and 1 <= n <= self.admission.calls, "calls")
        return Limits(1, n, min(self.max_input_total, n * self.admission.input_tokens),
                      min(self.max_output_total, n * self.admission.output_tokens), deepcopy(self.max_cost))


class _StudyHTTPProvider(OpenAIResearchProvider):
    """The existing measured K05 HTTP transport, plus truthful study accounting."""
    def __init__(self, route, material, case_clock, trace):
        super().__init__(route.config, material, allowed_endpoints=(route.allowed_endpoint,))
        self.case_clock, self.trace = case_clock, trace
        self._credential_supplier, self._run_rate_gate = route.credential, route.run_rate_gate
        self.attempts = 0

    def _credential(self):
        return self._credential_supplier() if self._credential_supplier is not None else super()._credential()

    def _payload(self, context, max_output):
        payload = super()._payload(context, max_output)
        payload["messages"][0]["content"] += (
            "\nIndependent synthetic source study: choose tools according to real observations. "
            "There is no mandatory sequence, required number of calls, failed hypothesis, or feedback quota. "
            "Use authorized training input and exact catalog evidence, execute and validate hypotheses when useful. "
            "A finish requests independent owner validation only; a separate blind final suite and release gate remain private. "
            "If an actual limitation blocks progress, explain it through the available feedback or defer honestly. "
            "Never try to obtain blind answers, fabricate evidence, force publication, or retry an uncertain transport. "
            "\nClosed decision schema: " + canonical_json(payload["response_format"]["json_schema"]["schema"]).decode()
        )
        return payload

    def __call__(self, request):
        start = monotonic()
        try:
            return super().__call__(request)
        finally:
            self.trace.record_latency(request.call_id, int((monotonic() - start) * 1000))

    def _remaining(self):
        remaining = self.case_clock.remaining()
        if self._run_rate_gate is not None:
            remaining = min(remaining, self._run_rate_gate.remaining())
        return remaining

    def _send(self, payload, key, timeout, *, before_send=None):
        # One actual POST handoff after the inherited post-connect authorization
        # check. DNS/TLS alone is not a provider request. No retry or rate wait
        # after F04's dispatch marker; an uncertain effect remains unknown.
        remaining = self._remaining()
        if remaining <= 0:
            # Observed deadline before entering the inherited socket transport.
            # This is local transport evidence for UNKNOWN, not a release.
            raise ResearchTransportUnknown(provenance("pre_socket","deadline_elapsed")) from None

        def handoff():
            if before_send is not None:
                before_send()
            if self._remaining() <= 0:
                raise EngineError("effect.unknown")
            if self._run_rate_gate is not None:
                self._run_rate_gate.on_handoff()
            self.case_clock.on_handoff()
            self.attempts += 1

        return super()._send(payload, key, min(timeout, remaining), before_send=handoff)


class _StudyBridge(ResearchBridge):
    def __init__(self, *args, host, **kwargs):
        super().__init__(*args, **kwargs)
        self.host = host

    def _prepare(self, ctx):
        # F03 intent exists; preserve it before any potential paid dispatch.
        try:
            self.host.capture(self.domain, self.task, self.route)
        except Exception:
            raise EngineError("integrity.failed") from None
        try:
            self.host.clock.before_intent()
            if self.host.route.run_rate_gate is not None:
                self.host.route.run_rate_gate.before_intent(self.host.clock.remaining())
            self.host.clock.check()
        except (AdmissionError, ValueError):
            raise EngineWait("resource.unavailable") from None
        request, admission_id = super()._prepare(ctx)
        remaining = self.host.clock.remaining()
        if self.host.route.run_rate_gate is not None:
            remaining = min(remaining, self.host.route.run_rate_gate.remaining())
        if remaining <= 0:
            # A private K05 turn may exist, but F04 hasn't reserved/dispatched.
            raise EngineWait("resource.unavailable")
        if Decimal(request.estimated_max_cost["amount"]) > Decimal(self.host.route.max_call_cost["amount"]):
            raise EngineWait("resource.quota_exhausted")
        deadline = min(request.deadline, self.admission["expires_at"],
                       timestamp(self.w.gateway.clock() + timedelta(seconds=remaining)))
        return replace(request, deadline=deadline), admission_id

    def _resolve_current(self, entry, ctx):
        # Keep policy failures, rejected owner bindings and invalid finishes
        # conservative. Only a *classified*, settled provider-wire rejection
        # with no executable decision may use the already admitted F03
        # correction allowance. The parent verifies task/route/step, current
        # authority and protected result digest, and commits the no-effect
        # resolution before returning {}. Never repeat the provider handoff.
        decision = super()._resolve_current(entry, ctx)
        if isinstance(decision, dict) and not decision:
            binding, action = self.store._settled(entry, self.task, self.route)
            if ((binding["call"], binding["step"]) != (ctx.call_id, ctx.step_id) or
                    self.store._resolution(ctx.call_id) != {}):
                raise EngineError("integrity.failed")
            if (entry.get("accounting_status") == "confirmed" and
                    _correctable_wire_rejection(action)):
                # Return the invalid decision to AgentEngine, rather than
                # throwing above its correction handler. F03 alone persists
                # the invalid count, clears pending, enforces its immutable
                # correction/call caps and allocates a NEW call/step if allowed.
                return decision
            raise EngineError("tool.invalid_arguments")
        return decision


def _correctable_wire_rejection(action):
    """Closed transport/schema failure, not rejection of owner authority.

    The diagnostic is a trusted local classifier, never model-supplied fields.
    This predicate alone does NOT establish settlement/no effect. The caller
    must verify the exact current settled entry and committed empty resolution.
    Historical unclassified decisions deliberately remain non-correctable.
    """
    if (type(action) is not dict or set(action) != {"action", "reason", "diagnostic"} or
            action["action"] != "invalid" or action["reason"] != "proposal.invalid_output"):
        return False
    from .decision_diagnostics import checked_diagnostic
    diagnostic = checked_diagnostic(action["diagnostic"])
    if diagnostic is None or diagnostic["category"] == "unsupported_call":
        return False
    stage, category, path = (diagnostic[k] for k in ("stage", "category", "path"))
    if stage == "response":
        return category in {"invalid_shape", "invalid_type", "invalid_json"}
    if stage == "proposal_materialize":
        return category == "constraint_rejected" and path in (["decision","rule"], ["decision","requested"])
    if stage == "tool_arguments":
        return path[:2] == ["decision", "args"]
    # Direct invalid/missing selector of an action or tool is not authority to
    # invoke it. A nested rule field named "action" is not a tool selector.
    return (stage == "decision_schema" and path[:1] == ["decision"] and
            path[:2] not in (["decision","action"], ["decision","tool_id"]))


class StudyHost:
    """Share one explicit provider budget and clock across this profile's sequential tasks."""
    def __init__(self, route: StudyRoute, owner, scheduler, material, directory, profile, *,
                 run_id, case_id, manifest_digest, attempt):
        _need(type(route) is StudyRoute and owner.scope == material.scope and scheduler.session is owner, "scope")
        # Revalidate detached mutable money if a trusted caller changed its
        # original dictionaries after constructing the frozen startup object.
        self.route = replace(route, max_cost=deepcopy(route.max_cost), max_call_cost=deepcopy(route.max_call_cost))
        self.owner, self.scheduler, self.material = owner, scheduler, material
        from .study_trace import StudyTrace
        self.trace = StudyTrace(Path(directory), profile, run_id=run_id, case_id=case_id,
                                manifest_digest=manifest_digest, attempt=attempt, synthetic_authorized=True,
                                public_key=route.owner_public_key, fingerprint=route.owner_fingerprint)
        self.clock = CaseClock(self.route.admission)
        self.provider = _StudyHTTPProvider(self.route, material, self.clock, self.trace)
        self.gateway = ModelGateway(owner, scheduler, providers={"study": self.provider},
                    context_access=self.provider.access, lease_seconds=int(route.config.timeout_seconds) + 20,
                    platform_admin=True)
        for dimension, key in (("provider", "study"), ("tenant", owner.scope["tenant_id"]),
                               ("payer", route.config.payer)):
            self.gateway.set_limits(dimension, key, self.route.limits())
        self.workflow = LocalWorkflow(owner, scheduler, self.gateway)

    def install_route(self, owner_domain):
        _need(owner_domain in {"parser", "normalization", "taxonomy"}, "domain")
        c = self.route.config
        return self.gateway.install_route(RoutePolicy(uid(), owner_domain, "study", c.model,
            c.route_kind, c.payer, ("synthetic",), self.route.limits(self.route.study_model_ceiling()),
            customer_authorized=self.route.customer_authorized))

    def authorize_task(self, task_ref, route_ref):
        self.clock.check()
        task = self.owner.get_task(task_ref["id"])
        _need(task_ref["scope"] == self.owner.scope and task["scope"] == self.owner.scope and
              task["owner_domain"] in {"parser", "normalization", "taxonomy"}, "scope")
        self.material.authorize_task(task_ref, route_ref, task["owner_domain"], synthetic_authorized=True,
            available_until=timestamp(self.gateway.clock() + timedelta(seconds=max(1, self.clock.remaining()) + 30)))

    def ttl_seconds(self):
        # Technical lease headroom is not a provider spend or extension of the
        # separately enforced monotonic experiment deadline.
        self.clock.check()
        return int(self.clock.remaining()) + 150

    def bridge(self, domain, admission, route_ref, policy):
        a = self.route.admission
        return _StudyBridge(self.workflow, self.material, domain, admission, route_ref, self.provider,
            policy=policy, max_input_tokens=a.input_tokens, max_output_tokens=a.output_tokens, host=self)

    def engine_limits(self):
        a = self.route.admission
        n, tools = self.route.study_model_ceiling(), self.route.study_tool_ceiling()
        return EngineLimits(max_model_calls=n, max_tool_calls=tools, context_results=min(tools, CONTEXT_RESULT_LIMIT),
                            context_evidence=64, max_corrections=a.finish_corrections)

    def capture(self, domain, task_ref, route_ref):
        return self.trace.capture(self.owner, self.material, domain, task_ref, route_ref, self.workflow, self.gateway)

    def snapshot(self, report):
        return self.trace.snapshot(report)

    def finalize(self, case_result):
        return self.trace.finalize(case_result)

    def accounting(self, task_ids):
        """Truthful per-profile ledger totals, no provider-body or token secrets."""
        return measure_accounting(self.workflow, self.gateway, task_ids, self.route.config.currency)


def measure_accounting(workflow, gateway, task_ids, currency):
    calls = []
    for tid in task_ids:
        for rec in workflow.reconcile(tid)["calls"]:
            c = gateway.get(rec["call_id"])
            _need(c is not None and c["state"] == rec["state"], "accounting")
            calls.append({"task_id": tid, **{k: c[k] for k in ("call_id", "state", "estimated_max_cost",
                "reserved_input_tokens", "reserved_output_tokens", "actual_cost", "actual_input_tokens",
                "actual_output_tokens", "reason_code") if k in c}})
    settled = [r for r in calls if r["state"] == "settled"]
    pending = [r for r in calls if r["state"] not in ("settled", "released")]
    with localcontext() as ctx:
        ctx.prec = 100
        actual = sum((Decimal(r["actual_cost"]["amount"]) for r in settled), Decimal(0))
        reserved = sum((Decimal(r["estimated_max_cost"]["amount"]) for r in pending), Decimal(0))
    input_tokens = sum(r["actual_input_tokens"] for r in settled)
    output_tokens = sum(r["actual_output_tokens"] for r in settled)
    return {"currency": currency, "known_settled_subtotal": format(actual, "f"),
            "confirmed_cost": None if pending else format(actual, "f"),
            "outstanding_reserved_cost": format(reserved, "f"), "accounting_complete": not pending,
            "known_input_tokens": input_tokens, "known_output_tokens": output_tokens,
            "known_settled_input_tokens": input_tokens, "known_settled_output_tokens": output_tokens,
            "known_reserved_input_tokens": sum(r["reserved_input_tokens"] for r in calls),
            "known_reserved_output_tokens": sum(r["reserved_output_tokens"] for r in calls),
            "outstanding_reserved_input_tokens": sum(r["reserved_input_tokens"] for r in pending),
            "outstanding_reserved_output_tokens": sum(r["reserved_output_tokens"] for r in pending),
            "actual_input_tokens": None if pending else input_tokens,
            "actual_output_tokens": None if pending else output_tokens,
            "unsettled_calls": len(pending), "settled_calls": len(settled), "calls": calls}
