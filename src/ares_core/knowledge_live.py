"""Opt-in K07: one bounded, synthetic-only, three-domain research experiment.

Run as a dedicated process: python -m ares_core.knowledge_live. Without --execute
there is no provider, key lookup, database, Rust process, or network access.
"""
from __future__ import annotations

import argparse
import json
import os
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import timedelta
from decimal import Decimal, localcontext
from pathlib import Path
from time import monotonic
from urllib.parse import urlsplit

from ._f04 import timestamp, uid
from .contracts import canonical_json, content_digest, validate_contract
from .engine import AgentEngine
from .engine_types import EngineError, Limits as EngineLimits, require
from .f07_pilot import runtime_binary
from .gateway import Limits, ModelGateway, RoutePolicy
from .knowledge_pilot import _Policy, _ResearchHost, _drive, _exercise_synthetic
from .llm_provider import ProviderConfig
from .orchestration import LocalWorkflow
from .research_gateway import OpenAIResearchProvider, ResearchBridge
from .research_trace import ResearchTrace, validate_recipient
from .temporal_adapter import ActivityBackend, Binding


KEY_ENV = "ARES_MODEL_API_KEY"
MAX_CALLS = 48
DOMAIN_CALLS = 16
FINISH_CORRECTIONS = 1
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

    def limits(self, calls):
        return Limits(1, calls, self.inputs * calls, self.outputs * calls, self.total_cost)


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
                args.max_output_tokens, args.max_calls, args.state_dir, args.activation_policy)
    _need(all(x is not None for x in required), "config.explicit_options_required")
    _need(1 <= args.max_calls <= MAX_CALLS and 1 <= args.max_input_tokens <= 262144 and
          1 <= args.max_output_tokens <= 8192, "config.invalid_limits")
    if included:
        _need(args.max_calls <= 36 and args.max_input_tokens <= 65536 and
              args.max_output_tokens <= 4096 and 0 < args.timeout_seconds <= 45,
              "config.included_plan_limit_exceeded")
    cfg = ProviderConfig(endpoint, model, KEY_ENV, args.route, args.payer, args.currency,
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
    return _Budget(cfg, args.max_calls, args.max_input_tokens, args.max_output_tokens, total, per_call)


class _LiveProvider(OpenAIResearchProvider):
    """Exactly one HTTP route. Count handoff attempts, not inferred model success."""
    def __init__(self, budget, material, credential, journal, trace):
        super().__init__(budget.cfg, material, allowed_endpoints=(budget.cfg.endpoint,))
        self._secret, self._journal, self._trace = credential, journal, trace
        self.attempts = 0

    def _credential(self):
        return self._secret[0]

    def _payload(self, context, max_output):
        payload = super()._payload(context, max_output)
        payload["messages"][0]["content"] += (
            "\nInstallation's research task and required evidence (not an answer key): "
            + _GOAL[context["view"]["domain"]] +
            " Each step is a new metered call. Use only the returned slots. New private drafts use "
            "action=propose with authorable rule fields, not a bare draft tool. If a semantic test "
            "fails, use its bounded diagnostics and a fresh repair slot, or defer. No paid retries "
            "of a failed transport or invalid wire response. Only a validated hypothesis can be released."
        )
        # This is a progress report over real owner observations, not model prose,
        # an answer key, or a replacement for the independent finish gate.
        view = context["view"]
        progress = _progress(view["domain"], view["history"])
        payload["messages"][0]["content"] += (
            "\nYou MUST finish all missing prerequisite tools BEFORE proposing the selected slot. "
            "Search is a distinct tool, not catalog. Preview is distinct from test. "
            "A success receipt alone is not a passing test. Never stage a slot before positive preview "
            "and test. A slot drafted before prerequisites cannot be rescued by later search: use a fresh "
            "slot after inspection, or defer. Only finish a slot listed in finish_slots. "
            "If an attempted finish was rejected, correct its missing evidence in this same task, "
            "or defer. Do not repeat finish on an ineligible slot. This is a readiness checklist, "
            "not a forced action sequence: you can inspect, experiment, repair, or request evidence. "
            "If evidence is unavailable or unsupported, use the registered feedback or gap tool to "
            "report the observed obstacle, and defer rather than invent a rule to satisfy the checklist."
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

    def _send(self, payload, key, timeout):
        self.attempts += 1
        self._journal["http_attempts"] = self.attempts
        return super()._send(payload, key, timeout)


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


def _verified_history(owner, material, domain, task_ref, route, cp):
    """Read exact action/receipt/arguments/result bindings from F02, K05, domain owner."""
    tid = task_ref["id"]
    tools = {t.tool_id: t for t in domain.descriptor.tools}
    actions = material._history(task_ref, route)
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
        a["observation"] = {"status": "success", "data": data}
    return actions


def _missing_for(name, progress, slot):
    existing = next((r for r in progress["draft_slots"] if r["slot"] == slot), None)
    if existing is not None:
        return existing["missing"]
    steps = _BASIS[name]
    return progress["prerequisites_missing"] + list(steps[steps.index("propose"):])


class _LiveBridge(ResearchBridge):
    """K07-only semantic finish correction; never retries malformed/unknown outputs."""
    def __init__(self, *args, task_report, trace, **kwargs):
        super().__init__(*args, **kwargs)
        self.task_report, self.trace = task_report, trace

    def _prepare(self, ctx):
        # Snapshot prior confirmed steps and the next intent before any new handoff.
        try:
            self.trace.capture(self.w.session, self.store, self.domain, self.task, self.route, self.w, self.w.gateway)
        except Exception:
            self.task_report["trace_status"] = "trace.unavailable"
            raise EngineError("integrity.failed") from None
        return super()._prepare(ctx)

    def _resolve_current(self, entry, ctx):
        self._bound(ctx)
        binding, action = self.store._settled(entry, self.task, self.route)
        require((binding["call"], binding["step"]) == (ctx.call_id, ctx.step_id), "scope.denied")
        self.w.session.authorize("gateway.read_result", subject=entry["result_ref"]["version"]["entity"])
        if action["action"] == "finish":
            cp = self.w.session.get_checkpoint(ctx.task_id)["checkpoint"]
            try:
                actions = _verified_history(self.w.session, self.store, self.domain, self.task, self.route, cp)
                progress = _progress(self.owner, actions)
            except _Stop as e:
                self.task_report["witness_issue"] = str(e)
                raise EngineError("integrity.failed") from None
            slot = action["slot"]
            if action.get("target", "draft") != "draft" or slot not in progress["finish_slots"]:
                missing = _missing_for(self.owner, progress, slot)
                if action.get("target", "draft") != "draft":
                    missing = ["draft_target"] + missing
                self.task_report["missing_phases"] = missing
                self.task_report["witness_issue"] = "research.missing_tool_evidence"
                rejections = self.task_report.setdefault("finish_rejection_history", [])
                if not any(r["step"] == ctx.step_id for r in rejections):
                    rejections.append({"step": ctx.step_id, "slot": slot, "missing": missing})
                self.task_report["finish_rejections"] = len(rejections)
                self.store._record_resolution(ctx.call_id, {})
                return {}  # only this *known valid* incomplete action earns one correction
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


def _witness(owner, material, domain, task_ref, route, cp, result, task_report):
    """Independently recheck exact terminal candidate and chronological owner evidence."""
    name, tid = domain.descriptor.domain_id, task_ref["id"]
    actions = _verified_history(owner, material, domain, task_ref, route, cp)
    _need(bool(actions) and actions[-1]["action"] == "finish", "research.finish_unverified")
    finish = actions[-1]
    slot = finish["slot"]
    _need(finish.get("target", "draft") == "draft" and
          result.get("result_refs") == [domain.candidate_for_slot(tid, slot)], "research.finish_unverified")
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


def _host(budget, credential, journal, owner, scheduler, material, store, snapshot, trace):
    provider = _LiveProvider(budget, material, credential, journal, trace)
    scope, cfg = owner.scope, budget.cfg
    gw = ModelGateway(owner, scheduler, providers={"selected": provider}, context_access=provider.access,
                      lease_seconds=int(cfg.timeout_seconds) + 20, platform_admin=True)
    for dim, key in (("provider", "selected"), ("payer", cfg.payer), ("tenant", scope["tenant_id"])):
        gw.set_limits(dim, key, budget.limits(budget.calls))
    wf = LocalWorkflow(owner, scheduler, gw)
    tasks = journal["tasks"]
    def research(task, domain):
        tid, name = task["task_id"], domain.descriptor.domain_id
        _need(task["state"] == "READY" and name in _BASIS, "research.unexpected_binding")
        record = {"domain": name, "task_id": tid, "state": "READY"}
        tasks.append(record)
        # If the process or the ledger reader dies after handoff, a prior subtotal
        # is not the cost of this task. Persist this warning BEFORE any possible send.
        a = journal["accounting"]
        a.update(known_settled_subtotal=a["confirmed_cost"], confirmed_cost=None,
                 outstanding_reserved_cost=None, unsettled_calls=None, status="reconciliation_required")
        snapshot()
        task_ref = {"kind": "task", "scope": scope, "id": tid}
        limit = min(budget.calls, DOMAIN_CALLS)
        route = gw.install_route(RoutePolicy(uid(), name, "selected", cfg.model, cfg.route_kind, cfg.payer,
                    ("synthetic",), budget.limits(limit), customer_authorized=cfg.payer == "customer"))
        ttl = int(limit * cfg.timeout_seconds) + 150
        material.authorize_task(task_ref, route, name, synthetic_authorized=True,
                                research_id=task["trigger_ref"]["entity"]["id"],
                                available_until=timestamp(gw.clock() + timedelta(seconds=ttl)))
        worker_id = uid()
        worker = store.session(scope, worker_id, roles=("worker", "domain"), domain=name)
        policy = _Policy(task_ref, worker_id, owner.principal_id, route, domain)
        def engine_for(current, admission):
            _need(current["task_id"] == tid, "research.unexpected_binding")
            bridge = _LiveBridge(wf, material, domain, admission, route, provider, policy=policy,
                                 max_input_tokens=budget.inputs, max_output_tokens=budget.outputs, task_report=record, trace=trace)
            return AgentEngine(worker, domain, bridge, policy=policy, limits=EngineLimits(
                max_model_calls=limit, max_tool_calls=limit, context_results=limit, max_corrections=FINISH_CORRECTIONS))
        @contextmanager
        def bind(t):
            _need(t == task_ref, "research.unexpected_binding")
            yield Binding(wf, engine_for, worker_id, ttl_seconds=ttl)
        try:
            state = _drive(ActivityBackend(bind), task_ref)
            result = owner.get_task(tid)
            record.update(state=state, reason=result.get("reason_code"))
            checkpoint = owner.get_checkpoint(tid)
            cp = checkpoint["checkpoint"] if checkpoint else None
            if cp:
                record.update(model_calls=cp["model_calls"], tool_calls=cp["tool_calls"])
                try:
                    actions = _verified_history(owner, material, domain, task_ref, route, cp)
                    record["progress"] = _progress(name, actions)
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
            if state != "SUCCEEDED" and record.get("witness_issue"):
                raise _Stop(record["witness_issue"])
            _need(state == "SUCCEEDED", "research.task_stopped")
            _need(cp is not None, "research.unsettled_effect")
            ledger = wf.reconcile(tid)["calls"]
            _need(len(ledger) == cp["model_calls"] > 0 and all(c["state"] == "settled" for c in ledger)
                  and not owner.list_pending_effects(tid), "research.unsettled_effect")
            record["witness"] = _witness(owner, material, domain, task_ref, route, cp, result, record)
            return result
        finally:
            # Record the monetary outcome before revoking access, not the prompt/response.
            try:
                trace.capture(owner, material, domain, task_ref, route, wf, gw)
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
            _need(record.get("trace_status") is None, "trace.unavailable")

    def disable():
        credential[0] = None
        gw.providers.clear()
        gw.context_access = None
    return _ResearchHost(wf, research, tasks, lambda: provider.attempts, disable,
                         lambda: {"model": cfg.model, "provider_http_attempts": provider.attempts})


def _run(args, journal):
    b = _budget(args)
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
    journal.update(profile=PROFILE, activation_policy=args.activation_policy,
                   billing_profile="owner_confirmed_included_chat" if args.github_confirmed_chat_plan else "unit_rates",
                   model=b.cfg.model,
                   route=b.cfg.route_kind, payer=b.cfg.payer,
                   endpoint_digest=content_digest(b.cfg.endpoint),
                   budget={"max_calls": b.calls, "per_domain_call_ceiling": min(b.calls, DOMAIN_CALLS),
                           "max_input_tokens_per_call": b.inputs, "max_output_tokens_per_call": b.outputs,
                           "max_cost_per_call": b.call_cost, "max_cost_total": b.total_cost,
                           "input_rate_per_million": b.cfg.input_rate, "output_rate_per_million": b.cfg.output_rate},
                   accounting={"currency": b.cfg.currency, "calls": [], "confirmed_cost": "0",
                               "outstanding_reserved_cost": "0", "unsettled_calls": 0, "status": "confirmed"})
    def snapshot():
        # Never persist a successful business report ahead of its required trace.
        trace.snapshot(journal)
        path = args.state_dir / ".report.tmp"
        path.write_bytes(canonical_json(journal))
        os.replace(path, args.state_dir / "report.json")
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
        return _host(b, credential, journal, owner, scheduler, material, store, snapshot, trace)
    try:
        journal.update(status="running")
        snapshot()
        result = _exercise_synthetic(binary, args.state_dir / "installation", research_factory=factory,
                     activate=args.activation_policy == ACTIVATE, mode="synthetic-http-research", milestone=milestone)
        journal.update(result)
        journal["status"] = "verified_replay_and_reuse" if result["activated"] else "admitted_not_activated"
        _need(journal["accounting"]["unsettled_calls"] == 0, "research.unsettled_effect")
    except _Stop as e:
        journal.update(status="stopped", passed=False, reason=str(e))
    except Exception:
        journal.update(status="stopped", passed=False, reason="research.failed_closed")
    finally:
        credential[0] = None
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
    parser.add_argument("--max-calls", type=int, help="shared count of provider calls, 1–48")
    parser.add_argument("--max-input-tokens", type=int, help="per-call input cap (conservative byte estimate)")
    parser.add_argument("--max-output-tokens", type=int, help="per-call max completion tokens, 1–8192")
    parser.add_argument("--timeout-seconds", type=float, default=30, help="per-call I/O timeout, max 120s")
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
