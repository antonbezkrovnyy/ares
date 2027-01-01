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
from urllib.parse import urlsplit

from ._f04 import timestamp, uid
from .contracts import canonical_json, content_digest, validate_contract
from .engine import AgentEngine
from .engine_types import Limits as EngineLimits
from .f07_pilot import runtime_binary
from .gateway import Limits, ModelGateway, RoutePolicy
from .knowledge_pilot import _Policy, _ResearchHost, _drive, _exercise_synthetic
from .llm_provider import ProviderConfig
from .orchestration import LocalWorkflow
from .research_gateway import OpenAIResearchProvider, ResearchBridge
from .temporal_adapter import ActivityBackend, Binding


KEY_ENV = "ARES_MODEL_API_KEY"
MAX_CALLS = 48
DOMAIN_CALLS = 16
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
        "Search this owner's registry (rule or dictionary), inspect the pinned upstream and training "
        "observations, and retrieve the owner's semantic catalog. Bind fields to its exact vocabulary. "
        "Propose a new draft, preview it, test it and stage the passing slot before finish."
    ),
    "taxonomy": (
        "Search this owner's registry (rule or dictionary), inspect the pinned upstream and training "
        "observations, and retrieve the owner's class and module catalog. Use the documented roles and "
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
    def __init__(self, budget, material, credential, journal):
        super().__init__(budget.cfg, material, allowed_endpoints=(budget.cfg.endpoint,))
        self._secret, self._journal = credential, journal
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
        # Some compatible peers use response_format purely for constrained decoding;
        # preserve the action/rule grammar in the model-visible task as well. Same
        # exact schema, no example answers; estimated_input charges the full payload.
        schema = payload["response_format"]["json_schema"]["schema"]
        payload["messages"][0]["content"] += "\nClosed wire schema: " + canonical_json(schema).decode()
        return payload

    def _send(self, payload, key, timeout):
        self.attempts += 1
        self._journal["http_attempts"] = self.attempts
        return super()._send(payload, key, timeout)


def _witness(owner, material, domain, task_ref, route, cp, result):
    """Prove actual owner tool executions, proposal provenance and exact terminal slot.

    F02 receipts authenticate operations. F04/K05 history authenticates which arguments
    the model selected. A provider self-report or a known fixture rule cannot satisfy this.
    Return small evidence labels/step IDs, never a protected rule or hidden case.
    """
    name, tid = domain.descriptor.domain_id, task_ref["id"]
    actions = material._history(task_ref, route)
    _need(bool(actions) and actions[-1]["action"] == "finish", "research.finish_unverified")
    finish, tools = actions[-1], {t.tool_id: t for t in domain.descriptor.tools}
    slot = finish["slot"]
    _need(finish.get("target", "draft") == "draft" and
          result.get("result_refs") == [domain.candidate_for_slot(tid, slot)], "research.finish_unverified")
    outcomes = {r["step_id"]: r for r in cp["outcomes"]}
    evidence = {}
    def mark(phase, step):
        evidence.setdefault(phase, step)
    for a in actions[:-1]:
        step = a["step_id"]
        row = outcomes.get(step)
        if row is None or row["status"] != "success":
            continue
        tool_id, args = a.get("tool_id"), a.get("args", {})
        desc = tools.get(tool_id)
        _need(desc is not None and row["tool_id"] == tool_id, "research.receipt_mismatch")
        record = owner.get_effect(row["operation_id"])
        _need(record["task_id"] == tid and record["state"] == "CONFIRMED" and
              record["evidence"]["outcome"] == row and record["request"]["tool_ref"] == desc.definition_ref and
              record["request"]["args_digest"] == content_digest(desc.input.check(args, "schema.invalid")),
              "research.receipt_mismatch")
        data = domain.model_summary(tid, row["result_ref"])
        _need(content_digest(desc.output.check(data, "schema.invalid")) == row["result_ref"]["content_digest"],
              "research.receipt_mismatch")
        tool = tool_id.split(".", 1)[1]
        # Require source/knowledge inspection before proposing the admitted slot.
        # The order of the observations within that phase and any repairs are the model's.
        if tool == "search" and (name != "parser" or bool(data["slots"])):
            mark("search", step)
        elif name == "parser" and tool == "read" and "search" in evidence:
            mark("read", step)
        elif name == "parser" and tool == "probe" and data["fields"] > 0:
            mark("probe", step)
        elif (name == "parser" and tool == "run" and args["target"] == "catalog" and
              "search" in evidence and data["outcome"] == "unknown_format"):
            mark("compare_catalog", step)
        elif name != "parser" and tool == "catalog" and data["entries"] > 0:
            mark("catalog", step)
        elif name != "parser" and tool == "inspect" and data["observations"] > 0:
            mark("inspect", step)
        elif args.get("slot") == slot:
            if tool in ("draft", "repair") and a["action"] == "propose":
                if all(k in evidence for k in _BASIS[name][:_BASIS[name].index("propose")]):
                    mark("propose", step)
            elif "propose" in evidence and (tool == "preview" and data["compatible"] and data["accepted"] or
                    tool == "run" and args["target"] == "draft" and data["outcome"] == "unique_match"):
                mark("preview", step)
            elif "preview" in evidence and tool in ("evaluate", "test") and data["passed"]:
                if name != "parser" or args["target"] == "draft":
                    mark("test", step)
            elif "test" in evidence and tool == "stage" and data["staged"]:
                mark("stage", step)
    _need(all(k in evidence for k in _BASIS[name]), "research.missing_tool_evidence")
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


def _host(budget, credential, journal, owner, scheduler, material, store, snapshot):
    provider = _LiveProvider(budget, material, credential, journal)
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
            bridge = ResearchBridge(wf, material, domain, admission, route, provider, policy=policy,
                                    max_input_tokens=budget.inputs, max_output_tokens=budget.outputs)
            return AgentEngine(worker, domain, bridge, policy=policy, limits=EngineLimits(
                max_model_calls=limit, max_tool_calls=limit, context_results=limit, max_corrections=0))
        @contextmanager
        def bind(t):
            _need(t == task_ref, "research.unexpected_binding")
            yield Binding(wf, engine_for, worker_id, ttl_seconds=ttl)
        try:
            state = _drive(ActivityBackend(bind), task_ref)
            result = owner.get_task(tid)
            record.update(state=state, reason=result.get("reason_code"))
            _need(state == "SUCCEEDED", "research.task_stopped")
            cp = owner.get_checkpoint(tid)["checkpoint"]
            ledger = wf.reconcile(tid)["calls"]
            _need(len(ledger) == cp["model_calls"] > 0 and all(c["state"] == "settled" for c in ledger)
                  and not owner.list_pending_effects(tid), "research.unsettled_effect")
            record.update(model_calls=cp["model_calls"], tool_calls=cp["tool_calls"],
                          witness=_witness(owner, material, domain, task_ref, route, cp, result))
            return result
        finally:
            # Record the monetary outcome before revoking access, not the prompt/response.
            try:
                _account(journal, wf, gw, tid)
            except Exception:
                # Some rows may have been read. Never infer a zero/open ceiling from them.
                raise _Stop("accounting.reconciliation_required") from None
            finally:
                material.revoke_task(tid)
                snapshot()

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
        return _host(b, credential, journal, owner, scheduler, material, store, snapshot)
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
