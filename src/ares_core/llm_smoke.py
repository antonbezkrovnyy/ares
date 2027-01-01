"""F07 opt-in synthetic-only LLM proposal smoke test, with local F03 validation.

Default invocation only reports the plan. No endpoint, input file, model,
credential, billing policy or durable state is inferred for a live invocation.
"""
from __future__ import annotations

import argparse
import copy
import json
import os
from datetime import datetime, timedelta, timezone
from decimal import Decimal, localcontext
from pathlib import Path

from ._f04 import ControlError, timestamp, uid
from .contracts import validate_contract
from .domains.adapter import DomainTools
from .domains.examples import SOURCE, baseline_examples, baseline_record
from .domains.pipeline import parse, normalize
from .engine import AgentEngine
from .engine_fixture import FixturePolicy, ScriptedGateway
from .engine_types import Decision, ToolCall
from .gateway import Limits, ModelGateway, ModelRequest, RoutePolicy
from .llm_provider import DOMAINS, OpenAIProposalProvider, ProposalStore, ProviderConfig, validate_candidate_set
from .llm_brief import SMOKE_PROFILE
from .orchestration import LocalWorkflow
from .scheduler import Scheduler
from .state import SQLiteStateStore

# A user deliberately opts in to at most three sends, in this fixed order.
MAX_REQUESTS = 3
KEY_ENV = "ARES_MODEL_API_KEY"


class SmokeStopped(Exception):
    """Only a fixed safe reason from this module, no provider material."""


class _SafeCli(argparse.ArgumentParser):
    def error(self, _message):
        # Avoid copying malformed arguments, URLs or mistakenly passed secrets
        # into terminal output. The accepted options are documented in --help.
        self.exit(2, "Invalid command line. Use --help. Never pass a key on the command line.\n")


def _training_rows():
    # Separate fixed synthetic teaching rows, not the independently frozen test suite.
    return [baseline_record(timestamp="2026-04-03T09:02:00Z", user="training-a", object="training-doc-a", bytes="19"),
            baseline_record(timestamp="2026-04-03T10:05:10+01:00", user="training-b", object="training-doc-b", bytes="0"),
            baseline_record(timestamp="2026-04-03T12:10:30-04:00", user="training-c", op="list", object="training-doc-c", bytes="54"),
            baseline_record(timestamp="2026-04-03T15:01:00Z", user=None, object="training-doc-d", bytes="7")]


class _PartialCandidateView:
    """Local interpreter-only view for the training material, not a Ruleset.

    Full F05 RuleSet construction and validation are only performed once
    all three domain results exist. This view is never exposed to activation.
    """
    def __init__(self, candidates):
        self._data = {"parsers": [candidates[0]["rule"]],
                      "normalizers": [candidates[1]["rule"]] if len(candidates) > 1 else [],
                      "taxonomies": []}

    def to_dict(self):
        return copy.deepcopy(self._data)


def _samples(domain, candidates):
    training = _training_rows()
    if domain == "parser":
        return training
    partial = _PartialCandidateView(candidates)
    parsed = [parse(partial, row, SOURCE) for row in training]
    hits = [p for p in parsed if p["outcome"] == "unique_match"]
    if not hits:
        raise SmokeStopped("proposal.training_no_parser_match")
    if domain == "normalization":
        return [{k: v["value"] for k, v in p["captures"].items() if v["state"] == "present"} for p in hits]
    normalized = [normalize(partial, p) for p in hits]
    good = [n for n in normalized if n["outcome"] == "normalized"]
    if not good:
        raise SmokeStopped("proposal.training_no_normalized_values")
    return [{k: v["value"] for k, v in n["values"].items()} for n in good]


def _new_task(session, scheduler, domain, kind, ttl, **kwargs):
    task = session.create_task(uid(), owner_domain=domain, kind=kind, operation_id=uid(), **kwargs)
    task = session.transition_task(task["task_id"], "READY", expected_revision=task["revision"], operation_id=uid())
    return scheduler.start(task["task_id"], uid(), expected_revision=task["revision"], operation_id=uid(), ttl_seconds=ttl)


def _transition(session, admission, state, **metadata):
    task_id = admission["task_ref"]["id"]
    current = session.get_task(task_id)
    return session.transition_task(task_id, state, expected_revision=current["revision"],
                                   epoch=admission["epoch"], attempt_id=admission["attempt_id"],
                                   operation_id=uid(), **metadata)


def _blocked(session, scheduler, admissions, reason):
    # Preserve committed accounting even if the owner can't proceed. No retry.
    for adm in admissions:
        task_id = adm["task_ref"]["id"]
        task = session.get_task(task_id)
        if task["state"] in ("RUNNING", "VALIDATING", "VALIDATED"):
            _transition(session, adm, "BLOCKED", reason_code=reason)
        scheduler.refresh(task_id)


def _budget(args):
    config = ProviderConfig(endpoint=args.endpoint, model=args.model, api_key_env=KEY_ENV,
        route_kind=args.route, payer=args.payer, currency=args.currency, input_rate=args.input_rate,
        output_rate=args.output_rate, timeout_seconds=args.timeout_seconds,
        allow_loopback_http=args.allow_loopback_http)
    if not (1 <= args.max_input_tokens <= 65536 and 1 <= args.max_output_tokens <= 8192):
        raise SmokeStopped("config.invalid_token_limit")
    cap = validate_contract("Money", {"currency": config.currency, "amount": args.max_cost})
    per_call = config.cost(args.max_input_tokens, args.max_output_tokens)
    with localcontext() as dc:
        dc.prec = 100
        if Decimal(per_call["amount"]) * MAX_REQUESTS > Decimal(cap["amount"]):
            raise SmokeStopped("config.insufficient_total_budget")
    return config, per_call, Limits(1, MAX_REQUESTS, args.max_input_tokens * MAX_REQUESTS,
                                    args.max_output_tokens * MAX_REQUESTS, cap)


def execute(args, report):
    config, per_call, limits = _budget(args)
    key = os.environ.get(KEY_ENV)
    if not key or "\r" in key or "\n" in key:
        raise SmokeStopped("config.missing_key")
    del key

    # Never continue or replay an existing run. Keep its F04 accounting ledger
    # on disk for inspection (protected candidate material is memory-only).
    try:
        args.state_dir.mkdir(mode=0o700)
    except OSError:
        raise SmokeStopped("config.state_directory_unavailable") from None

    scope = {k: uid() for k in ("installation_id", "tenant_id", "environment_id")}
    examples = baseline_examples()
    for example in examples:
        example["scope"] = copy.deepcopy(scope)

    with SQLiteStateStore(args.state_dir / "accounting.sqlite") as db:
        session = db.session(scope, uid(), roles=("owner",))
        scheduler = Scheduler(session, {"research": MAX_REQUESTS + 1})
        store = ProposalStore(scope)
        provider = OpenAIProposalProvider(config, store)
        gateway = ModelGateway(session, scheduler, providers={"explicit": provider},
                               context_access=provider.access, platform_admin=True)
        for dimension, key_id in (("provider", "explicit"), ("tenant", scope["tenant_id"]), ("payer", config.payer)):
            gateway.set_limits(dimension, key_id, limits)
        workflow = LocalWorkflow(session, scheduler, gateway)

        # Independent sequence bounded by F04's shared payer/tenant/provider caps.
        # No user-entered data, extra models, prompts, or credentials enter state.
        candidates, admissions, results = [], [], []
        ttl = int(MAX_REQUESTS * args.timeout_seconds) + 180
        try:
            for domain in DOMAINS:
                samples = _samples(domain, candidates)
                admission = _new_task(session, scheduler, domain, "propose_rule", ttl)
                admissions.append(admission)
                policy = gateway.install_route(RoutePolicy(
                    uid(), domain, "explicit", config.model, config.route_kind, config.payer,
                    ("synthetic",), Limits(1, 1, args.max_input_tokens, args.max_output_tokens, per_call),
                    customer_authorized=config.payer == "customer"))
                protected = store.provision(task_ref=admission["task_ref"], route_policy_ref=policy, domain=domain,
                    rule_id=f"synthetic.smoke.{domain}", source=SOURCE, samples=samples,
                    upstream=candidates[-1]["rule"] if candidates else None, synthetic_authorized=True,
                    research_profile=SMOKE_PROFILE)
                req = ModelRequest(uid(), uid(), scope, admission["task_ref"], admission["attempt_id"],
                    admission["epoch"], uid(), policy, config.model, config.payer, config.route_kind,
                    protected, args.max_input_tokens, args.max_output_tokens, per_call,
                    timestamp(datetime.now(timezone.utc) + timedelta(seconds=args.timeout_seconds + 10)), ("synthetic",))
                call = {"domain": domain, "call_id": req.call_id, "task_id": admission["task_ref"]["id"]}
                report["calls"].append(call)
                try:
                    entry = gateway.invoke(req, admission_id=admission["admission_id"])
                except ControlError as exc:
                    entry = gateway.get(req.call_id)
                    call.update(accounting_state=entry["state"] if entry else "not_dispatched",
                                reason=exc.code)
                    if entry and entry["state"] == "unknown":
                        call["reserved_max_cost"] = entry["estimated_max_cost"]
                    raise SmokeStopped("proposal.gateway_stopped") from None
                result = store.resolve(entry, task_ref=req.task_ref)
                call.update(accounting_state=entry["state"], result=result["kind"],
                            result_ref=entry["result_ref"]["version"], input_tokens=entry["actual_input_tokens"],
                            output_tokens=entry["actual_output_tokens"], accounted_cost=entry["actual_cost"])
                if result["kind"] != "candidate":
                    call["reason"] = result["reason"]
                    raise SmokeStopped("proposal.no_candidate")
                candidates.append(result)
                results.append(entry["result_ref"]["version"])

            rules, validation = validate_candidate_set(candidates, examples)
            report["validation"] = {"suite_passed": validation["passed"],
                                    "examples": len(validation["checks"]),
                                    "passed_examples": sum(check["passed"] for check in validation["checks"]),
                                    "rules_digest": validation["rules_digest"],
                                    "examples_digest": validation["examples_digest"]}
            if not validation["passed"]:
                raise SmokeStopped("proposal.independent_validation_failed")

            # Real owner validation via existing F03 DomainTools. The local
            # scripted decision port requests only validate.rule then finish;
            # it does NOT perform additional provider invocations.
            report["f03_owner_validation"] = {}
            for domain, candidate, admission, result_ref in zip(DOMAINS, candidates, admissions, results):
                tools = DomainTools(scope, domain, candidate["rule"]["id"], rules, examples)
                owner = _new_task(session, scheduler, domain, "validate_rule", ttl,
                                  goal_criteria=tools.goal_criteria, input_refs=tools.task_inputs)
                policy = FixturePolicy(scope)
                policy.permissions = frozenset({"task.run", "task.finish", "domain.find", "domain.validate",
                                                "model.call", "evidence.read", "effect.readback", "tool.validate"})
                local_decisions = ScriptedGateway([Decision.tools(ToolCall("validate.rule", {})),
                                                   Decision.finish(tools.candidate_ref)])
                engine = AgentEngine(session, tools, local_decisions, policy=policy)
                outcome = workflow.run_engine(engine, owner["task_ref"]["id"], owner)
                report["f03_owner_validation"][domain] = outcome.state
                if outcome.state != "SUCCEEDED":
                    raise SmokeStopped("proposal.owner_validation_failed")
                # A proposal task is only terminal after its exact owner proved
                # the candidate in the full dependency snapshot.
                _transition(session, admission, "VALIDATING")
                _transition(session, admission, "VALIDATED", evidence_refs=list(outcome.evidence_refs))
                _transition(session, admission, "SUCCEEDED", result_refs=[result_ref])
                scheduler.refresh(admission["task_ref"]["id"])
        except SmokeStopped as exc:
            _blocked(session, scheduler, admissions, str(exc))
            raise
        except Exception:
            # Do not claim a result, leak a provider body or retry. Preserve
            # evidence already persisted in the F04 state directory.
            _blocked(session, scheduler, admissions, "proposal.failed_closed")
            raise SmokeStopped("proposal.failed_closed") from None
    report["status"] = "validated_not_published"


def main(argv=None):
    parser = _SafeCli(description=__doc__)
    parser.add_argument("--execute", action="store_true", help="explicitly authorize synthetic-only model requests")
    parser.add_argument("--endpoint", help="approved exact HTTPS Chat Completions endpoint")
    parser.add_argument("--model", help="approved pinned model name (must equal returned model)")
    parser.add_argument("--route", choices=("community_hosted", "customer_provider", "customer_local"))
    parser.add_argument("--payer", choices=("ares", "customer"))
    parser.add_argument("--currency", help="ISO 4217 accounting currency")
    parser.add_argument("--input-rate", help="upper input price per million tokens, in currency")
    parser.add_argument("--output-rate", help="upper output price per million tokens, in currency")
    parser.add_argument("--max-cost", help="explicit total upper estimated cost, in currency")
    parser.add_argument("--max-input-tokens", type=int, help="per-call input bound")
    parser.add_argument("--max-output-tokens", type=int, help="per-call output bound")
    parser.add_argument("--timeout-seconds", type=float, default=20, help="per-call I/O timeout, max 120 seconds")
    parser.add_argument("--state-dir", type=Path, help="new directory for durable F04 ledger (must not exist)")
    parser.add_argument("--allow-loopback-http", action="store_true", help="test only: allow numeric loopback HTTP")
    args = parser.parse_args(argv)
    report = {"mode": "execute" if args.execute else "dry_run", "status": "no_network", "scope": "synthetic_only",
              "max_provider_requests": MAX_REQUESTS, "calls": [], "published": False, "activated": False}
    if args.execute:
        required = (args.endpoint, args.model, args.route, args.payer, args.currency, args.input_rate, args.output_rate,
                    args.max_cost, args.max_input_tokens, args.max_output_tokens, args.state_dir)
        if any(v is None for v in required):
            report.update(status="stopped", reason="config.explicit_options_required")
        else:
            try:
                execute(args, report)
            except SmokeStopped as exc:
                report.update(status="stopped", reason=str(exc))
            except Exception:
                report.update(status="stopped", reason="config_or_execution_failed_closed")
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return 0 if report["status"] in ("no_network", "validated_not_published") else 1


if __name__ == "__main__":
    raise SystemExit(main())
