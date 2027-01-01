"""Owner-authorized suite of distinct, preregistered synthetic research cases.

This is not the original K07 archive sequence, a benchmark of arbitrary client
logs, or a production scheduler. Without --execute no provider, key lookup,
study state or network request is created.
"""
from __future__ import annotations

import argparse
from collections import deque
from dataclasses import dataclass, replace
from decimal import Decimal, localcontext
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from urllib.parse import urlsplit
from uuid import uuid4

from .contracts import canonical_json, load_json, validate_contract
from .experiment_admission import (AdmissionError, CONFIRMED_CHAT_PLAN, ExperimentAdmission,
                                   OWNER_EVIDENCE, ProviderPlan)
from .llm_provider import ProviderConfig
from .research_trace import validate_recipient
from .study_trace import MAX_STUDY_TURNS
from .study_metrics import (MAX_CASES, MANIFEST_VERSION, MANIFEST_OWNER_FILE, PROFILES, case_binding,
                            make_case_result, manifest_digest, public_study_summary,
                            seal_study_manifest, prepare_manifest_upload, results_from_public_traces,
                            validate_case_result, validate_manifest)

KEY_ENV = "ARES_MODEL_API_KEY"
MAX_INT = (1 << 53) - 1
_JOURNAL = "suite-journal.json"
_MANIFEST = "manifest-owner.json"
_PUBLIC = "suite-public.json"
_GH = {"GITHUB_REPOSITORY": "antonbezkrovnyy/ares", "GITHUB_REF": "refs/heads/main",
       "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ATTEMPT": "1",
       "GITHUB_ACTOR": "antonbezkrovnyy", "GITHUB_ACTIONS": "true",
       "ARES_INCLUDED_CHAT_CONFIRMED": "true"}


class StudyStop(ValueError):
    """Fixed operator-safe errors only; no endpoint, input, prompt or key text."""


def _need(ok, code):
    if not ok:
        raise StudyStop(code)


def _shape(value, keys):
    _need(type(value) is dict and set(value) == set(keys), "config.budget_shape")


def _positive(n):
    return type(n) is int and 1 <= n <= MAX_INT


def _money(value, currency):
    _need(type(value) is str and len(value) <= 32, "config.money")
    return validate_contract("Money", {"currency": currency, "amount": value})


def _cost(rates, currency, inputs, outputs):
    with localcontext() as ctx:
        ctx.prec = 100
        return {"currency": currency, "amount": format((Decimal(rates[0]) * inputs +
                          Decimal(rates[1]) * outputs) / Decimal(1_000_000), "f")}


def _amount(m):
    return Decimal(m["amount"])


@dataclass(frozen=True)
class Caps:
    calls: int
    input_total: int
    output_total: int
    cost: dict
    seconds: int


@dataclass(frozen=True)
class Budget:
    suite: Caps
    case: Caps
    per_input: int
    per_output: int
    per_cost: dict
    io_seconds: int
    finish_corrections: int
    plan: ProviderPlan

    def admission(self, seconds=None):
        deadline = self.case.seconds if seconds is None else seconds
        io = self.io_seconds if seconds is None else min(self.io_seconds,deadline)
        return ExperimentAdmission(self.plan, self.case.calls, self.per_input, self.per_output,
                                   deadline, io, self.finish_corrections, OWNER_EVIDENCE)

    def public(self):
        # Numeric/configuration-only view, no route URL/model/credential.
        def caps(c):
            return {"max_calls": c.calls, "input_total": c.input_total, "output_total": c.output_total,
                    "max_cost": c.cost, "timeout_seconds": c.seconds}
        return {"suite": caps(self.suite), "case": caps(self.case),
                "per_call": {"max_input_tokens": self.per_input, "max_output_tokens": self.per_output,
                             "max_cost": self.per_cost, "io_seconds": self.io_seconds},
                "finish_corrections": self.finish_corrections,
                "provider_plan": self.admission().report()["provider_plan"]}


def selection(profiles, repetitions):
    _need(type(profiles) is str and type(repetitions) is int and repetitions >= 1, "config.select_cases")
    names = profiles.split(",")
    _need(bool(names) and len(set(names)) == len(names) and all(n in PROFILES for n in names)
          and len(names) * repetitions <= MAX_CASES, "config.select_cases")
    # Repeat distinct runs on identical preregistered controls, not a claimed
    # independent population of sources. The order is fixed before any handoff.
    return tuple(name for _ in range(repetitions) for name in names)


def parse_budget(raw, *, case_count, currency, rates, included=False):
    _need(type(raw) is str and len(raw.encode("utf-8")) <= 8192, "config.budget")
    b = load_json(raw)
    _shape(b, ("suite", "case", "per_call", "finish_corrections", "provider_plan"))
    def caps(value):
        _shape(value, ("max_calls", "input_total", "output_total", "max_cost", "timeout_seconds"))
        _need(all(_positive(value[k]) for k in ("max_calls", "input_total", "output_total", "timeout_seconds")),
              "config.caps")
        return Caps(value["max_calls"], value["input_total"], value["output_total"],
                    _money(value["max_cost"], currency), value["timeout_seconds"])
    suite, case = caps(b["suite"]), caps(b["case"])
    per = b["per_call"]
    _shape(per, ("max_input_tokens", "max_output_tokens", "max_cost", "io_seconds"))
    _need(all(_positive(per[k]) for k in ("max_input_tokens", "max_output_tokens", "io_seconds")),
          "config.per_call")
    _shape(b["provider_plan"], ("max_concurrent", "requests_per_minute", "context_tokens", "max_completion_tokens"))
    plan = ProviderPlan(**b["provider_plan"])
    budget = Budget(suite, case, per["max_input_tokens"], per["max_output_tokens"],
                    _money(per["max_cost"], currency), per["io_seconds"], b["finish_corrections"], plan)
    _need(case.calls <= MAX_STUDY_TURNS, "config.study_trace_v1_capacity")
    budget.admission()
    # All selected cases fit the explicit suite allocation before *any*
    # dispatch. No speculative redistribution of an uncertain charge.
    with localcontext() as c:
        c.prec = 100
        _need(case.calls * case_count <= suite.calls and
              min(case.input_total, case.calls * budget.per_input) * case_count <= suite.input_total and
              min(case.output_total, case.calls * budget.per_output) * case_count <= suite.output_total and
              _amount(case.cost) * case_count <= _amount(suite.cost), "config.suite_allocation")
        _need(_amount(_cost(rates, currency, budget.per_input, budget.per_output)) <= _amount(budget.per_cost)
              <= _amount(case.cost), "config.call_cost")
    _need(case.seconds <= suite.seconds and
          case.input_total >= budget.per_input and case.output_total >= budget.per_output,
          "config.suite_deadline_or_tokens")
    if included:
        _need(suite.seconds <= 21600 and plan == CONFIRMED_CHAT_PLAN and all(_amount(m) == 0 for m in
              (suite.cost, case.cost, budget.per_cost)), "config.included_plan")
    return budget


class SuiteRateGate:
    """Serial sliding-window cap across *all* case hosts; not account-wide."""
    def __init__(self, rpm, seconds, max_calls, *, now=monotonic, wait=sleep):
        self.rpm, self.now, self.wait = rpm, now, wait
        self.max_calls = max_calls
        self.deadline = now() + seconds
        self._sent = deque()
        self.handoffs = 0

    def remaining(self):
        return max(0.0, self.deadline - self.now())

    def _prune(self, now):
        while self._sent and now - self._sent[0] >= 60:
            self._sent.popleft()

    def before_intent(self, case_remaining):
        case_deadline = self.now() + case_remaining
        while True:
            now = self.now()
            remaining = min(case_deadline, self.deadline) - now
            if remaining <= 0 or self.handoffs >= self.max_calls:
                raise AdmissionError("research.case_deadline")
            self._prune(now)
            if len(self._sent) < self.rpm:
                return
            delay = max(0, self._sent[0] + 60 - now)
            if delay >= remaining:
                raise AdmissionError("research.case_deadline")
            self.wait(delay)

    def on_handoff(self):
        # Already marked DISPATCHED in F04: no waiting or replacement call.
        now = self.now()
        self._prune(now)
        if now >= self.deadline or len(self._sent) >= self.rpm or self.handoffs >= self.max_calls:
            raise AdmissionError("research.case_deadline")
        self._sent.append(now)
        self.handoffs += 1


def _builtins():
    """Trusted built-in roster only; never load an operator-supplied source module."""
    from . import parser_study, downstream_acceptance
    return {
        **{"parser." + scenario: (
            lambda cid, s=scenario: parser_study.study_manifest_case(s, cid),
            lambda path, route, binding, s=scenario: parser_study.run_http_study(path, s, route, **binding))
           for scenario in parser_study.SCENARIOS},
        **{"downstream." + profile.name: (
            lambda cid, p=profile: downstream_acceptance.profile_manifest_entry(p, cid),
            lambda path, route, binding, p=profile: downstream_acceptance.run_profile(
                p, path, study_route=route, **binding))
           for profile in downstream_acceptance.PROFILES},
    }


def _write(directory, name, value):
    temp = directory / ("." + name + ".tmp")
    with temp.open("wb") as f:
        f.write(canonical_json(value))
        f.flush()
        os.fsync(f.fileno())
    os.replace(temp, directory/name)


def _read(directory, name):
    with (directory/name).open("rb") as f:
        data = f.read(4*1024*1024 + 1)
    _need(len(data) <= 4*1024*1024, "study.journal_size")
    return load_json(data)


def _unobserved(case, digest, run, elapsed=None, *, uncertain=True):
    proof = dict(kind="not_verified", owner_passed=False, blind_passed=False, blind_digest=None,
                 candidate_digest=None, gate_passed=None, published=False, abstention_digest=None)
    usage = dict(model_calls=0, target_model_calls=0, prerequisite_model_calls=0, settled_calls=0,
                 unsettled_calls=0, known_settled_input_tokens=0, known_settled_output_tokens=0,
                 known_reserved_input_tokens=0, known_reserved_output_tokens=0, accounting_complete=not uncertain,
                 actual_input_tokens=None if uncertain else 0, actual_output_tokens=None if uncertain else 0)
    return make_case_result(case_binding(case["profile"],digest,run,case["case_id"]),
                            status="unknown" if uncertain else "not_run", proof=proof, usage=usage, case_elapsed_ms=elapsed)


def _check_result(result, case, digest, run):
    r = validate_case_result(result)
    binding = case_binding(case["profile"],digest,run,case["case_id"])
    _need(all(r[k] == v for k,v in binding.items()), "study.binding")
    # The expected outcome is never sent to the research host. A successful
    # observed proof is scored against the preregistered control digest only.
    _need(r["status"] not in ("complete","abstained") or r["proof"]["blind_digest"] == case["blind_digest"],
          "study.blind_binding")
    _need(r["status"] != "not_run", "study.case_did_not_execute")
    return r


def _known_cost(accounting, rates, currency):
    return _cost(rates, currency, accounting["known_settled_input_tokens"],
                 accounting["known_settled_output_tokens"])


def _result_within(result, case, budget, rates, currency):
    u = result["usage"]
    return (u["model_calls"] <= case.calls and
            u["known_settled_input_tokens"] <= min(case.input_total,case.calls*budget.per_input) and
            u["known_settled_output_tokens"] <= min(case.output_total,case.calls*budget.per_output) and
            _amount(_known_cost(u,rates,currency)) <= _amount(case.cost))


def _public_summary(manifest, journal, *, interrupted=False):
    digest = manifest_digest(manifest)
    _shape(journal, ("version","run_id","manifest_digest","budget","tariff","results","active_case",
                     "status","reason","handoffs"))
    _need(journal["version"] == "ares.synthetic.study.journal/1" and journal["manifest_digest"] == digest,
          "study.journal_binding")
    cases = {r["case_id"]:r for r in manifest["cases"]}
    first = manifest["cases"][0]
    case_binding(first["profile"],digest,journal["run_id"],first["case_id"])
    results = []
    seen = set()
    for r in journal["results"]:
        cid = r["case_id"]
        _need(cid in cases and cid not in seen, "study.journal_case")
        results.append(_check_result(r,cases[cid],digest,journal["run_id"]))
        seen.add(cid)
    if journal["active_case"] is not None:
        cid = journal["active_case"]
        _need(cid in cases and cid not in seen, "study.active_case")
        results.append(_unobserved(cases[cid],digest,journal["run_id"]))
        seen.add(cid)
    if journal["status"] == "study_completed":
        _need(journal["active_case"] is None and len(seen) == len(cases),"study.incomplete_journal")
    if journal["status"] == "stopped" or interrupted:
        results.extend(_unobserved(case,digest,journal["run_id"],uncertain=False)
                       for case in manifest["cases"] if case["case_id"] not in seen)
    metrics = public_study_summary(manifest,results)
    # Costs are configured marginal linear rates, not a provider invoice.
    tr = journal["tariff"]
    _shape(tr,("currency","input_rate","output_rate","profile"))
    _need(tr["profile"] in ("owner_confirmed_included_chat","configured_linear_rates"),"study.tariff")
    for k in ("input_rate","output_rate"):
        _money(tr[k],tr["currency"])
    actual_complete = (all(r["usage"]["accounting_complete"] for r in results) and
                       (journal["status"] != "running" or interrupted))
    tin = sum(r["usage"]["known_settled_input_tokens"] for r in results)
    tout = sum(r["usage"]["known_settled_output_tokens"] for r in results)
    known = _cost((tr["input_rate"],tr["output_rate"]),tr["currency"],tin,tout)
    _need(journal["status"] in ("running","study_completed","stopped") and journal["reason"] in
          (None,"study.case_unknown","study.budget_overrun","study.suite_deadline","study.case_failed_closed"),
          "study.journal_status")
    _need(type(journal["handoffs"]) is int and 0 <= journal["handoffs"] <= MAX_INT, "study.handoffs")
    # An active marker means the process did not produce complete accounting.
    stopped = interrupted and journal["status"] == "running"
    return {"version":"ares.synthetic.study.public/1","run_id":journal["run_id"],"manifest_digest":digest,
            "status":"stopped" if stopped else journal["status"],
            "reason":("study.case_unknown" if journal["active_case"] else "study.case_failed_closed") if stopped else journal["reason"],
            "known_http_handoffs":journal["handoffs"],
            "accounting":{"profile":tr["profile"],"known_settled_subtotal":known,
                          "complete":actual_complete, "confirmed_cost":known if actual_complete else None},
            "metrics":metrics}


def conduct(directory, names, budget, config, *, credential, included, owner_key, owner_fingerprint,
            builtins=None, route_factory=None, now=monotonic, wait=sleep):
    """Serial trusted composition. Injection hooks are Python test ports only."""
    if builtins is None:
        builtins = _builtins()
    if route_factory is None:
        from .study_route import StudyRoute
        route_factory = StudyRoute
    rows = [builtins[name][0](str(uuid4())) for name in names]
    manifest = validate_manifest({"version":MANIFEST_VERSION,"cases":rows})
    _need([c["profile"] for c in manifest["cases"]] == list(names), "study.roster_mismatch")
    digest, run = manifest_digest(manifest), str(uuid4())
    d = Path(directory).resolve()
    try:
        d.mkdir(mode=0o700, parents=False, exist_ok=False)
    except OSError:
        raise StudyStop("config.new_private_state_directory_required") from None
    (d/"cases").mkdir(mode=0o700)
    _write(d,_MANIFEST,manifest)  # frozen before constructing any provider
    if owner_key is not None:
        _write(d,MANIFEST_OWNER_FILE,seal_study_manifest(manifest,owner_key,owner_fingerprint))
    rates, currency = (config.input_rate,config.output_rate), config.currency
    journal = {"version":"ares.synthetic.study.journal/1","run_id":run,"manifest_digest":digest,
               "budget":budget.public(),"tariff":{"currency":currency,"input_rate":rates[0],"output_rate":rates[1],
                          "profile":"owner_confirmed_included_chat" if included else "configured_linear_rates"},
               "results":[],"active_case":None,"status":"running","reason":None,"handoffs":0}
    gate = SuiteRateGate(budget.plan.requests_per_minute,budget.suite.seconds,budget.suite.calls,now=now,wait=wait)
    def snapshot():
        journal["handoffs"] = gate.handoffs
        _write(d,_JOURNAL,journal)
        _write(d,_PUBLIC,_public_summary(manifest,journal))
    def stop(code):
        journal.update(status="stopped",reason=code)
        snapshot()
    snapshot()
    for case in manifest["cases"]:
        seconds = min(budget.case.seconds,int(gate.remaining()))
        if seconds < 1:
            stop("study.suite_deadline")
            break
        cid = case["case_id"]
        journal["active_case"] = cid
        snapshot()  # crash after this boundary is UNKNOWN, never a missing/not-run denominator.
        case_start = now()
        before = gate.handoffs
        try:
            admission = budget.admission(seconds)
            effective_config = replace(config,timeout_seconds=admission.io_timeout_seconds)
            route = route_factory(config=effective_config, admission=admission, allowed_endpoint=config.endpoint,
                         max_cost=budget.case.cost, max_call_cost=budget.per_cost, max_input_total=budget.case.input_total,
                         max_output_total=budget.case.output_total, synthetic_authorized=True,
                         customer_authorized=config.payer == "customer", included_plan_authorized=included,
                         owner_public_key=owner_key, owner_fingerprint=owner_fingerprint,
                         credential=credential, run_rate_gate=gate)
            binding = {"run_id":run,"case_id":cid,"manifest_digest":digest,"attempt":1}
            private = builtins[case["profile"]][1](d/"cases"/cid,route,binding)
            # Parser and downstream reports may include private detail; retain
            # only their exact versioned study case result, never the report.
            r = _check_result(private.get("case_result",private.get("study_case")),case,digest,run)
            u = r["usage"]
            _need(gate.handoffs-before <= u["model_calls"] and
                  (not u["accounting_complete"] or gate.handoffs-before == u["settled_calls"]),
                  "study.handoff_accounting")
        except Exception:
            elapsed = min(86_400_000,max(0,int((now()-case_start)*1000)))
            r = _unobserved(case,digest,run,elapsed)
            journal["results"].append(r)
            journal["active_case"] = None
            stop("study.case_failed_closed")
            break
        journal["results"].append(r)
        journal["active_case"] = None
        snapshot()
        if r["status"] == "unknown" or not r["usage"]["accounting_complete"]:
            stop("study.case_unknown")
            break
        if not _result_within(r,budget.case,budget,rates,currency):
            stop("study.budget_overrun")
            break
        # A known wrong or honestly deferred hypothesis is data, not reason to
        # silently substitute a different case or rerun this one.
    else:
        journal["status"] = "study_completed"
        snapshot()
    return _public_summary(manifest,journal)


def prepare_upload(source,destination,fingerprint):
    """Never copy a private directory, manifest, journal, database or raw report."""
    from .study_trace import prepare_study_upload
    s,d = Path(source).resolve(),Path(destination).resolve()
    m = validate_manifest(_read(s,_MANIFEST))
    j = _read(s,_JOURNAL)
    report = _public_summary(m,j,interrupted=True)
    d.mkdir(mode=0o700,exist_ok=False)
    manifest_status = "not_configured"
    if fingerprint is not None:
        try:
            prepare_manifest_upload(s,d,fingerprint,expected_digest=report["manifest_digest"])
            manifest_status = "encrypted_manifest_validated"
        except Exception:
            manifest_status = "encrypted_manifest_unavailable_or_invalid"
    available = []
    recorded = {r["case_id"]:r for r in j["results"]}
    task_ids, call_ids = set(), set()
    for case in m["cases"]:
        cid = case["case_id"]
        path = s/"cases"/cid
        status = "not_run"
        if path.exists():
            try:
                # Never leave a partially validated artifact or a conflicting
                # trace within the actual upload directory.
                with TemporaryDirectory(prefix="study-verify-",dir=d.parent) as temp:
                    verified = Path(temp)/"verified"
                    encrypted = prepare_study_upload(path,verified,fingerprint,manifest_digest=report["manifest_digest"],
                                                     case_id=cid,run_id=report["run_id"],allow_public_only=True)
                    trace = _read(verified,"trace-public.json")
                    [observed] = results_from_public_traces(m,[trace])
                    prior = recorded.get(cid)
                    _need(prior is None or prior["status"] == "unknown" or observed == prior,
                          "study.trace_result_conflict")
                    tids = {t["task_id"] for t in trace["tasks"] if "task_id" in t}
                    calls = {r["call_id"] for t in trace["tasks"] for r in t["turns"] if "call_id" in r}
                    _need(not (task_ids & tids or call_ids & calls),"study.overlapping_traces")
                    os.replace(verified,d/cid)
                    task_ids.update(tids)
                    call_ids.update(calls)
                status = "validated_public_and_encrypted" if encrypted else "validated_public_only"
            except Exception:
                status = "trace_unavailable_or_invalid"
        elif cid == j["active_case"] or any(r["case_id"] == cid for r in j["results"]):
            status = "trace_unavailable_or_invalid"
        available.append({"case_id":cid,"status":status})
    _write(d,_PUBLIC,{**report,"trace_availability":available,"owner_manifest":manifest_status})
    return {"status":"prepared","cases":len(available)}


class _Cli(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2,"Invalid arguments. Use --help; no credentials on the command line.\n")


def _config(args):
    included = args.github_confirmed_chat_plan
    if included:
        _need(all(os.getenv(k) == v for k,v in _GH.items()) and not args.allow_loopback_http and
              all(getattr(args,n) is None for n in ("endpoint","model","route","payer","currency","input_rate","output_rate")),
              "config.included_plan_not_authorized")
        base,model = os.getenv("ARES_APPROVED_CHAT_BASE_URL"),os.getenv("ARES_APPROVED_CHAT_MODEL")
        _need(base and model and base.startswith("https://"),"config.included_route_missing")
        endpoint,route,payer,currency,rates = base.rstrip("/")+"/chat/completions","customer_provider","customer","RUB",("0","0")
    else:
        required = (args.endpoint,args.model,args.route,args.payer,args.currency,args.input_rate,args.output_rate)
        _need(all(x is not None for x in required),"config.explicit_route")
        endpoint,model,route,payer,currency,rates = args.endpoint,args.model,args.route,args.payer,args.currency,(args.input_rate,args.output_rate)
        _need(payer != "customer" or args.confirm_customer_use is True,"config.customer_authorization")
        _need(route == "customer_local" or all(_amount(_money(v,currency)) > 0 for v in rates),"config.explicit_prices")
    names = selection(args.profiles,args.repetitions)
    for rate in rates:
        _money(rate,currency)
    budget = parse_budget(args.budget_json,case_count=len(names),currency=currency,rates=rates,included=included)
    from .research_gateway import ResearchProviderConfig
    config = ResearchProviderConfig(endpoint,model,KEY_ENV,route,payer,currency,*rates,budget.io_seconds,args.allow_loopback_http)
    u = urlsplit(config.endpoint)
    _need(not config.allow_loopback_http or (u.scheme == "http" and u.hostname in {"127.0.0.1","::1"}),
          "config.loopback_only")
    _need(config.route_kind != "customer_local" or u.hostname in {"127.0.0.1","::1"},"config.local_route_only")
    _need(args.state_dir is not None,"config.private_state_required")
    _need((args.trace_public_key is None) == (args.trace_key_sha256 is None) and
          (not included or args.trace_public_key is not None),"config.trace_recipient")
    pem = None
    if args.trace_public_key is not None:
        with args.trace_public_key.open("rb") as f:
            pem = f.read(4097)
        validate_recipient(pem,args.trace_key_sha256)
    return names,budget,config,pem


def main(argv=None):
    cli = _Cli(description=__doc__,allow_abbrev=False)
    cli.add_argument("--execute",action="store_true",help="authorize this explicit built-in synthetic study")
    cli.add_argument("--profiles",help="comma-separated registered profile IDs")
    cli.add_argument("--repetitions",type=int,help="explicit repeats per selected profile")
    cli.add_argument("--budget-json",help="exact numeric/money suite, case, per-call and provider plan configuration")
    cli.add_argument("--state-dir",type=Path,help="new private suite directory")
    cli.add_argument("--github-confirmed-chat-plan",action="store_true")
    cli.add_argument("--endpoint")
    cli.add_argument("--model")
    cli.add_argument("--route",choices=("community_hosted","customer_provider","customer_local"))
    cli.add_argument("--payer",choices=("ares","customer"))
    cli.add_argument("--currency")
    cli.add_argument("--input-rate")
    cli.add_argument("--output-rate")
    cli.add_argument("--confirm-customer-use",action="store_true")
    cli.add_argument("--allow-loopback-http",action="store_true",help="test-only numeric loopback")
    cli.add_argument("--trace-public-key",type=Path)
    cli.add_argument("--trace-key-sha256")
    cli.add_argument("--prepare-upload",type=Path,help="local trace validation, no model or credential access")
    cli.add_argument("--destination",type=Path)
    args = cli.parse_args(argv)
    if args.prepare_upload is not None:
        try:
            _need(not args.execute and args.destination is not None and args.trace_key_sha256,"config.upload")
            report = prepare_upload(args.prepare_upload,args.destination,args.trace_key_sha256)
            print(json.dumps(report,sort_keys=True,separators=(",",":")))
            return 0
        except Exception:
            print('{"status":"stopped","reason":"study.upload_not_verified"}')
            return 1
    if not args.execute:
        print('{"status":"no_network","http_handoffs":0}')
        return 0
    secret = [None]
    try:
        names,budget,config,pem = _config(args)
        secret[0] = os.environ.pop(KEY_ENV,None)
        _need(secret[0] and len(secret[0]) <= 4096 and all(33 <= ord(c) <= 126 for c in secret[0]),
              "config.key_missing_or_invalid")
        # This dedicated process keeps the one explicit credential in memory.
        # No other shell credential is available to a child, tool or provider.
        root = os.environ.get("SYSTEMROOT") if os.name == "nt" else None
        os.environ.clear()
        os.environ.update(PATH=os.defpath,LANG="C.UTF-8",LC_ALL="C.UTF-8")
        if root:
            os.environ["SYSTEMROOT"] = root
        report = conduct(args.state_dir,names,budget,config,credential=lambda:secret[0],
                         included=args.github_confirmed_chat_plan,owner_key=pem,owner_fingerprint=args.trace_key_sha256)
        print(json.dumps(report,sort_keys=True,separators=(",",":")))
        return 0 if report["status"] == "study_completed" else 1
    except StudyStop as exc:
        print(json.dumps({"status":"stopped","reason":str(exc)},sort_keys=True,separators=(",",":")))
        return 1
    except Exception:
        print('{"status":"stopped","reason":"study.closed_or_unverified"}')
        return 1
    finally:
        secret[0] = None


if __name__ == "__main__":
    raise SystemExit(main())
