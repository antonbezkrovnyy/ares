"""K01–K06: a local synthetic knowledge/research pilot, never a provider benchmark.

One unknown JSON family under an existing KV source. A scripted producer sees
real, bounded tool observations; independent owner gates and Rust evaluate the
results. The runtime never contacts the control plane or the producer.
"""
from __future__ import annotations

import argparse
import asyncio
from contextlib import ExitStack, contextmanager
from copy import deepcopy
from dataclasses import dataclass
import json
import multiprocessing
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Callable
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from .bundle_registry import BundleRegistry
from .contracts import canonical_json, content_digest, digest_bytes, load_json
from .domains import SOURCE, baseline_examples, baseline_record, baseline_rules, demo_scope, ref
from .domains.pipeline import normalize, parse
from .downstream_research import DownstreamResearchDomain, document_cases, document_catalog, document_rule, verify_staged
from .engine import AgentEngine
from .engine_types import Access, Limits as EngineLimits
from .f07_pilot import RustRuntime, runtime_binary
from .gateway import Limits as GatewayLimits, ModelGateway, RoutePolicy
from .knowledge_registry import KnowledgeRegistry
from .knowledge_search import KnowledgeSearch
from .orchestration import LocalWorkflow
from .parser_controls import parser_publication_gate
from .parser_research import ParserResearchDomain
from .research_gateway import ResearchBridge, ResearchScriptProvider
from .research_material import ResearchMaterial
from .research_reconcile import ResearchReconciler, TaskPlan
from .runtime_flow import RuntimeFlow
from .scheduler import Scheduler
from .state import SQLiteStateStore
from .temporal_adapter import ActivityBackend, Binding

_DOMAINS = ("parser", "normalization", "taxonomy")
_KEYS = ("timestamp", "user", "op", "object", "bytes")
_RULE = "archive.access.parser"
_TAG = "synthetic.audit"


def _uid():
    return str(uuid4())


def _require(ok, code):
    if not ok:
        raise RuntimeError("k06.acceptance." + code)


def _row(**overrides):
    return {"family": "archive-read", "timestamp": "2026-09-11T12:00:00+02:00",
            "user": "doc-user", "op": "read", "object": "doc-12", "bytes": "2048", **overrides}


def _wire(row):
    return canonical_json(row).decode()


def _captures(row, prefix):
    return {k: {"state": "present", "path": prefix + k, "value": row[k]} if k in row
            else {"state": "missing", "path": prefix + k} for k in _KEYS}


def _parser_suite(kv=False):
    """Owner answer keys computed from declared fixture fields, never from a candidate."""
    def as_wire(row):
        return baseline_record(**{k: row.get(k) for k in _KEYS}) if kv else _wire(row)
    def yes(case, category, row):
        return {"id": case, "category": category, "raw": as_wire(row),
                "expected": {"outcome": "unique_match", "captures": _captures(row, "token:" if kv else "/"),
                             "residual": ""}}
    rows = [yes("ordinary", "positive", _row(user="check-user", bytes="30")),
            yes("zero", "boundary", _row(bytes="0")),
            yes("missing-optional", "boundary", {k: v for k, v in _row().items() if k != "user"})]
    for name, raw in (("unstructured", "no supported record"), ("trailing", as_wire(_row()) + " trailing")):
        rows.append({"id": name, "category": "negative", "raw": raw,
                     "expected": {"outcome": "unknown_format", "captures": None, "residual": raw}})
    if not kv:
        bad = _wire(_row(family="archive-other"))
        rows.append({"id": "other-family", "category": "negative", "raw": bad,
                     "expected": {"outcome": "unknown_format", "captures": None, "residual": bad}})
    return rows


def _complete(row):
    # All fixture rows here declare the same timestamp. Do not compute this
    # expectation from the behavior of a learned parser or normalization.
    return {"outcome": "complete", "diagnostics": [],
            "core": {"class": "document.read", "event_time": "2026-09-11T10:00:00Z",
                     "action": "read", "subject": row["user"], "object": row["object"]},
            "modules": [{"id": "document", "version": "1.0.0", "fields": {"size": int(row["bytes"])}}]}


def _runtime_suite(scope):
    def failed(outcome, *why):
        return {"outcome": outcome, "diagnostics": list(why)}
    row = _row(user="release-check", bytes="2053")
    zero = _row(user="boundary-check", bytes="0")
    rows = [("ok", "positive", row, _complete(row)), ("zero", "boundary", zero, _complete(zero)),
            ("family", "negative", _row(family="neither"), failed("unknown_format", "parser.no_match")),
            ("bad-size", "negative", _row(bytes="wrong"), failed("normalization_error", "normalization.size_bytes.invalid")),
            ("missing", "negative", {k: v for k, v in row.items() if k != "user"},
             failed("taxonomy_error", "normalization.actor.missing", "taxonomy.missing_capability")),
            ("other-action", "negative", _row(op="list"), failed("taxonomy_error", "taxonomy.no_class"))]
    return [{"id": "archive-" + name, "category": cat, "raw": _wire(obj), "source": SOURCE, "scope": scope,
             "observation_id": str(UUID(int=8110 + index, version=4)), "expected": expected}
            for index, (name, cat, obj, expected) in enumerate(rows)]


class _PilotGate:
    """Independent host registry policy for this declared synthetic installation only."""

    def __init__(self):
        self.trusted = []
        self.assets = document_catalog()

    def _template(self, rec):
        r = rec["ref"]
        return any(all(r.get(k) == spec[k] for k in ("domain", "kind", "id", "version"))
                   and rec["content"] == spec["content"] for spec in self.assets)

    def __call__(self, ctx):
        c = ctx["candidate"]
        checks = dict.fromkeys(("positive", "negative", "boundary", "regression"), False)
        if c["ref"]["kind"] != "rule":
            # A provisioned teaching vocabulary is an explicit allowlisted data
            # dependency, not a generated capability, classifier, or code plugin.
            wrong = deepcopy(c)
            wrong["content"]["format"] = "unrecognized"
            missing = {**c, "content": {}}
            checks.update(positive=self._template(c), negative=not self._template(wrong),
                          boundary=not self._template(missing), regression=not ctx["impacted"] and ctx["previous"] is None)
        elif c["ref"]["domain"] == "parser":
            return parser_publication_gate(ctx, trusted_controls=self.trusted)
        else:
            return verify_staged(ctx, trusted_controls=self.trusted)
        return {"passed": all(checks.values()), "validator": "k06.synthetic-owner.v1", "policy": "local.private.v1",
                "checks": checks}


def _parser_controls(writer, gate, target, cases):
    receipt = writer.record_evidence("controls." + target, kind="controls", content={"target": target, "cases": cases},
                                     operation_id="freeze." + target)
    gate.trusted.append(receipt)
    return receipt


def _publish_parser(writer, publisher, rule, proof):
    staged = writer.stage(kind="rule", id=rule["id"], version=rule["version"],
                          title=rule["id"], description="Synthetic source " + SOURCE,
                          tags=[_TAG], content=rule, evidence=[proof], operation_id="stage." + rule["id"])
    return publisher.publish(staged, expected_head=None, operation_id="publish." + rule["id"])


class _StageView:
    """Only a trusted owner creates this partial view for F05's stage ports. Not an IR bundle."""
    def __init__(self, parser, normalizer=None):
        self.parser, self.normalizer = parser, normalizer

    def to_dict(self):
        return {"parsers": [deepcopy(self.parser)], "normalizers": [deepcopy(self.normalizer)] if self.normalizer else [],
                "taxonomies": []}

    def observe(self, obj):
        p = parse(self, _wire(obj), SOURCE)
        return normalize(self, p) if self.normalizer else p


class _Policy:
    """Synthetic worker scoped to this exact task, owner, dependency references and tools."""
    def __init__(self, task_ref, worker, gateway_actor, route, domain):
        self.task_ref, self.worker, self.route = task_ref, worker, route
        self.owner, self.gateway_actor = domain.descriptor.domain_id, gateway_actor
        self.permissions = {"task.run", "task.finish", "domain.find", "domain.validate", "model.call",
                            "evidence.read", "effect.readback"}
        for t in domain.descriptor.tools:
            self.permissions.update((*t.permissions, "tool." + t.effect_class))
        self.ref = {"entity": {"kind": "policy", "id": _uid(), "scope": task_ref["scope"]},
                    "revision": 1, "content_digest": content_digest({"task": task_ref, "worker": worker,
                    "gateway_actor": gateway_actor, "route": route, "permissions": sorted(self.permissions)})}

    def authorize(self, *, task, principal_id, action, refs):
        # F03 runs as an appointed worker; F04 independently reauthorizes its
        # own service principal before projecting material/dispatching a turn.
        if (principal_id not in (self.worker, self.gateway_actor) or task["task_id"] != self.task_ref["id"]
                or task["scope"] != self.task_ref["scope"] or task["owner_domain"] != self.owner
                or action not in self.permissions or any(r["entity"]["scope"] != task["scope"] for r in refs)):
            return None
        return Access(deepcopy(self.ref), "worker" if principal_id == self.worker else "owner",
                      frozenset(self.permissions), frozenset({"local"}))


def _tool(owner, name, **args):
    return {"action": "tool", "tool_id": owner + "." + name, "args": args}


@dataclass(frozen=True)
class _PublicDescriptor:
    domain_id: str


@dataclass(frozen=True)
class _TeachingTarget:
    """No session, controls, validator or private domain accessor."""
    descriptor: _PublicDescriptor
    rule_id: str
    version: str


def _producer(target, calls):
    """Finite scripted decision-maker, *not* an LLM or a generic authoring algorithm."""
    owner = target.descriptor.domain_id
    def decide(view):
        history = view["history"]
        calls.append((view["task_id"], owner))
        if owner == "parser":
            def propose():
                probe = next(item for item in history if item.get("tool_id") == "parser.probe")
                source = probe["observation"]["material"]
                observed = load_json(source["sample"])
                contract = source["owner_contract"]
                # Derive the hypothesis from the probed local record and the
                # declared synthetic source interface, not from the gate's controls.
                discriminator = contract["discriminator"]
                _require(set(observed) == set(_KEYS) | {discriminator}, "synthetic_input")
                rule = {"format": "ares.parser/1.0.0", "id": target.rule_id, "version": target.version, "source": SOURCE,
                        "capture_schema": "1.0.0", "codec": probe["observation"]["data"]["format"],
                        "discriminators": {discriminator: observed[discriminator]}, "max_bytes": 4096,
                        "captures": [{"name": k, "key": k, "required": k not in contract["optional"]}
                                     for k in _KEYS]}
                return {"action": "propose", "tool_id": "parser.draft", "args": {"slot": 0}, "rule": rule}
            seq = [lambda: _tool(owner, "search", mode="source"), lambda: _tool(owner, "read", slot=0),
                   lambda: _tool(owner, "run", target="catalog", slot=0, sample=0),
                   lambda: _tool(owner, "probe", sample=0), propose,
                   lambda: _tool(owner, "run", target="draft", slot=0, sample=0),
                   lambda: _tool(owner, "evaluate", target="draft", slot=0)]
        else:
            def observed(tool):
                return next(h["observation"]["material"] for h in history if h.get("tool_id") == owner + "." + tool)
            seq = [lambda: _tool(owner, "search", kind="dictionary"), lambda: _tool(owner, "catalog"),
                   lambda: _tool(owner, "inspect"),
                   lambda: {"action": "propose", "tool_id": owner + ".draft", "args": {"slot": 0},
                            "rule": document_rule(target, inspect=observed("inspect"), catalog=observed("catalog"))},
                   lambda: _tool(owner, "preview", slot=0),
                   lambda: _tool(owner, "test", slot=0), lambda: _tool(owner, "stage", slot=0)]
        if len(history) < len(seq):
            return seq[len(history)]()
        _require(len(history) == len(seq) and history[-1].get("observation", {}).get("status") in
                 ("success", "confirmed", "succeeded"), "observed_step")
        return {"action": "finish", "slot": 0}
    return decide


def _drive(backend, task_ref):
    """Run actual activities locally. No server, SDK retry or network is implied."""
    for _ in range(16):
        observed = backend.observe(task_ref)
        if observed["state"] == "READY":
            backend.admit({"task_ref": task_ref, "revision": observed["revision"], "attempt_id": _uid(),
                           "operation_id": _uid()})
        elif observed["runnable"]:
            receipt = backend.tick({"task_ref": task_ref, "revision": observed["revision"], "epoch": observed["epoch"],
                                    "attempt_id": observed["attempt_id"], "operation_id": _uid()})
            _require(receipt == "completed", "uncertain_activity")
        else:
            return observed["state"]
    raise RuntimeError("k06.acceptance.tick_limit")


async def _drive_temporal(backend, task_ref, address):
    """Optional real Temporal signal/start + worker; only host-controlled local smoke services."""
    from concurrent.futures import ThreadPoolExecutor
    from temporalio.client import Client
    from temporalio.worker import Worker
    from .temporal_workflow import ResearchWorkflow, TemporalActivities, notify_task
    _require(address == "temporal:7233" or address.startswith(("127.0.0.1:", "localhost:")),
             "local_temporal_only")
    client = await Client.connect(address)
    activities = TemporalActivities(backend)
    queue = "ares-k06-" + _uid()
    with ThreadPoolExecutor(max_workers=2) as pool:
        async with Worker(client, task_queue=queue, workflows=[ResearchWorkflow],
                          activities=[activities.observe, activities.admit, activities.tick, activities.tick_status],
                          activity_executor=pool):
            handle = await notify_task(client, task_ref, task_queue=queue)
            try:
                result = await asyncio.wait_for(handle.result(), timeout=90)
                return result["state"]
            except (asyncio.TimeoutError, TimeoutError):
                await handle.cancel()
                raise RuntimeError("k06.acceptance.workflow_timeout") from None


@contextmanager
def _pg_profiles(dsn):
    """Create fresh, individually owned schemas in an explicitly selected smoke DB."""
    import psycopg
    from psycopg import sql
    from .knowledge_registry import migrate_knowledge_postgres
    from .postgres import migrate_postgres
    u = urlsplit(dsn)
    _require(u.scheme == "postgresql" and not u.query and not u.fragment and
             (u.hostname in ("127.0.0.1", "localhost") or
              (u.hostname == "postgres" and u.username == "ares" and u.path == "/ares")),
             "local_postgres_only")
    suffix = uuid4().hex
    state, registry = "k06_state_" + suffix, "k06_registry_" + suffix
    # No IF NOT EXISTS here: we never claim or drop an already existing schema.
    with psycopg.connect(dsn) as db:
        for name in (state, registry):
            db.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(name)))
    try:
        migrate_postgres(dsn, schema=state)
        migrate_knowledge_postgres(dsn, schema=registry)
        yield state, registry
    finally:
        with psycopg.connect(dsn) as db:
            for name in (state, registry):
                db.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(name)))


def _consume_known(binary, d, scope, raw, sender):
    """Fresh process, only read-only admitted bundles + local intake and Rust."""
    try:
        runtime = RustRuntime(Path(binary))
        bundles = BundleRegistry(d / "bundles.db", gate=None, mode="read_export")
        def evaluate(pin, row, sc, source, obs):
            return runtime.evaluate(bundles.artifact(pin), [{"raw": row, "scope": sc, "source": source,
                                                            "observation_id": obs}])[0]
        with RuntimeFlow(d / "flow.db", d / "events", bundles.pin, evaluate) as flow:
            second = flow.ingest(scope, SOURCE, _uid(), 0, raw)
            sender.send_bytes(canonical_json(second))
    finally:
        sender.close()


def _fresh_runtime(binary, d, scope, obj):
    ctx = multiprocessing.get_context("spawn")
    receive, send = ctx.Pipe(duplex=False)
    proc = ctx.Process(target=_consume_known, args=(str(binary), d, scope, _wire(obj), send))
    proc.start()
    send.close()
    try:
        _require(receive.poll(30), "fresh_runtime_timeout")
        record = load_json(receive.recv_bytes(maxlength=16_384))
        proc.join(timeout=5)
        _require(proc.exitcode == 0, "fresh_runtime_failed")
        return record
    finally:
        receive.close()
        if proc.is_alive():
            proc.terminate()
            proc.join()
        proc.close()


def _scripted_host(owner, scheduler, material, store, max_scripted_calls, temporal_address):
    """K06's only decision producer. No HTTP capability, endpoint, credential or fallback."""
    scope = owner.scope
    calls, deciders = [], {}
    provider = ResearchScriptProvider(material, lambda view: deciders[view["task_id"]](view))
    gw = ModelGateway(owner, scheduler, providers={"research": provider}, context_access=provider.access,
                      platform_admin=True)
    limits = GatewayLimits(1, max_scripted_calls, 2_500_000, 130_000, {"currency": "USD", "amount": "0"})
    for dimension, key in (("provider", "research"), ("tenant", scope["tenant_id"]), ("payer", "ares")):
        gw.set_limits(dimension, key, limits)
    workflow = LocalWorkflow(owner, scheduler, gw)
    reports = []
    def research(task, domain):
        tid, name = task["task_id"], domain.descriptor.domain_id
        _require(task["state"] == "READY", "task_not_ready")
        worker_id = _uid()
        worker = store.session(scope, worker_id, roles=("worker", "domain"), domain=name)
        task_ref = {"kind": "task", "id": tid, "scope": scope}
        local_limits = GatewayLimits(1, 12, 1_000_000, 30_000, {"currency": "USD", "amount": "0"})
        route = gw.install_route(RoutePolicy(_uid(), name, "research", provider.config.model,
                   provider.config.route_kind, provider.config.payer, ("synthetic",), local_limits))
        material.authorize_task(task_ref, route, name, synthetic_authorized=True,
                                research_id=task["trigger_ref"]["entity"]["id"])
        policy = _Policy(task_ref, worker_id, owner.principal_id, route, domain)
        target = _TeachingTarget(_PublicDescriptor(name), _RULE if name == "parser" else domain.rule_id, "1.0.0")
        deciders[tid] = _producer(target, calls)
        def engine_for(current, admission):
            _require(current["task_id"] == tid, "unexpected_binding")
            bridge = ResearchBridge(workflow, material, domain, admission, route, provider, policy=policy)
            return AgentEngine(worker, domain, bridge, policy=policy,
                               limits=EngineLimits(max_model_calls=12, max_tool_calls=16, context_results=16))
        @contextmanager
        def binding(t):
            _require(t == task_ref, "scope_denied")
            yield Binding(workflow, engine_for, worker_id)
        backend = ActivityBackend(binding)
        state = (_drive(backend, task_ref) if temporal_address is None else
                 asyncio.run(_drive_temporal(backend, task_ref, temporal_address)))
        _require(state == "SUCCEEDED", name + "." + state)
        cp = owner.get_checkpoint(tid)["checkpoint"]
        _require(not owner.list_pending_effects(tid), "unsettled_effect")
        ledger = workflow.reconcile(tid)["calls"]
        _require(len(ledger) == cp["model_calls"] == sum(t == tid for t, _ in calls)
                 and cp["model_calls"] > 0 and all(c["state"] == "settled" for c in ledger), "settled_calls")
        reports.append({"task_id": tid, "domain": name, "state": state, "scripted_calls": cp["model_calls"],
                        "tool_calls": cp["tool_calls"], "unsettled_effects": 0})
        return owner.get_task(tid)
    return _ResearchHost(workflow, research, reports, lambda: len(calls), deciders.clear,
                         lambda: {"model": "local-script-not-a-model", "external_model_calls": 0})


@dataclass
class _ResearchHost:
    """Trusted in-process composition boundary. None of these ports are available to the model."""
    workflow: LocalWorkflow
    research: Callable
    reports: list
    call_count: Callable
    disable: Callable
    model_report: Callable


def run(binary, directory, *, temporal_address=None, postgres_dsn=None, max_scripted_calls=48):
    """Public K06 entry point is unconditionally offline with respect to model providers."""
    _require(type(max_scripted_calls) is int and 0 <= max_scripted_calls <= 48, "invalid_call_budget")
    def factory(owner, scheduler, material, store):
        return _scripted_host(owner, scheduler, material, store, max_scripted_calls, temporal_address)
    report = _exercise_synthetic(binary, directory, research_factory=factory, activate=True,
                                 mode="synthetic-knowledge-loop", temporal_address=temporal_address,
                                 postgres_dsn=postgres_dsn)
    (Path(directory) / "report.json").write_bytes(canonical_json(report))
    return report


def _exercise_synthetic(binary, directory, *, research_factory, activate, mode,
                        milestone=lambda name, value: None, temporal_address=None, postgres_dsn=None):
    """The same fixed teaching input, frozen controls, owner gates and runtime for K06/K07.

    This trusted API accepts a host factory, never model-supplied or external input. Changing
    the decision producer cannot alter the bootstrap, gate, source, replay or reuse criteria.
    """
    d = Path(directory).resolve()
    d.mkdir(mode=0o700, parents=True, exist_ok=False)
    runtime, scope = RustRuntime(Path(binary)), demo_scope()
    gate = _PilotGate()
    with ExitStack() as stack:
        if postgres_dsn is not None:
            from .knowledge_registry import PostgreSQLKnowledgeRegistry
            from .postgres import PostgreSQLStateStore
            sdb, kdb = stack.enter_context(_pg_profiles(postgres_dsn))
            registry = PostgreSQLKnowledgeRegistry(postgres_dsn, schema=kdb, gate=gate)
            def state_store():
                return PostgreSQLStateStore(postgres_dsn, schema=sdb)
        else:
            registry = KnowledgeRegistry(d / "knowledge.db", gate=gate)
            def state_store():
                return SQLiteStateStore(d / "state.db")
        stack.callback(registry.close)
        def session(owner, role):
            return registry.session(scope, _uid(), roles=(role,), domain=owner)
        writers = {o: session(o, "researcher") for o in _DOMAINS}
        pubs = {o: session(o, "publisher") for o in _DOMAINS}
        reader = session("parser", "auditor")
        baseline = baseline_rules()
        rule0 = baseline.to_dict()["parsers"][0]
        p0proof = _parser_controls(writers["parser"], gate, rule0["id"], _parser_suite(kv=True))
        p0 = _publish_parser(writers["parser"], pubs["parser"], rule0, p0proof)
        semantic = {o: [] for o in _DOMAINS}
        for spec in gate.assets:
            s = deepcopy(spec)
            owner = s.pop("domain")
            staged = writers[owner].stage(**s, operation_id="stage." + s["id"])
            semantic[owner].append(pubs[owner].publish(staged, operation_id="publish." + s["id"]))
        # Preexisting F05/F07 V2 KV teaching bundle. New JSON rules below are not copied from it.
        bundles = BundleRegistry(d / "bundles.db", runtime.gate)
        controls0 = baseline_examples()
        baseline_suite = bundles.freeze_examples(scope, SOURCE, controls0)
        first = bundles.admit(scope, SOURCE, baseline, baseline_suite)
        bundles.activate(scope, SOURCE, first["bundle_id"], None, _uid())
        milestone("baseline", first["bundle_id"])
        def evaluate(pin, row, sc, source, obs):
            return runtime.evaluate(bundles.artifact(pin), [{"raw": row, "scope": sc, "source": source,
                                                            "observation_id": obs}])[0]
        flow = stack.enter_context(RuntimeFlow(d / "flow.db", d / "events", bundles.pin, evaluate))
        store = stack.enter_context(state_store())
        owner = store.session(scope, _uid())
        reconcile = ResearchReconciler(owner, flow)
        material = stack.enter_context(ResearchMaterial(d / "turns.db", scope))
        scheduler = Scheduler(owner, {"research": 1})
        host = research_factory(owner, scheduler, material, store)
        workflow, research = host.workflow, host.research
        def ready(task):
            return owner.transition_task(task["task_id"], "READY", expected_revision=task["revision"], operation_id=_uid())

        upload, raw = _uid(), _wire(_row())
        initial = flow.ingest(scope, SOURCE, upload, 0, raw)
        _require(initial["outcome"] == "unknown_format" and flow.history(scope, initial["observation_id"])[0]["event"] is None,
                 "runtime_unknown")
        # Freeze release controls before any model call or candidate exists.
        p_cases = _parser_suite()
        p_proof = _parser_controls(writers["parser"], gate, _RULE, p_cases)
        frozen_full = bundles.freeze_examples(scope, SOURCE, controls0 + _runtime_suite(scope))
        def parser_for(sample):
            return ParserResearchDomain(scope, source=SOURCE, rule_id=_RULE, training=[sample], controls=p_cases,
                    catalog=writers["parser"], competing_rules=[rule0], store_path=d / "parser.db", search_tags=[_TAG],
                    synthetic_authorized=True, model_catalog_refs=[p0],
                    owner_contract={"discriminator": "family", "optional": ["user"]})
        # During first registration the trusted setup accepts only this exact public, synthetic
        # teaching input. The worker then reopens using material explicitly authorized from F07.
        provisional = parser_for(raw)
        try:
            plan = TaskPlan.for_domain(provisional)
        finally:
            provisional.close()
        [signal] = reconcile.collect(SOURCE, task_plan=lambda origin, name: plan if
                        name == "parser" and origin["input_digest"] == digest_bytes(raw.encode()) else None)
        _require(not reconcile.collect(SOURCE), "cursor_reuse")
        duplicate = flow.ingest(scope, SOURCE, upload, 0, raw)
        _require(duplicate["duplicate"] and duplicate["observation_id"] == initial["observation_id"], "redelivery")
        sample = reconcile.read_input(initial["observation_id"], 1,
                    authorize_material=lambda s: s["feedback_ref"] == signal["feedback_ref"] and s["source"] == SOURCE)
        p_domain = parser_for(sample)
        stack.callback(p_domain.close)
        fid, ptid = signal["feedback_ref"]["entity"]["id"], signal["task_ref"]["id"]
        p_task = research(ready(owner.get_task(ptid)), p_domain)
        p_rule = p_domain.rule_for_candidate(ptid, p_task["result_refs"][0])
        p_release = _publish_parser(writers["parser"], pubs["parser"], p_rule, p_proof)
        milestone("published", p_release)
        reconcile.bind_publication(ptid, reader, p_release, read_validated_rule=p_domain.rule_for_candidate)
        upstream_ref, child, norm = p_release, p_task, None
        requirements = []
        for name in ("normalization", "taxonomy"):
            upstream = reader.read(upstream_ref)
            view = _StageView(p_rule, norm)
            training, frozen = document_cases(name, upstream, view.observe)
            domain = DownstreamResearchDomain(writers[name], owner=name, rule_id="archive.access." + name,
                        upstream_ref=upstream_ref, catalog_refs=semantic[name], training=training, frozen=frozen,
                        state_path=d / (name + ".db"), allow_model_material=True)
            stack.callback(domain.close)
            gate.trusted.append(domain.controls_ref)
            parent = ready(reconcile.related_task(fid, name, TaskPlan.for_domain(domain)))
            criterion_ref = domain.task_inputs[-1]
            req = reconcile.require_neighbor(workflow, parent["task_id"], child["task_id"],
                       capability_kind="confirmed_capture" if norm is None else "typed_fields", criterion_ref=criterion_ref)
            _require(owner.get_task(parent["task_id"])["state"] == "WAIT_DEPENDENCY", "neighbor_wait")
            def recheck(_, criterion, actual):
                if actual != upstream or criterion["criterion_ref"] != criterion_ref:
                    return False
                # Parent verifies *its own* applicability on the original input,
                # not the child's verdict or just an id in the resolution message.
                original = reconcile.read_input(initial["observation_id"], 1,
                    authorize_material=lambda s: s["feedback_ref"] == signal["feedback_ref"])
                obj = load_json(original)
                if name == "normalization":
                    seen = _StageView(actual["content"]).observe(obj)
                    return (seen["outcome"] == "unique_match" and seen["parser"] == ref(actual["content"])
                            and seen["captures"] == _captures(obj, "/"))
                seen = _StageView(p_rule, actual["content"]).observe(obj)
                return (seen["outcome"] == "normalized" and seen["normalization"] == ref(actual["content"])
                        and seen["values"]["event_time"]["value"] == "2026-09-11T10:00:00Z"
                        and seen["values"]["size_bytes"]["value"] == 2048
                        and seen["values"]["size_bytes"]["unit"] == "bytes"
                        and seen["values"]["actor"]["value"] == "doc-user")
            parent = reconcile.close_neighbor(workflow, req["requirement_id"], reader, parent_recheck=recheck)
            _require(parent["state"] == "READY", "parent_recheck")
            requirements.append({"requester": name, "target": child["owner_domain"], "state": "SATISFIED",
                                 "parent_after_recheck": parent["state"]})
            child = research(parent, domain)
            upstream_ref = reconcile.publish_terminal(child["task_id"], writers[name], pubs[name])
            milestone("published", upstream_ref)
            if name == "normalization":
                norm = reader.read(upstream_ref)["content"]

        found = KnowledgeSearch(reader).keyword("archive.access.taxonomy", domain="taxonomy", kind="rule",
                                               top_k=4, scan_limit=64)
        selected = [hit.ref for hit in found.hits if hit.ref == upstream_ref]
        _require(found.complete and len(selected) == 1, "published_search")
        assembly = reconcile.admit(reader, bundles, SOURCE, selected, suite_digest=frozen_full, previous_pin=first)
        pin = assembly["pin"]
        _require(bundles.pin(scope, SOURCE) == first and len(assembly["rule_refs"]) == 3, "no_implicit_activation")
        bundle_gate = bundles.evidence(pin)["gate"]
        _require(bundle_gate["passed"] and all(check["passed"] for check in bundle_gate["checks"]), "rust_gate")
        milestone("admitted", pin["bundle_id"])
        report = {"mode": mode, "passed": True,
                  "workflow_transport": "temporal-server" if temporal_address else "in-process-activity-backend",
                  "registry_adapter": "postgresql" if postgres_dsn is not None else "sqlite",
                  "state_adapter": "postgresql" if postgres_dsn is not None else "sqlite",
                  "owner_material_and_runtime": "sqlite", **host.model_report(),
                  "first_outcome": initial["outcome"], "task_ref": signal["task_ref"], "tasks": host.reports,
                  "requirements": requirements, "developer_approved_catalogs": len(gate.assets),
                  "published_rule_refs": assembly["rule_refs"], "closure_count": len(assembly["closure"]),
                  "baseline_bundle": first["bundle_id"], "admitted_bundle": pin["bundle_id"],
                  "gate": {"engine": "rust", "checks": len(bundle_gate["checks"]), "passed": True}}
        before = host.call_count()
        host.disable()  # remove the decision capability before any activation, replay or reuse
        if not activate:
            _require(bundles.pin(scope, SOURCE) == first, "activation_policy")
            return {**report, "activated": False, "active_bundle": first["bundle_id"],
                    "replay": None, "second_observation": None}
        activate_op = _uid()
        for _ in range(2):
            _require(reconcile.activate(reader, bundles, pin, expected_bundle_id=first["bundle_id"],
                                        operation_id=activate_op) == pin, "activation_idempotence")
        milestone("activated", pin["bundle_id"])
        restored = stack.enter_context(state_store())
        reconcile = ResearchReconciler(restored.session(scope, owner.principal_id), flow)
        _require(reconcile.lookup(initial["observation_id"], 1)["task_ref"] == signal["task_ref"], "restart_binding")
        replay_op = _uid()
        replay = reconcile.replay(initial["observation_id"], 1, pin=pin, operation_id=replay_op)
        _require(replay["outcome"] == "complete" and replay["attempt"] == 2 and replay["pin"] == pin,
                 "pinned_replay")
        _require(reconcile.replay(initial["observation_id"], 1, pin=pin, operation_id=replay_op)["attempt"] == 2,
                 "replay_idempotence")
        _require(reconcile.lookup(initial["observation_id"], 1)["status"] == "resolved", "verified_resolution")
        milestone("replayed", replay["attempt"])
        second_row = _row(user="independent-user", object="different-document", bytes="71")
        second = _fresh_runtime(binary, d, scope, second_row)
        _require(second["outcome"] == "complete" and second["pin"] == pin and
                 second["observation_id"] != replay["observation_id"], "second_without_research")
        event = flow.history(scope, second["observation_id"])[0]["event"]
        _require(event["core"] == _complete(second_row)["core"] and event["modules"] == _complete(second_row)["modules"],
                 "second_event_fields")
        _require(not reconcile.collect(SOURCE) and before == host.call_count(), "zero_second_calls")
        output = flow.export(scope, SOURCE, _uid(), [initial["observation_id"], second["observation_id"]])
        _require(output["status"] == "confirmed" and output["count"] == 2, "event_export")
        unseen = flow.ingest(scope, SOURCE, _uid(), 0, _wire(_row(family="unsupported-family")))
        _require(unseen["outcome"] == "unknown_format" and flow.history(scope, unseen["observation_id"])[0]["event"] is None,
                 "unseen_closed")
        [next_signal] = reconcile.collect(SOURCE)
        _require(next_signal["status"] == "awaiting_plan" and next_signal["task_ref"] is None
                 and next_signal["feedback_ref"] != signal["feedback_ref"]
                 and before == host.call_count(), "no_automatic_model_call")
        return {**report, "activated": True, "active_bundle": pin["bundle_id"],
                  "replay": {"original_attempt": 1, "attempt": replay["attempt"], "outcome": replay["outcome"],
                             "same_observation": replay["observation_id"] == initial["observation_id"]},
                  "second_observation": {"outcome": second["outcome"], "additional_model_calls": host.call_count() - before,
                                         "additional_tasks": 0, "fresh_runtime_process": True,
                                         "class": event["core"]["class"]},
                  "still_unknown": unseen["outcome"], "export": {"count": output["count"], "digest": output["digest"]}}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--runtime", type=Path)
    cli.add_argument("--output-dir", type=Path, help="new private directory for synthetic evidence only")
    cli.add_argument("--temporal-address", help="optional local Temporal smoke server")
    cli.add_argument("--services", action="store_true",
                     help="require local ARES_TEST_POSTGRES_DSN and TEMPORAL_ADDRESS; isolated, temporary schemas")
    cli.add_argument("--max-scripted-calls", type=int, default=48, help="finite local test-double budget (0–48)")
    args = cli.parse_args()
    binary = runtime_binary(args.runtime)
    if binary is None:
        cli.error("Rust runtime required: build runtime/Cargo.toml --locked or set ARES_RUNTIME_BIN")
    dsn = os.getenv("ARES_TEST_POSTGRES_DSN") if args.services else None
    address = args.temporal_address or (os.getenv("TEMPORAL_ADDRESS") if args.services else None)
    if args.services and not (dsn and address):
        cli.error("--services requires both ARES_TEST_POSTGRES_DSN and TEMPORAL_ADDRESS")
    with TemporaryDirectory(prefix="ares-knowledge-") as tmp:
        report = run(binary, args.output_dir or Path(tmp) / "scenario", temporal_address=address,
                     postgres_dsn=dsn, max_scripted_calls=args.max_scripted_calls)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
