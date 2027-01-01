"""Bounded F03 research kernel. Domain, authority, gateway and durable state are ports.

This code has no provider SDK, shell, URL loader, workflow timers or domain registries.
A model can propose a registered tool or a version to validate; it is never an owner.
"""
from __future__ import annotations

import copy
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict
from typing import Any

from .contracts import ContractError, content_digest
from .control_capacity import (checkpoint_capacity_note, checkpoint_fits, MAX_TOOL_CHECKPOINT_GROWTH,
                               MAX_VALIDATION_CHECKPOINT_GROWTH)
from .state import StateError
from .tool_rejection import is_public_tool_rejection, rejection_reason
from .engine_types import (
    CLASSES, PURE, TOKEN, VERSION, Access, Decision, Domain, DomainDescriptor,
    EngineError, EngineWait, Gateway, Invocation, Json, Limits, ModelContext, ModelNotDispatched, NoEffect, OwnerFence,
    Policy, RunResult, Schema, ToolCall, ToolDescriptor, ToolResult, Validation,
    checked_ref, new_id, require, tokens,
)

_ACTIVE = {"RUNNING", "VALIDATING", "VALIDATED"}


class _CheckpointCapacity(EngineError):
    def __init__(self):
        super().__init__("resource.quota_exhausted")



def _unique(refs: list[Json]) -> list[Json]:
    return list({content_digest(r): r for r in refs}.values())


class AgentEngine:
    """Construct against an authenticated StateSession and a trusted scoped policy.

    The FixtureDomain supplies its own test policy; production composition must inject
    a policy. A tick's max_steps is a yield boundary, not the durable task budget.
    """
    def __init__(self, session: Any, domain: Domain, gateway: Gateway, *,
                 policy: Policy | None = None, limits: Limits = Limits()):
        self.session, self.domain, self.gateway = session, domain, gateway
        self.policy = policy if policy is not None else getattr(domain, "policy", None)
        require(self.policy is not None, "policy.denied")
        self.scope = copy.deepcopy(session.scope)
        self.limits = limits
        # Copy registrations. Mutating a live domain descriptor must not silently
        # alter the contracted schema/tool behind a pending invocation.
        self.desc: DomainDescriptor = copy.deepcopy(domain.descriptor)
        d = self.desc
        require(isinstance(d.domain_id, str) and bool(TOKEN.fullmatch(d.domain_id)))
        require(d.interface_version == "1.0.0", "schema.unsupported")
        tokens(d.task_types)
        for ref in (d.definition_ref, d.instruction_ref, d.validator_ref):
            checked_ref(ref, self.scope)
        self.tools: dict[str, ToolDescriptor] = {}
        require(isinstance(d.tools, tuple) and len(d.tools) <= 32)
        for t in d.tools:
            require(t.owning_domain == d.domain_id and isinstance(t.tool_id, str) and
                    bool(TOKEN.fullmatch(t.tool_id)) and bool(VERSION.fullmatch(t.version))
                    and t.effect_class in CLASSES and t.tool_id not in self.tools)
            tokens(t.allowed_roles); tokens(t.permissions, empty=True)
            tokens((t.resource_class,)); tokens((t.retry_class,))
            checked_ref(t.definition_ref, self.scope)
            t.input.register(); t.output.register()
            self.tools[t.tool_id] = t
        self.pin = content_digest(_json(asdict(d)))

    def run(self, task_id: str, attempt_id: str, epoch: int, *, max_steps: int = 8,
            admission_guard=None) -> RunResult:
        require(type(max_steps) is int and 1 <= max_steps <= 64, "budget.invalid")
        guard = admission_guard if admission_guard is not None else getattr(self.gateway, "assert_admission", None)
        return _Execution(self, task_id, attempt_id, epoch, guard).run(max_steps)


def _json(value: Any) -> Any:
    if isinstance(value, (tuple, list)):
        return [_json(v) for v in value]
    if isinstance(value, dict):
        return {k: _json(v) for k, v in value.items()}
    return value


class _Execution:
    def __init__(self, engine: AgentEngine, task_id: str, attempt_id: str, epoch: int, admission_guard):
        self.e = engine
        self.admission_guard = admission_guard
        self.s = engine.session
        self.task_id, self.attempt, self.epoch = task_id, attempt_id, epoch
        self.rev = 0
        self.cp: Json = {
            "engine_version": 1, "descriptor_digest": engine.pin, "existing_checked": False,
            "model_calls": 0, "tool_calls": 0, "invalid": 0, "failed_keys": [], "never_sent": [],
            "outcomes": [], "evidence_refs": [], "last_mutation": None,
            "pending": None, "issue_code": None,
            "budget": {"model": engine.limits.max_model_calls, "tool": engine.limits.max_tool_calls,
                       "corrections": engine.limits.max_corrections},
        }

    def task(self) -> Json:
        t = self.s.assert_attempt(self.task_id, epoch=self.epoch, attempt_id=self.attempt)
        require(t["scope"] == self.e.scope and t["owner_domain"] == self.e.desc.domain_id
                and t["kind"] in self.e.desc.task_types, "scope.denied")
        return t

    def access(self, action: str, refs=(), tool: ToolDescriptor | None = None) -> tuple[Json, Access]:
        t = self.task()
        if self.admission_guard is not None:
            try:
                self.admission_guard(self.task_id, self.attempt, self.epoch)
            except StateError:
                raise
            except Exception as err:
                code = getattr(err, "code", None)
                safe = code if code in {"resource.unavailable", "executor.stale_epoch", "scope.denied",
                                        "policy.denied"} else "policy.denied"
                raise EngineError(safe) from None
        require(content_digest(_json(asdict(self.e.domain.descriptor))) == self.e.pin,
                "artifact.stale_validation")
        refs = tuple(checked_ref(v, self.e.scope) for v in refs)
        try:
            grant = self.e.policy.authorize(task=copy.deepcopy(t), principal_id=self.s.principal_id,
                                            action=action, refs=copy.deepcopy(refs))
        except Exception:
            raise EngineError("policy.denied") from None
        require(isinstance(grant, Access), "policy.denied")
        checked_ref(grant.policy_ref, self.e.scope)
        require(grant.role == self.s.principal["effective_role"] and action in grant.permissions,
                "policy.denied")
        if tool is not None:
            require(grant.role in tool.allowed_roles and set(tool.permissions) <= grant.permissions
                    and tool.resource_class in grant.resources
                    and "tool." + tool.effect_class in grant.permissions, "policy.denied")
        return t, grant

    def save(self) -> None:
        if not checkpoint_fits(self.cp):
            raise _CheckpointCapacity()
        t = self.task()
        row = self.s.save_checkpoint(self.task_id, epoch=self.epoch, expected_revision=self.rev,
                                     expected_task_revision=t["revision"], attempt_id=self.attempt, checkpoint=self.cp,
                                     operation_id=new_id())
        self.rev = row["revision"]

    def transition(self, state: str, **meta: Any) -> Json:
        t = self.task()
        return self.s.transition_task(self.task_id, state, expected_revision=t["revision"],
                                      epoch=self.epoch, attempt_id=self.attempt, operation_id=new_id(), **meta)

    def result(self, state: str, reason: str | None = None) -> RunResult:
        evidence = self.cp.get("validation_refs", ()) if state == "SUCCEEDED" else ()
        return RunResult(state, reason, tuple(copy.deepcopy(evidence)),
                         self.cp["model_calls"], self.cp["tool_calls"])

    def halt(self, code: str, target: str) -> RunResult:
        t = self.s.get_task(self.task_id)
        if t["state"] not in _ACTIVE:
            return self.result(t["state"], t.get("reason_code") or code)
        self.task()  # a late callback must not stop a different active worker
        if t["state"] not in ("RUNNING", "VALIDATED") and target == "WAIT_RESOURCE":
            target = "WAIT_RETRY"
        self.cp["issue_code"] = code
        try:
            self.save()
        except _CheckpointCapacity:
            return self._capacity_halt()
        self.transition(target, reason_code=code)
        return self.result(target, code)

    def _capacity_halt(self) -> RunResult:
        """Preserve exact last durable intent/ledger if an unexpected byte bound is hit.

        Normal preflight reserves worst-case receipt growth before dispatch. If
        a legacy checkpoint, adapter defect or changed policy still overflows,
        never save a partial receipt or erase a possibly applied operation.
        """
        saved = self.s.get_checkpoint(self.task_id)
        if saved is not None:
            self.rev, self.cp = saved["revision"], saved["checkpoint"]
        else:
            # No intent was durable, so no dispatch under this F03 attempt.
            self.cp["pending"] = None
            self.cp["model_calls"] = self.cp["tool_calls"] = 0
        task = self.task()
        pending = self.cp.get("pending")
        target = ("WAIT_RETRY" if pending is not None or task["state"] not in ("RUNNING", "VALIDATED")
                  else "WAIT_RESOURCE")
        code = "effect.unknown" if target == "WAIT_RETRY" else "resource.quota_exhausted"
        # The old checkpoint may itself exceed the new bound. Do not rewrite it
        # just to report a reason; F02 task transition carries the safe status.
        self.transition(target, reason_code=code)
        return self.result(target, code)

    def run(self, max_steps: int) -> RunResult:
        t = self.s.get_task(self.task_id)
        require(t["owner_domain"] == self.e.desc.domain_id and t["scope"] == self.e.scope,
                "scope.denied")
        saved = self.s.get_checkpoint(self.task_id)
        if saved:
            self.rev = saved["revision"]
            self.cp = saved["checkpoint"]
        if t["state"] not in _ACTIVE:
            # Status is readable under F02 ACL; do not disclose once-valid evidence
            # to an already fenced caller.
            return RunResult(t["state"], t.get("reason_code"), (),
                             self.cp["model_calls"], self.cp["tool_calls"])
        self.task()
        try:
            require(self.cp.get("engine_version") == 1 and self.cp.get("descriptor_digest") == self.e.pin,
                    "artifact.stale_validation")
            # A restart cannot expand the task's approved caps; a newly stricter
            # installation policy takes effect even for an already planned batch.
            b = self.cp["budget"]
            b["model"] = min(b["model"], self.e.limits.max_model_calls)
            b["tool"] = min(b["tool"], self.e.limits.max_tool_calls)
            b["corrections"] = min(b["corrections"], self.e.limits.max_corrections)
            self.access("task.run")
            if not self.cp["existing_checked"]:
                t, _ = self.access("domain.find", self._inputs())
                try:
                    found = self.e.domain.find_existing(copy.deepcopy(t))
                except Exception:
                    raise EngineError("input.unavailable") from None
                if found is not None:
                    self.cp["pending"] = {"kind": "finish", "candidate_ref": checked_ref(found, self.e.scope)}
                self.cp["existing_checked"] = True
                self.save()
            for _ in range(max_steps):
                pending = self.cp["pending"]
                if pending is None or pending["kind"] == "model":
                    stopped = self.model(pending)
                    if stopped:
                        return stopped
                pending = self.cp["pending"]
                if pending is not None:
                    if pending["kind"] == "finish":
                        return self.finish(pending["candidate_ref"])
                    if pending["kind"] == "tools":
                        stopped = self.batch(pending)
                        if stopped:
                            return stopped
            return self.result(self.task()["state"], "engine.yield")
        except _CheckpointCapacity:
            return self._capacity_halt()
        except StateError as err:
            if err.code == "effect.unknown":  # e.g. independent unsettled F02 effect
                return self.halt(err.code, "WAIT_RETRY")
            raise                         # CAS/fence/ACL: no late business transition
        except EngineError as err:
            # Adapter exception messages never become ordinary reason strings.
            # EngineWait is handled separately by model().
            safe = err.code if err.code in {
                "policy.denied", "scope.denied", "artifact.stale_validation", "validation.failed",
                "schema.invalid", "schema.unsupported", "tool.repeated_failed_mutation",
                "resource.quota_exhausted", "resource.unavailable", "input.expired",
                "input.unavailable", "effect.unknown", "executor.stale_epoch",
                "tool.invalid_arguments", "integrity.failed", "artifact.missing_digest",
            } else "integrity.failed"
            if safe in {"input.unavailable", "input.expired"}:
                state = "WAIT_INPUT" if self.task()["state"] == "RUNNING" else "BLOCKED"
            elif safe in {"resource.unavailable", "resource.quota_exhausted", "executor.stale_epoch"}:
                state = "WAIT_RESOURCE"
            else:
                state = "WAIT_RETRY" if safe == "effect.unknown" else "BLOCKED"
            return self.halt(safe, state)

    def _inputs(self) -> tuple[Json, ...]:
        # Immutable task inputs, not a model-provided list of preconditions.
        t = self.task()
        return tuple(checked_ref(r, self.e.scope) for r in [*t.get("input_refs", []), *t.get("baseline_refs", [])])

    def _context(self, p: Json) -> ModelContext:
        refs = self.cp["evidence_refs"][-self.e.limits.context_evidence:] if self.e.limits.context_evidence else []
        results = self.cp["outcomes"][-self.e.limits.context_results:] if self.e.limits.context_results else []
        # Each purported ref sent to a model, including compacted receipt fields, is
        # checked under current policy. Omitted evidence remains in the durable record.
        visible = [*refs, *self._inputs(), self.e.desc.instruction_ref]
        summary = []
        for row in results:
            item = {k: copy.deepcopy(row[k]) for k in ("operation_id", "invocation_id", "tool_id", "status")}
            if "reason_code" in row:
                item["reason_code"] = row["reason_code"]
            if row.get("result_ref"):
                item["result_ref"] = copy.deepcopy(row["result_ref"])
                visible.append(row["result_ref"])
            summary.append(item)
        # Don't advertise otherwise registered tools outside this principal's rights.
        allowed = []
        catalog = []
        offered = p.get("offered_tools")
        for name, tool in self.e.tools.items():
            if offered is not None:
                if name not in offered:            # no post-crash policy expansion
                    continue
                require(offered[name] == {"version": tool.version, "ref": tool.definition_ref},
                        "artifact.stale_validation")
            try:
                self.access("tool." + tool.effect_class, [tool.definition_ref], tool)
            except EngineError as err:
                if err.code != "policy.denied":
                    raise
            else:
                allowed.append(name)
                catalog.append({"tool_id": name, "tool_version": tool.version,
                                "tool_ref": copy.deepcopy(tool.definition_ref),
                                "effect_class": tool.effect_class, "input": _json(asdict(tool.input)),
                                "output": _json(asdict(tool.output))})
                visible.append(tool.definition_ref)
        t, _ = self.access("model.call", visible)
        return ModelContext(copy.deepcopy(self.e.scope), self.task_id, self.attempt, self.epoch,
                            p["step_id"], p["call_id"], copy.deepcopy(self.e.desc.instruction_ref),
                            tuple(allowed), tuple(copy.deepcopy(refs)), tuple(summary),
                            self.cp["issue_code"], t["revision"], self._inputs(), tuple(catalog))

    def model(self, pending: Json | None) -> RunResult | None:
        fresh = pending is None
        if fresh:
            require(self.cp["model_calls"] < self.cp["budget"]["model"], "resource.quota_exhausted")
            pending = {"kind": "model", "call_id": new_id(), "step_id": new_id()}
            # Persist EXACTLY the view offered to the model; mutable policy on recovery
            # may narrow it, never retroactively enlarge what the model was offered.
            context = self._context(pending)
            pending["offered_tools"] = {name: {"version": self.e.tools[name].version,
                                               "ref": copy.deepcopy(self.e.tools[name].definition_ref)}
                                        for name in context.tools}
            pending["context_digest"] = content_digest(_json(asdict(context)))
            pending["origin_attempt_id"] = self.attempt
            pending["origin_epoch"] = self.epoch
            # Intent and charged logical slot exist BEFORE gateway dispatch.
            self.cp["pending"] = pending
            self.cp["model_calls"] += 1
            if not checkpoint_fits(self.cp, reserve=512):
                # No intent was written; don't consume a model slot or pretend
                # a provider accepted a request.
                self.cp["capacity_stop"] = checkpoint_capacity_note(self.cp, 512)
                self.cp["pending"] = None
                self.cp["model_calls"] -= 1
                return self.halt("resource.quota_exhausted", "WAIT_RESOURCE")
            self.save()
            try:
                # If authority narrowed between pinning and dispatch, don't send this
                # obsolete view. A new task admission can prepare an entirely new view.
                current = self._context(pending)
                require(context.tools == current.tools, "policy.denied")
            except EngineError:
                self.cp["model_calls"] -= 1
                self.cp["pending"] = None
                raise
        else:
            require(isinstance(pending.get("offered_tools"), dict)
                    and isinstance(pending.get("context_digest"), str), "integrity.failed")
            context = self._context(pending)
        try:
            if fresh:
                decision = self.e.gateway.decide(context)
            else:
                recover = getattr(self.e.gateway, "recover_context", None)
                decision = recover(context) if callable(recover) else self.e.gateway.recover(pending["call_id"])
                if decision is None:
                    return self.halt("effect.unknown", "WAIT_RETRY")
        except ModelNotDispatched:
            require(not fresh, "integrity.failed")
            # This typed result means the gateway durably closed the old ID against
            # a delayed dispatch. It is NOT a generic "not found" or a lease timeout.
            self.cp["never_sent"].append({"call_id": pending["call_id"], "step_id": pending["step_id"],
                                          "reason_code": "model.not_dispatched"})
            self.cp["model_calls"] -= 1
            self.cp["pending"] = None
            self.save()
            if len(self.cp["never_sent"]) >= 16:
                return self.halt("resource.unavailable", "BLOCKED")
            return None                            # next bounded step gets a fresh ID
        except EngineWait as err:
            code = err.code if err.code in {"resource.quota_exhausted", "resource.unavailable"} else "resource.unavailable"
            self.cp["pending"] = None
            self.cp["model_calls"] -= 1          # proven no request; never for a timeout
            return self.halt(code, "WAIT_RESOURCE")
        except (StateError, EngineError):
            raise
        except Exception:
            return self.halt("effect.unknown", "WAIT_RETRY")
        try:
            wire = decision.to_wire() if isinstance(decision, Decision) else decision
            decision = Decision.from_wire(wire)
            if decision.kind == "finish":
                self.cp["pending"] = {"kind": "finish",
                                      "candidate_ref": checked_ref(decision.candidate_ref, self.e.scope)}
                if not checkpoint_fits(self.cp, reserve=MAX_VALIDATION_CHECKPOINT_GROWTH):
                    self.cp["capacity_stop"] = checkpoint_capacity_note(self.cp, MAX_VALIDATION_CHECKPOINT_GROWTH)
                    self.cp["pending"] = None
                    return self.halt("resource.quota_exhausted", "WAIT_RESOURCE")
            else:
                require(self.cp["tool_calls"] + len(decision.calls) <= self.cp["budget"]["tool"],
                        "resource.quota_exhausted")
                inv = []
                refs = list(self._inputs())
                for call in decision.calls:
                    descriptor = self.e.tools.get(call.tool_id)
                    require(descriptor is not None and call.tool_id in context.tools, "policy.denied")
                    args = descriptor.input.check(call.args, "tool.invalid_arguments")
                    _, grant = self.access("tool." + descriptor.effect_class,
                                           [descriptor.definition_ref, *refs], descriptor)
                    basis = self.basis(descriptor, args)
                    pub = self.publication(args) if descriptor.effect_class == "publish" else None
                    inv.append({"precondition_refs": list(basis), "publication_ref": pub,
                                "tool_id": call.tool_id, "invocation_id": new_id(), "operation_id": new_id(),
                                "step_id": pending["step_id"], "typed_args": args, "input_refs": refs,
                                "policy_ref": grant.policy_ref})
                self.cp["pending"] = {"kind": "tools", "invocations": inv, "next": 0}
                self.cp["tool_calls"] += len(inv)
                # Bound actual planned args/refs plus ALL possible bounded
                # owner receipts/evidence before claiming ANY tool effect.
                if not checkpoint_fits(self.cp, reserve=len(inv) * MAX_TOOL_CHECKPOINT_GROWTH):
                    self.cp["capacity_stop"] = checkpoint_capacity_note(self.cp, len(inv) * MAX_TOOL_CHECKPOINT_GROWTH)
                    self.cp["pending"] = None
                    self.cp["tool_calls"] -= len(inv)
                    # The preceding model decision is already metered; never
                    # decrement that slot or request it again implicitly.
                    return self.halt("resource.quota_exhausted", "WAIT_RESOURCE")
            self.cp["issue_code"] = None
        except EngineError as err:
            if err.code != "tool.invalid_arguments":
                raise
            self.cp["invalid"] += 1
            self.cp["pending"] = None
            self.cp["issue_code"] = err.code
            if self.cp["invalid"] > self.cp["budget"]["corrections"]:
                return self.halt(err.code, "BLOCKED")
        self.save()
        return None

    def _record(self, row: Json) -> None:
        self.cp["outcomes"].append(row)
        if row["status"] == "success":
            self.cp["evidence_refs"] = _unique(self.cp["evidence_refs"] + row["evidence_refs"])
            if row.get("effect_ref"):
                self.cp["last_mutation"] = row["effect_ref"]
        else:
            self.cp["issue_code"] = row["reason_code"]

    def _mutation_key(self, row: Json) -> str:
        return content_digest({"tool": self.e.tools[row["tool_id"]].definition_ref,
                               "args": row["typed_args"], "inputs": row["input_refs"],
                               "preconditions": row["precondition_refs"],
                               "publication_ref": row["publication_ref"]})

    def batch(self, p: Json) -> RunResult | None:
        require(self.cp["tool_calls"] <= self.cp["budget"]["tool"], "resource.quota_exhausted")
        rows = p["invocations"][p["next"]:]
        # Applies on recovery too: an older pending plan may be larger than
        # today's byte capacity. Preserve operation IDs for owner reconciliation.
        if not checkpoint_fits(self.cp, reserve=len(rows) * MAX_TOOL_CHECKPOINT_GROWTH):
            raise _CheckpointCapacity()
        if len(rows) > 1 and all(self.e.tools[r["tool_id"]].effect_class == "read" for r in rows):
            completed = {}
            with ThreadPoolExecutor(max_workers=self.e.limits.max_parallel_reads) as pool:
                futures = [pool.submit(self.one, r) for r in rows]
                for future in as_completed(futures):
                    out = future.result()
                    completed[out["invocation_id"]] = out
            for row in rows:
                receipt = completed[row["invocation_id"]]
                require(receipt["operation_id"] == row["operation_id"], "integrity.failed")
                self._record(receipt)
            p["next"] += len(rows)
        else:
            for row in rows:
                mutation = self.e.tools[row["tool_id"]].effect_class not in PURE
                key = self._mutation_key(row)
                require(not mutation or key not in self.cp["failed_keys"], "tool.repeated_failed_mutation")
                receipt = self.one(row)
                if (mutation and receipt["status"] == "rejected"
                        and is_public_tool_rejection(self.e.desc.domain_id, receipt.get("reason_code"))):
                    # Closed owner diagnostics have the same proven-no-effect semantics
                    # as generic rejection, including the unchanged-mutation guard.
                    self.cp["failed_keys"].append(key)
                self._record(receipt)
                p["next"] += 1
                self.save()  # never issue next mutation before recording disposition
        self.cp["pending"] = None
        self.save()
        return None

    def _proof(self, candidate: Json) -> Validation:
        refs = [candidate, self.e.desc.validator_ref, *self._inputs()]
        task, _ = self.access("domain.validate", refs)
        try:
            proof = self.e.domain.validate(copy.deepcopy(task), copy.deepcopy(candidate))
        except Exception:
            raise EngineError("validation.failed") from None
        require(isinstance(proof, Validation) and proof.passed is True, "validation.failed")
        require(proof.candidate_ref == candidate and proof.validator_ref == self.e.desc.validator_ref,
                "artifact.stale_validation")
        require(isinstance(proof.evidence_refs, tuple) and 1 <= len(proof.evidence_refs) <= 32,
                "validation.failed")
        self.access("evidence.read", [*refs, *proof.evidence_refs])
        return copy.deepcopy(proof)

    def finish(self, candidate: Json) -> RunResult:
        candidate = checked_ref(candidate, self.e.scope)
        if not checkpoint_fits(self.cp, reserve=MAX_VALIDATION_CHECKPOINT_GROWTH):
            raise _CheckpointCapacity()
        if self.task()["state"] == "RUNNING":
            self.transition("VALIDATING")
        proof = self._proof(candidate)  # revalidate on restart even if VALIDATED was committed
        self.cp["validation_refs"] = list(proof.evidence_refs)
        self.cp["evidence_refs"] = _unique(self.cp["evidence_refs"] + list(proof.evidence_refs))
        self.save()
        if self.task()["state"] == "VALIDATING":
            self.transition("VALIDATED", evidence_refs=list(proof.evidence_refs))
        self.access("task.finish", [candidate, proof.validator_ref, *proof.evidence_refs])
        self.transition("SUCCEEDED", result_refs=[candidate], evidence_refs=list(proof.evidence_refs))
        return self.result("SUCCEEDED")

    def publication(self, args: Json) -> Json:
        resolver = getattr(self.e.domain, "publication_candidate", None)
        require(callable(resolver), "validation.failed")
        try:
            cand = resolver(copy.deepcopy(self.task()), copy.deepcopy(args))
        except Exception:
            raise EngineError("validation.failed") from None
        return checked_ref(cand, self.e.scope)

    def basis(self, desc: ToolDescriptor, args: Json) -> tuple[Json, ...]:
        # Owners may supply additional resource-specific CAS/version preconditions.
        # Unrelated successful mutations do NOT reset a failed mutation's guard.
        resolver = getattr(self.e.domain, "preconditions", None)
        if not callable(resolver):
            return ()
        try:
            values = resolver(copy.deepcopy(self.task()), desc.tool_id, copy.deepcopy(args))
        except Exception:
            raise EngineError("input.unavailable") from None
        require(isinstance(values, tuple) and len(values) <= 16)
        return tuple(checked_ref(r, self.e.scope) for r in values)

    def one(self, row: Json) -> Json:
        op = row["operation_id"]
        desc = self.e.tools[row["tool_id"]]
        typed = desc.input.check(row["typed_args"]["data"], "tool.invalid_arguments")
        require(typed == row["typed_args"], "integrity.failed")
        basis = tuple(row["precondition_refs"])
        pinned_candidate = row["publication_ref"]
        refs = [desc.definition_ref, *row["input_refs"], *basis]
        if pinned_candidate:
            refs.append(pinned_candidate)
        # Admission is recomputed after the decision and at the owner's effect boundary.
        _, grant = self.access("tool." + desc.effect_class, refs, desc)
        request = {"step_id": row["step_id"], "invocation_id": row["invocation_id"],
                   "tool_ref": desc.definition_ref, "args_digest": content_digest(typed),
                   "input_refs": row["input_refs"], "precondition_refs": list(basis),
                   "publication_ref": pinned_candidate, "policy_ref": row["policy_ref"]}
        try:
            rec = self.s.get_effect(op)
        except StateError as err:
            if err.code != "state.not_found":
                raise
            rec = self.s.begin_effect(self.task_id, op, epoch=self.epoch, operation_id=new_id(),
                                      attempt_id=self.attempt, request=request,
                                      expected_task_revision=self.task()["revision"])
        require(rec.get("task_id") == self.task_id and rec.get("request") == request,
                "integrity.failed")
        base = {"step_id": row["step_id"], "tool_id": desc.tool_id, "invocation_id": row["invocation_id"],
                "operation_id": op}

        def read_receipt(record: Json) -> Json:
            receipt = record.get("evidence", {}).get("outcome", {})
            require(all(receipt.get(k) == v for k, v in base.items())
                    and (record["state"], receipt.get("status")) in {
                        ("CONFIRMED", "success"), ("REJECTED", "rejected")}, "integrity.failed")
            self.access("evidence.read", [*receipt.get("evidence_refs", []),
                        *(receipt[k] for k in ("result_ref", "effect_ref") if receipt.get(k))])
            return copy.deepcopy(receipt)

        if rec["state"] in ("CONFIRMED", "REJECTED"):
            return read_receipt(rec)

        def disposition(receipt: Json) -> Json:
            target = "CONFIRMED" if receipt["status"] == "success" else "REJECTED"
            if rec["epoch"] != self.epoch:
                # Separate ledger authority. An ordinary worker is denied by F02.
                record = self.s.reconcile_effect(op, to_state=target, evidence={"outcome": receipt},
                                                 operation_id=new_id(), expected_revision=rec["revision"])
            else:
                settle = self.s.confirm_effect if target == "CONFIRMED" else self.s.reject_effect
                record = settle(op, epoch=self.epoch, operation_id=new_id(), attempt_id=self.attempt,
                                evidence={"outcome": receipt}, expected_revision=rec["revision"])
            return read_receipt(record)

        dispatch = False
        if rec["state"] == "INTENT" and rec["epoch"] != self.epoch:
            # Proven never dispatched; don't replay the old worker's authority.
            return disposition({**base, "status": "rejected", "reason_code": "executor.stale_epoch"})

        def allow() -> None:
            self.access("tool." + desc.effect_class, refs, desc)
            require(self.basis(desc, typed) == basis, "artifact.stale_validation")
            if desc.effect_class == "publish":
                candidate = self.publication(typed)
                require(pinned_candidate is not None and candidate == pinned_candidate,
                        "artifact.stale_validation")
                self._proof(candidate)

        def owner_guard() -> None:
            # Trusted owner calls this BEFORE any side effect, within its own CAS boundary.
            try:
                allow()
            except EngineError as exc:
                raise OwnerFence(_before_action_reason(exc)) from None

        call = Invocation(row["invocation_id"], op, copy.deepcopy(self.e.scope),
                          self.task_id, self.attempt, self.epoch, row["step_id"],
                          copy.deepcopy(desc.definition_ref), desc.tool_id, typed,
                          copy.deepcopy(grant.policy_ref), tuple(copy.deepcopy(row["input_refs"])), owner_guard,
                          copy.deepcopy(basis), copy.deepcopy(pinned_candidate))

        if rec["state"] == "INTENT":
            try:
                allow()
            except EngineError as err:
                disposition({**base, "status": "rejected", "reason_code": _before_action_reason(err)})
                raise
            dispatch = self.s.claim_dispatch(op, epoch=self.epoch, operation_id=new_id(),
                                              attempt_id=self.attempt, expected_revision=rec["revision"])
            rec = self.s.get_effect(op)

        if dispatch:
            try:
                allow()
            except EngineError as err:
                disposition({**base, "status": "rejected", "reason_code": _before_action_reason(err)})
                raise

        try:
            if dispatch:
                output = self.e.domain.execute(call)
            else:
                # No executor is allowed to infer absence from an expired lease or
                # timeout; never call execute again for DISPATCHED/UNKNOWN.
                self.access("effect.readback", refs)
                output = self.e.domain.readback(call)
                if output is None:
                    raise EngineError("effect.unknown")
            require(isinstance(output, ToolResult), "schema.invalid")
            data = desc.output.check(output.data, "schema.invalid")
            result_ref = checked_ref(output.result_ref, self.e.scope)
            require(result_ref["content_digest"] == content_digest(data), "integrity.failed")
            require(isinstance(output.evidence_refs, tuple) and len(output.evidence_refs) <= 32)
            evidence = [checked_ref(r, self.e.scope) for r in output.evidence_refs]
            receipt = {**base, "status": "success", "result_ref": result_ref,
                       "evidence_refs": evidence}
            if desc.effect_class not in PURE:
                receipt["effect_ref"] = checked_ref(output.effect_ref, self.e.scope)
            else:
                require(output.effect_ref is None, "integrity.failed")
        except OwnerFence as err:
            # Contractually a pre-commit gate: caller did not send or mutate.
            disposition({**base, "status": "rejected", "reason_code": _before_action_reason(err)})
            raise EngineError(_before_action_reason(err)) from None
        except NoEffect as err:
            # A proved no-effect rejection keeps an allowlisted owner-domain code.
            # Never propagate an arbitrary exception message or alter accounting.
            return disposition({**base, "status": "rejected",
                                "reason_code": rejection_reason(self.e.desc.domain_id, err.code)})
        except StateError:
            raise
        except Exception:
            if rec["state"] == "DISPATCHED" and rec["epoch"] == self.epoch:
                self.s.mark_effect_unknown(op, epoch=self.epoch, operation_id=new_id(),
                                           attempt_id=self.attempt, expected_revision=rec["revision"])
            raise EngineError("effect.unknown") from None
        return disposition(receipt)


def _before_action_reason(err: EngineError) -> str:
    return err.code if err.code in {"validation.failed", "artifact.stale_validation",
                                    "policy.denied", "scope.denied", "resource.unavailable",
                                    "executor.stale_epoch"} else "integrity.failed"
