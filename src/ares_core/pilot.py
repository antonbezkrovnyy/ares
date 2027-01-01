"""F06 synthetic slice: F01 research, F02 durable receipt, F03/F04 validation
and F05 deterministic source interpretation. No external provider or publication.

The exported rules/examples artifact and complete event projection are separate.
The local fixture is not a customer corpus or a production activation mechanism.
"""
from __future__ import annotations

import argparse
from collections import Counter
from copy import deepcopy
from datetime import datetime, timezone
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from .contracts import content_digest, digest_bytes, load_json
from .domains import DomainTools, baseline_examples, baseline_rules, evaluate, validate_rules
from .engine import AgentEngine
from .engine_fixture import FixturePolicy, ScriptedGateway, fixture_ref
from .engine_types import Decision, ToolCall
from .gateway import ModelGateway
from .orchestration import LocalWorkflow
from .scheduler import Scheduler
from .state import SQLiteStateStore


def uid():
    return str(uuid4())


def run(vectors: dict) -> dict:
    rules = baseline_rules()
    examples = baseline_examples()
    # Original F01 research input is pinned independently of F05 examples.
    command = deepcopy(vectors["examples"]["research.create"])
    actor = vectors["examples"]["Principal"]
    scope = command["scope"]
    input_fixture = vectors["raw_synthetic_fixture"]
    records = input_fixture["records"]
    raw_bytes = ("\n".join(records) + "\n").encode("utf-8")
    if len(records) != command["payload"]["data"]["input_count"]:
        raise ValueError("fixture count differs from research scope")
    for example in examples:
        example["scope"] = deepcopy(scope)
    export = {"format": "ares.synthetic-rule-examples/1.0.0",
              "rules": rules.to_dict(), "examples": deepcopy(examples)}
    # This first report is independently regenerated inside F03's validator.
    report = validate_rules(rules, examples)
    candidate_digest = content_digest(export)
    clock = lambda: datetime(2026, 3, 10, 10, 16, tzinfo=timezone.utc)

    with TemporaryDirectory() as tmp, SQLiteStateStore(Path(tmp) / "ares.sqlite3") as store:
        submitter = store.session(scope, actor)
        owner = store.session(scope, uid(), roles=("owner",))
        research = submitter.apply_envelope(command)
        again = deepcopy(command)
        again["message_id"] = uid()
        if submitter.apply_envelope(again) != research:
            raise RuntimeError("duplicate research receipt changed")
        protected = research["input_set"]
        if protected["size_bytes"] != len(raw_bytes) or protected["version"]["content_digest"] != digest_bytes(raw_bytes):
            raise ValueError("input pin changed")
        scheduler = Scheduler(owner, {"research": 1}, clock=clock)
        gateway = ModelGateway(owner, scheduler, providers={})
        workflow = LocalWorkflow(owner, scheduler, gateway)
        research_ref = {"entity": {"kind": "research", "id": research["research_id"], "scope": scope},
                        "revision": research["revision"]}
        # Each independently owned candidate is validated by its real domain tool
        # and validator. Scripted proposals exercise the F03 port without provider
        # access, billing, or a claim that any candidate is published.
        domain_tasks = []
        for domain_name, group in (("parser", "parsers"), ("normalization", "normalizers"),
                                   ("taxonomy", "taxonomies")):
            if not report["passed"]:
                break
            domain = DomainTools(scope, domain_name, rules.to_dict()[group][0]["id"], rules, examples)
            policy = FixturePolicy(scope)
            policy.permissions |= {"tool.validate"}
            scripted = ScriptedGateway([Decision.tools(ToolCall("validate.rule", {})),
                                        Decision.finish(domain.candidate_ref)])
            task = owner.create_task(uid(), owner_domain=domain_name, kind="validate_rule", operation_id=uid(),
                                     research_ref=research_ref, trigger_ref=research_ref,
                                     input_refs=domain.task_inputs, goal_criteria=domain.goal_criteria)
            tid = task["task_id"]
            ready = owner.transition_task(tid, "READY", expected_revision=task["revision"], operation_id=uid())
            admission = scheduler.start(tid, uid(), expected_revision=ready["revision"], operation_id=uid())
            result = workflow.run_engine(AgentEngine(owner, domain, scripted, policy=policy), tid, admission)
            status = scheduler.get(admission["admission_id"])["state"]
            domain_tasks.append({"owner_domain": domain_name, "task_id": tid, "state": result.state,
                                 "admission": status, "candidate_ref": domain.candidate_ref,
                                 "evidence_refs": list(result.evidence_refs),
                                 "model_calls": result.model_calls, "tool_calls": result.tool_calls,
                                 "unsettled_effects": len(owner.list_pending_effects(tid))})
            if result.state != "SUCCEEDED" or status != "released":
                break
        passed = (report["passed"] and content_digest(export) == candidate_digest
                  and len(domain_tasks) == 3 and all(t["state"] == "SUCCEEDED" and t["admission"] == "released"
                      and t["unsettled_effects"] == 0 for t in domain_tasks))
        event_projection = []
        outcomes = []
        # No rule or event output until the gate confirms the pinned candidate.
        if passed:
            for index, raw in enumerate(records):
                observation_id = uid()
                outcome = evaluate(rules, raw, scope, "synthetic.audit", observation_id)
                outcomes.append({"record_index": index, "observation_id": observation_id,
                                 "outcome": outcome["outcome"], "diagnostics": outcome["diagnostics"]})
                if outcome["outcome"] == "complete" and outcome["event"] is not None:
                    event_projection.append(outcome["event"])
                elif outcome["event"] is not None:
                    raise RuntimeError("incomplete pipeline emitted an event")
        return {"mode": "local-synthetic-f06",
                "scope": scope, "research_id": research["research_id"], "research_revision": research["revision"],
                "duplicated_delivery_reused": True, "input_digest": digest_bytes(raw_bytes),
                "input_count": len(records), "task_state": "SUCCEEDED" if passed else "BLOCKED",
                "admission": "released" if passed else "not_completed",
                "domain_tasks": domain_tasks,
                "unsettled_effects": sum(t["unsettled_effects"] for t in domain_tasks),
                "model_calls": sum(t["model_calls"] for t in domain_tasks), "external_calls": 0,
                "validation": report, "candidate_ref": fixture_ref(scope, "candidate", 100, export),
                "evidence_ref": fixture_ref(scope, "evidence", 101, report),
                "outcomes": outcomes, "outcome_counts": dict(Counter(o["outcome"] for o in outcomes)),
                "events": event_projection,
                "rule_examples_export": export if passed else None,
                "activation": "not_performed", "native_siem_export": "not_implemented",
                "runtime_ir": "not_implemented"}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--vectors", type=Path, default=Path("schemas/f01/fixtures/contract-vectors.json"))
    args = cli.parse_args()
    outcome = run(load_json(args.vectors.read_bytes()))
    print(json.dumps(outcome, ensure_ascii=False, indent=2))
    return 0 if outcome["task_state"] == "SUCCEEDED" and outcome["admission"] == "released" else 1


if __name__ == "__main__":
    raise SystemExit(main())
