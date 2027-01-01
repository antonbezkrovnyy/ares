"""F07: one local synthetic compile/gate/activation/ingestion scenario.

No model provider, customer inputs, publication, or network services are used.
F06 produces the pinned F05 rules/examples; Rust alone interprets the input.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
import json
import os
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import UUID, uuid4

from .contracts import canonical_json, content_digest, digest_bytes, load_json
from .domains import RuleSet, SOURCE, baseline_examples, baseline_record, baseline_rules, ref
from .pilot import run as run_f06


def candidate_with_write(rules: RuleSet, examples: list[dict], scope: dict) -> tuple[RuleSet, list[dict]]:
    """A fixed, predeclared synthetic candidate, not a claim of LLM generation.

    A new action does not change any frozen baseline expectation. The changed
    normalizer and affected taxonomy receive new immutable versions and pins;
    the new taxonomy comes with positive/boundary control cases.
    """
    candidate = rules.to_dict()
    normalizer = candidate["normalizers"][0]
    normalizer["version"] = "1.1.0"
    action = next(field for field in normalizer["fields"] if field["name"] == "action")
    action["mapping"]["write"] = "write"
    taxonomy = candidate["taxonomies"][0]
    taxonomy["version"] = "1.1.0"
    taxonomy["normalization"] = ref(normalizer)
    write = deepcopy(taxonomy)
    write.update(id="synthetic.document.taxonomy.kv.write", version="1.0.0", class_id="document.write")
    write["condition"]["equals"] = "write"
    candidate["taxonomies"].append(write)
    tests = deepcopy(examples)
    for index, (name, category, size) in enumerate((
        ("document-write", "positive", 2048), ("zero-write", "boundary", 0)
    )):
        tests.append({"id": name, "category": category, "raw": baseline_record(op="write", bytes=str(size)),
                      "source": SOURCE, "scope": deepcopy(scope),
                      "observation_id": str(UUID(int=500 + index, version=4)),
                      "expected": {"outcome": "complete", "diagnostics": [],
                                   "core": {"class": "document.write", "event_time": "2026-03-10T10:15:00Z",
                                            "action": "write", "subject": "demo-7", "object": "doc-12"},
                                   "modules": [{"id": "document", "version": "1.0.0", "fields": {"size": size}}]}})
    return RuleSet.from_dict(candidate), tests


def runtime_binary(explicit: str | Path | None = None) -> Path | None:
    """Find an explicitly configured or locally built executable. No downloads."""
    env = os.getenv("ARES_RUNTIME_BIN")
    requested = explicit or env
    if requested:
        candidate = Path(requested).expanduser()
        return candidate.resolve() if candidate.is_file() else None
    name = "ares-runtime.exe" if os.name == "nt" else "ares-runtime"
    for profile in ("release", "debug"):
        candidate = Path("runtime") / "target" / profile / name
        if candidate.is_file():
            return candidate.resolve()
    found = shutil.which("ares-runtime")
    return Path(found).resolve() if found else None


class RustRuntime:
    """Bounded subprocess adapter to the actual Rust IR evaluator.

    No Python interpreter fallback. A Runtime process failure is explicit;
    raw input and diagnostics printed by the executable are not propagated in
    exception text. This single-node smoke starts a process per request, not
    a production streaming implementation.
    """

    def __init__(self, binary: Path, *, isolated_environment=False):
        self.binary = binary.resolve()
        if type(isolated_environment) is not bool:raise ValueError("f07.runtime_environment")
        self._child_environment=None
        if isolated_environment:
            self._child_environment={"PATH":os.defpath,"LANG":"C.UTF-8","LC_ALL":"C.UTF-8"}
            if os.name=="nt" and os.environ.get("SYSTEMROOT"):
                self._child_environment["SYSTEMROOT"]=os.environ["SYSTEMROOT"]

    def _call(self, command: str, bundle: dict, value) -> dict | list:
        with TemporaryDirectory(prefix="ares-f07-ir-") as tmp:
            bundlefile = Path(tmp) / "bundle.json"
            bundlefile.write_bytes(canonical_json(bundle))
            args = [str(self.binary), command, str(bundlefile)]
            stdin = None
            if command == "gate":
                examplefile = Path(tmp) / "examples.json"
                examplefile.write_bytes(canonical_json(value))
                args.append(str(examplefile))
            else:
                stdin = canonical_json(value)
            try:
                result = subprocess.run(args, input=stdin if stdin is not None else b"",
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        check=True, timeout=30, **({"env":self._child_environment} if self._child_environment is not None else {}))
                return load_json(result.stdout)
            except (subprocess.SubprocessError, OSError, ValueError):
                raise RuntimeError("f07.runtime_process_failed") from None

    def gate(self, bundle: dict, examples: list[dict]) -> dict:
        result = self._call("gate", bundle, examples)
        if not isinstance(result, dict):
            raise RuntimeError("f07.invalid_gate_report")
        return result

    def evaluate(self, bundle: dict, records: list[dict]) -> list[dict]:
        result = self._call("evaluate", bundle, records)
        if not isinstance(result, list) or len(result) != len(records):
            raise RuntimeError("f07.invalid_runtime_result")
        return result


def _require(condition, reason: str):
    if not condition:
        raise RuntimeError("f07.acceptance." + reason)


def run(vectors: dict, binary: Path, directory: Path) -> dict:
    """Run the complete synthetic F07 path in a new, explicitly local directory."""
    from .bundle_registry import BundleError, BundleRegistry
    from .rules_export import ExportPolicy, export_rules
    from .runtime_flow import BufferLimit, FlowPolicy, RuntimeFlow

    # This entry point is a fixed synthetic acceptance scenario, not a generic
    # customer-log import. Refuse accidental substitution before any processing.
    rows = vectors["raw_synthetic_fixture"]["records"]
    _require(rows == [baseline_record(), baseline_record(bytes="0"),
                      baseline_record(bytes="abc"), baseline_record(user=None)], "synthetic_fixture_only")
    directory = directory.resolve()
    directory.mkdir(parents=True, exist_ok=False, mode=0o700)
    runtime = RustRuntime(binary)
    registry = BundleRegistry(directory / "bundles.sqlite3", runtime.gate)

    f06 = run_f06(vectors)
    _require(f06["task_state"] == "SUCCEEDED" and f06["external_calls"] == 0 and f06["unsettled_effects"] == 0,
             "f06_candidate")
    frozen = f06["rule_examples_export"]
    scope = f06["scope"]
    rules = RuleSet.from_dict(frozen["rules"])
    examples = frozen["examples"]
    expected_examples = baseline_examples()
    for example in expected_examples:
        example["scope"] = deepcopy(scope)
    _require(rules.digest == baseline_rules().digest and examples == expected_examples, "pinned_f05_source")
    suite_digest = registry.freeze_examples(scope, SOURCE, examples)
    _require(suite_digest == content_digest(examples), "frozen_suite")
    first = registry.admit(scope, SOURCE, rules, suite_digest)
    try:
        registry.pin(scope, SOURCE)
    except BundleError as exc:
        _require(str(exc) == "activation.none", "no_automatic_activation")
    else:
        raise RuntimeError("f07.acceptance.automatic_activation")
    activation_op = str(uuid4())
    _require(registry.activate(scope, SOURCE, first["bundle_id"], None, activation_op) == first,
             "baseline_activation")
    _require(registry.activate(scope, SOURCE, first["bundle_id"], None, activation_op) == first,
             "duplicate_activation")
    # Runtime evaluates only the artifact for the *persisted observation pin*.
    def evaluator(pin, raw, scope, source, observation_id):
        return runtime.evaluate(registry.artifact(pin), [
            {"raw": raw, "source": source, "scope": scope, "observation_id": observation_id}
        ])[0]

    events_dir = directory / "events"
    policy = FlowPolicy(
        installation=BufferLimit(8, 2048), tenant=BufferLimit(5, 1024), source=BufferLimit(3, 512),
        ttl_seconds=3600, overflow="evict_oldest"
    )
    _require(digest_bytes(("\n".join(rows) + "\n").encode("utf-8")) == f06["input_digest"], "source_digest")
    upload = str(uuid4())
    with RuntimeFlow(directory / "flow.sqlite3", events_dir, registry.pin, evaluator, policy=policy,
                     clock=lambda: 1_800_000_000) as flow:
        initial = [flow.ingest(scope, SOURCE, upload, pos, row) for pos, row in enumerate(rows)]
        _require([r["outcome"] for r in initial] ==
                 ["complete", "complete", "normalization_error", "taxonomy_error"], "baseline_rows")
        duplicate = flow.ingest(scope, SOURCE, upload, 0, rows[0])
        _require(duplicate["duplicate"] and duplicate["observation_id"] == initial[0]["observation_id"],
                 "delivery_identity")
        independent = flow.ingest(scope, SOURCE, str(uuid4()), 0, rows[0])
        _require(independent["observation_id"] != duplicate["observation_id"] and
                 independent["outcome"] == "complete", "independent_upload")
        unknown = flow.ingest(scope, SOURCE, upload, 4, "not-a-synthetic-audit-record")
        _require(unknown["outcome"] == "unknown_format", "unknown_diagnostic")
        # ACK and pin at receipt. The retained observation is not processed until
        # the candidate is activated, proving no mixed-version interpretation.
        write_row = baseline_record(op="write", bytes="42")
        pending = flow.intake(scope, SOURCE, upload, 5, write_row)
        _require(pending["outcome"] == "received" and pending["pin"] == first, "receipt_pin")
        before = flow.report(scope, SOURCE)
        _require(before["retained_count"] <= policy.source.count and
                 before["retained_bytes"] <= policy.source.bytes and
                 before["availability"].get("evicted", 0) >= 1, "bounded_buffer")

        updated_rules, updated_examples = candidate_with_write(rules, examples, scope)
        updated_suite = registry.freeze_examples(scope, SOURCE, updated_examples)
        second = registry.admit(scope, SOURCE, updated_rules, updated_suite, first["bundle_id"])
        _require(first != second and registry.pin(scope, SOURCE) == first, "candidate_does_not_activate")
        _require(registry.activate(scope, SOURCE, second["bundle_id"], first["bundle_id"], str(uuid4())) == second,
                 "updated_activation")
        old_attempt = flow.process(scope, pending["observation_id"])
        _require(old_attempt["pin"] == first and old_attempt["outcome"] == "normalization_error",
                 "old_attempt_pin")
        replay_op = str(uuid4())
        replay = flow.replay(scope, old_attempt["observation_id"], replay_op)
        _require(replay["observation_id"] == old_attempt["observation_id"] and replay["pin"] == second and
                 replay["outcome"] == "complete" and replay["attempt"] == old_attempt["attempt"] + 1,
                 "same_observation_replay")
        replay_again = flow.replay(scope, replay["observation_id"], replay_op)
        _require(replay_again["attempt"] == replay["attempt"], "idempotent_replay")

        output_op = str(uuid4())
        output = flow.export(scope, SOURCE, output_op)
        _require(output["status"] == "confirmed" and output["count"] == 4, "confirmed_json_export")
        json_file = events_dir / output["filename"]
        event_bytes = json_file.read_bytes()
        events = load_json(event_bytes)
        _require(digest_bytes(event_bytes) == output["digest"] and
                 {e["observation_id"] for e in events} == {
                     initial[0]["observation_id"], initial[1]["observation_id"],
                     independent["observation_id"], replay["observation_id"]
                 }, "complete_events_only")
        _require(flow.export(scope, SOURCE, output_op) == output, "idempotent_event_export")
        resolved = next(e for e in events if e["observation_id"] == replay["observation_id"])
        _require(resolved["core"]["class"] == "document.write" and resolved["modules"][0]["fields"]["size"] == 42
                 and resolved["interpretation_revision"] == replay["attempt"] and resolved["bundle_id"] == second["bundle_id"],
                 "replay_event_semantics")
        m = registry.evidence(second)["manifest"]
        permission = ExportPolicy(scope, SOURCE, m["rules_digest"], m["examples_digest"], mode="read_export")
        rules_output = export_rules(registry, second, permission, directory / "rules")
        _require(Path(rules_output["path"]).exists(), "separate_rule_package")

        rollback_op = str(uuid4())
        _require(registry.rollback(scope, SOURCE, first["bundle_id"], second["bundle_id"], rollback_op) == first
                 and registry.pin(scope, SOURCE) == first, "rollback")
        after_rollback = flow.ingest(scope, SOURCE, str(uuid4()), 0, write_row)
        _require(after_rollback["outcome"] == "normalization_error" and after_rollback["pin"] == first,
                 "new_observation_after_rollback")
        _require(json_file.read_bytes() == event_bytes, "historical_output_immutable")
        report = flow.report(scope, SOURCE)
        _require(report["accepted"] == sum(report["outcomes"].values()) and
                 report["confirmed_current"] == 4 and report["duplicate_deliveries"] == 1 and
                 report["retained_count"] <= policy.source.count and
                 report["retained_bytes"] <= policy.source.bytes, "reconciliation")

    result = {
        "mode": "local-synthetic-f07", "passed": True, "external_model_calls": 0,
        "paid_calls": 0, "f06": {"task_state": f06["task_state"], "domain_tasks": f06["domain_tasks"],
                               "scripted_model_calls": f06["model_calls"], "unsettled_effects": f06["unsettled_effects"],
                               "input_digest": f06["input_digest"]},
        "baseline": registry.evidence(first)["manifest"], "baseline_gate": registry.evidence(first)["gate"],
        "candidate": registry.evidence(second)["manifest"], "candidate_gate": registry.evidence(second)["gate"],
        "activation": {"explicit": True, "active_after_rollback": registry.pin(scope, SOURCE)["bundle_id"]},
        "initial": initial, "duplicate": duplicate, "independent": independent, "unknown": unknown,
        "before_activation": before, "old_attempt": old_attempt, "replay": replay, "after_rollback": after_rollback,
        "events": events, "event_export": output, "rule_export": {**rules_output, "path": Path(rules_output["path"]).relative_to(directory).as_posix()},
        "reconciliation": report,
    }
    (directory / "report.json").write_bytes(canonical_json(result))
    return result


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--vectors", type=Path, default=Path("schemas/f01/fixtures/contract-vectors.json"))
    cli.add_argument("--runtime", type=Path, help="path to built ares-runtime executable")
    cli.add_argument("--output-dir", type=Path, help="new directory for durable scenario artifacts; default is temporary")
    args = cli.parse_args()
    binary = runtime_binary(args.runtime)
    if binary is None:
        cli.error("Rust runtime unavailable; cargo build --locked --manifest-path runtime/Cargo.toml or set ARES_RUNTIME_BIN")
    vectors = load_json(args.vectors.read_bytes())
    if args.output_dir:
        result = run(vectors, binary, args.output_dir)
    else:
        with TemporaryDirectory(prefix="ares-f07-") as tmp:
            result = run(vectors, binary, Path(tmp) / "scenario")
            # The stdout report remains useful; the temporary file paths do not.
            result["artifacts_temporary"] = True
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
