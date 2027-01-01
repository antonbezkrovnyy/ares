"""S11 first local handoff: typed synthetic normalization contract, NOT a native SIEM rule.

Read an exact admitted ARES snapshot and separately approved stage expectations.
No LLM, vendor SDK/tenant, exchange submission, licensing inference or activation.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass, replace
import json
import os
import stat
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from .bundle_registry import BundleError, BundleRegistry, _require
from .contracts import canonical_json, content_digest, digest_bytes
from .domains import (RuleSet, SOURCE, demo_examples, demo_rules, demo_scope,
                      normalize, parse, ref)
from .domains.rules import DomainError, TYPES
from .f07_pilot import RustRuntime, runtime_binary
from .rules_export import FORMAT_SPEC, _publish

FORMAT = "ares.siem-normalization-handoff/1.0.0"
TARGETS = {"mp_siem", "kuma"}
CATEGORIES = {"positive", "negative", "boundary"}
STAGE_OUTCOMES = {"normalized", "unknown_format", "ambiguous_parser", "parser_error", "normalization_error"}
_VERSION_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")


@dataclass(frozen=True)
class HandoffPolicy:
    scope: dict
    source_id: str
    rules_digest: str
    examples_digest: str
    stage_controls_digest: str
    target_vendor: str
    requested_product_version: str | None = None
    synthetic_authorized: bool = False
    mode: str = "local_synthetic_authoring"


def _snapshot(value):
    # Detached canonical snapshot. No application-level continuation with
    # mutable caller dictionaries after an exact authorization decision.
    try:
        return json.loads(canonical_json(value))
    except Exception:
        raise BundleError("handoff.schema") from None


def _stage_projection(rules, ex):
    """Execute only Parser + Normalization, deliberately excluding Taxonomy.

    Even a failed normalizer may produce partial typed values internally; never
    return these as a consumable event or as a successful handoff expectation.
    """
    parsed = parse(rules, ex["raw"], ex["source"])
    if parsed["outcome"] != "unique_match":
        return {"outcome": parsed["outcome"], "diagnostics": parsed["diagnostics"],
                "parser": None, "normalization": None, "fields": None}
    normal = normalize(rules, parsed)
    fields = None
    if normal["outcome"] == "normalized":
        fields = {}
        for name, value in normal["values"].items():
            lineage = value["lineage"]
            fields[name] = {**{k:value[k] for k in ("value", "type", "unit")},
                            **{k:lineage[k] for k in ("capture", "path", "operation")}}
            if "chain" in lineage:fields[name]["chain"]=lineage["chain"]
    return {"outcome": normal["outcome"], "diagnostics": normal["diagnostics"],
            "parser": parsed["parser"], "normalization": normal.get("normalization"),
            "fields": fields}


def _raw_digest(example):
    _require(type(example.get("raw")) is str, "handoff.examples")
    try:
        return digest_bytes(example["raw"].encode("utf-8", "strict"))
    except (UnicodeError, ValueError):
        raise BundleError("handoff.examples") from None


def _controls(rules, examples, controls):
    """Compare all independently declared stage expectations to the exact local execution."""
    _require(type(controls) is list and len(controls) == len(examples) and 0 < len(controls) <= 256
             and len(canonical_json(controls)) <= 2 * 1024 * 1024, "handoff.controls")
    coverage = {r["id"]: set() for r in rules.to_dict()["normalizers"]}
    parser_negative = False
    packaged, checks, seen = [], [], set()
    for ex, control in zip(examples, controls):
        _require(type(control) is dict and set(control) == {"id", "raw_sha256", "category", "expected"}
                 and control["id"] == ex["id"] and control["id"] not in seen
                 and control["raw_sha256"] == _raw_digest(ex)
                 and control["category"] in CATEGORIES, "handoff.control_binding")
        seen.add(control["id"])
        expected = control["expected"]
        _require(type(expected) is dict and set(expected) == {"outcome", "diagnostics", "parser", "normalization", "fields"}
                 and expected["outcome"] in STAGE_OUTCOMES
                 and (control["category"] != "positive" or expected["outcome"] == "normalized")
                 and (control["category"] != "negative" or expected["outcome"] != "normalized"),
                 "handoff.controls")
        actual = _stage_projection(rules, ex)
        _require(canonical_json(actual) == canonical_json(expected), "handoff.control_mismatch")
        normalized = actual["outcome"] == "normalized"
        if normalized:
            coverage[actual["normalization"]["id"]].add(control["category"])
        elif control["category"] == "negative":
            if actual["outcome"] in {"unknown_format","ambiguous_parser","parser_error"}:
                parser_negative = True
            elif actual.get("normalization") is not None:
                coverage[actual["normalization"]["id"]].add("negative")
        # Deliberately omit scope/observation IDs, full taxonomy expected
        # events, gate actual values and partial rejected values.
        packaged.append({"id":control["id"], "raw_sha256":control["raw_sha256"], "raw":ex["raw"],
                         "source":ex["source"], "category":control["category"],
                         "admitted_full_chain_category":ex["category"], "expected":expected})
        checks.append({"id":control["id"], "category":control["category"], "passed":True,
                       "stage_outcome":actual["outcome"]})
    _require(parser_negative and all(CATEGORIES <= found for found in coverage.values())
             and {c["category"] for c in controls} == CATEGORIES, "handoff.stage_coverage")
    return packaged, {"passed":True, "kind":"ares_local_stage_expectation_check",
                      "checks": checks, "parser_negative_covered":parser_negative,
                      "normalization_coverage": {k:sorted(v) for k,v in sorted(coverage.items())}}


def _vendor_boundary(policy):
    common = ["native_candidate_not_generated", "vendor_taxonomy_or_schema_unbound",
              "vendor_product_behavior_unverified"]
    if policy.requested_product_version is None:
        common.append("target_product_version_unconfirmed")
    else:
        common.append("requested_product_version_not_verified")
    if policy.target_vendor == "mp_siem":
        requirements = ["official_sdk_and_taxonomy_schema_macro_versions",
                        "official_sdk_compile_and_replay", "isolated_mp_siem_import_and_behavior"]
    else:
        requirements = ["isolated_kuma_normalizer_resource_export_import_roundtrip",
                        "verified_supported_resource_authoring_format_and_dependencies",
                        "isolated_kuma_behavior_on_stage_cases"]
    return {
        "status":"blocked_vendor_verification", "native_artifact":None,
        "target_vendor":policy.target_vendor, "requested_product_version":policy.requested_product_version,
        "sdk_verified":False, "product_imported":False, "product_behavior_verified":False,
        "blocked_by":common, "next_vendor_evidence_required":requirements,
        "community_delivery":{"available":False,"reason":"native_verification_and_exact_contribution_not_confirmed"},
        "rights":"local synthetic authoring handoff only; not native delivery, license grant, distribution or Exchange authorization"
    }


def build_siem_handoff(registry: BundleRegistry, pin, policy: HandoffPolicy, stage_controls, *, _chain_authority=None):
    """Build a deterministic semantic artifact, never pretend to author native syntax.

    The trusted owner must have separately authorized *all* exact source
    literals, control inputs, expectations and target. Synthetic attestation
    is an owner assertion, not automatic data classification.
    """
    try:
        _require(type(policy) is HandoffPolicy and type(pin) is dict, "handoff.policy")
        policy = replace(policy, scope=_snapshot(policy.scope))
        pin = _snapshot(pin)
        _require(policy.synthetic_authorized is True
                 and policy.mode == "local_synthetic_authoring" and type(pin) is dict
                 and policy.scope == pin.get("scope") and policy.source_id == pin.get("source_id")
                 and policy.target_vendor in TARGETS
                 and (policy.requested_product_version is None or
                      type(policy.requested_product_version) is str and _VERSION_LABEL.fullmatch(policy.requested_product_version)),
                 "handoff.policy")
        stage_controls = _snapshot(stage_controls)
        _require(content_digest(stage_controls) == policy.stage_controls_digest, "handoff.policy")
        evidence = registry.evidence(pin)
        admitted = evidence["manifest"]
        rules = RuleSet.from_dict(registry.rules(pin))
        data = rules.to_dict()
        chain_proof=None
        if any(n["format"]!="ares.normalization/1.0.0" for n in data["normalizers"]):
            _require(policy.target_vendor=="mp_siem" and _chain_authority is not None,"handoff.chain_unverified")
            from .mp_xp_chain import require_chain
            chain_proof=require_chain(_chain_authority,rules,pin=pin,stage_controls_digest=policy.stage_controls_digest)
        else:_require(_chain_authority is None,"handoff.chain_unverified")
        examples = evidence["examples"]
        _require(rules.digest == admitted["rules_digest"] == policy.rules_digest
                 and content_digest(examples) == admitted["examples_digest"] == policy.examples_digest
                 and evidence["gate"]["passed"] is True, "handoff.policy")
        _require(all(r["source"] == policy.source_id for r in data["parsers"])
                 and all(e["source"] == policy.source_id and e["scope"] == pin["scope"] for e in examples),
                 "handoff.source")
        # Never export a subset that hides another parser competing on the
        # same source. Require a pinned Normalization for every admitted Parser.
        _require({n["parser"]["id"] for n in data["normalizers"]} == {p["id"] for p in data["parsers"]},
                 "handoff.incomplete_normalization")
        packaged, validation = _controls(rules, examples, stage_controls)
        semantic = [{
            "normalization":ref(n),"parser":n["parser"],
            "fields":[{"name":f["name"],"capture":f["capture"],"operation":f["operation"],
                       "type":TYPES[f["operation"]],"unit":f["unit"],"required":f["required"],
                       "mapping": f["mapping"]} for f in n["fields"]]
        } for n in data["normalizers"]]
        if chain_proof is not None:
            # Only the explicitly authorized chain path includes ordered
            # steps; never pass a terminal-only semantic contract to a target.
            for profile,n in zip(semantic,data["normalizers"]):
                profile["chain_policy"]=n["chain_policy"];profile["primitive_catalog"]=n["primitive_catalog"]
                for field,nf in zip(profile["fields"],n["fields"]):field["steps"]=nf["steps"]
        documents = {
            "source_normalization_rules":{"parsers":data["parsers"],"normalizers":data["normalizers"],
                **({"parser_components":data["parser_components"]} if "parser_components" in data else {})},
            "semantic_contract":{"profiles":semantic,"field_namespace":"ares_normalized_fields_not_vendor_taxonomy",
                                 "formats":{"parser":FORMAT_SPEC["parser"] if "parser_components" not in data else
                                    "ares.parser/1.1.0 component-graph; exact content refs to included sorted independent parser_components; owner execution_limits; typed scalar capture paths",
                                    "normalization":FORMAT_SPEC["normalization"]},
                                 "failure_policy":"no partial normalized output on rejected parser or required normalization failure"},
            "stage_controls":packaged,
            "local_validation":{**validation,"admitted_full_chain_gate_passed":True,
                                "admitted_full_chain_validation_digest":admitted["validation_digest"],
                                "validator_version":admitted["validator_version"],
                                "runtime_version":admitted["runtime_version"],
                                "scope_of_validation":"local ARES synthetic controls, not native vendor validation"},
            "vendor_boundary":_vendor_boundary(policy)
        }
        if chain_proof is not None:documents["normalization_chain_proof"]=chain_proof
        manifest = {
            "format":FORMAT,"source_id":policy.source_id,"admitted_bundle_id":pin["bundle_id"],
            "admitted_rules_digest":rules.digest,"admitted_examples_digest":policy.examples_digest,
            "stage_controls_digest":policy.stage_controls_digest,
            "parser_releases":[ref(r) for r in data["parsers"]],
            "normalization_releases":[ref(r) for r in data["normalizers"]],
            "dependencies":[{"rule":ref(n),"depends_on":n["parser"]} for n in data["normalizers"]],
            "target_vendor":policy.target_vendor,"requested_product_version":policy.requested_product_version,
            "data_class":"owner_attested_synthetic_only",
            "objects":{k:content_digest(v) for k,v in documents.items()},
        }
        manifest["handoff_id"]=content_digest(manifest)
        return {"manifest":manifest,**documents}
    except BundleError:
        raise
    except (DomainError,TypeError,KeyError,ValueError,UnicodeError):
        raise BundleError("handoff.invalid") from None


def export_siem_handoff(registry, pin, policy, stage_controls, directory):
    payload = build_siem_handoff(registry,pin,policy,stage_controls)
    handoff_id = payload["manifest"]["handoff_id"]
    body = canonical_json(payload) + b"\n"
    directory = Path(directory)
    try:
        directory.mkdir(mode=0o700,parents=True,exist_ok=True)
        info = directory.lstat()
        _require(stat.S_ISDIR(info.st_mode) and (os.name != "posix" or
                 (info.st_uid == os.getuid() and not info.st_mode & 0o077)), "handoff.destination")
    except OSError:
        raise BundleError("handoff.destination") from None
    path = _publish(directory,handoff_id + ".siem-handoff.json",body)
    return {"handoff_id":handoff_id,"path":str(path),"digest":digest_bytes(body),
            "status":"blocked_vendor_verification","native_artifact":None}


def demo_stage_controls():
    """Independently written expectations for built-in JSON synthetic controls.

    This authoring fixture never invokes the candidate transformation to
    construct the expected outputs. Known rule identities bind the assertions;
    all expected values/diagnostics are declared below.
    """
    data = demo_rules().to_dict()
    parser, normalizer = ref(data["parsers"][0]),ref(data["normalizers"][0])
    def fail(outcome,diagnostic,stage="parser"):
        return {"outcome":outcome,"diagnostics":[diagnostic],
                "parser":parser if stage=="normalization" else None,
                "normalization":normalizer if stage=="normalization" else None,"fields":None}
    def normalized(size,actor="demo-7",action="read"):
        values = {
            "event_time":("2026-03-10T10:15:00Z","timestamp",None,"timestamp","utc-timestamp"),
            "actor":(actor,"string",None,"user","nonempty-string"),
            "action":(action,"string",None,"op","enum"),
            "document":("doc-12","string",None,"object","nonempty-string"),
            "size_bytes":(size,"integer","bytes","bytes","uint-bytes")
        }
        diagnostics = []
        if actor is None:
            del values["actor"]
            diagnostics.append("normalization.actor.missing")
        fields = {}
        for name,(value,typ,unit,capture,operation) in values.items():
            fields[name] = {"value":value,"type":typ,"unit":unit,"capture":capture,"path":"/"+capture,"operation":operation}
        return {"outcome":"normalized","diagnostics":diagnostics,"parser":parser,"normalization":normalizer,"fields":fields}
    def norm_fail(reason):
        return fail("normalization_error",reason,"normalization")
    # Do not infer normalization success from the full-chain category:
    # missing actor and class list both normalize successfully, but fail Taxonomy.
    expected = {
        "document-read":("positive",normalized(2048)),
        "zero-bytes":("boundary",normalized(0)),
        "max-bytes":("boundary",normalized(9007199254740991)),
        "unknown-kind":("negative",fail("unknown_format","parser.no_match")),
        "trailing":("negative",fail("unknown_format","parser.decode")),
        "not-integer":("negative",norm_fail("normalization.size_bytes.invalid")),
        "negative-bytes":("boundary",norm_fail("normalization.size_bytes.range")),
        "overflow":("boundary",norm_fail("normalization.size_bytes.range")),
        "empty":("negative",norm_fail("normalization.size_bytes.empty")),
        "null":("negative",norm_fail("normalization.size_bytes.null")),
        "wrong-type":("negative",norm_fail("normalization.size_bytes.type")),
        "no-zone":("negative",norm_fail("normalization.event_time.timestamp_context_or_format")),
        "missing-actor":("boundary",normalized(2048,actor=None)),
        "unknown-class":("boundary",normalized(2048,action="list")),
    }
    return [{"id":ex["id"],"raw_sha256":_raw_digest(ex),"category":expected[ex["id"]][0],
             "expected":expected[ex["id"]][1]} for ex in demo_examples()]


def run_demo(target_vendor, directory, *, runtime, requested_product_version=None):
    """Explicit offline demo: fresh synthetic bundle, real Rust gate, read-only handoff."""
    binary=runtime_binary(runtime)
    _require(binary is not None,"handoff.runtime_missing")
    # Freeze independent stage expectations before gate or export execution.
    controls,examples,rules,scope=demo_stage_controls(),demo_examples(),demo_rules(),demo_scope()
    with TemporaryDirectory(prefix="ares-siem-handoff-") as tmp:
        path=Path(tmp)/"bundles.db"
        registry=BundleRegistry(path,RustRuntime(binary).gate)
        suite=registry.freeze_examples(scope,SOURCE,examples)
        pin=registry.admit(scope,SOURCE,rules,suite)
        policy=HandoffPolicy(scope,SOURCE,rules.digest,suite,content_digest(controls),
                             target_vendor,requested_product_version,True)
        readonly=BundleRegistry(path,lambda *_: None,mode="read_export")
        return export_siem_handoff(readonly,pin,policy,controls,directory)


class _Cli(argparse.ArgumentParser):
    def error(self,message):
        self.exit(2,"Invalid arguments. See --help; this is synthetic local handoff only.\n")


def main(argv=None):
    parser=_Cli(description=__doc__,allow_abbrev=False)
    parser.add_argument("--demo",action="store_true",required=True)
    parser.add_argument("--target",required=True,choices=sorted(TARGETS))
    parser.add_argument("--requested-product-version")
    parser.add_argument("--output-dir",type=Path,required=True)
    parser.add_argument("--runtime",type=Path,help="trusted already-built local Rust Runtime binary")
    args=parser.parse_args(argv)
    try:
        result=run_demo(args.target,args.output_dir,runtime=args.runtime,
                        requested_product_version=args.requested_product_version)
        print(canonical_json({**result,"profile":"synthetic_json_demo"}).decode("utf-8"))
        return 0
    except BundleError as err:
        print(json.dumps({"status":"blocked","reason":str(err)}))
        return 1
    except Exception:
        print(json.dumps({"status":"blocked","reason":"handoff.failed_closed"}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
