"""Synthetic independent owner controls and version coexistence; no actual corpus rows."""
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4

from ares_core.asa106100_fixture import SOURCE, owner_rules
from ares_core.asa106100_multimodule_fixture import (
    ORIGIN, NETWORK, ACL, LEGACY_CROSSWALK, owner_module_definitions, owner_multimodule_rules,
    declared_multimodule_expected, inspect_multimodule, prove_legacy_equivalence)
from ares_core.bundle_registry import BundleError
from ares_core.compiler import compile_bundle, validate_bundle_examples
from ares_core.contracts import canonical_json
from ares_core.domains.pipeline import evaluate
from ares_core.domains.rules import DomainError, ref
from ares_core.domains.validation import semantic_lineage
from ares_core.fixture_ingress import FixtureApproval, FixtureIngress
from ares_core.runtime_stand import RuntimeStand
from test_asa106100_fixture import facts, raw, suite as legacy_suite


def uid():return str(uuid4())


def owner_suite(scope):
    """Frozen expectations from documentation ranges, not rule execution."""
    f=facts(host="192.0.2.201",src_ip="192.0.2.8",dst_ip="198.51.100.11",acl="synthetic-policy")
    edge=facts(event_time_local="Feb 29 2024 00:00:00",host="observer-synthetic-2",src_ip="203.0.113.200",
               src_port="0",dst_port="65535",hit_count="9007199254740991",hash2="0x00000000")
    cases=[
        ("positive","positive",raw(f),declared_multimodule_expected(f,"2023-02-12T13:00:30Z")),
        ("boundary","boundary",raw(edge),declared_multimodule_expected(edge,"2024-02-29T00:00:00Z")),
        ("other-message","negative",raw(f).replace("-106100:","-106023:"),{"outcome":"unknown_format","diagnostics":["parser.no_match"]}),
        ("wrong-ip","negative",raw(facts(src_ip="192.0.002.1")),{"outcome":"unknown_format","diagnostics":["parser.no_match"]}),
        ("invalid-port","negative",raw(facts(src_port="65536")),{"outcome":"normalization_error","diagnostics":["normalization.source_port.range"]}),
        ("invalid-timestamp","negative",raw(facts(event_time_local="Feb 30 2023 13:00:30")),{"outcome":"normalization_error","diagnostics":["normalization.event_time.invalid"]}),
        ("other-class","negative",raw(facts(action="permitted")),{"outcome":"taxonomy_error","diagnostics":["taxonomy.no_class"]}),
    ]
    return [{"id":"asa.multi."+name,"category":cat,"raw":text,"expected":expected,
             "scope":scope,"source":SOURCE,"observation_id":uid()} for name,cat,text,expected in cases]


def projected(result):
    e=result["event"];p={k:result[k] for k in ("outcome","diagnostics")}
    if e:p.update(core=e["core"],modules=e["modules"],lineage=semantic_lineage(e))
    return p


class MultiModuleAsaOwnerTests(unittest.TestCase):
    def setUp(self):self.scope={k:uid() for k in ("installation_id","tenant_id","environment_id")}

    def test_separate_bundle_exact_independent_controls_and_lossless_crosswalk(self):
        old=owner_rules("+00:00");new=owner_multimodule_rules("+00:00")
        old_rules=canonical_json(old.to_dict());old_cases=legacy_suite(self.scope);old_frozen=canonical_json(old_cases)
        old_bundle=compile_bundle(old,old_cases);old_bytes=canonical_json(old_bundle)
        cases=owner_suite(self.scope);bundle=compile_bundle(new,cases)
        self.assertTrue(validate_bundle_examples(bundle,cases)["passed"])
        self.assertEqual(bundle["manifest"]["extensions"]["taxonomy"],"1.1.0")
        self.assertEqual(bundle["manifest"]["output_schema"],"1.1.0")
        self.assertEqual(bundle["manifest"]["previous_bundle_id"],None)
        self.assertEqual(old.to_dict()["parsers"],new.to_dict()["parsers"])
        self.assertEqual(old.to_dict()["normalizers"],new.to_dict()["normalizers"])
        self.assertEqual(old_rules,canonical_json(old.to_dict()))
        self.assertEqual(old_frozen,canonical_json(old_cases))
        self.assertEqual(old_bytes,canonical_json(compile_bundle(old,old_cases)))
        self.assertNotEqual(bundle["manifest"]["bundle_id"],old_bundle["manifest"]["bundle_id"])
        # Old owner expectations cannot be silently treated as the new output shape.
        with self.assertRaises(DomainError):compile_bundle(new,old_cases)
        for e in cases:
            actual=evaluate(new,e["raw"],self.scope,SOURCE,e["observation_id"])
            self.assertEqual(projected(actual),e["expected"],e["id"])
            if actual["event"] is not None:
                before=evaluate(old,e["raw"],self.scope,SOURCE,e["observation_id"])["event"]
                saved=canonical_json(before)
                proof=prove_legacy_equivalence(before,actual["event"])
                self.assertEqual(proof["matched_legacy_module_fields"],16)
                self.assertEqual(proof["matched_core_fields"],5)
                self.assertEqual(proof["new_module_count"],3)
                self.assertEqual(canonical_json(before),saved)
        report=validate_bundle_examples(bundle,cases)
        self.assertEqual(len(report["module_coverage"]),3)
        self.assertTrue(all(row==["boundary","positive"] for row in report["module_coverage"].values()))

    def test_independent_generic_defs_stable_and_no_default_timezone(self):
        defs=owner_module_definitions()
        self.assertEqual([d["id"] for d in defs],[ORIGIN,NETWORK,ACL])
        different_source=owner_multimodule_rules("+02:00",source="synthetic.other.transport").to_dict()
        self.assertEqual([ref(d) for d in defs],[ref(d) for d in different_source["module_definitions"]])
        self.assertNotIn("asa.106100",json.dumps(defs))
        f=facts();result=inspect_multimodule(raw(f),self.scope,uid())
        self.assertEqual(result["parser"]["outcome"],"unique_match")
        self.assertEqual(len(result["parser"]["captures"]),17)
        self.assertEqual(result["normalization"]["diagnostics"],["normalization.event_time.timestamp_context_or_format"])
        self.assertIsNone(result["complete"]["event"])
        with self.assertRaises(DomainError):compile_bundle(owner_multimodule_rules(None),owner_suite(self.scope))

    def test_crosswalk_exact_types_and_qualified_provenance(self):
        f=facts();id=uid();text=raw(f);before=evaluate(owner_rules("+00:00"),text,self.scope,SOURCE,id)["event"]
        after=evaluate(owner_multimodule_rules("+00:00"),text,self.scope,SOURCE,id)["event"]
        self.assertEqual(projected({"outcome":"complete","diagnostics":[],"event":after}),declared_multimodule_expected(f,"2023-02-12T13:00:30Z"))
        for alteration in ("wrong_type","wrong_capture","wrong_module_ref"):
            bad=deepcopy(after)
            if alteration=="wrong_type":bad["modules"][1]["fields"]["source_port"]=str(f["src_port"])
            elif alteration=="wrong_capture":bad["lineage"]["module/"+NETWORK+"/source_port"]["capture"]="dst_port"
            else:bad["modules"][2]["definition_ref"]["digest"]="0"*64
            with self.subTest(alteration=alteration),self.assertRaises(DomainError):prove_legacy_equivalence(before,bad)
        self.assertEqual(len(LEGACY_CROSSWALK),16)


@unittest.skipUnless(os.environ.get("ARES_MULTIMODULE_RUNTIME_BIN"),"exact verified multi-module Rust binary required")
class NativeMultiModuleAsaTests(unittest.TestCase):
    def test_old_observation_unchanged_new_private_stand_export_and_no_default_upgrade(self):
        binary=Path(os.environ["ARES_MULTIMODULE_RUNTIME_BIN"])
        scope={k:uid() for k in ("installation_id","tenant_id","environment_id")}
        f=facts(event_time_local="Apr 4 2025 04:05:06",host="observer-synthetic-3",src_ip="203.0.113.99",src_port="123",dst_ip="198.51.100.31",dst_port="456",hit_count="4")
        body=raw(f).encode()+b"\n";old_rules=owner_rules("+00:00");new_rules=owner_multimodule_rules("+00:00")
        with TemporaryDirectory() as td:
            base=Path(td);old_root=base/"old-stand";new_root=base/"new-stand"
            inputs=base/"inputs";inputs.mkdir();(inputs/"fixture.log").write_bytes(body)
            def ingest(stand):
                ingress=FixtureIngress(stand.root/"fixture-uploads.db",inputs,stand.flow,scope=scope,source=SOURCE,operator_id=stand.operator_id)
                receipt=ingress.ingest_file(FixtureApproval(scope,SOURCE,uid(),stand.operator_id,
                    hashlib.sha256(body).hexdigest(),"synthetic_fixture",True,4096,1),"fixture.log")
                row=receipt["rows"][0];self.assertEqual(row["outcome"],"complete");self.assertEqual(row["availability"],"released_complete")
                return row["observation_id"],stand.flow.history(scope,row["observation_id"])[0]["event"]
            old_cases=legacy_suite(scope);new_cases=owner_suite(scope)
            with RuntimeStand.create(old_root,SOURCE,scope=scope,demo_profile=True,runtime_binary=binary) as stand:
                old_pin=stand.admit_native(old_rules,old_cases);stand.activate_native(old_pin["bundle_id"],None,uid())
                old_id,old_event=ingest(stand);saved=canonical_json(old_event)
                with self.assertRaises(BundleError):stand.admit_native(new_rules,new_cases,previous_bundle_id=old_pin["bundle_id"])
                self.assertEqual(stand.active_pin(),old_pin)
                self.assertEqual(canonical_json(stand.flow.history(scope,old_id)[0]["event"]),saved)
            with RuntimeStand.create(new_root,SOURCE,scope=scope,demo_profile=True,runtime_binary=binary) as stand:
                new_pin=stand.admit_native(new_rules,new_cases);self.assertIsNone(stand.active_pin())
                # Local exact Rust evaluation of the same observation ID proves cross-version equivalence without editing old history.
                result=stand.runtime.evaluate(stand.bundles.artifact(new_pin),[{"raw":raw(f),"source":SOURCE,"scope":scope,"observation_id":old_id}])[0]
                self.assertEqual(projected(result),declared_multimodule_expected(f,"2025-04-04T04:05:06Z"))
                self.assertEqual(prove_legacy_equivalence(old_event,result["event"])["matched_legacy_module_fields"],16)
                stand.activate_native(new_pin["bundle_id"],None,uid());new_id,new_event=ingest(stand)
                self.assertNotEqual(old_id,new_id);self.assertEqual(new_event["schema_version"],"1.1.0")
                self.assertEqual([m["id"] for m in new_event["modules"]],[ORIGIN,NETWORK,ACL])
                self.assertEqual(stand.export(uid())["status"],"confirmed")
                self.assertEqual(stand.status()["model_calls_added_by_command"],0)
                self.assertEqual(stand.status()["runtime"]["retained_count"],0)
            with RuntimeStand.open(old_root,runtime_binary=binary) as stand:
                self.assertEqual(stand.active_pin(),old_pin)
                self.assertEqual(canonical_json(stand.flow.history(scope,old_id)[0]["event"]),saved)
                self.assertEqual(stand.flow.history(scope,old_id)[0]["event"]["schema_version"],"1.0.0")

if __name__=="__main__":unittest.main()
