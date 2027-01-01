"""Vendor-neutral handoff over a real admitted synthetic registry; no vendor API."""
import copy
from dataclasses import replace
import json
import os
import subprocess
import sys
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ares_core.bundle_registry import BundleError, BundleRegistry
from ares_core.contracts import canonical_json, content_digest, digest_bytes
from ares_core.domains import SOURCE, demo_examples, demo_rules, demo_scope, ref
from ares_core.f07_pilot import runtime_binary
from ares_core.siem_handoff import (FORMAT, HandoffPolicy, build_siem_handoff, demo_stage_controls,
                                    export_siem_handoff, run_demo)
from test_bundle_registry import passing_report


class Handoff(unittest.TestCase):
    def setUp(self):
        root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.directory=root/"handoff"
        self.rules, self.examples, self.scope = demo_rules(),demo_examples(),demo_scope()
        self.controls=demo_stage_controls()  # independently declared BEFORE admission
        db=root/"bundles.db"
        registry=BundleRegistry(db,passing_report)  # fixture only; real Rust separate below
        suite=registry.freeze_examples(self.scope,SOURCE,self.examples)
        self.pin=registry.admit(self.scope,SOURCE,self.rules,suite)
        self.registry=BundleRegistry(db,lambda *_:self.fail("handoff must not execute gate/model"),mode="read_export")
        self.policy=HandoffPolicy(self.scope,SOURCE,self.rules.digest,suite,content_digest(self.controls),"mp_siem",
                                  synthetic_authorized=True)

    def build(self,policy=None,controls=None):
        return build_siem_handoff(self.registry,self.pin,policy or self.policy,
                                  self.controls if controls is None else controls)

    def export(self,policy=None,controls=None):
        return export_siem_handoff(self.registry,self.pin,policy or self.policy,
                                   self.controls if controls is None else controls,self.directory)

    def test_exact_manifest_deterministic_scoped_readonly_handoff(self):
        a=self.export()
        self.assertEqual(a,self.export())
        raw=Path(a["path"]).read_bytes()
        self.assertEqual(a["digest"],digest_bytes(raw))
        p=json.loads(raw);m=copy.deepcopy(p["manifest"])
        self.assertEqual(m.pop("handoff_id"),content_digest(m))
        self.assertEqual(m["format"],FORMAT)
        self.assertEqual(m["admitted_bundle_id"],self.pin["bundle_id"])
        for name,digest in m["objects"].items():
            self.assertEqual(digest,content_digest(p[name]))
        rs=self.rules.to_dict()
        self.assertEqual(m["parser_releases"],[ref(r) for r in rs["parsers"]])
        self.assertEqual(m["normalization_releases"],[ref(r) for r in rs["normalizers"]])
        self.assertEqual(set(p["source_normalization_rules"]),{"parsers","normalizers"})
        self.assertEqual(p["source_normalization_rules"]["normalizers"],rs["normalizers"])
        self.assertNotIn('"scope"',raw.decode())
        self.assertNotIn('"observation_id"',raw.decode())
        self.assertNotIn('"taxonomies"',raw.decode())
        self.assertTrue(all(c["passed"] for c in p["local_validation"]["checks"]))
        self.assertTrue(p["local_validation"]["parser_negative_covered"])
        self.assertEqual(len(p["stage_controls"]),len(self.examples))
        self.assertEqual(p["vendor_boundary"]["status"],"blocked_vendor_verification")
        self.assertIsNone(p["vendor_boundary"]["native_artifact"])
        self.assertFalse(p["vendor_boundary"]["product_behavior_verified"])
        self.assertFalse(p["vendor_boundary"]["community_delivery"]["available"])
        with self.assertRaisesRegex(BundleError,"activation.none"):
            self.registry.pin(self.scope,SOURCE)

    def test_stage_not_taxonomy_and_no_partial_rejected_values(self):
        p=self.build()
        cases={c["id"]:c for c in p["stage_controls"]}
        self.assertEqual(cases["missing-actor"]["admitted_full_chain_category"],"negative")
        self.assertEqual(cases["missing-actor"]["expected"]["outcome"],"normalized")
        self.assertNotIn("actor",cases["missing-actor"]["expected"]["fields"])
        self.assertEqual(cases["missing-actor"]["expected"]["diagnostics"],["normalization.actor.missing"])
        self.assertEqual(cases["unknown-class"]["expected"]["outcome"],"normalized")
        self.assertEqual(cases["unknown-class"]["expected"]["fields"]["action"]["value"],"list")
        self.assertEqual(cases["document-read"]["expected"]["fields"]["event_time"]["value"],"2026-03-10T10:15:00Z")
        self.assertEqual(cases["document-read"]["expected"]["fields"]["size_bytes"]["value"],2048)
        self.assertEqual(cases["document-read"]["expected"]["fields"]["size_bytes"]["unit"],"bytes")
        for c in cases.values():
            if c["expected"]["outcome"]!="normalized":
                self.assertIsNone(c["expected"]["fields"],c["id"])

    def test_target_label_is_not_verified_profile(self):
        a=self.build()
        b=self.build(replace(self.policy,target_vendor="kuma",requested_product_version="3.0.1"))
        self.assertNotEqual(a["manifest"]["handoff_id"],b["manifest"]["handoff_id"])
        self.assertEqual(a["source_normalization_rules"],b["source_normalization_rules"])
        self.assertEqual(b["vendor_boundary"]["requested_product_version"],"3.0.1")
        self.assertIn("requested_product_version_not_verified",b["vendor_boundary"]["blocked_by"])
        self.assertFalse(b["vendor_boundary"]["sdk_verified"])
        self.assertFalse(b["vendor_boundary"]["product_imported"])
        self.assertIsNone(b["vendor_boundary"]["native_artifact"])

    def test_unapproved_content_or_scope_denied_before_read_or_write(self):
        for p in (replace(self.policy,synthetic_authorized=False),
                  replace(self.policy,scope={**self.scope,"tenant_id":"00000000-0000-4000-8000-000000000099"}),
                  replace(self.policy,stage_controls_digest="0"*64),
                  replace(self.policy,mode="commercial"),
                  replace(self.policy,target_vendor="other")):
            with self.subTest(p=p),patch.object(self.registry,"evidence",side_effect=AssertionError("protected read")):
                with self.assertRaisesRegex(BundleError,"handoff.policy"):
                    self.export(p)
                self.assertFalse(self.directory.exists())
        for p in (replace(self.policy,rules_digest="0"*64),replace(self.policy,examples_digest="0"*64)):
            with self.assertRaisesRegex(BundleError,"handoff.policy"):
                self.export(p)
            self.assertFalse(self.directory.exists())

    def test_reauthorized_wrong_controls_do_not_bypass_independent_check(self):
        bad=copy.deepcopy(self.controls)
        bad[0]["expected"]["fields"]["size_bytes"]["value"]=9999
        policy=replace(self.policy,stage_controls_digest=content_digest(bad))
        with self.assertRaisesRegex(BundleError,"handoff.control_mismatch"):
            self.export(policy,bad)
        bad=copy.deepcopy(self.controls);bad[0]["raw_sha256"]="0"*64
        with self.assertRaisesRegex(BundleError,"handoff.control_binding"):
            self.export(replace(self.policy,stage_controls_digest=content_digest(bad)),bad)
        bad=copy.deepcopy(self.controls);bad.pop()
        with self.assertRaisesRegex(BundleError,"handoff.controls"):
            self.export(replace(self.policy,stage_controls_digest=content_digest(bad)),bad)
        bad=copy.deepcopy(self.controls)
        for c in bad:
            if c["category"]=="negative" and c["expected"]["outcome"]=="normalization_error":
                c["category"]="boundary"
        with self.assertRaisesRegex(BundleError,"handoff.stage_coverage"):
            self.export(replace(self.policy,stage_controls_digest=content_digest(bad)),bad)
        self.assertFalse(self.directory.exists())

    def test_existing_export_conflict_and_private_directory(self):
        self.directory.mkdir(mode=0o755)
        with self.assertRaisesRegex(BundleError,"handoff.destination"):
            self.export()
        self.directory.chmod(0o700)
        result=self.export();p=Path(result["path"]);p.write_bytes(b"corrupt")
        with self.assertRaisesRegex(BundleError,"export.conflict"):
            self.export()
        self.assertEqual(p.read_bytes(),b"corrupt")
        self.assertEqual(len(list(self.directory.iterdir())),1)


@unittest.skipUnless(runtime_binary(),"build trusted Rust Runtime or supply ARES_RUNTIME_BIN")
class RustHandoff(unittest.TestCase):
    def test_real_cli_explicit_demo_and_native_blocked_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            target=Path(tmp)/"new-private-dir"
            env={"PYTHONPATH":str(Path(__file__).resolve().parents[1]/"src"),
                 "PYTHONDONTWRITEBYTECODE":"1","PATH":os.defpath}
            command=[sys.executable,"-m","ares_core.siem_handoff","--target","mp_siem","--output-dir",str(target),
                     "--runtime",str(runtime_binary())]
            denied=subprocess.run(command,env=env,capture_output=True,timeout=30)
            self.assertNotEqual(denied.returncode,0)
            self.assertFalse(target.exists())
            completed=subprocess.run(command+["--demo"],env=env,capture_output=True,timeout=30,check=True)
            receipt=json.loads(completed.stdout)
            self.assertEqual(receipt["status"],"blocked_vendor_verification")
            self.assertIsNone(receipt["native_artifact"])
            self.assertTrue(Path(receipt["path"]).exists())
            self.assertEqual(completed.stderr,b"")

    def test_real_local_gate_then_readonly_export_for_both_vendors(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"exports"
            for vendor in ("mp_siem","kuma"):
                r=run_demo(vendor,path,runtime=runtime_binary())
                obj=json.loads(Path(r["path"]).read_bytes())
                self.assertTrue(obj["local_validation"]["admitted_full_chain_gate_passed"])
                self.assertEqual(len(obj["stage_controls"]),14)
                self.assertEqual(r["status"],"blocked_vendor_verification")
                self.assertIsNone(r["native_artifact"])
            self.assertEqual(len(list(path.iterdir())),2)


if __name__=="__main__":unittest.main()
