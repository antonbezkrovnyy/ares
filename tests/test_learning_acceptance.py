"""Offline K19 fixture integrity and opt-in full synthetic actual runtime test."""
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase,skipUnless
from unittest.mock import patch
import json,sys
from ares_core import learning_fixture as f
from ares_core.contracts import content_digest
from ares_core.domains import demo_scope,validate_rules
from ares_core.domains.pipeline import parse
from ares_core.learning_acceptance import run,LearningError
from ares_core.f07_pilot import runtime_binary

class Fixtures(TestCase):
    def test_preregistered_diverse_sources_and_structural_sentinel(self):
        scope=demo_scope();a,b=f.SOURCES
        self.assertNotEqual(a.codec,b.codec);self.assertNotEqual(a.keys,b.keys)
        self.assertEqual(content_digest(f.preregister(scope)),content_digest(f.preregister(scope)))
        for s in f.SOURCES:
            rules,examples=f.sentinel(s,scope)
            self.assertTrue(validate_rules(rules,examples)["passed"])
            self.assertEqual(parse(rules,s.wire(s.teaching[0]),s.source)["outcome"],"unknown_format")
            self.assertFalse({s.wire(v) for v in s.teaching}&{x["raw"] for x in s.parser_controls()})
            self.assertTrue(all(r["id"].startswith("bootstrap.") for rows in rules.to_dict().values() for r in rows))

    def test_independent_full_chain_expectations_not_derived_from_runtime(self):
        # This fixture-only ideal native snapshot validates the predeclared
        # expectations. The learning runner and its peer never import it.
        from ares_core.domains.rules import RuleSet,ref
        from ares_core.compiler import compile_bundle
        from ares_core.f07_pilot import RustRuntime
        scope=demo_scope()
        mod={"format":"ares.taxonomy.module/1.0.0","id":f.MODULE_ID,"version":f.VERSION,
             "description":"Independent fixture test definition","slots":f.SLOTS,
             "fields":[{"name":"bytes","slot":"size","required":True,"description":"Bytes"}],
             "applicability":{"all_of":[{"slot":"operation","op":"equals","value":"read"}]}}
        for source in f.SOURCES:
            sentinel,base=f.sentinel(source,scope);known=sentinel.to_dict()
            p={"format":"ares.parser/1.0.0","id":source.rule_id("parser"),"version":f.VERSION,"source":source.source,
               "capture_schema":f.VERSION,"codec":source.codec,"max_bytes":4096,
               "discriminators":{"family":source.family} if source.codec=="json-object" else {},
               "captures":[{"name":k,"key":k,"required":r} for k,r in zip(source.keys,f.REQUIRED)]}
            n={"format":"ares.normalization/1.0.0","id":source.rule_id("normalization"),"version":f.VERSION,
               "parser":ref(p),"capture_schema":f.VERSION,"fields":[{"name":s,"capture":k,"required":r,"unit":u,"operation":o,
                 "mapping":{"read":"read","list":"list"} if o=="enum" else {}} for s,k,r,u,o in zip(f.SEMANTICS,source.keys,f.REQUIRED,f.UNITS,f.OPERATIONS)]}
            t={"format":"ares.taxonomy/1.1.0","id":source.rule_id("taxonomy"),"version":f.VERSION,
               "normalization":ref(n),"class_id":f.CLASS_ID,"class_version":f.VERSION,"condition":{"field":"action","equals":"read"},
               "core":{"event_time":"event_time","action":"action","subject":"actor","object":"document"},
               "modules":[{"module_ref":ref(mod),"required":True,"bindings":[{"slot":"operation","field":"action"},{"slot":"size","field":"size_bytes"}]}]}
            rules=RuleSet([*known["parsers"],p],[*known["normalizers"],n],[*known["taxonomies"],t],module_definitions=[mod])
            examples=base+source.runtime_examples(scope,mod)
            report=validate_rules(rules,examples)
            self.assertTrue(report["passed"],report)
            if runtime_binary():
                self.assertTrue(RustRuntime(runtime_binary()).gate(compile_bundle(rules,examples),examples)["passed"])

    def test_stopped_preflight_keeps_both_preregistered_cases(self):
        with TemporaryDirectory() as root:
            dest=Path(root)/"run"
            with patch("ares_core.learning_acceptance._Host",side_effect=RuntimeError("test interruption")):
                with self.assertRaises(RuntimeError):run(sys.executable,dest,synthetic_authorized=True)
            report=json.loads((dest/"report.json").read_bytes());manifest=json.loads((dest/"owner-manifest.json").read_bytes())
            self.assertEqual(report["status"],"stopped")
            self.assertEqual(report["manifest_digest"],content_digest(manifest))
            self.assertIsNone(report["initial_subject_registry_publications"])
            self.assertIsNone(report["ledger_rows_so_far"])
            self.assertEqual([c["status"] for c in report["cases"]],["not_run","not_run"])
    def test_explicit_synthetic_authorization(self):
        with TemporaryDirectory() as root:
            dest=Path(root)/"new"
            with self.assertRaisesRegex(LearningError,"learning.explicit_synthetic_activation"):
                run(None,dest)
            self.assertFalse(dest.exists())

@skipUnless(os.getenv("ARES_TEST_LEARNING")=="1" and runtime_binary(),"explicit longer synthetic learning run with Rust binary")
class NativeLearning(TestCase):
    def test_two_sources_empty_registry_to_known_runtime(self):
        with TemporaryDirectory() as root:
            report=run(runtime_binary(),Path(root)/"run",synthetic_authorized=True)
            self.assertEqual(report["status"],"complete")
            self.assertEqual(report["initial_subject_registry_publications"],0)
            self.assertEqual([c["initial_outcome"] for c in report["cases"]],["unknown_format"]*2)
            self.assertEqual([c["status"] for c in report["cases"]],["complete"]*2)
            self.assertEqual([c["initial_source_rules_present"] for c in report["cases"]],[0]*2)
            self.assertEqual([c["required_rechecks"] for c in report["cases"]],[2]*2)
            self.assertEqual([c["repeat_script_calls"] for c in report["cases"]],[0]*2)
            self.assertEqual([c["repeat_ledger_rows"] for c in report["cases"]],[0]*2)
            self.assertTrue(all(c["activated"] and c["rust_gate_checks"]==12 for c in report["cases"]))
            self.assertEqual(report["external_model_calls"],0)
            self.assertTrue(report["all_call_rows_settled"])
            self.assertGreaterEqual(len(report["authored_assets"]),14)
            self.assertGreaterEqual(len(report["reused_assets"]),12)
            self.assertTrue(all(x["state"]=="SUCCEEDED" for x in report["tasks"]))
            self.assertEqual(sum(x["ledger_rows"] for x in report["tasks"]),report["script_peer_calls"])
            self.assertFalse(report["live_autonomous_proof"])
