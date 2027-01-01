"""Preregistered source diversity and actual local acceptance.

No real provider, credentials, or external synthetic data. Longer complete
matrix execution is deliberately opt-in.
"""
import os,sys,tempfile,unittest,json
from pathlib import Path
from unittest.mock import patch
from ares_core.contracts import content_digest,digest_bytes
from ares_core.domains import demo_scope
from ares_core.domains.rules import RuleSet
from ares_core.domains.validation import validate_rules
from ares_core.f07_pilot import RustRuntime,runtime_binary
from ares_core.compiler import compile_bundle
from ares_core import diverse_acceptance as m
from ares_core import diverse_chain_fixture as cf
from ares_core import diverse_chain_learning as cl
from ares_core import diverse_ambiguity as a
from ares_core.coordinated_research import CoordinationError

class Preregistration(unittest.TestCase):
    def test_manifest_requires_six_fixed_cases_and_separate_claims(self):
        x=m.preregister("b"*64);self.assertEqual(x,m.preregister("b"*64))
        self.assertEqual(x["case_count"],6)
        self.assertEqual([c["expected"]for c in x["cases"]],["complete","complete","complete","abstain","complete","abstain"])
        self.assertEqual(sum(c["learned_domains"]==["parser","normalization","taxonomy"]for c in x["cases"]),3)
        g=next(c for c in x["cases"]if c["case_id"]=="cef-nested")
        self.assertEqual(g["learned_domains"],["parser"]);self.assertEqual(g["operator_prerequisites"],["normalization","taxonomy"])
        self.assertFalse(next(c for c in x["cases"]if c["case_id"]=="unsupported-base64")["runtime_entry"])
        self.assertEqual(x["max_total_ledger_rows"],sum(c["max_ledger_rows"]for c in x["children"]))
    def test_plain_kv_owner_inputs_and_untouched_holdouts_are_distinct(self):
        scope=demo_scope();s=cf.PlainKV();docs=s.graph_documents(scope)
        subsets=[{r["raw"]for r in docs[k]["cases"]}for k in ("training","controls","blind")]
        self.assertTrue(all(subsets[i].isdisjoint(subsets[j])for i,j in ((0,1),(0,2),(1,2))))
        self.assertTrue({s.wire(v)for v in s.untouched}.isdisjoint(set.union(*subsets)))
        self.assertNotEqual(s.wire(s.teaching[0]).split(";")[0],s.wire(s.teaching[1]).split(";")[0])
        self.assertIn('"object;teach2"',s.wire(s.teaching[1]))
        self.assertEqual(cf.CANONICAL[cf.INTERMEDIATE["OPEN"]],"read")
        self.assertNotEqual(cf.INTERMEDIATE["OPEN"],"read")
        self.assertEqual(content_digest(cf.preregister(scope)),content_digest(cf.preregister(scope)))
    def test_actual_incumbent_fixture_coverage_and_fail_closed_projection(self):
        doc=a.fixtures(demo_scope());rules=RuleSet.from_dict(doc["initial_native"])
        self.assertTrue(validate_rules(rules,doc["native_controls"])["passed"])
        if runtime_binary():
            bundle=compile_bundle(rules,doc["native_controls"])
            self.assertTrue(RustRuntime(runtime_binary()).gate(bundle,doc["native_controls"])["passed"])
    def test_explicit_activation_and_stop_denominator(self):
        with tempfile.TemporaryDirectory()as tmp:
            root=Path(tmp)/"refused"
            with self.assertRaisesRegex(m.MatrixError,"explicit_synthetic_activation"):m.run(None,root)
            self.assertFalse(root.exists())
            with patch.object(m,"_profile_runner",side_effect=RuntimeError("synthetic interruption"))as call:
                with self.assertRaises(RuntimeError):m.run(sys.executable,root,synthetic_authorized=True)
            self.assertEqual(call.call_count,1)
            r=json.loads((root/"report.json").read_text())
            self.assertEqual([c["actual"]for c in r["cases"]],["unknown","unknown","not_run","not_run","not_run","not_run"])
            self.assertEqual(r["summary"]["planned"],6);self.assertIsNone(r["confirmed_matrix_ledger_rows"])
            self.assertEqual(r["summary"]["matched_expected"],0)
    def test_verified_wrong_verdict_not_erased(self):
        # Pure matrix bookkeeping adversary: deliberately inject a verified
        # contrary projection; this is not a native or model proof test.
        with tempfile.TemporaryDirectory()as tmp:
            root=Path(tmp)/"test"
            fake={"alpha-json":{"actual":"abstain"},"beta-kv":{"actual":"complete"}}
            with patch.object(m,"_profile_runner",return_value={}),patch.object(m,"_verify_profile",return_value=(fake,7,set(),"d"*64)):
                with self.assertRaisesRegex(m.MatrixError,"unexpected_verdict"):
                    m.run(sys.executable,root,synthetic_authorized=True)
            report=json.loads((root/"report.json").read_text())
            self.assertEqual(report["cases"][0]["actual"],"abstain")
            self.assertEqual(report["profiles"][0]["status"],"verified_unexpected")
            self.assertEqual(report["summary"]["matched_expected"],1)
            self.assertEqual(report["known_verified_profile_ledger_rows"],7)
            self.assertIsNone(report["confirmed_matrix_ledger_rows"])
    def test_report_cannot_claim_completion_with_changed_manifest(self):
        with tempfile.TemporaryDirectory()as tmp:
            root=Path(tmp)/"test"
            def bad(name,binary,child):
                child.mkdir(mode=0o700)
                doc={"wrong":"owner material"};legacy_manifest=child/"owner-manifest.json"
                legacy_manifest.write_text(json.dumps(doc))
                report={"status":"complete","manifest_digest":content_digest(doc)}
                (child/"report.json").write_text(json.dumps(report));return report
            with patch.object(m,"_profile_runner",side_effect=bad):
                with self.assertRaisesRegex(m.MatrixError,"profile_identity"):
                    m.run(sys.executable,root,synthetic_authorized=True)
            self.assertEqual(json.loads((root/"report.json").read_text())["summary"]["matched_expected"],0)

@unittest.skipUnless(runtime_binary(),"explicit actual Rust binary")
class AmbiguousRuntime(unittest.TestCase):
    def test_two_incumbents_observed_conflict_no_publication(self):
        with tempfile.TemporaryDirectory()as tmp:
            r=a.run(runtime_binary(),Path(tmp)/"run",synthetic_authorized=True)
            self.assertEqual(r["status"],"complete")
            c=r["cases"][0];self.assertEqual((c["status"],c["initial_outcome"],c["runtime_matched"]),("abstained","ambiguous_parser",2))
            self.assertTrue(c["blind_passed"]and c["no_output"]and c["incumbent_heads_unchanged"])
            self.assertIsNone(c["new_release"]);self.assertFalse(c["new_bundle_activated"])
            self.assertTrue(r["all_call_rows_settled"]);self.assertEqual(r["external_model_calls"],0)


@unittest.skipUnless(runtime_binary(),"explicit actual Rust binary")
class GraphReleaseBinding(unittest.TestCase):
    def test_different_exact_graph_candidate_rejected_before_validation(self):
        # Actual Rust unknown, F02/F04/K05 graph research + independent K01
        # publication; stop after Parser to specifically exercise K18's new
        # exact-readback identity guard, not repeat all downstream work.
        from contextlib import ExitStack
        from datetime import timedelta
        from ares_core import learning_acceptance as k,learning_fixture as lf
        from ares_core._f04 import timestamp
        test=self;seen=[]
        class CheckedHost(cl.Host):
            def accept(self,cid,name,domain,pin):
                original=domain._terminal_definition
                def forged(task,candidate):
                    actual,native=original(task,candidate);return {**actual,"digest":"f"*64},native
                self.release_grants.add((cid,name,content_digest(pin)))
                with patch.object(domain,"_terminal_definition",side_effect=forged),patch.object(domain,"validate",side_effect=AssertionError("wrong identity must deny before validation")):
                    with test.assertRaisesRegex(CoordinationError,"coordination.release"):
                        self.co.accept_release(cid,name,self.owners[name],pin,domain)
                seen.append(True)
                return super().accept(cid,name,domain,pin)
        with tempfile.TemporaryDirectory()as tmp,ExitStack()as stack:
            root=Path(tmp)/"graph";root.mkdir(mode=0o700)
            scope=demo_scope();source=cf.PlainKV();manifest=cf.preregister(scope)
            report={"tasks":[],"authored_assets":[],"reused_assets":[],"owner_source_contracts":[],"cases":[]}
            h=CheckedHost(root,runtime_binary(),report,stack,manifest)
            rules,examples=lf.sentinel(source,scope);suite=h.bundles.freeze_examples(scope,source.source,examples)
            initial=h.bundles.admit(scope,source.source,rules,suite)
            h.bundles.activate(scope,source.source,initial["bundle_id"],None,k.uid())
            raw=source.wire(source.teaching[0]);obs=h.flow.ingest(scope,source.source,k.uid(),0,raw)
            self.assertEqual(obs["outcome"],"unknown_format")
            signal,=h.reconcile.collect(source.source);feedback=signal["feedback_ref"]
            sample=h.reconcile.read_input(obs["observation_id"],1,authorize_material=lambda s:s["feedback_ref"]==feedback)
            routes={n:h.route(n)for n in k.DOMAINS};deadline=timestamp(h.gateway.clock()+timedelta(seconds=k.CASE_SECONDS))
            h.case_deadline=deadline
            h.case_grants[content_digest(feedback)]=content_digest({"scope":scope,"source":source.source,"routes":routes,"deadline":deadline})
            cid=h.co.create_case(feedback,case_limits=k.CASE_BUDGET,route_refs=routes,stage_limits=k.STAGE_LIMITS,deadline=deadline,synthetic_authorized=True)
            pin,_=h.research_parser(source,rules,sample,cid)
            self.assertEqual(seen,[True])
            self.assertEqual(h.co.status(cid)["stages"]["parser"]["release_ref"],pin)
            self.assertEqual(h.co.status(cid)["stages"]["parser"]["phase"],"release_accepted")
            self.assertEqual(h.bundles.pin(scope,source.source),initial)

@unittest.skipUnless(os.getenv("ARES_TEST_DIVERSE_CHAIN")=="1" and runtime_binary(),"explicit longer graph+chain synthetic run")
class GraphChain(unittest.TestCase):
    def test_all_owner_pipeline_and_exact_graph_release_rejection(self):
        seen=[];test=self
        class CheckedHost(cl.Host):
            def accept(self,cid,name,domain,pin):
                if name=="parser":
                    original=domain._terminal_definition
                    def forged(task,candidate):
                        actual,native=original(task,candidate)
                        return {**actual,"digest":"f"*64},native
                    self.release_grants.add((cid,name,content_digest(pin)))
                    with patch.object(domain,"_terminal_definition",side_effect=forged):
                        with test.assertRaisesRegex(CoordinationError,"coordination.release"):
                            self.co.accept_release(cid,name,self.owners[name],pin,domain)
                    seen.append(True)
                return super().accept(cid,name,domain,pin)
        with tempfile.TemporaryDirectory()as tmp,patch.object(cl,"Host",CheckedHost):
            r=cl.run(runtime_binary(),Path(tmp)/"run",synthetic_authorized=True)
            self.assertTrue(seen);self.assertEqual(r["status"],"complete")
            self.assertEqual(r["graph"]["native_format"],"ares.parser/1.1.0")
            self.assertEqual(r["chain"]["ordered_action_steps"],2)
            c=r["cases"][0]
            self.assertEqual(c["required_rechecks"],2)
            self.assertEqual((c["initial_outcome"],c["replay_outcome"],c["repeat_outcome"]),("unknown_format","complete","complete"))
            self.assertEqual(c["repeat_ledger_rows"],0);self.assertTrue(r["all_call_rows_settled"])

@unittest.skipUnless(os.getenv("ARES_TEST_DIVERSE")=="1"and runtime_binary(),"explicit full six-case synthetic run")
class FullMatrix(unittest.TestCase):
    def test_fixed_denominator_complete_local(self):
        with tempfile.TemporaryDirectory()as tmp:
            r=m.run(runtime_binary(),Path(tmp)/"matrix",synthetic_authorized=True)
            self.assertEqual(r["status"],"complete")
            self.assertEqual(r["summary"],{"planned":6,"matched_expected":6,"complete":4,"abstain":2,"unknown":0,"not_run":0,"failed":0,
                                           "full_three_owner_learned":3,"wrong_complete":0})
            self.assertGreater(r["confirmed_matrix_ledger_rows"],0)
            self.assertLessEqual(r["confirmed_matrix_ledger_rows"],m.preregister(r["runtime_sha256"])["max_total_ledger_rows"])
            self.assertEqual(r["external_model_calls"],0)
