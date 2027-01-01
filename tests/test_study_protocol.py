"""Closed manifest/case/trace tests; synthetic IDs and temporary ephemeral keys."""
import copy
import hashlib
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4

from ares_core.contracts import canonical_json, load_json
from ares_core.study_metrics import (MANIFEST_VERSION, StudyError, case_binding, make_case_result,
    manifest_digest, public_study_summary, results_from_public_traces, score_study, score_study_traces,
    validate_case_result, validate_manifest, MANIFEST_OWNER_FILE, seal_study_manifest,
    decrypt_study_manifest, prepare_manifest_upload)
from ares_core.study_trace import (TRACE_VERSION, MAX_PUBLIC, StudyTrace, decrypt_study_owner, prepare_study_upload,
    public_study_trace_projection, usage_from_tasks, validate_public_study_trace)

def uid(): return str(uuid4())
def dig(i): return f"{i:064x}"

def roster():
    return validate_manifest({"version":MANIFEST_VERSION,"cases":[
        {"case_id":uid(),"profile":"parser.routed_layout","domain":"parser","expected":"complete","blind_digest":dig(1)},
        {"case_id":uid(),"profile":"parser.value_dispatch_gap","domain":"parser","expected":"abstain","blind_digest":dig(2)},
        {"case_id":uid(),"profile":"downstream.normalization-unknown-enum","domain":"normalization","expected":"abstain","blind_digest":dig(3)},
        {"case_id":uid(),"profile":"downstream.taxonomy-repair","domain":"taxonomy","expected":"complete","blind_digest":dig(4)},
    ]})

def binding(m,i,run=None):
    c=m["cases"][i]
    return case_binding(c["profile"],manifest_digest(m),run or uid(),c["case_id"])

def proof(kind="not_verified",control=None):
    p={"kind":kind,"owner_passed":False,"blind_passed":False,"blind_digest":control,
       "candidate_digest":None,"gate_passed":None,"published":False,"abstention_digest":None}
    if kind=="owner_controls":
        p.update(owner_passed=True,blind_passed=True,candidate_digest=dig(99),gate_passed=True)
    elif kind=="owner_abstention":
        p.update(owner_passed=True,blind_passed=True,abstention_digest=dig(98))
    return p

def task(domain,state="SUCCEEDED",call=None):
    row={"call_id":call or uid(),"step_id":uid(),"state":"settled","receipt":"not_applicable",
         "reserved_input_tokens":100,"reserved_output_tokens":20,"actual_input_tokens":25,
         "actual_output_tokens":5,"decision":{"action":"finish","slot":0}}
    return {"domain":domain,"task_id":uid(),"state":state,"model_calls":1,"tool_calls":0,
            "turns":[row]}

def completeness(m,i,status,tasks=None,run=None):
    c=m["cases"][i];b=binding(m,i,run)
    if tasks is None: tasks=[task(c["domain"])]
    u=usage_from_tasks(tasks,c["domain"],accounting_complete=status!="unknown")
    kind="owner_controls" if status=="complete" else "owner_abstention" if status=="abstained" else "not_verified"
    p=proof(kind,c["blind_digest"] if kind!="not_verified" else None)
    return b,make_case_result(b,status=status,proof=p,usage=u,case_elapsed_ms=100)

def trace(b,tasks,r=None):
    return public_study_trace_projection({"version":TRACE_VERSION,**b,"tasks":tasks,"case_result":r})


class StudyProtocol(unittest.TestCase):
    def test_all_roster_cases_in_denominator_and_expected_labels_never_public(self):
        m=roster()
        # One correct positive, one false complete on an independently abstain label,
        # one unknown and one missing. Label does not alter actual result.
        rs=[completeness(m,0,"complete")[1],completeness(m,1,"complete")[1],
            completeness(m,2,"unknown",tasks=[])[1]]
        public=public_study_summary(m,rs+[copy.deepcopy(rs[0])])
        self.assertEqual(public["denominator"],4)
        self.assertEqual(public["observed_statuses"],{"complete":2,"missing":1,"unknown":1})
        self.assertEqual(public["exact_duplicates_ignored"],1)
        self.assertNotIn("expected",str(public))
        self.assertIsNone(public["usage"]["actual_input_tokens"])
        self.assertEqual(public["usage"]["known_settled_input_tokens"],50)
        score=score_study(m,rs)
        self.assertEqual(score["correctness"],{"numerator":1,"denominator":4})
        self.assertEqual(score["false_complete"],{"numerator":1,"denominator":2})
        self.assertEqual(score["classifications"],{"correct_complete":1,"false_complete":1,"missing":1,"unknown":1})

    def test_abstention_is_actual_not_an_expected_label_and_no_publication(self):
        m=roster()
        r= completeness(m,0,"abstained",tasks=[task("parser","WAIT_INPUT")])[1]
        score=score_study(m,[r])
        self.assertEqual(score["classifications"],{"missing":3,"unexpected_abstain":1})
        good=completeness(m,1,"abstained",tasks=[task("parser","BLOCKED")])[1]
        self.assertEqual(score_study(m,[good])["classifications"],{"correct_abstain":1,"missing":3})
        bad=copy.deepcopy(good);bad["proof"]["published"]=True
        with self.assertRaises(StudyError): validate_case_result(bad)

    def test_manifest_scope_extra_fields_blind_digest_binding_and_duplicate_conflict(self):
        m=roster()
        bad=copy.deepcopy(m);bad["cases"][0]["raw"]="PRIVATE"
        with self.assertRaises(StudyError): validate_manifest(bad)
        bad=copy.deepcopy(m);bad["cases"].append(copy.deepcopy(bad["cases"][0]))
        with self.assertRaises(StudyError): validate_manifest(bad)
        r=completeness(m,0,"complete")[1]
        bad=copy.deepcopy(r);bad["proof"]["blind_digest"]=dig(333)
        with self.assertRaisesRegex(StudyError,"study.blind_control_binding"): score_study(m,[bad])
        bad=copy.deepcopy(r);bad["run_id"]=uid()
        with self.assertRaisesRegex(StudyError,"study.conflicting_case_result"): score_study(m,[r,bad])
        bad=copy.deepcopy(r);bad["manifest_digest"]=dig(222)
        with self.assertRaisesRegex(StudyError,"study.case_binding"): score_study(m,[bad])

    def test_usage_release_missing_intent_unknown_and_false_complete(self):
        t=task("parser")
        t["turns"].append({"call_id":uid(),"state":"released","reserved_input_tokens":7,"reserved_output_tokens":3})
        u=usage_from_tasks([t],"parser")
        self.assertEqual((u["model_calls"],u["settled_calls"],u["unsettled_calls"],u["actual_input_tokens"]),(2,1,0,25))
        t["turns"].append({"call_id":uid(),"state":"intent"})
        u=usage_from_tasks([t],"parser")
        self.assertFalse(u["accounting_complete"])
        self.assertIsNone(u["actual_input_tokens"])
        m=roster(); b=binding(m,0)
        with self.assertRaisesRegex(StudyError,"study.unknown_accounting"):
            make_case_result(b,status="complete",proof=proof("owner_controls",dig(1)),usage=u)
        r=make_case_result(b,status="unknown",proof=proof(),usage=u)
        self.assertIsNone(public_study_summary(m,[r])["usage"]["actual_input_tokens"])

    def test_trace_strict_profile_lifecycle_accounting_and_overlap(self):
        m=roster(); tasks=[task("parser")]
        b,r=completeness(m,0,"complete",tasks)
        pub=trace(b,tasks,r)
        self.assertEqual(validate_public_study_trace(pub),pub)
        self.assertEqual(pub["profile"],"parser.routed_layout")
        self.assertIsNone(pub["tasks"][0]["analysis"]["false_acceptance"])
        bad=copy.deepcopy(pub);bad["tasks"][0]["turns"][0]["private"]="SECRET"
        with self.assertRaises(StudyError): validate_public_study_trace(bad)
        # Reuse the exact call ID in a distinct case: rejected, never double count.
        b2,r2=completeness(m,1,"complete",tasks=tasks)
        with self.assertRaisesRegex(StudyError,"study.overlapping_traces"):
            results_from_public_traces(m,[pub,trace(b2,tasks,r2)])
        with self.assertRaisesRegex(StudyError,"study.conflicting_case_trace"):
            results_from_public_traces(m,[pub,trace(b,tasks)])
        partial=trace(binding(m,2),[task("normalization")])
        inferred,=results_from_public_traces(m,[partial])
        self.assertEqual(inferred["status"],"unknown")
        self.assertIsNone(inferred["usage"]["actual_input_tokens"])
        self.assertEqual(score_study_traces(m,[pub,pub,partial])["denominator"],4)
        with self.assertRaisesRegex(StudyError,"study_trace.scope"):
            trace(b,[task("taxonomy")])
        with self.assertRaisesRegex(StudyError,"study_trace.lifecycle"):
            trace(b,[{**tasks[0],"state":"WAIT_INPUT"}],r)
        badr=copy.deepcopy(r);badr["usage"]["known_settled_input_tokens"]=0;badr["usage"]["actual_input_tokens"]=0
        with self.assertRaisesRegex(StudyError,"study_trace.accounting_mismatch"):
            trace(b,tasks,badr)

    def test_192_turn_maximal_projected_shape_fits_separate_study_bound(self):
        from ares_core import research_trace as t
        args={k:max(v,key=len) for k,v in t._ENUM_FIELDS.items()} | {k:1<<20 for k in t._ARG_NUMBERS} | {"blocking":True}
        summary=({k:max(v,key=len) for k,v in t._ENUM_FIELDS.items()} |
                 {k:1<<20 for k in t._RESULT_NUMBERS} | dict.fromkeys(t._RESULT_FLAGS,True) |
                 {"slots":[32]*32,"formats":["ordered-kv"]*32,"control_categories":["boundary"]*32,
                  "observed_signals":["unsupported_codec"]*32})
        full=[]
        for owner in ("parser","normalization","taxonomy"):
            rows=[]
            for i in range(64):
                row=task(owner)["turns"][0]
                row.update(operation_id=uid(),invocation_id=uid(),tool_digest=dig(50),args_digest=dig(50),
                           result_digest=dig(50),effect_digest=dig(50),decision_digest=dig(50),
                           receipt="success",provider_ms=2**53-1,reserved_input_tokens=2**53-1,
                           reserved_output_tokens=2**53-1,actual_input_tokens=2**53-1,actual_output_tokens=2**53-1,
                           actual_cost={"currency":"RUB","amount":"999999999999999999.999999999999999999"},
                           estimated_max_cost={"currency":"RUB","amount":"999999999999999999.999999999999999999"},
                           summary=summary,diagnostic_codes=sorted(t._DIAGNOSTICS),mismatches=sorted(t._MISMATCHES),
                           reason="research.case_deadline",decision={"action":"report_feedback",
                             "tool_id":owner+".report_feedback","args":args,"slot":7,"target":"catalog",
                             "reason":"research.case_deadline"})
                rows.append(row)
            full.append({"domain":owner,"task_id":uid(),"state":"RUNNING","model_calls":64,"tool_calls":64,
                         "turns":rows,"finish_rejection_history":[{"step":uid(),"slot":7,
                           "missing":list(t._PHASES[owner])+["source_evidence","owner_candidate","draft_target"]}
                           for _ in range(64)]})
        m=roster();b=binding(m,3)
        pub=trace(b,full)
        self.assertEqual(sum(len(t["turns"]) for t in pub["tasks"]),192)
        length=len(canonical_json(pub))
        self.assertGreater(length,768*1024)  # proves archive bound not sufficient
        self.assertLess(length,MAX_PUBLIC)
        self.assertEqual(validate_public_study_trace(pub),pub)
        full[-1]["turns"].append(full[-1]["turns"][0])
        with self.assertRaises(StudyError): trace(b,full)

    def test_study_v1_canonical_projection_does_not_accept_archive_v3_capacity_fields(self):
        b=binding(roster(),0)
        valid=trace(b,[task("parser")])
        for change in (
                {"capacity_stop":{"kind":"checkpoint_bytes","planned_bytes":100,"reserved_growth_bytes":200,"limit_bytes":250}},
                {"trace_status":"trace.capacity_exceeded"},
                {"reason":"research.checkpoint_capacity"},
                {"model_calls":65},
                {"tool_calls":120}):
            altered=copy.deepcopy(valid); altered["tasks"][0].update(change)
            with self.subTest(change=change),self.assertRaises(StudyError):
                validate_public_study_trace(altered)

    def test_actual_local_k05_capture_keeps_study_profile_and_no_heldout(self):
        from test_research_gateway import Harness, HELD, TRAINING
        m=roster(); b=binding(m,0)
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            trace_dir=root/"trace";trace_dir.mkdir(mode=0o700)
            tracer=StudyTrace(trace_dir,b["profile"],run_id=b["run_id"],case_id=b["case_id"],
                              manifest_digest=b["manifest_digest"],synthetic_authorized=True)
            h=Harness(root)
            try:
                result=h.run()
                self.assertEqual(result.state,"SUCCEEDED")
                tracer.capture(h.session,h.store,h.domain,h.adm["task_ref"],h.route,h.wf,h.gateway)
                public=validate_public_study_trace(load_json((trace_dir/"trace-public.json").read_bytes()))
                self.assertEqual(public["profile"],"parser.routed_layout")
                self.assertEqual(public["status"],"running")  # no blind proof/final case result yet
                self.assertIsNone(public["tasks"][0]["analysis"]["false_acceptance"])
                self.assertEqual(len(public["tasks"][0]["turns"]),result.model_calls)
                self.assertNotIn(HELD.encode(),canonical_json(public))
                self.assertNotIn(TRAINING.encode(),canonical_json(public))
            finally:
                h.close()

    def test_trace_encrypt_binding_and_allowlisted_copy(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        key=rsa.generate_private_key(public_exponent=65537,key_size=3072)
        pem=key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
        fingerprint=hashlib.sha256(key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()
        m=roster();tasks=[task("parser")]
        b,r=completeness(m,0,"complete",tasks)
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);state=root/"case";state.mkdir(mode=0o700)
            tracer=StudyTrace(state,b["profile"],run_id=b["run_id"],case_id=b["case_id"],manifest_digest=b["manifest_digest"],
                              synthetic_authorized=True,public_key=pem,fingerprint=fingerprint)
            tracer._tasks["parser"]=tasks[0]  # fixture only: production capture reads authenticated ledger
            tracer._feedback[tasks[0]["turns"][0]["call_id"]]={"feedback":{"problem":"explicit private synthetic note"}}
            tracer.snapshot({})
            public=tracer.finalize(r)
            self.assertEqual(public["status"],"finalized")
            self.assertNotIn(b"private synthetic note",canonical_json(public))
            envelope=load_json((state/"trace-owner.enc.json").read_bytes())
            self.assertEqual(envelope["header"]["manifest_digest"],b["manifest_digest"])
            self.assertEqual(envelope["header"]["profile"],b["profile"])
            owner=decrypt_study_owner(envelope,public,key,fingerprint)
            self.assertIn("explicit private synthetic note",str(owner))
            self.assertNotIn("expected",str(owner["public"]))
            with self.assertRaises(StudyError):
                prepare_study_upload(state,root/"wrong",fingerprint,case_id=uid())
            (state/"unrelated.db").write_text("Do not copy")
            self.assertTrue(prepare_study_upload(state,root/"out",fingerprint,case_id=b["case_id"]))
            self.assertEqual({p.name for p in (root/"out").iterdir()},{"trace-public.json","trace-owner.enc.json"})
            envelope["header"]["profile"]="parser.value_dispatch_gap"
            (state/"trace-owner.enc.json").write_bytes(canonical_json(envelope))
            self.assertFalse(prepare_study_upload(state,root/"public-only",fingerprint,allow_public_only=True))
            self.assertEqual({p.name for p in (root/"public-only").iterdir()},{"trace-public.json"})
            # Persist exact preregistration without publishing its labels.
            digest=manifest_digest(m)
            sealed=seal_study_manifest(m,pem,fingerprint)
            self.assertNotIn(b'"expected":',canonical_json(sealed))
            self.assertEqual(decrypt_study_manifest(sealed,key,fingerprint,expected_digest=digest),m)
            with self.assertRaises(StudyError):
                decrypt_study_manifest(sealed,key,fingerprint,expected_digest=dig(777))
            (state/MANIFEST_OWNER_FILE).write_bytes(canonical_json(sealed))
            self.assertTrue(prepare_manifest_upload(state,root/"out",fingerprint,expected_digest=digest))
            self.assertEqual(load_json((root/"out"/MANIFEST_OWNER_FILE).read_bytes()),sealed)
            with self.assertRaises(StudyError):
                prepare_manifest_upload(state,root/"public-only",fingerprint,expected_digest=dig(999))

if __name__=="__main__": unittest.main()
