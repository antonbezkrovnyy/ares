"""Byte-limit acceptance for the scalable trace profile (no provider)."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4

from ares_core import research_trace as rt
from ares_core.contracts import MAX_WIRE_BYTES, canonical_json, load_json
from ares_core.experiment_admission import CONFIRMED_CHAT_PLAN, ExperimentAdmission, OWNER_EVIDENCE


def uid():
    return str(uuid4())


def experiment():
    return ExperimentAdmission(CONFIRMED_CHAT_PLAN,360,110000,16384,3600,900,0,OWNER_EVIDENCE,120,240).report()


def projected_worst_turn(name):
    # Fill every allowed projection field simultaneously. Actual registered tool
    # schemas are much narrower; this validates the projector rather than pretending
    # these are real tool receipts.
    enum = {k:max(v,key=len) for k,v in rt._ENUM_FIELDS.items() if v}
    args = {**enum, **{k:1<<20 for k in rt._ARG_NUMBERS}, "blocking":True}
    summary = {**enum, **{k:1<<20 for k in rt._RESULT_NUMBERS},
               **{k:True for k in rt._RESULT_FLAGS}, "slots":[32]*32,
               "formats":["ordered-kv","json-object"], "control_categories":["positive","negative","boundary"],
               "observed_signals":["missing_sample","ambiguous","capture_gap","unsupported_codec"]}
    row={"decision":{"action":"report_feedback", "tool_id":name+".report_feedback", "args":args,
                     "slot":7,"target":"draft","reason":"research.missing_tool_evidence"},
         "summary":summary,"receipt":"success","state":"settled","reason":"research.missing_tool_evidence",
         "diagnostic_codes":sorted(rt._DIAGNOSTICS),"mismatches":sorted(rt._MISMATCHES)}
    for k in ("call_id","step_id","operation_id","invocation_id"): row[k]=uid()
    for k in ("tool_digest","args_digest","result_digest","effect_digest","decision_digest"): row[k]="f"*64
    for k in ("reserved_input_tokens","reserved_output_tokens","actual_input_tokens","actual_output_tokens","provider_ms"):
        row[k]=(1<<53)-1
    for k in ("actual_cost","estimated_max_cost"): row[k]={"currency":"USD","amount":"9"*30}
    return row


class TraceCapacityTests(TestCase):
    def test_360_projection_valid_max_fields_and_encrypted_transport_fit(self):
        tasks=[{"domain":d,"task_id":uid(),"state":"SUCCEEDED","model_calls":120,"tool_calls":240,
                "turns":[projected_worst_turn(d) for _ in range(120)]} for d in rt.DOMAINS]
        report=rt.public_projection({"run":{"acceptance_policy":OWNER_EVIDENCE,"experiment":experiment(),
                                           "status":"stopped","http_attempts":360},"tasks":tasks})
        size=len(canonical_json(report))
        self.assertEqual(report["version"],rt.SCALABLE_VERSION)
        self.assertEqual(sum(len(t["turns"]) for t in report["tasks"]),360)
        self.assertEqual([t["tool_calls"] for t in report["tasks"]],[240,240,240])
        self.assertTrue(all(t["analysis"]["false_acceptance"] is None for t in report["tasks"]))
        self.assertLess(size,rt.MAX_PUBLIC)
        self.assertEqual(rt.public_projection(load_json(canonical_json(report))),report)
        # Include maximum real narrative UTF8 budget and bounded private diagnostics
        # to stress encrypted-envelope sizing, not to certify synthetic receipts.
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives import serialization
        import hashlib
        key=rsa.generate_private_key(public_exponent=65537,key_size=3072)
        der=key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
        fingerprint=hashlib.sha256(der).hexdigest()
        private={"version":report["version"],"profile":report["profile"],"public":report,
                 "owner_diagnostics":[{"max_detail":"x"*(rt.MAX_DETAIL-100)}],
                 "explicit_feedback":[{"domain":d,"call_id":row["call_id"],"step_id":row["step_id"],
                    "feedback":{"problem":"𐐀"*180,"requested":"𐐀"*180}}
                    for d,t in zip(rt.DOMAINS,report["tasks"]) for row in t["turns"]]}
        enc=rt.seal(report,private,key.public_key(),fingerprint)
        wire=canonical_json(enc)
        self.assertLess(len(wire),MAX_WIRE_BYTES)
        self.assertEqual(rt.decrypt_owner(load_json(wire),report,key,fingerprint),private)
        print("trace /3 worst projected:",size,"bytes, encrypted envelope",len(wire),"/",MAX_WIRE_BYTES,flush=True)

    def test_capacity_fallback_keeps_exact_confirmed_and_unknown_rows_without_claiming_evidence(self):
        with TemporaryDirectory() as tmp:
            trace=rt.ResearchTrace(Path(tmp),synthetic_authorized=True)
            tid=uid(); settled=uid(); unknown=uid()
            journal={"acceptance_policy":OWNER_EVIDENCE,"experiment":experiment(),"status":"stopped",
                     "trace_status":"trace.capacity_exceeded","reason":"trace.capacity_exceeded",
                     "http_attempts":2,
                     "tasks":[{"domain":"parser","task_id":tid,"state":"WAIT_RETRY","model_calls":2,"tool_calls":1}],
                     "accounting":{"currency":"USD","status":"unresolved","confirmed_cost":None,
                                   "known_settled_subtotal":"0.1","outstanding_reserved_cost":"0.2","unsettled_calls":1,
                                   "calls":[{"task_id":tid,"call_id":settled,"state":"settled","actual_input_tokens":30,
                                             "actual_cost":{"currency":"USD","amount":"0.1"}},
                                            {"task_id":tid,"call_id":unknown,"state":"unknown","reserved_input_tokens":40,
                                             "estimated_max_cost":{"currency":"USD","amount":"0.2"}}]}}
            trace._tasks={"parser":{"domain":"parser","task_id":tid,"state":"RUNNING",
                                   "turns":[projected_worst_turn("parser") for _ in range(120)]}}
            # Force actual byte overflow in the projection, then exercise the
            # compact final accounting export. No fabricated complete trace.
            with patch.object(rt,"MAX_PUBLIC",12000):
                with self.assertRaises(rt.TraceCapacityError):
                    trace.snapshot(journal)
                r=trace.accounting_snapshot(journal)
            self.assertEqual(r["run"]["trace_status"],"trace.capacity_exceeded")
            self.assertEqual(r["run"]["accounting"]["status"],"unresolved")
            self.assertNotIn("confirmed_cost",r["run"]["accounting"])
            self.assertEqual(r["run"]["accounting"]["known_settled_subtotal"],"0.1")
            self.assertEqual({x["call_id"]:x["state"] for x in r["tasks"][0]["turns"]},
                             {settled:"settled",unknown:"unknown"})
            self.assertTrue(all(x["receipt"]=="unverified" for x in r["tasks"][0]["turns"]))
            self.assertIsNone(r["tasks"][0]["analysis"]["false_acceptance"])
            self.assertEqual(json.loads((Path(tmp)/rt.PUBLIC_FILE).read_text()),r)

