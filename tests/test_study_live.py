"""Study suite orchestration. All wire requests go to a disposable loopback peer."""
import contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from ares_core.contracts import canonical_json, content_digest
from ares_core.experiment_admission import AdmissionError
from ares_core.llm_provider import ProviderConfig
from ares_core.study_live import (SuiteRateGate, StudyStop, _config, conduct, main, parse_budget, prepare_upload, selection)
from ares_core.study_metrics import (MANIFEST_OWNER_FILE, PROFILES, make_case_result, case_binding, manifest_digest,
                                    decrypt_study_manifest)


PARSER = "parser.routed_layout"
GAP = "parser.value_dispatch_gap"
DOWNSTREAM = "downstream.normalization-repair"
ROOT = Path(__file__).resolve().parents[1]
KEY = "LOCAL_FIXTURE_KEY_ONLY"


def fixture_budget(count=3, *, rpm=120):
    def caps(multiplier, seconds):
        return dict(max_calls=4*multiplier,input_total=4*65536*multiplier,
                    output_total=4*2048*multiplier,max_cost="0",timeout_seconds=seconds)
    return {"suite":caps(count,200),"case":caps(1,100),
            "per_call":dict(max_input_tokens=65536,max_output_tokens=2048,max_cost="0",io_seconds=5),
            "finish_corrections":1,"provider_plan":dict(max_concurrent=1,requests_per_minute=rpm,
                                  context_tokens=138000,max_completion_tokens=16384)}


def budget(n=3):
    return parse_budget(json.dumps(fixture_budget(n)),case_count=n,currency="USD",rates=("0","0"))


def config():
    return ProviderConfig("http://127.0.0.1:9/v1/chat/completions","fixture-study","ARES_MODEL_API_KEY",
                          "customer_local","customer","USD","0","0",5,True)


def entry(name,cid):
    return {"profile":name,"case_id":cid,"domain":PROFILES[name],
            "expected":"abstain" if name == GAP else "complete",
            "blind_digest":content_digest({"profile":name,"private_answer":"DO_NOT_SEND"})}


def result(name,binding,status="failed"):
    actual = case_binding(name,binding["manifest_digest"],binding["run_id"],binding["case_id"],binding["attempt"])
    return make_case_result(actual,status=status,proof={
        "kind":"not_verified","owner_passed":False,"blind_passed":False,"blind_digest":None,
        "candidate_digest":None,"gate_passed":None,"published":False,"abstention_digest":None},
        usage={"model_calls":1,"target_model_calls":1,"prerequisite_model_calls":0,"settled_calls":1,
               "unsettled_calls":0,"accounting_complete":True,"known_settled_input_tokens":30,
               "known_settled_output_tokens":10,"known_reserved_input_tokens":0,"known_reserved_output_tokens":0,
               "actual_input_tokens":30,"actual_output_tokens":10},case_elapsed_ms=100)


class Clock:
    value = 0.0
    def now(self): return self.value
    def wait(self,delay): self.value += delay


class StudySuite(unittest.TestCase):
    def test_no_network_default_and_selection(self):
        with patch.dict(os.environ,{},clear=True),contextlib.redirect_stdout(StringIO()) as out:
            self.assertEqual(main([]),0)
        self.assertEqual(json.loads(out.getvalue()),{"status":"no_network","http_handoffs":0})
        self.assertEqual(selection(PARSER+","+GAP,2),(PARSER,GAP,PARSER,GAP))
        for names,repeat in ((PARSER+","+PARSER,1),("arbitrary.path",1),(PARSER,0),(PARSER,129)):
            with self.assertRaises(StudyStop):
                selection(names,repeat)

    def test_aggregate_allocations_and_plan_explicit(self):
        raw=fixture_budget()
        for key in ("max_calls","input_total","output_total"):
            modified=json.loads(json.dumps(raw))
            modified["suite"][key]-=1
            with self.assertRaisesRegex(StudyStop,"suite_allocation"):
                parse_budget(json.dumps(modified),case_count=3,currency="USD",rates=("0","0"))
        with self.assertRaises(StudyStop):
            # Ordinary local test plan is not the exact owner-confirmed included plan.
            parse_budget(json.dumps(raw),case_count=3,currency="RUB",rates=("0","0"),included=True)
        raw["provider_plan"]["max_concurrent"]=12
        self.assertEqual(parse_budget(json.dumps(raw),case_count=3,currency="RUB",rates=("0","0"),included=True).case.calls,4)

    def test_study_v1_rejects_scalable_case_before_dispatch(self):
        # F03/K07 now support a distinct larger trace format. Existing study/1
        # must preserve its manifest/trace accounting capacity and denominator.
        raw=fixture_budget(1)
        raw["case"]["max_calls"]=193
        raw["suite"]["max_calls"]=193
        with self.assertRaisesRegex(StudyStop,"study_trace_v1_capacity"):
            parse_budget(json.dumps(raw),case_count=1,currency="USD",rates=("0","0"))

    def test_exact_included_plan_eight_cases_and_900_second_io_preflight(self):
        raw=fixture_budget(8)
        raw["provider_plan"]["max_concurrent"]=12
        raw["suite"]["timeout_seconds"]=21600
        raw["case"]["timeout_seconds"]=3600
        raw["per_call"]["io_seconds"]=900
        # No actual credentials or HTTP. Authorization is checked only as the
        # exact manually confirmed CI context, not inferred from environment keys.
        with TemporaryDirectory() as tmp, patch.dict(os.environ,{
            "GITHUB_REPOSITORY":"antonbezkrovnyy/ares","GITHUB_REF":"refs/heads/main",
            "GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","GITHUB_ACTOR":"antonbezkrovnyy",
            "GITHUB_ACTIONS":"true","ARES_INCLUDED_CHAT_CONFIRMED":"true",
            "ARES_APPROVED_CHAT_BASE_URL":"https://fixture.invalid/v1","ARES_APPROVED_CHAT_MODEL":"fixture-study",
        },clear=True):
            args=SimpleNamespace(github_confirmed_chat_plan=True,allow_loopback_http=False,endpoint=None,model=None,
                    route=None,payer=None,currency=None,input_rate=None,output_rate=None,
                    profiles=",".join(PROFILES),repetitions=1,budget_json=json.dumps(raw),state_dir=Path(tmp)/"new",
                    trace_public_key=ROOT/"deploy/trace-public.pem",
                    trace_key_sha256="54de12756cef3e165c9370800ecd7a2178965953abd7baa2ef75fc5bddb0fc36")
            names,b,cfg,_ = _config(args)
            self.assertEqual((len(names),b.case.seconds,cfg.timeout_seconds),(8,3600,900))
            self.assertEqual(b.admission(50).io_timeout_seconds,50)
            self.assertEqual(type(cfg).__name__,"ResearchProviderConfig")
            self.assertFalse(args.state_dir.exists())
            os.environ["GITHUB_RUN_ATTEMPT"]="2"
            with self.assertRaisesRegex(StudyStop,"included_plan_not_authorized"):
                _config(args)

    def test_serial_rate_window_survives_case_boundary_without_resending(self):
        c=Clock()
        g=SuiteRateGate(2,180,3,now=c.now,wait=c.wait)
        g.before_intent(100); g.on_handoff()
        # Next case creates a fresh domain/ledger, not a fresh provider window.
        g.before_intent(100); g.on_handoff()
        with self.assertRaises(AdmissionError):
            g.before_intent(20)
        self.assertEqual((c.value,g.handoffs),(0,2))
        g.before_intent(100)
        self.assertEqual(c.value,60)
        self.assertEqual(g.handoffs,2)
        g.on_handoff()
        with self.assertRaises(AdmissionError):
            g.before_intent(100)
        self.assertEqual(g.handoffs,3)

    def test_preregister_unknown_and_remaining_not_run(self):
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"suite"
            seen=[]
            def run(name,d,route,binding):
                # Roster, including all case IDs and blind digests, exists
                # before first actual handoff; model/route sees no expected label.
                manifest=json.loads((path/"manifest-owner.json").read_text())
                self.assertEqual(len(manifest["cases"]),3)
                self.assertEqual(binding["manifest_digest"],manifest_digest(manifest))
                self.assertNotIn("expected",binding)
                self.assertNotIn("blind_digest",binding)
                current=json.loads((path/"suite-journal.json").read_text())
                self.assertEqual(current["active_case"],binding["case_id"])
                seen.append(name)
                d.mkdir(mode=0o700)
                route.run_rate_gate.before_intent(100)
                route.run_rate_gate.on_handoff()
                if name == GAP:
                    raise RuntimeError("PRIVATE_REJECTED_PROVIDER_BODY")
                return {"case_result":result(name,binding),"private":"DO_NOT_SEND"}
            builtins={n:(lambda cid,n=n:entry(n,cid),lambda d,r,b,n=n:run(n,d,r,b))
                      for n in (PARSER,GAP,DOWNSTREAM)}
            report=conduct(path,(PARSER,GAP,DOWNSTREAM),budget(),config(),credential=lambda:KEY,included=False,
                           owner_key=None,owner_fingerprint=None,builtins=builtins,route_factory=SimpleNamespace)
            self.assertEqual(seen,[PARSER,GAP])
            self.assertEqual(report["status"],"stopped")
            self.assertEqual(report["metrics"]["denominator"],3)
            self.assertEqual(report["metrics"]["observed_statuses"],{"failed":1,"unknown":1,"not_run":1})
            self.assertIsNone(report["accounting"]["confirmed_cost"])
            self.assertEqual(report["known_http_handoffs"],2)
            for text in ("DO_NOT_SEND","expected","PRIVATE_REJECTED_PROVIDER_BODY",KEY):
                self.assertNotIn(text,canonical_json(report).decode())
            dest=Path(tmp)/"upload"
            prepare_upload(path,dest,None)
            self.assertEqual(sorted(x.name for x in dest.iterdir()),["suite-public.json"])
            public=json.loads((dest/"suite-public.json").read_text())
            self.assertEqual(public["metrics"]["observed_statuses"],report["metrics"]["observed_statuses"])
            self.assertEqual([x["status"] for x in public["trace_availability"]],
                             ["trace_unavailable_or_invalid","trace_unavailable_or_invalid","not_run"])
            with self.assertRaises(StudyStop):
                conduct(path,(PARSER,GAP,DOWNSTREAM),budget(),config(),credential=lambda:KEY,included=False,
                        owner_key=None,owner_fingerprint=None,builtins=builtins,route_factory=SimpleNamespace)
            self.assertEqual(seen,[PARSER,GAP])

    def test_manual_dry_run_workflow_never_binds_credentials(self):
        workflow=(ROOT/".github/workflows/study-live.yml").read_text()
        self.assertIn("workflow_dispatch:",workflow)
        self.assertNotIn("  push:",workflow)
        self.assertIn("default: dry-run",workflow)
        intent=workflow.split("  research:",1)[0]
        self.assertNotIn("secrets.",intent)
        self.assertIn("github.actor == 'antonbezkrovnyy'",workflow)
        self.assertIn("github.run_attempt == 1",workflow)
        self.assertIn("manifest-owner.json",workflow)
        self.assertNotIn("/study-upload/manifest-owner.json",workflow)

    def test_owner_manifest_encrypted_before_handoff_and_only_envelope_uploaded(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        key=rsa.generate_private_key(public_exponent=65537,key_size=3072)
        pem=key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
        der=key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
        fp=sha256(der).hexdigest()
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"run"
            def fake(d,route,binding):
                self.assertTrue((path/MANIFEST_OWNER_FILE).exists())
                route.run_rate_gate.before_intent(100); route.run_rate_gate.on_handoff()
                return {"case_result":result(PARSER,binding)}
            conduct(path,(PARSER,),budget(1),config(),credential=lambda:KEY,included=False,
                    owner_key=pem,owner_fingerprint=fp,builtins={PARSER:(lambda cid:entry(PARSER,cid),fake)},
                    route_factory=SimpleNamespace)
            dest=Path(tmp)/"upload"
            prepare_upload(path,dest,fp)
            self.assertEqual(sorted(x.name for x in dest.iterdir()),["study-manifest-owner.enc.json","suite-public.json"])
            plaintext=json.loads((path/"manifest-owner.json").read_text())
            encrypted=json.loads((dest/MANIFEST_OWNER_FILE).read_text())
            self.assertNotIn("expected",json.dumps(encrypted))
            self.assertEqual(decrypt_study_manifest(encrypted,key,fp,expected_digest=manifest_digest(plaintext)),plaintext)
            public=json.loads((dest/"suite-public.json").read_text())
            self.assertEqual(public["owner_manifest"],"encrypted_manifest_validated")

    def test_interrupted_active_journal_does_not_infer_zero_or_missing_case(self):
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"run"
            def interrupted(d,route,binding):
                route.run_rate_gate.before_intent(100); route.run_rate_gate.on_handoff()
                raise KeyboardInterrupt
            roster={n:(lambda cid,n=n:entry(n,cid),interrupted) for n in (PARSER,GAP)}
            with self.assertRaises(KeyboardInterrupt):
                conduct(path,(PARSER,GAP),budget(2),config(),credential=lambda:KEY,included=False,
                        owner_key=None,owner_fingerprint=None,builtins=roster,route_factory=SimpleNamespace)
            dest=Path(tmp)/"upload"
            prepare_upload(path,dest,None)
            public=json.loads((dest/"suite-public.json").read_text())
            self.assertEqual(public["status"],"stopped")
            self.assertEqual(public["metrics"]["observed_statuses"],{"unknown":1,"not_run":1})
            self.assertIsNone(public["accounting"]["confirmed_cost"])


class RealLoopback(unittest.TestCase):
    def test_one_known_failure_then_unmeasured_http_stops_suite(self):
        received=[]
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*_): pass
            def do_POST(self):
                payload=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if self.headers.get("Authorization") != "Bearer "+KEY:
                    self.send_error(403)
                    return
                received.append(payload)
                response={"model":"fixture-study","choices":[{"finish_reason":"stop","message":{
                    "content":json.dumps({"decision":{"action":"defer","reason":"insufficient_information"}})}}]}
                if len(received)==1:
                    response["usage"]={"prompt_tokens":30,"completion_tokens":10,"total_tokens":40}
                # Missing usage after possible POST is UNKNOWN, not zero or a retry.
                b=json.dumps(response).encode()
                self.send_response(200);self.send_header("Content-Length",str(len(b)));self.end_headers();self.wfile.write(b)
        peer=ThreadingHTTPServer(("127.0.0.1",0),Handler)
        worker=Thread(target=peer.serve_forever,daemon=True);worker.start()
        try:
            with TemporaryDirectory() as tmp:
                path=Path(tmp)/"run"
                cli=[sys.executable,"-m","ares_core.study_live","--execute","--profiles",PARSER+","+GAP+","+DOWNSTREAM,
                     "--repetitions","1","--budget-json",json.dumps(fixture_budget()),"--state-dir",str(path),
                     "--endpoint",f"http://127.0.0.1:{peer.server_port}/v1/chat/completions",
                     "--model","fixture-study","--route","customer_local","--payer","customer","--currency","USD",
                     "--input-rate","0","--output-rate","0","--confirm-customer-use","--allow-loopback-http"]
                env={**os.environ,"PYTHONPATH":str(ROOT/"src"),"ARES_MODEL_API_KEY":KEY,"PYTHONDONTWRITEBYTECODE":"1"}
                completed=subprocess.run(cli,cwd=ROOT,env=env,capture_output=True,text=True,timeout=90)
                self.assertNotIn(KEY,completed.stdout+completed.stderr)
                self.assertEqual(completed.returncode,1,completed.stdout+completed.stderr)
                public=json.loads(completed.stdout)
                self.assertEqual(len(received),2,public)
                self.assertEqual(public["metrics"]["observed_statuses"],{"failed":1,"unknown":1,"not_run":1},public)
                self.assertEqual(public["known_http_handoffs"],2)
                self.assertIsNone(public["accounting"]["confirmed_cost"])
                self.assertEqual(len(list((path/"cases").iterdir())),2)
                upload=Path(tmp)/"upload"
                prepare_upload(path,upload,None)
                prepared=json.loads((upload/"suite-public.json").read_text())
                self.assertEqual([r["status"] for r in prepared["trace_availability"]],
                                 ["validated_public_only","validated_public_only","not_run"],prepared)
                self.assertEqual(len(list(upload.glob("*/trace-public.json"))),2)
                self.assertFalse(list(upload.rglob("*.db")))
                payload=json.dumps(received)
                self.assertNotIn("owner.blind",payload)
                self.assertNotIn("manifest-owner.json",payload)
                self.assertNotIn("owner-routed-a",payload)
                self.assertNotIn(KEY,payload)
        finally:
            peer.shutdown();worker.join();peer.server_close()


if __name__ == "__main__":
    unittest.main()
