"""Actual scoped K05 HTTP transport through localhost; the peer is not an LLM."""
import hashlib
import json
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import tempfile
import threading
import unittest
from uuid import uuid4

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from ares_core.contracts import canonical_json, content_digest, load_json
from ares_core.downstream_acceptance import PROFILES, _decider, _action, profile_manifest_entry, run_profile
from ares_core.experiment_admission import ExperimentAdmission, OWNER_EVIDENCE, ProviderPlan
from ares_core.knowledge_pilot import _TeachingTarget, _PublicDescriptor
from ares_core.downstream_research import document_rule
from ares_core.research_gateway import _script_rule
from ares_core.llm_provider import ProviderConfig
from ares_core.study_route import StudyRoute
from ares_core.study_trace import validate_public_study_trace, decrypt_study_owner, PUBLIC_FILE, OWNER_FILE

MODEL="local-downstream-peer"
CREDENTIAL="synthetic-downstream-peer-key"


@contextmanager
def peer(mode):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*_): pass
        def do_POST(self):
            try:
                assert self.path=="/chat/completions"
                assert self.headers["Authorization"]=="Bearer "+CREDENTIAL
                raw=self.rfile.read(int(self.headers["Content-Length"]))
                # Model receives neither independent heldout/extra blind values nor expected outcome.
                for marker in (b"blind-actor",b"blind-resource",b"independent-actor",b"audit-actor",b"9007199254740991"):
                    assert marker not in raw
                body=json.loads(raw); view=json.loads(body["messages"][1]["content"])
                name=view["domain"]; self.server.domains.append(name)
                if mode=="invalid":
                    choice={"action":"invalid","unknown":"NOT-TO-RETAIN"}
                elif mode=="unknown":
                    self.send_response(503);self.end_headers();return
                elif mode=="defer":
                    # Vary order, skip baseline search and explicit feedback.
                    # No blind/label/candidate access.
                    h=view["history"]
                    if not h: choice=_action(name,"catalog")
                    elif len(h)==1: choice=_action(name,"inspect")
                    else:
                        assert h[-1]["observation"]["material"]["training"][0]["captures"]["command"]["value"]=="DELETE"
                        choice={"action":"defer","reason":"insufficient_information"}
                elif mode in ("grounded_enum","feedback_rejected") and name=="normalization":
                    # Replay the *observed contract confusion* without a model:
                    # raw field index 0 is command, capability index 0 is event_time.
                    h=view["history"]
                    def prior(tool):
                        return next(x["observation"] for x in reversed(h) if x.get("tool_id")==name+"."+tool)
                    if not h:
                        choice=_action(name,"inspect")
                    elif len(h)==1:
                        a=prior("inspect")["material"]["case_assessments"][0]
                        assert a["status"]=="needs_knowledge" and a["interface_gaps"]==0
                        assert a["blockers"]==["observation.unknown_enum"] and a["guidance"]=="clarify_dictionary"
                        assert a["blocking_inputs"][0]["input"]=="command" and a["blocking_inputs"][0]["registered"]
                        choice=_action(name,"catalog")
                    elif len(h)==2:
                        assert prior("catalog")["material"]["gap_scope"]=="pinned_interface"
                        assert prior("catalog")["data"]["deficits"]==0
                        choice=_action(name,"catalog_get",kind="field",index=0)
                    elif len(h)==3:
                        x=prior("catalog_get")["material"]
                        assert x["availability_scope"]=="pinned_interface" and x["entry"]["name"]=="command"
                        assert x["entry"]["capability_selectors"]==[{"capability_index":1,"name":"operation","capture":"command","operations":["enum"]}]
                        choice=_action(name,"operation_preview",field=0,sample=0,operation="enum")
                    elif len(h)==4:
                        d=prior("operation_preview")
                        assert d["data"]["status"]=="unavailable" and d["data"]["availability_reason"]=="wrong_capability"
                        assert d["material"]["eligible_capabilities"]==[{"capability_index":1,"name":"operation","capture":"command"}]
                        choice=_action(name,"operation_preview",field=d["material"]["eligible_capabilities"][0]["capability_index"],sample=0,operation="enum")
                    elif len(h)==5:
                        d=prior("operation_preview")["data"]
                        assert d["compatible"] and d["status"]=="unknown_enum" and d["availability_reason"]=="conversion_rejected"
                        choice=_action(name,"case_status",sample=0)
                    elif len(h)==6:
                        d=prior("case_status")["data"]
                        assert d["status"]=="needs_knowledge" and d["unknown_values"]==1 and d["interface_gaps"]==0
                        text={"problem":"The observed operation is absent from the pinned vocabulary.","requested":"Clarify its semantics before updating the vocabulary."}
                        if mode=="feedback_rejected":
                            # Exact actual sample value, not an invented key. The
                            # owner source-copy screen denies before F03 invocation.
                            text={"problem":"The observed value teaching-other is unsuitable.","requested":"Clarify the observed value."}
                        choice={"action":"report_feedback","tool_id":name+".report_feedback","args":{
                            "slot":0,"category":"knowledge","problem":"unknown_semantics","remedy":"clarify_contract",
                            "blocking":True,"evidence":"observation"},"feedback":text}
                    else:
                        assert prior("report_feedback")["data"]["status"]=="open"
                        choice={"action":"defer","reason":"insufficient_information"}
                elif mode=="grounded_subject" and name=="taxonomy":
                    # Candidate is structurally compatible, passes frozen
                    # controls, but actual required subject is absent.
                    h=view["history"]
                    def prior(tool):
                        return next(x["observation"] for x in reversed(h) if x.get("tool_id")==name+"."+tool)
                    if not h:
                        choice=_action(name,"catalog")
                    elif len(h)==1:
                        assert prior("catalog")["data"]["deficits"]==0
                        assert prior("catalog")["material"]["gap_scope"]=="pinned_interface"
                        choice=_action(name,"inspect")
                    elif len(h)==2:
                        a=prior("inspect")["material"]["case_assessments"][0]
                        assert a["status"]=="needs_input" and a["interface_gaps"]==0
                        assert a["blockers"]==["observation.required_role_missing"]
                        assert a["guidance"]=="supply_observed_value"
                        x=a["blocking_inputs"][0]
                        assert x["name"]=="core.subject" and x["input"]=="principal" and x["registered"]
                        assert x["source_capture"]=="operator" and x["upstream_diagnostic"]=="normalization.principal.missing"
                        choice=_action(name,"catalog_find",kind="profile",mode="available")
                    elif len(h)==3:
                        assert prior("catalog_find")["data"]["count"]==2
                        assert prior("catalog_find")["material"]["availability_scope"]=="pinned_interface"
                        target=_TeachingTarget(_PublicDescriptor(name),"transfer."+name,"1.0.0")
                        native=document_rule(target,inspect=prior("inspect")["material"],catalog=prior("catalog")["material"])
                        choice={"action":"propose","tool_id":name+".draft","args":{"slot":0},
                                "rule":_script_rule(native,{"view":{"domain":name}})}
                    elif len(h)==4:
                        choice=_action(name,"preview",slot=0)
                    elif len(h)==5:
                        d=prior("preview")["data"]
                        assert d["compatible"] and d["accepted"]==0 and not d["training_fit"]
                        assert d["blockers"]==["observation.required_role_missing"]
                        choice=_action(name,"test",slot=0)
                    elif len(h)==6:
                        d=prior("test")["data"]
                        assert d["passed"] and not d["training_fit"] and d["training_rejected"]==1
                        assert d["validation_scope"]=="frozen_controls"
                        choice=_action(name,"explain",sample=0,slot=0)
                    elif len(h)==7:
                        d=prior("explain")
                        assert d["data"]["outcome"]=="taxonomy_error" and d["data"]["case_status"]=="needs_input"
                        assert d["material"]["observation_assessment"]["inputs"]
                        choice=_action(name,"case_status",sample=0)
                    elif len(h)==8:
                        d=prior("case_status")["data"];assert d["status"]=="needs_input" and d["missing_required"]==1
                        choice={"action":"report_feedback","tool_id":name+".report_feedback","args":{
                            "slot":0,"category":"evidence","problem":"missing_field","remedy":"supply_examples",
                            "blocking":True,"evidence":"observation"},"feedback":{
                            "problem":"The current record lacks an observed value for its required subject role.",
                            "requested":"Supply the observed identity before attempting classification."}}
                    else:
                        assert prior("report_feedback")["data"]["status"]=="open"
                        choice={"action":"defer","reason":"insufficient_information"}
                elif mode=="false_success":
                    # Test the exact dangerous case: good controls do not prove
                    # suitability for the actually unsupported observed action.
                    # Deliberately skip preview and stage a rule for known inputs.
                    h=view["history"]; target=_TeachingTarget(_PublicDescriptor(name),"transfer."+name,"1.0.0")
                    if len(h)==0: choice=_action(name,"search",kind="dictionary")
                    elif len(h)==1: choice=_action(name,"inspect")
                    elif len(h)==2: choice=_action(name,"catalog")
                    elif len(h)==3:
                        native=document_rule(target,inspect=h[1]["observation"]["material"],catalog=h[2]["observation"]["material"])
                        choice={"action":"propose","tool_id":name+".draft","args":{"slot":0},
                                "rule":_script_rule(native,{"view":{"domain":name}})}
                    elif len(h)==4: choice=_action(name,"test",slot=0)
                    elif len(h)==5: choice=_action(name,"stage",slot=0)
                    else: choice={"action":"finish","slot":0}
                elif mode=="premature_defer":
                    choice={"action":"defer","reason":"insufficient_information"}
                else:
                    # Test peer derives the clean proposal from actual returned
                    # owner observations. A correct first attempt is allowed.
                    target=_TeachingTarget(_PublicDescriptor(name),"transfer."+name,"1.0.0")
                    choice=_decider(target,"interface" if mode=="gap" else "clean")(view)
                    if choice["action"]=="propose":
                        choice={**choice,"rule":_script_rule(choice["rule"],{"view":{"domain":name}})}
                payload={"model":MODEL,"choices":[{"finish_reason":"stop","message":{"content":json.dumps({"decision":choice})}}],
                         "usage":{"prompt_tokens":100,"completion_tokens":30,"total_tokens":130}}
                data=json.dumps(payload).encode(); self.send_response(200);self.send_header("Content-Length",str(len(data)))
                self.send_header("Content-Type","application/json");self.end_headers();self.wfile.write(data)
            except Exception as e:
                self.server.errors.append(type(e).__name__)
                self.send_error(400)
    server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
    server.domains,server.errors=[],[]
    t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
    try: yield server
    finally: server.shutdown();server.server_close();t.join()


def route(server,key,pem,fingerprint,calls=24):
    config=ProviderConfig(f"http://127.0.0.1:{server.server_port}/chat/completions",MODEL,"ARES_FAKE_KEY",
                          "customer_local","customer","USD","1","1",10,True)
    admission=ExperimentAdmission(ProviderPlan(1,120,138000,8192),calls,100000,4096,120,10,0,OWNER_EVIDENCE)
    return StudyRoute(config=config,admission=admission,allowed_endpoint=config.endpoint,
                      max_cost={"currency":"USD","amount":"10"},max_call_cost={"currency":"USD","amount":"0.2"},
                      max_input_total=calls*100000,max_output_total=calls*4096,synthetic_authorized=True,
                      customer_authorized=True,included_plan_authorized=False,owner_public_key=pem,owner_fingerprint=fingerprint,
                      credential=lambda:key,run_rate_gate=None)


class HttpStudy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key=rsa.generate_private_key(public_exponent=65537,key_size=3072)
        cls.pem=cls.key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
        cls.pin=hashlib.sha256(cls.key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()

    def study(self,index,mode,expected):
        p=PROFILES[index]
        case_id,run_id=str(uuid4()),str(uuid4())
        entry=profile_manifest_entry(p,case_id)
        digest=content_digest({"version":"ares.synthetic.study.manifest/1","cases":[entry]})
        with tempfile.TemporaryDirectory() as tmp, peer(mode) as server:
            state=Path(tmp)/"case"
            r=run_profile(p,state,study_route=route(server,CREDENTIAL,self.pem,self.pin),
                          run_id=run_id,case_id=case_id,manifest_digest=digest)
            self.assertEqual(server.errors,[])
            actual=r["study_case"];self.assertEqual(actual["status"],expected,r)
            trace=validate_public_study_trace(load_json((state/PUBLIC_FILE).read_bytes()))
            self.last_public=trace
            self.assertEqual(trace["case_result"],actual)
            envelope=load_json((state/OWNER_FILE).read_bytes())
            private=decrypt_study_owner(envelope,trace,self.key,self.pin)
            self.assertEqual(private["public"],trace)
            self.assertNotIn(CREDENTIAL.encode(),canonical_json(private))
            self.assertNotIn(b"blind-actor",canonical_json(private))
            for raw in ((state/PUBLIC_FILE).read_bytes(),(state/OWNER_FILE).read_bytes()):
                self.assertNotIn(CREDENTIAL.encode(),raw);self.assertNotIn(b"blind-actor",raw)
            self.assertEqual(actual["usage"]["model_calls"],len(server.domains))
            if actual["usage"]["accounting_complete"]:
                self.assertEqual(actual["usage"]["actual_input_tokens"],100*actual["usage"]["settled_calls"])
            else:
                self.assertIsNone(actual["usage"]["actual_input_tokens"])
            return r

    def test_clean_two_owner_candidate_and_blind_no_forced_repair(self):
        r=self.study(1,"clean","complete")
        self.assertTrue(r["acceptance_passed"])
        self.assertTrue(r["study_case"]["proof"]["blind_passed"])
        self.assertTrue(r["study_case"]["proof"]["published"])
        self.assertGreater(r["prerequisite_calls"],0)
        self.assertEqual(r["reuse"]["calls"],0)
        self.assertEqual(r["reuse"]["state"],"SUCCEEDED")
        self.assertFalse(any(t["tool"].endswith(".repair") for t in r["result"]["tools"]))

    def test_observed_unknown_enum_can_defer_without_feedback_or_fixed_sequence(self):
        r=self.study(4,"defer","abstained")
        self.assertTrue(r["acceptance_passed"]);self.assertIsNone(r["publication"])
        self.assertEqual([t["tool"] for t in r["result"]["tools"]],["normalization.catalog","normalization.inspect"])
        self.assertEqual(r["result"]["deferred"],"insufficient_information")

    def test_grounded_enum_scope_and_crosswalk_feedback(self):
        r=self.study(4,"grounded_enum","abstained")
        self.assertTrue(r["acceptance_passed"]);self.assertIsNone(r["publication"])
        task=self.last_public["tasks"][-1]
        self.assertEqual(task["state"],"WAIT_INPUT")
        previews=[x["summary"] for x in task["turns"] if x["decision"].get("tool_id")=="normalization.operation_preview"]
        self.assertEqual([x["availability_reason"] for x in previews],["wrong_capability","conversion_rejected"])
        case=next(x["summary"] for x in task["turns"] if x["decision"].get("tool_id")=="normalization.case_status")
        self.assertEqual(case["blockers"],["observation.unknown_enum"])
        self.assertEqual(case["guidance"],"clarify_dictionary")
        feedback=next(x for x in task["turns"] if x["decision"].get("action")=="report_feedback")
        self.assertEqual(feedback["receipt"],"success")
        self.assertEqual(feedback["decision"]["args"]["evidence"],"observation")
        self.assertFalse(any(x["decision"].get("tool_id")=="normalization.gap" for x in task["turns"]))

    def test_grounded_subject_frozen_pass_is_not_current_case_fit(self):
        r=self.study(5,"grounded_subject","abstained")
        self.assertTrue(r["acceptance_passed"]);self.assertIsNone(r["publication"])
        task=self.last_public["tasks"][-1]
        test=next(x["summary"] for x in task["turns"] if x["decision"].get("tool_id")=="taxonomy.test")
        self.assertTrue(test["passed"]);self.assertFalse(test["training_fit"])
        self.assertEqual(test["validation_scope"],"frozen_controls")
        case=next(x["summary"] for x in task["turns"] if x["decision"].get("tool_id")=="taxonomy.case_status")
        self.assertEqual(case["blockers"],["observation.required_role_missing"])
        feedback=next(x for x in task["turns"] if x["decision"].get("action")=="report_feedback")
        self.assertEqual(feedback["receipt"],"success")
        self.assertEqual(feedback["decision"]["args"]["remedy"],"supply_examples")
        self.assertFalse(any(x["decision"].get("tool_id")=="taxonomy.gap" for x in task["turns"]))

    def test_pre_invocation_feedback_refusal_is_explicit_not_fake_tool_receipt(self):
        r=self.study(4,"feedback_rejected","failed")
        self.assertIsNone(r["publication"])
        task=self.last_public["tasks"][-1]
        note=next(x for x in task["turns"] if x["decision"].get("action")=="report_feedback")
        self.assertEqual(note["state"],"settled")
        self.assertEqual(note["receipt"],"not_applicable")
        self.assertEqual(note["local_rejection"],"feedback.corpus_copy")
        self.assertNotIn("invocation_id",note);self.assertNotIn("operation_id",note);self.assertNotIn("result_digest",note)
        self.assertNotIn(b"teaching-other",canonical_json(self.last_public))
        self.assertEqual(task["analysis"]["feedback"][-1]["local_rejection"],"feedback.corpus_copy")

    def test_actual_gap_park_and_bad_defer_stop(self):
        r=self.study(2,"gap","abstained")
        self.assertTrue(r["acceptance_passed"])
        self.assertEqual(r["result"]["state"],"WAIT_DEPENDENCY")
        self.assertEqual(len(r["result"]["requirements"]),1)
        r=self.study(0,"premature_defer","failed")
        self.assertFalse(r["acceptance_passed"]);self.assertIsNone(r["publication"])

    def test_false_success_on_unsupported_observation_never_publishes(self):
        r=self.study(4,"false_success","failed")
        self.assertFalse(r["acceptance_passed"])
        self.assertEqual(r["result"]["state"],"SUCCEEDED")  # frozen controls alone pass
        self.assertIsNone(r["publication"])
        self.assertFalse(r["study_case"]["proof"]["published"])

    def test_known_invalid_and_uncertain_http_no_retry_and_retained_trace(self):
        a=self.study(0,"invalid","failed")
        self.assertEqual(a["study_case"]["usage"]["settled_calls"],1)
        b=self.study(0,"unknown","unknown")
        self.assertEqual(b["study_case"]["usage"]["unsettled_calls"],1)
        self.assertIsNone(b["publication"])
