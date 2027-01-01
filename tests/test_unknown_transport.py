"""Actual local HTTP and durable F04 UNKNOWN evidence, no external calls."""
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from dataclasses import replace
from pathlib import Path
import socket
import sqlite3
from threading import Thread
from time import sleep
import tempfile
import unittest
from uuid import uuid4
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from ares_core._f04 import ControlError
from ares_core.contracts import canonical_json, load_json
from ares_core.gateway import ModelGateway
from ares_core.research_trace import OWNER_FILE, PUBLIC_FILE
from ares_core.scheduler import Scheduler
from ares_core.state import SQLiteStateStore
from ares_core.study_trace import StudyTrace, decrypt_study_owner, validate_public_study_trace
from ares_core.transport_provenance import checked_provenance, checked_public_provenance, provenance
from test_research_gateway import Harness, KEY, response, tool

MARKER="not-provider-error-detail-to-retain"


class Peer:
    def __init__(self,*,status=200,body=None,delay=0,truncate=False):
        self.requests=0
        body=body if isinstance(body,bytes) else json.dumps(body if body is not None else response(tool("probe",sample=0))).encode()
        outer=self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*_): pass
            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                outer.requests+=1
                if delay: sleep(delay)
                try:
                    self.send_response(status)
                    self.send_header("Content-Length",str(len(body)+(10 if truncate else 0)))
                    self.end_headers()
                    self.wfile.write(body)
                except OSError:
                    pass
        self.server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
        self.thread=Thread(target=self.server.serve_forever,kwargs={"poll_interval":0.02},daemon=True)
        self.thread.start()
        self.endpoint=f"http://127.0.0.1:{self.server.server_port}/v1/chat/completions"
    def close(self):
        self.server.shutdown();self.server.server_close();self.thread.join()


class UnknownTransportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key=rsa.generate_private_key(public_exponent=65537,key_size=3072)
        pub=cls.key.public_key()
        cls.pem=pub.public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
        cls.pin=hashlib.sha256(pub.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()

    def _verify(self,root,h,expected,peer,requests):
        end=h.run()
        self.assertEqual((end.state,end.reason_code,end.tool_calls),("WAIT_RETRY","effect.unknown",0))
        entry,=h.calls()
        self.assertEqual((entry["state"],entry["accounting_status"]),("unknown","unknown"))
        self.assertNotIn("actual_cost",entry); self.assertGreater(entry["reserved_input_tokens"],0)
        cid=entry["call_id"]; b=load_json(h.store._row(cid)["binding"])
        kwargs={"task_ref":h.adm["task_ref"],"route":h.route,"step_id":b["step"]}
        d=h.gateway.unknown_transport(cid,**kwargs)
        self.assertEqual(d["stage"],expected["stage"])
        self.assertEqual(d["handoff"],expected["handoff"])
        cats=expected["category"]
        self.assertIn(d["category"],cats if isinstance(cats,tuple) else (cats,))
        self.assertEqual(d.get("status_class"),expected.get("status_class"))
        effect=h.session.get_effect(entry["operation_id"])
        self.assertEqual(effect["dispatch_count"],1)
        self.assertEqual(effect["evidence"],{"reason_code":"effect.unknown","transport_provenance":d})
        self.assertEqual(effect["state"],"UNKNOWN")
        with self.assertRaises(ControlError):h.gateway.unknown_transport(cid,**{**kwargs,"step_id":str(uuid4())})
        with self.assertRaises(ControlError):h.gateway.unknown_transport(cid,**{**kwargs,"route":{**h.route,"revision":h.route["revision"]+1}})
        trace=StudyTrace(root,"parser.value_dispatch_gap",run_id=str(uuid4()),case_id=str(uuid4()),
                         manifest_digest="a"*64,synthetic_authorized=True,public_key=self.pem,fingerprint=self.pin)
        trace.capture(h.session,h.store,h.domain,h.adm["task_ref"],h.route,h.wf,h.gateway)
        public=load_json((root/PUBLIC_FILE).read_bytes())
        self.assertEqual(validate_public_study_trace(public),public)
        turn=public["tasks"][0]["turns"][0]; projection={k:v for k,v in d.items() if k!="stage"}
        self.assertEqual(turn["transport_provenance"],projection)
        self.assertEqual(public["tasks"][0]["analysis"]["transport_failures"],[{"sequence":1,**projection}])
        self.assertEqual(turn["decision"],{})
        self.assertNotIn("actual_cost",turn);self.assertNotIn("decision_digest",turn)
        private=decrypt_study_owner(load_json((root/OWNER_FILE).read_bytes()),public,self.key,self.pin)
        self.assertEqual(private["owner_diagnostics"][0]["detail"]["transport_provenance"],d)
        self.assertEqual(private["explicit_feedback"],[])
        for value in (public,private,effect):
            self.assertNotIn(MARKER.encode(),canonical_json(value))
        h.wf.reconcile(h.tid); h.gateway.mark_unknown(cid)
        self.assertEqual(peer.requests,requests)
        self.assertEqual(h.gateway.unknown_transport(cid,**kwargs),d)
        # A second durable scoped reader has exact evidence; no new provider configured or called.
        with SQLiteStateStore(root/"f02.sqlite") as db:
            session=db.session(h.scope,h.principal,roles=("owner",))
            g=ModelGateway(session,Scheduler(session,{"research":2}))
            self.assertEqual(g.unknown_transport(cid,**kwargs),d)
        for name in ("f02.sqlite","model-private.sqlite"):
            with sqlite3.connect(root/name) as db:
                dump="\n".join(db.iterdump())
                self.assertNotIn(MARKER,dump)
                self.assertNotIn(KEY,dump)

    def test_observed_http_non200_missing_usage_model_invalid_and_timeout(self):
        missing=response({});del missing["usage"]
        bad_usage=response({});bad_usage["usage"]["completion_tokens"]=-1
        wrong=response({});wrong["model"]=MARKER
        mismatch=response({});mismatch["usage"]["total_tokens"]=999
        cases=[
            ({"status":503,"body":MARKER.encode()}, {"stage":"response_headers","handoff":"possible","category":"http_status_non200","status_class":"5xx"}),
            ({"status":302,"body":MARKER.encode()}, {"stage":"response_headers","handoff":"possible","category":"http_status_non200","status_class":"3xx"}),
            ({"body":missing}, {"stage":"accounting","handoff":"possible","category":"usage_missing"}),
            ({"body":bad_usage}, {"stage":"accounting","handoff":"possible","category":"usage_unusable"}),
            ({"body":mismatch}, {"stage":"accounting","handoff":"possible","category":"usage_inconsistent"}),
            ({"body":wrong}, {"stage":"accounting","handoff":"possible","category":"model_mismatch"}),
            ({"body":MARKER.encode()}, {"stage":"response_decode","handoff":"possible","category":"response_invalid"}),
            ({"truncate":True}, {"stage":"response_body","handoff":"possible","category":"response_truncated"}),
            ({"delay":3.5}, {"stage":"response_headers","handoff":"possible","category":("socket_timeout","deadline_interrupt_observed","deadline_elapsed")}),
        ]
        for opts,expected in cases:
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ,{"ARES_K05_TEST_ONLY":KEY}):
                root=Path(tmp);p=Peer(**opts);h=Harness(root,peer=p)
                if "delay" in opts:
                    h.provider.config=replace(h.provider.config,timeout_seconds=2.0)
                try:self._verify(root,h,expected,p,1)
                finally:h.close();p.close()

    def test_connect_refused_and_postconnect_guard_never_release_or_resend(self):
        # Hold an actual bound non-listening loopback socket; no remote traffic or race.
        with socket.socket() as sock, tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ,{"ARES_K05_TEST_ONLY":KEY}):
            sock.bind(("127.0.0.1",0))
            class Refused:
                endpoint=f"http://127.0.0.1:{sock.getsockname()[1]}/v1/chat/completions"
                requests=0
            root=Path(tmp);p=Refused();h=Harness(root,peer=p)
            try:self._verify(root,h,{"stage":"connect","handoff":"not_started","category":"connection_refused"},p,0)
            finally:h.close()
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ,{"ARES_K05_TEST_ONLY":KEY}):
            root=Path(tmp);p=Peer();h=Harness(root,peer=p)
            try:
                with patch.object(h.provider,"_check_current_payload",side_effect=ValueError(MARKER)):
                    self._verify(root,h,{"stage":"before_post","handoff":"not_started","category":"local_guard_refused"},p,0)
            finally:h.close();p.close()

    def test_preflight_after_dispatch_and_returned_result_settlement_observation(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ,{"ARES_K05_TEST_ONLY":KEY}):
            root=Path(tmp);p=Peer();h=Harness(root,peer=p)
            try:
                # Credentials valid during F04 reserve and dispatch ACL; absent
                # during actual invocation preflight. No socket/POST can start.
                with patch.object(h.provider,"_credential",side_effect=[KEY,KEY,None]):
                    self._verify(root,h,{"stage":"preflight","handoff":"not_started","category":"local_preflight_failed"},p,0)
            finally:h.close();p.close()
        from test_gateway import Harness as F04Harness
        with tempfile.TemporaryDirectory() as tmp,SQLiteStateStore(Path(tmp)/"f02.sqlite") as db:
            h=F04Harness(db);g=h.gw;a,r=h.request()
            # An opaque provider result reached F04, but was not a valid receipt;
            # no physical transport claim can follow from the Python return.
            g.providers["offline"]=lambda _: object()
            with self.assertRaises(ControlError):g.invoke(r,admission_id=a["admission_id"])
            self.assertEqual(g.unknown_transport(r.call_id,task_ref=r.task_ref,route=r.route_policy_ref,step_id=r.step_id),
                {"stage":"gateway_settlement","handoff":"unobserved","category":"ledger_unconfirmed"})
            self.assertEqual(g.get(r.call_id)["state"],"unknown")
            self.assertNotIn("actual_cost",g.get(r.call_id))

    def test_authoritative_late_reconciliation_drops_current_unknown_marker(self):
        from ares_core.gateway import ModelRequest, ProviderResult
        with tempfile.TemporaryDirectory() as tmp,patch.dict(os.environ,{"ARES_K05_TEST_ONLY":KEY}):
            root=Path(tmp);p=Peer(status=503,body=MARKER.encode());h=Harness(root,peer=p)
            try:
                self.assertEqual(h.run().state,"WAIT_RETRY")
                entry,=h.calls();cid=entry["call_id"]
                trace=StudyTrace(root,"parser.value_dispatch_gap",run_id=str(uuid4()),case_id=str(uuid4()),
                    manifest_digest="b"*64,synthetic_authorized=True,public_key=self.pem,fingerprint=self.pin)
                def capture():
                    trace.capture(h.session,h.store,h.domain,h.adm["task_ref"],h.route,h.wf,h.gateway)
                    return load_json((root/PUBLIC_FILE).read_bytes())
                first=capture()
                self.assertIn("transport_provenance",first["tasks"][0]["turns"][0])
                # Test-only authoritative late receipt, not a second provider call.
                with h.session.atomic() as db:
                    saved=json.loads(h.gateway._row(db,cid)["request"])
                saved["data_categories"]=tuple(saved["data_categories"])
                request=ModelRequest(**saved)
                ref=h.store._save_result(request,{"action":"defer","reason":"insufficient_information"})
                h.gateway.reconcile(cid,result=ProviderResult(ref,2,1,{"currency":"USD","amount":"0.000005"}))
                self.assertIsNone(h.gateway.unknown_transport(cid,task_ref=h.adm["task_ref"],route=h.route,step_id=request.step_id))
                second=capture();self.assertEqual(second["tasks"][0]["turns"][0]["state"],"settled")
                self.assertNotIn("transport_provenance",second["tasks"][0]["turns"][0])
                self.assertNotIn("transport_failures",second["tasks"][0]["analysis"])
                owner=decrypt_study_owner(load_json((root/OWNER_FILE).read_bytes()),second,self.key,self.pin)
                self.assertEqual(owner["owner_diagnostics"],[])
                self.assertEqual(p.requests,1)
            finally:h.close();p.close()

    def test_legacy_unknown_no_claim_and_public_shape_strict(self):
        from test_gateway import Harness as F04Harness
        with tempfile.TemporaryDirectory() as tmp,SQLiteStateStore(Path(tmp)/"f02.sqlite") as db:
            h=F04Harness(db);g=h.gw
            a,r=h.request();g.reserve(r,admission_id=a["admission_id"]);g.dispatch(r,admission_id=a["admission_id"])
            g.mark_unknown(r.call_id)
            self.assertIsNone(g.unknown_transport(r.call_id,task_ref=r.task_ref,route=r.route_policy_ref,step_id=r.step_id))
            self.assertEqual(h.session.get_effect(r.operation_id)["evidence"],{"reason_code":"effect.unknown"})
            # Unclassified trusted adapter exception provides no fabricated detail.
            a,r=h.request();g.providers["offline"]=lambda _:(_ for _ in ()).throw(ValueError(MARKER))
            with self.assertRaises(ControlError):g.invoke(r,admission_id=a["admission_id"])
            self.assertIsNone(g.unknown_transport(r.call_id,task_ref=r.task_ref,route=r.route_policy_ref,step_id=r.step_id))
        self.assertIsNone(checked_provenance({"stage":"post","handoff":"not_started","category":"socket_timeout"}))
        self.assertIsNone(checked_public_provenance({"handoff":"possible","category":"http_status_non200"}))
        self.assertIsNone(checked_public_provenance({"handoff":"possible","category":"usage_missing","status_class":"5xx"}))
        self.assertIsNone(checked_public_provenance({"handoff":"possible","category":MARKER}))
        from ares_core.research_trace import public_projection
        good={"state":"unknown","reason":"effect.unknown","call_id":str(uuid4()),"step_id":str(uuid4()),
              "decision":{},"transport_provenance":{"handoff":"possible","category":"http_status_non200","status_class":"5xx"}}
        def project(row):
            return public_projection({"run":{"status":"stopped"},"tasks":[{"domain":"parser","turns":[row]}]})["tasks"][0]["turns"][0]
        self.assertEqual(project(good)["transport_provenance"],good["transport_provenance"])
        for variant in ({"state":"settled"},{"receipt":"success"},{"actual_cost":{"currency":"USD","amount":"1"}},
                {"decision":{"action":"defer","reason":"insufficient_information"}},
                {"transport_provenance":{"handoff":"possible","category":"http_status_non200","status_class":"5xx","body":MARKER}}):
            row=project({**good,**variant})
            self.assertNotIn("transport_provenance",row)
            self.assertNotIn(MARKER.encode(),canonical_json(row))

if __name__=="__main__":
    unittest.main()
