"""Actual Rust-backed local HTTP snapshot; no real provider or public listener."""
from contextlib import contextmanager
from copy import deepcopy
from http.client import HTTPConnection
import hashlib
import json
import os
from pathlib import Path
import signal
import sqlite3
import subprocess
import sys
import time
from tempfile import TemporaryDirectory
from threading import Thread
from urllib.parse import urlsplit
import unittest
from uuid import uuid4

from ares_core.contracts import canonical_json
from ares_core.domains import SOURCE, baseline_record, baseline_rules, demo_record, demo_rules
from ares_core.engine import AgentEngine
from ares_core.engine_fixture import FixturePolicy, ScriptedGateway
from ares_core.engine_types import Decision, ToolCall, Limits
from ares_core.f07_pilot import runtime_binary
from ares_core.runtime_flow import RuntimeFlow
from ares_core.runtime_stand import RuntimeStand, CONFIG
from ares_core.stand_dashboard import DashboardSource, DashboardServer, DashboardError
from ares_core.stand_observability import snapshot
import test_runtime_stand as support
from test_gateway import Harness


def uid():return str(uuid4())


def request(port, path="/api/snapshot", token=None, headers=None, method="GET"):
    c=HTTPConnection("127.0.0.1",port,timeout=10)
    h={} if headers is None else dict(headers)
    if token is not None:h["Authorization"]="Bearer "+token
    try:
        c.request(method,path,headers=h)
        r=c.getresponse()
        return r.status,dict(r.getheaders()),r.read()
    finally:c.close()


def hashes(root):
    return {str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob("*")) if p.is_file() and not p.name.endswith(("-wal","-shm"))}


@contextmanager
def server(root,binary):
    with DashboardServer(DashboardSource(root,runtime_binary=binary)) as http:
        thread=Thread(target=http.serve_forever,daemon=True);thread.start()
        try:
            url=urlsplit(http.operator_url())
            yield http,url.port,url.fragment
        finally:http.shutdown();thread.join(5)


@unittest.skipUnless(runtime_binary(),"actual Rust required")
class DashboardTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)/"stand";self.binary=runtime_binary()
        self.raw_marker="RAW_PRIVATE_TEST_MARKER_741"
        self.html_marker="<img src=x onerror=window.DASHBOARD_XSS=1>"
        self.bad_reason="PRIVATE_REASON_NOT_ALLOWLISTED"
        with RuntimeStand.create(self.root,SOURCE,demo_profile=True,runtime_binary=self.binary) as stand:
            self.scope=stand.scope
            self.pin,self.suite=support.provision(stand)
            upload=uid()
            self.known=stand.ingest(upload,0,baseline_record(user=self.raw_marker))
            self.unknown=stand.ingest(upload,1,demo_record(user=self.html_marker))
            self.assertEqual(self.known["outcome"],"complete")
            self.assertEqual(self.unknown["outcome"],"unknown_format")
            stand.ingest(upload,0,baseline_record(user=self.raw_marker))
            self.signal,=stand.collect()
            domain,ready=support.bind_parser(stand,self.unknown,demo_record(user=self.html_marker))
            try:
                aid=uid()
                task=stand.session.start_attempt(ready["task_id"],aid,expected_revision=ready["revision"],operation_id=uid())
                self.task_id=task["task_id"]
                policy=FixturePolicy(self.scope);policy.permissions|=domain.tool_permissions
                def tool(name,**args):return Decision.tools(ToolCall("parser."+name,args))
                def draft(ctx):
                    domain.bind_proposal(ctx.task_id,ctx.step_id,0,demo_rules().to_dict()["parsers"][0])
                    return tool("draft",slot=0)
                g=ScriptedGateway([tool("probe",sample=0),draft,tool("evaluate",target="draft",slot=0),
                                   lambda ctx:Decision.finish(domain.candidate_for_slot(ctx.task_id,0))])
                result=AgentEngine(stand.session,domain,g,policy=policy,limits=Limits(max_model_calls=8,max_tool_calls=8)).run(
                    self.task_id,aid,task["current_epoch"],max_steps=12)
                self.assertEqual(result.state,"SUCCEEDED",result)
                self.model_count=result.model_calls;self.tool_count=result.tool_calls
            finally:domain.close()
            extra=stand.session.create_task(uid(),owner_domain="taxonomy",kind="research_class_definition",operation_id=uid())
            extra=stand.session.transition_task(extra["task_id"],"READY",expected_revision=extra["revision"],operation_id=uid())
            extra=stand.session.start_attempt(extra["task_id"],uid(),expected_revision=extra["revision"],operation_id=uid())
            self.blocked_task=extra["task_id"]
            stand.session.transition_task(extra["task_id"],"BLOCKED",expected_revision=extra["revision"],epoch=extra["current_epoch"],
                                          operation_id=uid(),reason_code=self.bad_reason)
            stand.export(uid())
            # An actual second tenant/environment in the same DB: dashboard
            # must only show this stand's exact configured scope.
            foreign={**self.scope,"environment_id":uid()}
            self.foreign_task=stand.store.session(foreign,uid()).create_task(uid(),owner_domain="parser",kind="research_parser",operation_id=uid())["task_id"]
            other_suite=[{**e,"scope":foreign,"observation_id":uid()} for e in self.suite]
            s=stand.bundles.freeze_examples(foreign,SOURCE,other_suite)
            pin=stand.bundles.admit(foreign,SOURCE,baseline_rules(),s)
            stand.bundles.activate(foreign,SOURCE,pin["bundle_id"],None,uid())
            def evaluate(p,raw,sc,source,obs):
                return stand.runtime.evaluate(stand.bundles.artifact(p),[{"scope":sc,"source":source,"observation_id":obs,"raw":raw}])[0]
            with RuntimeFlow(self.root/"runtime.db",self.root/"events",stand.bundles.pin,evaluate,policy=stand.policy) as flow:
                self.foreign_observation=flow.ingest(foreign,SOURCE,uid(),0,baseline_record())["observation_id"]
        self.before=hashes(self.root)

    def test_real_http_actual_scoped_metadata_no_raw_or_private_reasons(self):
        with server(self.root,self.binary) as (http,port,token):
            self.assertEqual(http.server_address[0],"127.0.0.1")
            status,headers,body=request(port,token=token)
            self.assertEqual(status,200)
            self.assertEqual(headers["Cache-Control"],"no-store")
            self.assertNotIn("Access-Control-Allow-Origin",headers)
            self.assertIn("frame-ancestors 'none'",headers["Content-Security-Policy"])
            data=json.loads(body)["snapshot"]
            self.assertEqual(data["scope"],self.scope)
            self.assertEqual(data["runtime"]["accepted_observations"],2)
            self.assertEqual(data["runtime"]["accepted_duplicate_deliveries"],1)
            self.assertEqual(data["runtime"]["latest_outcomes"]["complete"],1)
            self.assertEqual(data["runtime"]["latest_outcomes"]["unknown_format"],1)
            self.assertEqual(data["bundle"]["active"]["bundle_id"],self.pin["bundle_id"])
            self.assertEqual(data["bundle"]["executable"],"matches_config")
            self.assertEqual(data["external_observations"]["nats"],"not_probed")
            d=data["dashboard_details"]
            self.assertTrue(d["learning"]["available"])
            self.assertEqual(d["learning"]["supervisor_authority"],"not_recorded")
            self.assertEqual(d["learning"]["liveness"],"not_probed")
            self.assertTrue(d["recent_observations"]["available"])
            obs={x["observation_id"]:x for x in d["recent_observations"]["rows"]}
            self.assertEqual(set(obs),{self.known["observation_id"],self.unknown["observation_id"]})
            self.assertEqual(obs[self.known["observation_id"]]["outcome"],"complete")
            self.assertEqual(obs[self.unknown["observation_id"]]["outcome"],"unknown_format")
            self.assertEqual(d["recent_noncomplete"]["rows"][0]["observation_id"],self.unknown["observation_id"])
            tasks={x["task_id"]:x for x in d["recent_tasks"]["rows"]}
            self.assertEqual(tasks[self.task_id]["state"],"SUCCEEDED")
            self.assertEqual(tasks[self.task_id]["checkpoint_model_calls"],self.model_count)
            self.assertEqual(tasks[self.task_id]["checkpoint_tool_calls"],self.tool_count)
            self.assertEqual(tasks[self.blocked_task]["reason"],"other")
            self.assertEqual(tasks[self.blocked_task]["kind"],"research_class_definition")
            self.assertEqual(d["recent_feedback"]["rows"][0]["task_id"],self.task_id)
            self.assertTrue(d["step_counts"]["available"])
            self.assertGreater(d["tool_effects"]["counts"]["CONFIRMED"],0)
            self.assertTrue(d["active_versions"]["available"])
            self.assertGreater(d["active_versions"]["groups"]["parsers"]["total"],0)
            self.assertFalse(d["private_tool_feedback"]["available"])
            for marker in (self.raw_marker,self.html_marker,self.bad_reason,self.foreign_task,self.foreign_observation,token):
                self.assertNotIn(marker.encode(),body)
        self.assertEqual(hashes(self.root),self.before)

    def test_access_host_origin_methods_no_path_tokens_or_private_files(self):
        with server(self.root,self.binary) as (http,port,token):
            status,h,html=request(port,"/")
            self.assertEqual(status,200);self.assertIn(b"ARES",html)
            self.assertIn(b"/dashboard.js",html);self.assertNotIn(token.encode(),html)
            self.assertEqual(h["X-Frame-Options"],"DENY")
            self.assertEqual(h["Referrer-Policy"],"no-referrer")
            status,_,js=request(port,"/dashboard.js");self.assertEqual(status,200)
            self.assertIn(b"textContent",js)
            self.assertNotIn(b"innerHTML",js);self.assertNotIn(b"insertAdjacentHTML",js)
            for path,tok,headers,method,want in (
                ("/api/snapshot",None,None,"GET",403),
                ("/api/snapshot","invalid",None,"GET",403),
                ("/api/snapshot",token,{"Host":"evil.test:"+str(port)},"GET",403),
                ("/api/snapshot",token,{"Origin":"https://evil.test"},"GET",403),
                ("/api/snapshot",token,{"Sec-Fetch-Site":"cross-site"},"GET",403),
                ("/api/snapshot",token,None,"POST",405),
                ("/api/snapshot",token,None,"OPTIONS",405),
                ("/api/snapshot?token="+token,token,None,"GET",404),
                ("/../../etc/passwd",token,None,"GET",404),
                ("/runtime.db",token,None,"GET",404)):
                with self.subTest(path=path,method=method,want=want):
                    status,h,result=request(port,path,tok,headers,method)
                    self.assertEqual(status,want)
                    self.assertNotIn(token.encode(),result);self.assertNotIn(self.raw_marker.encode(),result)
                    self.assertNotIn("Access-Control-Allow-Origin",h)
        self.assertEqual(hashes(self.root),self.before)

    def test_busy_uncheckpointed_identity_changed_are_not_live_data(self):
        with server(self.root,self.binary) as (_,port,token):
            with RuntimeStand.open(self.root,runtime_binary=self.binary):
                s,_,data=request(port,token=token)
                self.assertEqual(s,503);self.assertEqual(json.loads(data)["reason"],"stand_busy")
            wal=self.root/"state.db-wal";wal.write_bytes(b"uncertain");wal.chmod(0o600)
            before=hashes(self.root)
            s,_,data=request(port,token=token)
            self.assertEqual(s,503);self.assertEqual(json.loads(data)["reason"],"uncheckpointed_state")
            self.assertEqual(hashes(self.root),before);self.assertEqual(wal.read_bytes(),b"uncertain");wal.unlink()
            config=self.root/CONFIG
            original=config.read_bytes();changed=json.loads(original);changed["scope"]["tenant_id"]=uid()
            config.write_bytes(canonical_json(changed))
            try:
                s,_,data=request(port,token=token)
                self.assertEqual(s,403);self.assertEqual(json.loads(data)["reason"],"stand_identity_changed")
                self.assertNotIn(changed["scope"]["tenant_id"].encode(),data)
            finally:config.write_bytes(original)
            self.assertEqual(request(port,token=token)[0],200)

    def test_dashboard_live_wal_under_ingress_and_detached_state_writes(self):
        # Actual F07 Rust intake + F02 writers without the owner lock. The
        # observation service must keep showing committed metadata, not zeros
        # or a guessed common snapshot across independent DBs.
        from ares_core.stand_observation_anchor import anchor,check
        from ares_core.state import SQLiteStateStore
        from test_stand_ingress import running,http,row,wire
        marker="PRIVATE_WAL_STREAM_SENTINEL"
        with RuntimeStand.open(self.root,runtime_binary=self.binary) as stand:
            operator=stand.operator_id
        with anchor(self.root),running(self.root) as (ingress,_),server(self.root,self.binary) as (_,port,token):
            check(self.root)
            code,_,body=request(port,token=token);self.assertEqual(code,200)
            initial=json.loads(body)["snapshot"]["runtime"]["accepted_observations"]
            errors=[]
            def producer():
                try:
                    with SQLiteStateStore(self.root/"state.db",existing=True) as db:
                        session=db.session(self.scope,operator)
                        due=time.monotonic()
                        for i in range(20):
                            raw=(baseline_record(user=marker) if i%2 else "unknown "+marker).encode()
                            code,_=http(ingress,wire([row(raw)]));assert code==200
                            session.create_task(uid(),owner_domain="parser",kind="research_parser",operation_id=uid())
                            due+=.1;time.sleep(max(0,due-time.monotonic()))
                except BaseException as e:errors.append(type(e).__name__)
            t=Thread(target=producer);t.start();last=initial;reads=0
            try:
                deadline=time.monotonic()+15
                while t.is_alive() and time.monotonic()<deadline:
                    code,_,body=request(port,token=token)
                    self.assertEqual(code,200,json.loads(body).get("reason"))
                    self.assertNotIn(marker.encode(),body)
                    report=json.loads(body)["snapshot"]
                    self.assertEqual(report["consistency"],"per_database_read_transaction_not_cross_database_atomic")
                    count=report["runtime"]["accepted_observations"]
                    self.assertGreaterEqual(count,last);last=count;reads+=1
                    time.sleep(.05)
            finally:t.join(20)
            self.assertFalse(t.is_alive());self.assertEqual(errors,[]);self.assertGreater(reads,0)
            code,_,body=request(port,token=token);self.assertEqual(code,200)
            self.assertEqual(json.loads(body)["snapshot"]["runtime"]["accepted_observations"],initial+20)
            self.assertNotIn(marker.encode(),body)
            for db in ("runtime.db","state.db"):
                for suffix in ("-wal","-shm"):self.assertTrue((self.root/(db+suffix)).is_file())

    def test_private_root_readonly_lock_and_actual_cli(self):
        alias=self.root.parent/"symlink";alias.symlink_to(self.root)
        with self.assertRaisesRegex(DashboardError,"private_stand_unavailable"):DashboardSource(alias)
        lock=self.root/".operator.lock";lock.chmod(0o400)
        try:
            proc=subprocess.Popen([sys.executable,"-m","ares_core.stand_dashboard","--root",str(self.root),
                 "--runtime",str(self.binary),"--port","0"], stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            try:
                self.assertIn("Owner-local",proc.stdout.readline())
                url=urlsplit(proc.stdout.readline().strip())
                self.assertEqual(url.hostname,"127.0.0.1")
                self.assertEqual(request(url.port,token=url.fragment)[0],200)
            finally:
                if proc.poll() is None:proc.send_signal(signal.SIGINT)
                proc.communicate(timeout=10)
        finally:lock.chmod(0o600)
        self.assertEqual(hashes(self.root),self.before)

    def test_provisional_chain_preview_metadata_never_reflects_values(self):
        from ares_core.stand_observability import _closed_runtime_preview,ObservationError
        data={"configured":True,"provisional":True,"normalization_authority":False,"taxonomy_authority":False,
              "semantic_ground_truth_verified":False,"cache_digest":"a"*64,"generation":1,"parser_overlay_id":"b"*64,
              "chain_count":1,"hot_attempts_by_state":{"provisional_normalized":2,"provisional_classified":1},
              "private_values":"PRIVATE_CAPTURE_MUST_NOT_LEAK"}
        out=_closed_runtime_preview(data,chain=True)
        self.assertEqual(out["hot_attempts_by_state"],data["hot_attempts_by_state"])
        self.assertNotIn("PRIVATE_CAPTURE",json.dumps(out))
        with self.assertRaises(ObservationError):_closed_runtime_preview({**data,"semantic_ground_truth_verified":True},chain=True)
        with self.assertRaises(ObservationError):_closed_runtime_preview({**data,"hot_attempts_by_state":{"complete":1}},chain=True)

    def test_owner_results_actual_http_k01_and_transport_safe_and_busy(self):
        from ares_core.stand_research import StandResearch
        from ares_core.knowledge_pilot import _parser_controls,_parser_suite,_publish_parser
        from ares_core.transport_provenance import TransportUnknown,provenance
        from ares_core._f04 import ControlError
        with RuntimeStand.open(self.root,runtime_binary=self.binary) as stand,StandResearch(stand) as svc:
            w,p=svc._actor("parser","researcher"),svc._actor("parser","publisher")
            class Gate: trusted=[]
            native=baseline_rules().to_dict()["parsers"][0]
            proof=_parser_controls(w,Gate(),native["id"],_parser_suite(kv=True))
            svc._trust(proof,"owner_controls");pin=_publish_parser(w,p,native,proof)
            h=Harness(stand.store,scope=stand.scope,principal=stand.operator_id)
            a,r=h.request();h.gw.invoke(r,admission_id=a["admission_id"])
            def fail(_):raise TransportUnknown(provenance("connect","tls_error"))
            h.gw.providers["offline"]=fail
            b,unknown=h.request()
            with self.assertRaises(ControlError):h.gw.invoke(unknown,admission_id=b["admission_id"])
        before=hashes(self.root)
        with server(self.root,self.binary) as (_,port,token):
            self.assertEqual(request(port,"/api/results")[0],403)
            self.assertEqual(request(port,"/api/results",token,{"Origin":"https://bad.invalid"})[0],403)
            self.assertEqual(request(port,"/api/results?scope=foreign",token)[0],404)
            self.assertEqual(request(port,"/api/results",token,method="POST")[0],405)
            status,headers,data=request(port,"/api/results",token)
            self.assertEqual(status,200);self.assertEqual(headers["Cache-Control"],"no-store")
            result=json.loads(data)["results"]
            self.assertEqual(result["knowledge"]["groups"]["parser"]["total"],1,result)
            self.assertEqual(result["knowledge"]["groups"]["parser"]["rows"][0]["digest"],pin["digest"])
            calls={x["call_id"]:x for x in result["calls"]["rows"]}
            self.assertEqual(calls[r.call_id]["settled_input_tokens"],3)
            self.assertEqual(calls[unknown.call_id]["transport_observation"],provenance("connect","tls_error"))
            self.assertIsNone(calls[unknown.call_id]["settled_input_tokens"])
            for marker in (self.raw_marker,self.html_marker,self.bad_reason,self.foreign_task,self.foreign_observation,token):
                self.assertNotIn(marker.encode(),data)
            # Owner lock blocks the full snapshot but not the explicitly bounded
            # independent read-only results path (active WAL still checked).
            with RuntimeStand.open(self.root,runtime_binary=self.binary):
                self.assertEqual(request(port,token=token)[0],503)
                self.assertEqual(request(port,"/api/results",token)[0],200)
            # A PG authority marker, even a pending/malformed one, blocks both
            # legacy surfaces rather than showing stale control DB results.
            marker=self.root/"postgres-control.json";marker.write_text("{}");marker.chmod(0o600)
            try:
                st,_,raw=request(port,"/api/results",token);self.assertEqual(st,503)
                self.assertEqual(json.loads(raw)["reason"],"pg_results_binding_unavailable")
                st,_,raw=request(port,"/api/snapshot",token);self.assertEqual(st,200)
                only=json.loads(raw)["snapshot"]
                self.assertEqual(only["runtime"]["accepted_observations"],2)
                self.assertFalse(only["control"]["available"])
                self.assertNotIn("task_states",only["control"])
            finally:marker.unlink()
        self.assertEqual(hashes(self.root),before)

    def test_actual_settled_and_unknown_ledger_visible_no_inferred_total(self):
        # Actual durable F04 calls with explicit local test callback only.
        with RuntimeStand.open(self.root,runtime_binary=self.binary) as stand:
            h=Harness(stand.store,scope=stand.scope,principal=stand.operator_id)
            a,r=h.request();h.gw.invoke(r,admission_id=a["admission_id"])
            b,unknown=h.request();h.gw.reserve(unknown,admission_id=b["admission_id"])
            h.gw.dispatch(unknown,admission_id=b["admission_id"]);h.gw.mark_unknown(unknown.call_id)
        before=hashes(self.root)
        with server(self.root,self.binary) as (_,port,token):
            status,_,data=request(port,token=token);self.assertEqual(status,200)
            m=json.loads(data)["snapshot"]["model_accounting"]
            self.assertEqual(m["calls"],2);self.assertEqual(m["call_states"]["unknown"],1)
            self.assertEqual(m["known_settled_input_tokens"],3);self.assertIsNone(m["actual_input_tokens"])
            self.assertFalse(m["accounting_complete"])
        self.assertEqual(before,hashes(self.root))


if __name__=="__main__":unittest.main()
