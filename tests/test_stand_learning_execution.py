import json
from dataclasses import asdict,replace
from datetime import datetime,timedelta,timezone
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import os
import subprocess
import sys
from threading import Thread
from unittest import TestCase,skipUnless
from unittest.mock import patch
from ares_core._f04 import timestamp
from ares_core.contracts import canonical_json,content_digest
from ares_core.coordinated_research import DOMAINS,StageLimits
from ares_core.downstream_research import document_catalog,document_cases
from ares_core.f07_pilot import runtime_binary
from ares_core.gateway import Limits
from ares_core.knowledge_pilot import _row,_captures
from ares_core.research_gateway import _script_rule
from ares_core.runtime_stand import RuntimeStand
from ares_core.stand_learning_execution import POLICY,wire
from ares_core.stand_research import StandResearch
import test_stand_k18_plans as k18_fixture
import test_stand_learning as learning_fixture
from test_stand_research import route,KEY,MODEL
@skipUnless(runtime_binary(),"actual Rust runtime required")
class LearningExecutionTests(TestCase):
    def setUp(self,*,postgres_schema=None):
        f=learning_fixture.LearningTests("test_exact_synthetic_unknown_prepares_one_durable_task_and_reopens")
        f.setUp();self.addCleanup(f.doCleanups);f.fixture(postgres_schema=postgres_schema);self.f=f
        if getattr(self,"defer_learning",False):
            learning_policy_digest=content_digest(f.policy)
            self.work={"profile_digest":content_digest(f.policy["profiles"][0])}
        else:
            f.approve()
            first=f.cli("tick");self.assertEqual(first["queue_states"]["prepared"],1,first)
            self.work=first["recent_work"][0]
            learning_policy_digest=first["policy_digest"]
        self.posts=[];self.calls=[];self.errors=[];self.peer_unknown=False
        self.names={"parser":"operator.archive.parser","normalization":"operator.archive.normalization","taxonomy":"operator.archive.taxonomy"}
        t=self
        class Peer(BaseHTTPRequestHandler):
            def log_message(self,*_):pass
            def do_POST(self):
                try:
                    raw=self.rfile.read(int(self.headers["Content-Length"]))
                    assert self.headers["Authorization"]=="Bearer "+KEY
                    assert all(x not in raw for x in (b"private-blind",b"private-adaptive",b"unseen-negative",b"release-check",b"boundary-check"))
                    t.posts.append(1)
                    if t.peer_unknown:self.send_response(503);self.end_headers();return
                    payload=json.loads(raw);view=json.loads(payload["messages"][1]["content"])
                    decision=k18_fixture.StandK18Tests.decide(t,view)
                    if decision.get("action")=="propose":decision["rule"]=_script_rule(decision["rule"],{"view":{"domain":view["domain"]}})
                    reply={"model":MODEL,"choices":[{"finish_reason":"stop","message":{"content":json.dumps({"decision":decision})}}],"usage":{"prompt_tokens":100,"completion_tokens":30,"total_tokens":130}}
                    out=json.dumps(reply).encode();self.send_response(200);self.send_header("Content-Length",str(len(out)));self.end_headers();self.wfile.write(out)
                except Exception as e:t.errors.append(type(e).__name__);self.send_error(400)
        server=ThreadingHTTPServer(("127.0.0.1",0),Peer);thread=Thread(target=server.serve_forever,daemon=True);thread.start()
        def stop():server.shutdown();server.server_close();thread.join()
        self.addCleanup(stop)
        env=patch.dict(os.environ,{"ARES_STAND_KEY":KEY});env.start();self.addCleanup(env.stop)
        r=route(server)
        r=replace(r,credential=None,config=replace(r.config,timeout_seconds=60),admission=replace(r.admission,calls=36,case_timeout_seconds=600,io_timeout_seconds=60),max_input_total=3_000_000,max_output_total=60_000)
        self.route={"config":asdict(r.config),"admission":asdict(r.admission),"max_cost":r.max_cost,"max_call_cost":r.max_call_cost,"max_input_total":r.max_input_total,"max_output_total":r.max_output_total,"customer_authorized":True}
        total=asdict(Limits(1,36,3_000_000,60_000,{"currency":"USD","amount":"10"}))
        local=asdict(Limits(1,12,1_000_000,20_000,{"currency":"USD","amount":"3"}))
        deadline=timestamp(datetime.now(timezone.utc)+timedelta(seconds=420))
        identity={k:f.policy[k] for k in ("scope","source","operator_id")}
        downstream={}
        for n in DOMAINS[1:]:
            catalog=[{k:v for k,v in a.items() if k!="domain"} for a in document_catalog() if a["domain"]==n]
            # Trusted fixture records, not candidate output; frozen expected
            # labels remain exactly independently authored in document_cases.
            teaching,frozen=document_cases(n,{"ref":{"scope":identity["scope"]}},lambda row:canonical_json(row).decode())
            def sample(r):return {"observation_id":r["observation_id"],"raw":r["stage"]}
            if n=="normalization":
                expected={"outcome":"unique_match","captures":_captures(_row(user="stand-teaching",bytes="711"),"/")}
                caps=[{"kind":"extraction.capture","field":"bytes","required":True}]
            else:
                expected={"outcome":"normalized","values":{
                    "event_time":{"type":"timestamp","unit":None,"value":"2026-09-11T10:00:00Z"},
                    "actor":{"type":"string","unit":None,"value":"stand-teaching"},
                    "action":{"type":"string","unit":None,"value":"read"},
                    "document":{"type":"string","unit":None,"value":"doc-12"},
                    "size_bytes":{"type":"integer","unit":"bytes","value":711}}}
                caps=[{"kind":"semantic.field","field":"size_bytes","type":"integer","unit":"bytes","required":True,"canonical":None}]
            downstream[n]={"rule_id":self.names[n],"version":"1.0.0","catalog":catalog,"training":[sample(x) for x in teaching],"frozen":[{**x,"upstream":sample(x["upstream"])} for x in frozen],"required_capabilities":caps,"upstream_expected":expected}
        self.policy={"format":POLICY,**identity,"learning_policy_digest":learning_policy_digest,"profile_digest":self.work["profile_digest"],"route":self.route,"route_sha256":wire(self.route)[1],"admission":{"approval_deadline":deadline,"case_deadline":deadline,"case_limits":total,"shared_limits":{n:total for n in ("provider","tenant","payer")},"owners":{n:{"route_limits":local,"stage_limits":asdict(StageLimits(12,16,65536,2048,16,0))} for n in DOMAINS}},"downstream":downstream}
        body,self.sha=wire(self.policy);self.path=f.folder/"execution.json";self.path.write_bytes(body);self.path.chmod(0o600)
    def cli(self,*args,ok=True):
        p=subprocess.run([sys.executable,"-m","ares_core.stand_learning_execution","--root",str(self.f.root),"--runtime",str(self.f.binary),*args],capture_output=True,timeout=300)
        self.assertEqual(p.returncode,0 if ok else 1,p.stdout.decode())
        for x in (KEY.encode(),b"private-blind",b"stand-teaching",b"private-adaptive"):self.assertNotIn(x,p.stdout+p.stderr)
        return json.loads(p.stdout)
    def approve(self,yes=True):
        args=["approve","--policy",str(self.path),"--sha256",self.sha]
        if yes:args.append("--approve-synthetic-loopback-and-local-publication")
        return self.cli(*args,ok=yes)
    def test_auto_three_owners_and_independent_native_gate_no_activation(self):
        self.assertFalse(self.cli("status")["enabled"]);self.approve(False)
        initial=self.approve();self.assertEqual(initial["receipt"]["state"],"approved");self.assertEqual(self.posts,[])
        first=self.cli("tick")["latest_recorded_status"]
        self.assertEqual(first["receipt"]["work_id"],self.work["work_id"])
        result=self.cli("run","--max-ticks","32","--poll-seconds","1")["latest_recorded_status"]
        receipt=result["receipt"]
        self.assertEqual(receipt["state"],"assembled",{"receipt":receipt,"posts":len(self.posts),"errors":self.errors})
        self.assertEqual(len(self.posts),20);self.assertEqual(self.errors,[])
        self.assertFalse(result["activation_authority"]);self.assertFalse(result["replay_authority"])
        self.assertTrue(all(x["phase"]=="release_accepted" for x in receipt["last_observed"].values()))
        with RuntimeStand.open(self.f.root,runtime_binary=self.f.binary) as s,StandResearch(s) as svc:
            c=svc.status(receipt["stand_case_id"])
            self.assertEqual(c["bundle"]["pin"],receipt["bundle_pin"])
            self.assertEqual(s.active_pin(),self.f.pin)
            self.assertEqual(s.observation(self.f.unknown["observation_id"])["outcome"],"unknown_format")
        self.assertEqual(self.cli("tick")["latest_recorded_status"]["receipt"],receipt)
        self.assertEqual(len(self.posts),20)
    def test_unknown_http_effect_durable_no_redispatch(self):
        self.approve();self.peer_unknown=True
        r=self.cli("run","--max-ticks","8","--poll-seconds","1")["latest_recorded_status"]
        self.assertEqual(r["receipt"]["state"],"needs_reconcile",r)
        self.assertEqual(len(self.posts),1)
        self.assertEqual(self.cli("tick")["latest_recorded_status"]["receipt"],r["receipt"])
        self.assertEqual(len(self.posts),1)
    def test_parent_policy_revocation_prevents_dispatch(self):
        self.approve();self.f.cli("revoke","--approve")
        r=self.cli("tick")["latest_recorded_status"]
        self.assertFalse(r["enabled"]);self.assertEqual(len(self.posts),0)
        self.assertEqual(r["receipt"]["state"],"approved")
