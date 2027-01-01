"""Real built-in sample ingress; candidate-free drafts and actual local reuse."""
from dataclasses import asdict,replace
from datetime import datetime,timedelta,timezone
from hashlib import sha256
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from unittest import TestCase,skipUnless
from unittest.mock import patch

from ares_core._f04 import timestamp
from ares_core.contracts import load_json
from ares_core.coordinated_research import StageLimits,DOMAINS
from ares_core.domains import SOURCE,RuleSet
from ares_core.fixture_ingress import FixtureIngress,FixtureApproval
from ares_core.f07_pilot import runtime_binary
from ares_core.gateway import Limits
from ares_core.knowledge_pilot import _producer,_TeachingTarget,_PublicDescriptor
from ares_core.research_gateway import _script_rule
from ares_core.runtime_stand import RuntimeStand
from ares_core.stand_sample import prepare as sample_prepare
from ares_core.stand_sample_research import prepare_parser,prepare_downstream,SampleResearchError,TARGETS
from ares_core.stand_research import StandResearch
from ares_core.stand_coordination import StandCoordinationHost,FORMAT
from test_stand_research import route,wire,uid,KEY,MODEL


@skipUnless(runtime_binary(),"actual Rust runtime required")
class SampleOwnerDraftTests(TestCase):
    def setUp(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)/"stand";self.binary=runtime_binary()
        with RuntimeStand.create(self.root,SOURCE,demo_profile=True,runtime_binary=self.binary) as stand:
            sample=sample_prepare(stand,self.root);d=self.root/"synthetic-sample"
            pin=stand.admit_native(RuleSet.from_dict(load_json((d/"rules-kv.json").read_bytes())),load_json((d/"controls-kv.json").read_bytes()))
            stand.activate_native(pin["bundle_id"],None,uid());self.old=pin
            body=(d/"sample.log").read_bytes()
            ingress=FixtureIngress(stand.root/"fixture-uploads.db",d,stand.flow,scope=stand.scope,source=SOURCE,operator_id=stand.operator_id)
            approval=FixtureApproval(stand.scope,SOURCE,sample["upload_id"],stand.operator_id,sha256(body).hexdigest(),
                                     "synthetic_fixture",True,len(body),3)
            receipt=ingress.ingest_file(approval,"sample.log");self.rows=receipt["rows"]
            self.assertEqual([x["outcome"] for x in self.rows],["complete","unknown_format","unknown_format"])
            stand.collect();self.oid=self.rows[1]["observation_id"]
            self.raw=body.splitlines()[1].decode()

    def read(self,entry):
        p=Path(entry["file"]);body=p.read_bytes()
        self.assertEqual(sha256(body).hexdigest(),entry["sha256"]);self.assertEqual(p.stat().st_mode&0o777,0o600)
        return body,entry["sha256"]

    def test_private_candidate_free_draft_only_for_actual_document_fixture(self):
        with RuntimeStand.open(self.root,runtime_binary=self.binary) as s:
            x=prepare_parser(s,self.oid)
            self.assertEqual(x["status"],"prepared_not_approved")
            self.assertEqual(prepare_parser(s,self.oid),x)
            self.assertEqual(s.feedback(self.oid,1)["status"],"awaiting_plan")
            self.assertIsNone(s.feedback(self.oid,1)["task_ref"])
            self.assertEqual(s.active_pin(),self.old)
            for i in (0,2):
                with self.assertRaisesRegex(SampleResearchError,"sample_document_observation_required"):
                    prepare_parser(s,self.rows[i]["observation_id"])
            plan=load_json(self.read(x["plan"])[0])
            self.assertNotIn("rule",plan);self.assertNotIn("codec",plan);self.assertNotIn("discriminators",plan)
            self.assertEqual(plan["target"]["rule_id"],TARGETS["parser"])
            with s.session.atomic() as db:
                self.assertFalse(db.execute("SELECT 1 FROM sqlite_master WHERE name='f04_call'").fetchone())
            with StandResearch(s) as svc:
                result=svc.prepare(*self.read(x["plan"]),*self.read(x["suite"]),model_material_authorized=True)
                self.assertEqual(result["task_state"],"REQUESTED")
            self.assertEqual(s.feedback(self.rows[2]["observation_id"],1)["status"],"awaiting_plan")

    def test_real_sample_helper_through_actual_three_owner_http_and_rust(self):
        calls=[];errors=[];posts=[];transport_errors=[]
        class Peer(BaseHTTPRequestHandler):
            def log_message(self,*_):pass
            def do_POST(self):
                try:
                    assert self.headers["Authorization"]=="Bearer "+KEY
                    raw=self.rfile.read(int(self.headers["Content-Length"]))
                    assert all(x not in raw for x in (b"sample-blind-check",b"sample-teach-check",b"sample-blind-doc"))
                    view=json.loads(json.loads(raw)["messages"][1]["content"]);n=view["domain"];posts.append(n)
                    if n=="parser":
                        h=view["history"];calls.append(n)
                        if not h:action={"action":"tool","tool_id":"parser.probe","args":{"sample":0}}
                        elif len(h)==1:
                            v=load_json(h[0]["observation"]["material"]["sample"])
                            native={"format":"ares.parser/1.0.0","id":TARGETS[n],"version":"1.0.0","source":SOURCE,
                                    "capture_schema":"1.0.0","codec":"json-object","discriminators":{"kind":v["kind"]},"max_bytes":4096,
                                    "captures":[{"name":k,"key":k,"required":k!="user"} for k in v if k!="kind"]}
                            action={"action":"propose","tool_id":"parser.draft","args":{"slot":0},"rule":native}
                        elif len(h)==2:action={"action":"tool","tool_id":"parser.evaluate","args":{"target":"draft","slot":0}}
                        else:action={"action":"finish","slot":0}
                    else:action=_producer(_TeachingTarget(_PublicDescriptor(n),TARGETS[n],"1.0.0"),calls)(view)
                    if action["action"]=="propose":action["rule"]=_script_rule(action["rule"],{"view":{"domain":n}})
                    reply={"model":MODEL,"choices":[{"finish_reason":"stop","message":{"content":json.dumps({"decision":action})}}],
                           "usage":{"prompt_tokens":100,"completion_tokens":30,"total_tokens":130}}
                    out=json.dumps(reply).encode();self.send_response(200);self.send_header("Content-Length",str(len(out)));self.end_headers();self.wfile.write(out)
                except Exception as e:errors.append(type(e).__name__);self.send_error(400)
        server=ThreadingHTTPServer(("127.0.0.1",0),Peer);thread=Thread(target=server.serve_forever,daemon=True);thread.start()
        self.addCleanup(lambda:(server.shutdown(),server.server_close(),thread.join()))
        env=patch.dict(os.environ,{"ARES_STAND_KEY":KEY});env.start();self.addCleanup(env.stop)
        # The actual sample run has additional exact postconnect owner/F07
        # checks. A short 10-second fixture transport window produced an
        # uncertain pre-POST effect under concurrent native test load; the
        # new synthetic attempt has an explicitly provisioned 60-second
        # per-request bound, still inside the unchanged 600-second case cap.
        from ares_core.coordinated_http import CoordinatedLoopbackProvider
        def monitor(name,method):
            def checked(provider,*args,**kw):
                try:return method(provider,*args,**kw)
                except Exception as exc:
                    code=str(exc)
                    transport_errors.append((name,type(exc).__name__,code if re.fullmatch(r"[a-z_.]+",code) else "protected"))
                    raise
            return checked
        for name in ("_preflight","_check_current_payload","_send"):
            pm=patch.object(CoordinatedLoopbackProvider,name,monitor(name,getattr(CoordinatedLoopbackProvider,name)))
            pm.start();self.addCleanup(pm.stop)
        r=route(server);r=replace(r,config=replace(r.config,timeout_seconds=60),credential=None,
                                     admission=replace(r.admission,calls=36,case_timeout_seconds=600,io_timeout_seconds=60),
                                     max_input_total=3_000_000,max_output_total=60_000)
        route_body,route_sha=wire({"config":asdict(r.config),"admission":asdict(r.admission),"max_cost":r.max_cost,
            "max_call_cost":r.max_call_cost,"max_input_total":r.max_input_total,"max_output_total":r.max_output_total,"customer_authorized":True})
        with RuntimeStand.open(self.root,runtime_binary=self.binary) as s,StandResearch(s) as svc:
            draft=prepare_parser(s,self.oid)
            prepared=svc.prepare(*self.read(draft["plan"]),*self.read(draft["suite"]),model_material_authorized=True)
            stand_cid=prepared["case_id"]
            total=asdict(Limits(1,36,3_000_000,60_000,{"currency":"USD","amount":"10"}))
            local=asdict(Limits(1,12,1_000_000,20_000,{"currency":"USD","amount":"3"}))
            end=timestamp(datetime.now(timezone.utc)+timedelta(seconds=600))
            doc={"format":FORMAT,"scope":s.scope,"source":SOURCE,"operator_id":s.operator_id,"stand_case_id":stand_cid,
                 "route_sha256":route_sha,"plan_sha256":draft["plan"]["sha256"],"suite_sha256":draft["suite"]["sha256"],
                 "approval_deadline":end,"case_deadline":end,"case_limits":total,
                 "shared_limits":{n:total for n in ("provider","tenant","payer")},
                 "owners":{n:{"route_limits":local,"stage_limits":asdict(StageLimits(12,16,65536,2048,16,0))} for n in DOMAINS}}
            initial=StandCoordinationHost.approve(svc,*wire(doc),route_body,route_sha,authorize=True);cid=initial["case_id"]
            self.assertEqual(posts,[])
            with StandCoordinationHost(svc,cid) as host:
                with self.assertRaisesRegex(SampleResearchError,"accepted_upstream_required"):
                    prepare_downstream(svc,host,"normalization",[])
        releases=[]
        for n in DOMAINS:
            with RuntimeStand.open(self.root,runtime_binary=self.binary) as s,StandResearch(s) as svc,StandCoordinationHost(svc,cid) as h:
                if n!="parser":
                    cat=svc.publish_catalog(*self.read(draft["catalog_drafts"][n]))["published"]
                    before=len(posts)
                    owner=prepare_downstream(svc,h,n,cat)
                    self.assertEqual(owner["status"],"prepared_not_approved")
                    self.assertEqual(h.status()["stages"][n]["phase"],"not_approved")
                    self.assertEqual(len(posts),before)
                    self.assertEqual(prepare_downstream(svc,h,n,cat),owner)
                    h.approve_stage(*self.read(owner["owner_plan"]),authorize=True)
                for _ in range(12):
                    st=h.tick(n)
                    if st["stages"][n]["phase"]=="awaiting_owner_release":break
                    self.assertIn(st["stages"][n]["task_state"],("READY","RUNNING","VALIDATING","VALIDATED"),{"stage":n,"state":st["stages"][n]["task_state"],"accounting":st["accounting"],"transport_errors":transport_errors,"peer_errors":errors,"posts":len(posts)})
                task=st["stages"][n]
                pub=h.publish(*wire({"case_id":cid,"owner":n,"candidate_ref":task["candidate_ref"],"evidence_refs":task["evidence_refs"]}),authorize=True)
                release=pub["release_ref"];releases.append(release)
                h.accept(*wire({"case_id":cid,"owner":n,"release_ref":release}),authorize=True)
        with RuntimeStand.open(self.root,runtime_binary=self.binary) as s,StandResearch(s) as svc,StandCoordinationHost(svc,cid) as h:
            self.assertEqual(h.status()["status"],"owner_releases_bound")
            self.assertEqual(s.active_pin(),self.old)
            new=h.assemble(*wire({"case_id":cid,"releases":releases}),authorize=True)["bundle"]["pin"]
            svc.activate(stand_cid,self.old["bundle_id"],uid())
            out=svc.replay(stand_cid,new["bundle_id"],uid())
            self.assertEqual((out["attempt"],out["outcome"]),(2,"complete"))
            self.assertEqual(s.ingest(uid(),0,self.raw)["outcome"],"complete")
            self.assertEqual(s.observation(self.rows[2]["observation_id"])["outcome"],"unknown_format")
            unsupported=(self.root/"synthetic-sample"/"sample.log").read_bytes().splitlines()[2].decode()
            self.assertEqual(s.ingest(uid(),0,unsupported)["outcome"],"unknown_format")
        self.assertEqual(errors,[]);self.assertEqual(posts.count("parser"),4)
        self.assertEqual(posts.count("normalization"),8);self.assertEqual(posts.count("taxonomy"),8)


    def test_modified_sample_file_cannot_create_owner_plan(self):
        d=self.root/"synthetic-sample"/"sample.log"
        d.write_bytes(d.read_bytes()+b"changed")
        with RuntimeStand.open(self.root,runtime_binary=self.binary) as s:
            with self.assertRaises(ValueError):prepare_parser(s,self.oid)
            self.assertIsNone(s.feedback(self.oid,1)["task_ref"])
            self.assertEqual(s.feedback(self.oid,1)["status"],"awaiting_plan")


    def test_actual_preparation_cli_reports_only_private_paths_and_hashes(self):
        p=subprocess.run([sys.executable,"-m","ares_core.stand_sample_research","--root",str(self.root),"--runtime",str(self.binary),
                          "prepare-parser","--observation-id",self.oid],capture_output=True,timeout=30)
        self.assertEqual(p.returncode,0,p.stdout.decode())
        x=json.loads(p.stdout);self.assertEqual(x["status"],"prepared_not_approved")
        self.assertNotIn(b"stand-json-actor",p.stdout);self.assertNotIn(b"sample-blind-check",p.stdout)
        self.read(x["plan"]);self.read(x["suite"])
        with RuntimeStand.open(self.root,runtime_binary=self.binary) as s:self.assertIsNone(s.feedback(self.oid,1)["task_ref"])
