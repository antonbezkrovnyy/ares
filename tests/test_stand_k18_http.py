"""Actual HTTP loopback K05/F04 + independent K18 owners and local Rust gate."""
from contextlib import contextmanager
from dataclasses import asdict,replace
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from threading import Thread
from unittest.mock import patch

import test_stand_k18_plans as base
from ares_core._f04 import timestamp
from ares_core.coordinated_http import (CoordinatedLoopbackProvider,TRANSPORT,
    approve_loopback_transport,reopen_loopback_transport)
from ares_core.coordinated_research import CoordinationJournal,ResearchCoordinator,StageLimits,DOMAINS
from ares_core.gateway import ModelGateway,RoutePolicy,Limits
from ares_core.orchestration import LocalWorkflow
from ares_core.research_gateway import _script_rule
from ares_core.research_material import ResearchMaterial
from ares_core.runtime_stand import RuntimeStand
from ares_core.scheduler import Scheduler
from ares_core.stand_k18_plans import StandK18Plans
from ares_core.stand_research import StandResearch,_route_digest
from test_stand_research import route,wire,KEY,MODEL
from test_stand_k18_plans import uid


class StandK18HTTPTests(base.StandK18Tests):
    def setUp(self):
        super().setUp()
        self.posts=[];self.errors=[];self.peer_unknown=False
        t=self
        class Peer(BaseHTTPRequestHandler):
            def log_message(self,*_):pass
            def do_POST(self):
                try:
                    raw=self.rfile.read(int(self.headers["Content-Length"]))
                    assert self.headers["Authorization"]=="Bearer "+KEY
                    assert all(secret not in raw for secret in (b"private-blind",b"release-check",b"boundary-check",b"private-adaptive",b"unseen-negative"))
                    t.posts.append(1)
                    if t.peer_unknown:
                        self.send_response(503);self.end_headers();return
                    payload=json.loads(raw);view=json.loads(payload["messages"][1]["content"])
                    decision=t.decide(view)
                    if decision.get("action")=="propose":
                        decision["rule"]=_script_rule(decision["rule"],{"view":{"domain":view["domain"]}})
                    reply={"model":MODEL,"choices":[{"finish_reason":"stop","message":{"content":json.dumps({"decision":decision})}}],
                           "usage":{"prompt_tokens":100,"completion_tokens":30,"total_tokens":130}}
                    out=json.dumps(reply).encode()
                    self.send_response(200); self.send_header("Content-Length",str(len(out))); self.end_headers(); self.wfile.write(out)
                except Exception as e:
                    t.errors.append(type(e).__name__);self.send_error(400)
        self.server=ThreadingHTTPServer(("127.0.0.1",0),Peer);thread=Thread(target=self.server.serve_forever,daemon=True);thread.start()
        def stop():self.server.shutdown();self.server.server_close();thread.join()
        self.addCleanup(stop)
        env=patch.dict(os.environ,{"ARES_STAND_KEY":KEY});env.start();self.addCleanup(env.stop)
        r=route(self.server)
        self.route=replace(r,credential=None,admission=replace(r.admission,calls=36,case_timeout_seconds=600),
                           max_input_total=3_000_000,max_output_total=60_000)
        self.total=Limits(1,36,3_000_000,60_000,{"currency":"USD","amount":"10"})
        self.approval_deadline=timestamp(datetime.now(timezone.utc)+timedelta(seconds=600))

    @contextmanager
    def open(self):
        with RuntimeStand.open(self.root,runtime_binary=self.binary) as stand, StandResearch(stand) as svc, ResearchMaterial(svc.root/"k18-http-material.db",stand.scope) as material:
            scheduler=Scheduler(stand.session,{"research":1})
            if getattr(self,"direct_substitution",False):
                provider=CoordinatedLoopbackProvider(svc,material,self.route,stand_case_id=self.stand_cid,
                    approved_route_digest=_route_digest(self.route),approved_plan_sha256=self.plan_sha,approved_suite_sha256=self.suite_sha,
                    approval_deadline=self.approval_deadline,authorize_loopback=True,
                    approval_digest=svc._case(self.stand_cid)["k18_http_approval"]["approval_digest"])
            else:
                r=self.route
                body=wire({"config":asdict(r.config),"admission":asdict(r.admission),"max_cost":r.max_cost,
                    "max_call_cost":r.max_call_cost,"max_input_total":r.max_input_total,"max_output_total":r.max_output_total,
                    "customer_authorized":True})
                if self.routes is None:
                    approve_loopback_transport(svc,self.stand_cid,*body,plan_sha256=self.plan_sha,suite_sha256=self.suite_sha,
                        approval_deadline=self.approval_deadline,authorize_loopback=True)
                provider=reopen_loopback_transport(svc,material,self.stand_cid)
            gateway=ModelGateway(stand.session,scheduler,providers={"k18-http":provider},context_access=provider.access,platform_admin=True)
            if self.routes is None:
                for dim,k in (("provider","k18-http"),("tenant",stand.scope["tenant_id"]),("payer","customer")):
                    gateway.set_limits(dim,k,self.total)
                local=Limits(1,12,1_000_000,20_000,{"currency":"USD","amount":"3"})
                self.routes={n:gateway.install_route(RoutePolicy(uid(),n,"k18-http",provider.config.model,
                    provider.config.route_kind,provider.config.payer,("synthetic",),local,customer_authorized=True)) for n in DOMAINS}
            journal=CoordinationJournal(svc.root/"k18-http.db")
            try:
                co=ResearchCoordinator(journal,stand.reconciler,LocalWorkflow(stand.session,scheduler,gateway),
                    material,svc.reader,provider,authorize_case=lambda c:c["feedback_ref"]==self.initial["feedback"]["feedback_ref"],
                    authorize_stage=lambda c,s:s["domain"] in DOMAINS,authorize_release=lambda c,s,r:True)
                if not hasattr(self,"cid"):
                    self.cid=co.create_case(self.initial["feedback"]["feedback_ref"],case_limits=self.total,route_refs=self.routes,
                        stage_limits={n:StageLimits(12,16,65536,2048,16,0) for n in DOMAINS},
                        deadline=self.approval_deadline,synthetic_authorized=True)
                yield stand,svc,co,StandK18Plans(svc,co)
            finally: journal.close()

    def test_reconstruct_all_three_owners_explicitly_gate_rust_and_reuse(self):
        super().test_reconstruct_all_three_owners_explicitly_gate_rust_and_reuse()
        self.assertEqual(self.errors,[])
        self.assertEqual(len(self.posts),len(self.calls))
        self.assertGreater(len(self.posts),4)
        with self.open() as (_,_,co,_):
            st=co.status(self.cid)
            self.assertEqual(st["transport"],TRANSPORT)
            self.assertEqual(st["possible_http_handoffs"],len(self.posts))
            self.assertEqual(st["accounting"]["settled"],len(self.posts))
            self.assertEqual(st["accounting"]["known_input_tokens"],100*len(self.posts))
            self.assertEqual(st["accounting"]["known_output_tokens"],30*len(self.posts))

    def test_uncertain_activity_reopened_plan_does_not_redispatch(self):
        self.peer_unknown=True
        with self.open() as (_,_,co,h):
            self.bind(h)
            for _ in range(4):
                st=h.tick(self.cid,"parser")
                if st["accounting"]["open_or_unknown"]:break
            self.assertEqual(st["accounting"]["open_or_unknown"],1,st)
            self.assertEqual(st["possible_http_handoffs"],1)
            self.assertEqual(len(self.posts),1)
        with self.open() as (_,_,co,h):
            for _ in range(2):st=h.tick(self.cid,"parser")
            self.assertEqual(st["accounting"]["open_or_unknown"],1)
            self.assertEqual(st["possible_http_handoffs"],1)
            self.assertEqual(len(self.posts),1)

    def test_changed_route_approval_refused_before_dispatch(self):
        with self.open() as (_,_,co,h):self.bind(h)
        original=self.route
        # Same local endpoint, changed plan, new digest: cannot silently inherit
        # the previous case's owner-authorized exact transport binding.
        self.route=replace(original,admission=replace(original.admission,plan=replace(original.admission.plan,requests_per_minute=119)))
        self.direct_substitution=True
        with self.assertRaisesRegex(ValueError,"coordination.http.approval"):
            with self.open():pass
        self.assertEqual(self.posts,[])

    def test_durable_rate_guard_uses_previous_host_marker(self):
        self.route=replace(self.route,admission=replace(self.route.admission,plan=replace(self.route.admission.plan,requests_per_minute=1)))
        # One real F03 logical step per tick for this regression only. This
        # permits process-style reopen immediately after one settled POST.
        original=LocalWorkflow.run_engine
        def one(workflow,engine,task_id,admission,*,max_steps=4):
            return original(workflow,engine,task_id,admission,max_steps=1)
        with self.open() as (_,_,co,h):
            self.bind(h)
            with patch.object(LocalWorkflow,"run_engine",one):
                for _ in range(5):
                    st=h.tick(self.cid,"parser")
                    if self.posts:break
            self.assertEqual(len(self.posts),1)
            self.assertEqual(st["possible_http_handoffs"],1)
        with self.open() as (s,_,co,h):
            with co.journal.tx() as db:
                c=co._case(db,self.cid);_,stage=co._stage(db,self.cid,"parser")
            with s.session.atomic() as db:
                marks=co.provider._timestamps(db,c)
            self.assertEqual(len(marks),1)
            # Deterministic time for this guard check, not the actual prior
            # HTTP request. The reconstructed provider must count its marker
            # and wait the remaining 59 seconds before a second reservation.
            now=[datetime.fromtimestamp(marks[0]+1,tz=timezone.utc)]; waits=[]
            def wait(seconds):waits.append(seconds);now[0]+=timedelta(seconds=seconds)
            co.provider.clock=lambda:now[0]
            with patch("ares_core.coordinated_http.sleep",side_effect=wait):
                co.provider.before_intent(c,stage)
            self.assertEqual(waits,[59.0]);self.assertEqual(len(self.posts),1)


    def test_tampered_approved_route_file_refused_on_reopen(self):
        with self.open() as (_,svc,co,h):
            self.bind(h)
            path=svc.root/("k18-route-"+self.stand_cid+".json")
            path.write_bytes(path.read_bytes()+b" ")
        with self.assertRaisesRegex(ValueError,"approved_document_mismatch"):
            with self.open():pass
        self.assertEqual(self.posts,[])

    def test_external_endpoint_refused_in_owner_approval(self):
        r=self.route;cfg=asdict(r.config)
        cfg.update(endpoint="https://no-send.invalid/chat/completions",route_kind="customer_provider",allow_loopback_http=False)
        body=wire({"config":cfg,"admission":asdict(r.admission),"max_cost":r.max_cost,
                   "max_call_cost":r.max_call_cost,"max_input_total":r.max_input_total,"max_output_total":r.max_output_total,
                   "customer_authorized":True})
        with RuntimeStand.open(self.root,runtime_binary=self.binary) as s,StandResearch(s) as svc:
            with self.assertRaisesRegex(ValueError,"coordination.http.route"):
                approve_loopback_transport(svc,self.stand_cid,*body,plan_sha256=self.plan_sha,suite_sha256=self.suite_sha,
                    approval_deadline=self.approval_deadline,authorize_loopback=True)
            self.assertNotIn("k18_http_approval",svc._case(self.stand_cid))
        self.assertEqual(self.posts,[])

    def test_post_connect_changed_approval_prevents_payload_handoff(self):
        import http.client
        with self.open() as (_,svc,co,h):
            self.bind(h)
            path=svc.root/("k18-route-"+self.stand_cid+".json")
            original=http.client.HTTPConnection.connect
            connections=[]
            def connect(socket):
                original(socket);connections.append(1)
                # Actual local connection, then approval bytes change before
                # K05's post-connect reauthorization. No POST may be sent.
                path.write_bytes(path.read_bytes()+b" ")
            with patch.object(http.client.HTTPConnection,"connect",connect):
                for _ in range(4):
                    st=h.tick(self.cid,"parser")
                    if st["accounting"]["open_or_unknown"]:break
            self.assertEqual(len(connections),1);self.assertEqual(self.posts,[])
            self.assertEqual(st["accounting"]["open_or_unknown"],1)
            self.assertEqual(st["possible_http_handoffs"],0)
        with self.assertRaisesRegex(ValueError,"approved_document_mismatch"):
            with self.open():pass
        self.assertEqual(self.posts,[])
