"""Actual CLI approved local HTTP worker, separate owner gates, native replay."""
from dataclasses import asdict, replace
import json
from datetime import datetime,timedelta
from unittest.mock import patch
import os
from pathlib import Path
import subprocess
import sys
from unittest import TestCase,skipUnless

import test_stand_k18_http as fixture_module
from ares_core.f07_pilot import runtime_binary
from ares_core.coordinated_research import StageLimits,DOMAINS
from ares_core.gateway import Limits,ModelGateway
from ares_core.runtime_stand import RuntimeStand
from ares_core.stand_research import StandResearch
from ares_core.stand_coordination import FORMAT
from test_stand_research import wire,KEY,uid


@skipUnless(runtime_binary(),"actual Rust runtime required")
class StandCoordinationCLITests(TestCase):
    def setUp(self):
        f=fixture_module.StandK18HTTPTests("test_reconstruct_all_three_owners_explicitly_gate_rust_and_reuse")
        f.setUp();self.addCleanup(f.doCleanups);self.f=f;self.root=f.root
        with RuntimeStand.open(self.root,runtime_binary=f.binary) as s:
            self.scope=s.scope;self.source=s.source;self.operator=s.operator_id
        # The CLI acceptance exercises actual repeated F02/F04/K01 owner
        # rechecks, including post-connect reauthorization, not an HTTP latency
        # benchmark. Give this fresh, explicitly approved local fixture a
        # 60-second per-request I/O window inside its unchanged case deadline.
        # Do not change a production/default provider timeout or retry policy.
        r=replace(f.route,config=replace(f.route.config,timeout_seconds=60),
                  admission=replace(f.route.admission,io_timeout_seconds=60))
        self.route={"config":asdict(r.config),"admission":asdict(r.admission),"max_cost":r.max_cost,
            "max_call_cost":r.max_call_cost,"max_input_total":r.max_input_total,"max_output_total":r.max_output_total,"customer_authorized":True}
        self.route_path,self.route_sha=self.file("route",self.route)
        total=asdict(f.total)
        local=asdict(Limits(1,12,1_000_000,20_000,{"currency":"USD","amount":"3"}))
        self.admission={"format":FORMAT,"scope":self.scope,"source":self.source,"operator_id":self.operator,
            "stand_case_id":f.stand_cid,"route_sha256":self.route_sha,"plan_sha256":f.plan_sha,"suite_sha256":f.suite_sha,
            "approval_deadline":f.approval_deadline,"case_deadline":f.approval_deadline,"case_limits":total,
            "shared_limits":{n:total for n in ("provider","tenant","payer")},
            "owners":{n:{"route_limits":local,"stage_limits":asdict(StageLimits(12,16,65536,2048,16,0))} for n in DOMAINS}}
        self.admission_path,self.admission_sha=self.file("admission",self.admission)

    def file(self,name,doc):
        body,sha=wire(doc);path=self.root.parent/(name+".json")
        path.write_bytes(body);path.chmod(0o600);return str(path),sha

    def cli(self,*args,ok=True):
        p=subprocess.run([sys.executable,"-m","ares_core.stand_coordination","--root",str(self.root),"--runtime",str(self.f.binary),*args],
            capture_output=True,timeout=300,env={**os.environ,"ARES_STAND_KEY":KEY})
        self.assertEqual(p.returncode,0 if ok else 1,p.stdout.decode())
        for x in (KEY.encode(),b"private-blind",b"stand-teaching",b"private-adaptive"):
            self.assertNotIn(x,p.stdout);self.assertNotIn(x,p.stderr)
        return json.loads(p.stdout)

    def approve(self,yes=True,ok=True):
        args=["approve-case","--admission",self.admission_path,"--admission-sha256",self.admission_sha,
              "--route",self.route_path,"--route-sha256",self.route_sha]
        if yes:args.append("--approve-loopback-case")
        st=self.cli(*args,ok=ok)
        if ok:self.cid=st["case_id"];self.f.cid=self.cid
        return st

    def run_case(self,yes=True,ok=True):
        args=["run","--case-id",self.cid,"--max-ticks","16","--poll-seconds","1"]
        if yes:args.append("--approve-loopback-run")
        return self.cli(*args,ok=ok)

    def doc_command(self,command,doc,yes=True,ok=True):
        path,sha=self.file(command+"-"+uid(),doc)
        args=[command,"--case-id",self.cid,"--document",path,"--sha256",sha]
        if yes:args.append("--approve")
        return self.cli(*args,ok=ok)

    def finish(self,n,status):
        s=status["stages"][n]
        # A genuine uncertain effect must remain uncertain. Make a failure
        # diagnostic useful without printing private context or raw model text.
        self.assertEqual(s["phase"],"awaiting_owner_release",{
            "domain":n,"task_state":s["task_state"],
            "possible_http_handoffs":status.get("possible_http_handoffs"),
            "domain_accounting":status["accounting"]["domains"][n],
            "reconciliation_required":status["accounting"]["reconciliation_required"],
            "observed_peer_posts":len(self.f.posts),"peer_error_types":self.f.errors})
        d={"case_id":self.cid,"owner":n,"candidate_ref":s["candidate_ref"],"evidence_refs":s["evidence_refs"]}
        self.doc_command("publish",d,yes=False,ok=False)
        published=self.doc_command("publish",d);r=published["release_ref"]
        st=self.cli("status","--case-id",self.cid);self.assertEqual(st["stages"][n]["phase"],"awaiting_owner_release")
        d={"case_id":self.cid,"owner":n,"release_ref":r}
        self.doc_command("accept",d,yes=False,ok=False)
        self.assertEqual(self.doc_command("accept",d)["stages"][n]["phase"],"release_accepted")
        return r

    def test_actual_cli_worker_three_owners_and_explicit_runtime_replay(self):
        self.approve(yes=False,ok=False);self.assertEqual(self.f.posts,[])
        initial=self.approve();self.assertEqual(initial["stages"]["parser"]["task_state"],"READY")
        self.assertEqual(self.approve(),initial);self.assertEqual(self.f.posts,[])
        self.run_case(yes=False,ok=False);self.assertEqual(self.f.posts,[])
        result=self.run_case();status=result["status"]
        pr=self.finish("parser",status)
        with RuntimeStand.open(self.root,runtime_binary=self.f.binary) as s,StandResearch(s) as svc:
            p=svc.reader.read(pr)["content"]
            n_doc=self.f.owner_doc(s,svc,"normalization",pr,p)
        self.doc_command("approve-stage",n_doc)
        nr=self.finish("normalization",self.run_case()["status"])
        with RuntimeStand.open(self.root,runtime_binary=self.f.binary) as s,StandResearch(s) as svc:
            t_doc=self.f.owner_doc(s,svc,"taxonomy",nr,p,svc.reader.read(nr)["content"])
        self.doc_command("approve-stage",t_doc)
        tr=self.finish("taxonomy",self.run_case()["status"])
        terminal=self.cli("status","--case-id",self.cid)
        self.assertEqual(terminal["status"],"owner_releases_bound")
        self.assertEqual(terminal["possible_http_handoffs"],len(self.f.posts))
        self.assertEqual(len(self.f.posts),20);self.assertEqual(self.f.errors,[])
        with RuntimeStand.open(self.root,runtime_binary=self.f.binary) as s:
            self.assertEqual(s.active_pin(),self.f.old)
        result=self.doc_command("assemble",{"case_id":self.cid,"releases":[pr,nr,tr]});new=result["bundle"]["pin"]
        with RuntimeStand.open(self.root,runtime_binary=self.f.binary) as s,StandResearch(s) as svc:
            self.assertEqual(s.active_pin(),self.f.old)
            svc.activate(self.f.stand_cid,self.f.old["bundle_id"],uid())
            replay=svc.replay(self.f.stand_cid,new["bundle_id"],uid())
            self.assertEqual((replay["attempt"],replay["outcome"]),(2,"complete"))
            self.assertEqual(s.ingest(uid(),0,self.f.raw)["outcome"],"complete")
        self.assertEqual(len(self.f.posts),20)

    def test_exact_admission_conflict_and_worker_unknown_no_retry(self):
        self.approve();old=self.admission
        earlier=(datetime.fromisoformat(old["case_deadline"].replace("Z","+00:00"))-timedelta(seconds=1)).isoformat(timespec="microseconds").replace("+00:00","Z")
        changed={**old,"case_deadline":earlier}
        path,sha=self.file("changed-admission",changed)
        denied=self.cli("approve-case","--admission",path,"--admission-sha256",sha,"--route",self.route_path,
                 "--route-sha256",self.route_sha,"--approve-loopback-case",ok=False)
        self.assertEqual(denied["error"],"stand_coordination.admission_conflict")
        self.assertEqual(self.f.posts,[])
        self.f.peer_unknown=True
        st=self.run_case()["status"]
        self.assertEqual(st["accounting"]["open_or_unknown"],1)
        self.assertEqual(len(self.f.posts),1)
        self.assertEqual(self.run_case()["ticks_completed"],0)
        self.assertEqual(len(self.f.posts),1)


    def test_lost_route_provision_receipt_idempotently_recovers(self):
        from ares_core.stand_coordination import StandCoordinationHost
        original=ModelGateway.install_route
        def lost(g,p,**kw):
            original(g,p,**kw)
            raise RuntimeError("lost receipt")
        with RuntimeStand.open(self.root,runtime_binary=self.f.binary) as s,StandResearch(s) as svc:
            with patch.object(ModelGateway,"install_route",lost):
                with self.assertRaisesRegex(RuntimeError,"lost receipt"):
                    StandCoordinationHost.approve(svc,Path(self.admission_path).read_bytes(),self.admission_sha,
                        Path(self.route_path).read_bytes(),self.route_sha,authorize=True)
            with s.session.atomic() as db:self.assertEqual(db.execute("SELECT count(*) FROM f04_route").fetchone()[0],1)
        st=self.approve()
        self.assertEqual(st["stages"]["parser"]["task_state"],"READY")
        with RuntimeStand.open(self.root,runtime_binary=self.f.binary) as s:
            with s.session.atomic() as db:
                self.assertEqual([r[0] for r in db.execute("SELECT revision FROM f04_route ORDER BY id")],[1,1,1])
                self.assertEqual({r[0] for r in db.execute("SELECT revision FROM f04_limit")},{1})
                self.assertEqual(db.execute("SELECT count(*) FROM f04_call").fetchone()[0],0)
        self.assertEqual(self.f.posts,[])


    def test_shared_policy_revision_change_blocks_worker_without_reset(self):
        from ares_core.stand_coordination import StandCoordinationHost
        self.approve()
        with RuntimeStand.open(self.root,runtime_binary=self.f.binary) as s,StandResearch(s) as svc,StandCoordinationHost(svc,self.cid) as host:
            rev=host.gateway.set_limits("tenant",s.scope["tenant_id"],Limits(**self.admission["shared_limits"]["tenant"]),expected_revision=1)
            self.assertEqual(rev,2)
        st=self.cli("status","--case-id",self.cid)
        self.assertFalse(st["transport_admission_current"])
        self.assertEqual(self.run_case()["ticks_completed"],0)
        self.assertEqual(self.f.posts,[])
        with RuntimeStand.open(self.root,runtime_binary=self.f.binary) as s:
            with s.session.atomic() as db:
                self.assertEqual(db.execute("SELECT revision FROM f04_limit WHERE dimension='tenant'").fetchone()[0],2)
                self.assertEqual(db.execute("SELECT count(*) FROM f04_call").fetchone()[0],0)
