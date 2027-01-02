"""Actual native stand + persisted worker and local HTTP scripted peer only."""
from copy import deepcopy
import asyncio
from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
from tempfile import TemporaryDirectory
from threading import Event
from unittest.mock import patch
from unittest import TestCase,skipUnless
from uuid import uuid4

from ares_core.contracts import canonical_json
from ares_core.domains import SOURCE,baseline_record,demo_record
from ares_core.f07_pilot import runtime_binary
from ares_core.runtime_stand import RuntimeStand
from ares_core.stand_research import StandResearch
from ares_core.stand_worker import (StandWorker,WorkerJournal,WorkerLimits,WorkerError,status,
                                   _daemon_lock,_execute)
from test_runtime_stand import provision
from test_stand_research import peer,prepare,route,wire,descendants,KEY


def uid():return str(uuid4())


def route_body(server,*,external=False,rpm=None):
    r=route(server);cfg=asdict(r.config)
    if external:cfg.update(endpoint="https://no-send.invalid/chat/completions",route_kind="customer_provider",allow_loopback_http=False)
    admission=asdict(r.admission)
    if rpm is not None:admission["plan"]["requests_per_minute"]=rpm
    return wire({"config":cfg,"admission":admission,"max_cost":r.max_cost,"max_call_cost":r.max_call_cost,
                 "max_input_total":r.max_input_total,"max_output_total":r.max_output_total,"customer_authorized":True})


@skipUnless(runtime_binary(),"actual Rust runtime required")
class StandWorkerTests(TestCase):
    def setUp(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.work=Path(tmp.name);self.root=self.work/"stand";self.binary=runtime_binary()
        self.deadline=int(time.time())+1800

    def cli(self,*args,ok=True):
        env={**os.environ,"ARES_STAND_KEY":KEY}
        p=subprocess.run([sys.executable,"-m","ares_core.stand_worker","--root",str(self.root),"--runtime",str(self.binary),*args],
                         capture_output=True,timeout=120,env=env)
        self.assertEqual(p.returncode,0 if ok else 1,p.stdout.decode())
        for private in (KEY.encode(),b"private-blind",b"private-adaptive",b"stand-teaching"):
            self.assertNotIn(private,p.stdout);self.assertNotIn(private,p.stderr)
        return json.loads(p.stdout)

    def fixture(self,server,*,approve=True,classification="synthetic_fixture",rpm=None):
        with RuntimeStand.create(self.root,SOURCE,demo_profile=True,runtime_binary=self.binary) as stand,StandResearch(stand) as svc:
            initial,unknown,raw,old,self.owner_plan=prepare(stand,svc,ingress_class=classification,model_material=True)
            self.initial,self.unknown,self.raw,self.old=initial,unknown,raw,old
            self.cid=initial["case_id"]
            self.body,self.sha=route_body(server,rpm=rpm);self.op=uid()
            if approve:
                self.approval=WorkerJournal(stand).approve(svc,self.cid,self.body,self.sha,self.deadline,self.op,
                    authorize_loopback=True,now=int(time.time()))
                self.assertEqual(self.approval["task_id"],initial["task_id"])
        return self.cid

    def queued(self):
        return status(self.root)["recent_jobs"][0]

    def test_default_persistent_collector_registers_actual_unknown_without_task_or_model(self):
        with RuntimeStand.create(self.root,SOURCE,demo_profile=True,runtime_binary=self.binary) as stand:
            pin,_=provision(stand);upload=uid()
            good=stand.ingest(upload,0,baseline_record());bad=stand.ingest(upload,1,demo_record())
            self.assertEqual((good["outcome"],bad["outcome"]),("complete","unknown_format"))
        self.assertFalse(status(self.root)["available"])
        first=self.cli("run","--cycles","2","--poll-seconds","1")
        self.assertEqual(first["collected_receipts_observed"],1);self.assertEqual(first["jobs_started_observed"],0)
        self.assertEqual(first["network_mode"],"disabled")
        s=self.cli("status");self.assertEqual(s["daemon_lock"],"free")
        self.assertEqual(s["liveness"],"not_probed");self.assertEqual(s["latest_recorded_run"]["state"],"stopped")
        self.assertEqual(s["latest_recorded_run"]["cycles"],2)
        second=self.cli("run","--cycles","1");self.assertEqual(second["collected_receipts_observed"],0)
        with RuntimeStand.open(self.root,runtime_binary=self.binary) as stand:
            pending=stand.pending()["pending"]
            self.assertEqual(len(pending),1);self.assertEqual(pending[0]["observation_id"],bad["observation_id"])
            self.assertEqual(pending[0]["status"],"awaiting_plan");self.assertIsNone(pending[0]["task_ref"])
            self.assertEqual(stand.active_pin(),pin)
            with stand.session.atomic() as db:
                self.assertFalse(db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='f04_call'").fetchone())
                self.assertEqual(db.execute("SELECT count(*) FROM f02_history WHERE kind='task'").fetchone()[0],0)

    def test_cli_recovers_only_committed_initial_rows_after_restart(self):
        with RuntimeStand.create(self.root,SOURCE,demo_profile=True,runtime_binary=self.binary) as stand:
            pin,_=provision(stand);upload=uid()
            a=stand.flow.intake(stand.scope,SOURCE,upload,0,baseline_record())
            b=stand.flow.intake(stand.scope,SOURCE,upload,1,demo_record())
            self.assertEqual((a["outcome"],b["outcome"]),("received","received"))
        first=self.cli("run","--cycles","1","--collect-limit","1")
        self.assertEqual(first["recovered_initial_attempts_observed"],1)
        self.assertEqual(first["collected_receipts_observed"],0)
        with RuntimeStand.open(self.root,runtime_binary=self.binary) as stand:
            self.assertEqual(stand.observation(a["observation_id"])["outcome"],"complete")
            self.assertEqual(stand.observation(b["observation_id"])["outcome"],"received")
        second=self.cli("run","--cycles","1","--collect-limit","1")
        self.assertEqual((second["recovered_initial_attempts_observed"],second["collected_receipts_observed"],second["jobs_started_observed"]),(1,1,0))
        self.assertEqual(status(self.root)["latest_recorded_run"]["recovered_initial_attempts_recorded"],1)
        third=self.cli("run","--cycles","1","--collect-limit","1")
        self.assertEqual((third["recovered_initial_attempts_observed"],third["collected_receipts_observed"]),(0,0))
        with RuntimeStand.open(self.root,runtime_binary=self.binary) as stand:
            self.assertEqual(stand.active_pin(),pin)
            self.assertEqual(stand.observation(b["observation_id"])["attempt"],1)
            self.assertEqual(stand.feedback(b["observation_id"],1)["status"],"awaiting_plan")
            self.assertIsNone(stand.feedback(b["observation_id"],1)["task_ref"])
            self.assertFalse(stand.session.list_wire_outbox())

    def test_cli_startup_busy_budget_and_later_explicit_start(self):
        with RuntimeStand.create(self.root,SOURCE,demo_profile=True,runtime_binary=self.binary):
            refused=self.cli("run","--cycles","1","--poll-seconds","1","--startup-attempts","2",ok=False)
            self.assertEqual(refused["error"],"worker.startup_busy")
        self.assertEqual(self.cli("run","--cycles","1","--startup-attempts","2")["cycle_attempts"],1)

    def test_approved_actual_loopback_run_is_atomic_no_auto_publication_then_explicit_replay(self):
        with peer() as server:
            cid=self.fixture(server)
            # Readback of approval never creates a second logical job.
            with RuntimeStand.open(self.root,runtime_binary=self.binary) as stand,StandResearch(stand) as svc:
                j=WorkerJournal(stand)
                self.assertEqual(j.approve(svc,cid,self.body,self.sha,self.deadline,self.op,authorize_loopback=True,now=int(time.time())),self.approval)
                with self.assertRaisesRegex(WorkerError,"operation_conflict"):
                    j.approve(svc,cid,self.body,self.sha,self.deadline+1,self.op,authorize_loopback=True,now=int(time.time()))
            self.cli("run","--cycles","1");self.assertEqual(server.calls,[]);self.assertEqual(self.queued()["state"],"queued")
            run=self.cli("run","--cycles","1","--enable-loopback-provider","--max-approved-jobs","1")
            self.assertEqual(run["jobs_started_observed"],1);self.assertEqual(len(server.calls),4);self.assertEqual(server.errors,[])
            row=self.queued();self.assertEqual(row["state"],"awaiting_owner_publication",row)
            self.assertEqual(row["task_state"],"SUCCEEDED");self.assertEqual(row["ledger_calls"],4)
            self.assertEqual(row["unsettled_calls"],0)
            self.cli("run","--cycles","1","--enable-loopback-provider","--max-approved-jobs","1")
            self.assertEqual(len(server.calls),4)
            # Explicit owner validation/publication, descendants and F07 gate
            # remain separate actual operations; the worker did none of them.
            with RuntimeStand.open(self.root,runtime_binary=self.binary) as stand,StandResearch(stand) as svc:
                r=svc.status(cid);self.assertIsNone(r["parser_release"]);self.assertIsNone(r["bundle"])
                self.assertEqual(stand.active_pin(),self.old)
                self.assertEqual(stand.observation(self.unknown["observation_id"])["outcome"],"unknown_format")
                release=svc.publish_parser(cid)["parser_release"]
                releases=descendants(stand,svc,cid,release)
                new=svc.assemble(cid,releases)["bundle"]["pin"]
                self.assertEqual(stand.active_pin(),self.old)
                svc.activate(cid,self.old["bundle_id"],uid())
                replay=svc.replay(cid,new["bundle_id"],uid())
                self.assertEqual((replay["outcome"],replay["attempt"],replay["feedback"]["status"]),("complete",2,"resolved"))
                follow=stand.ingest(uid(),0,self.raw)
                self.assertEqual(follow["outcome"],"complete")
                self.assertEqual(len(server.calls),4)
            # The worker's handoff remains historical, while the actual
            # current owner publication/feedback resolution is independently read.
            row=self.queued();self.assertEqual(row["state"],"awaiting_owner_publication")
            self.assertTrue(row["current_case"]["parser_release_recorded"])
            self.assertTrue(row["current_case"]["feedback_resolution_recorded"])
            from ares_core.stand_observability import snapshot
            observed=snapshot(self.root,runtime_binary=self.binary,details_limit=10)["dashboard_details"]["stand_worker"]
            self.assertEqual(observed["daemon_lock"],"free");self.assertEqual(observed["liveness"],"not_probed")
            self.assertTrue(observed["recent_jobs"][0]["current_case"]["feedback_resolution_recorded"])

    def test_approval_requires_exact_private_route_synthetic_provenance_and_explicit_flag(self):
        with peer() as server:
            cid=self.fixture(server,approve=False)
            self.assertEqual(server.calls,[])
            work=self.work/"route.json";work.write_bytes(self.body);work.chmod(0o600)
            def enqueue(sha=self.sha,flag=True,id=None):
                args=["enqueue","--case-id",cid,"--route",str(work),"--route-sha256",sha,"--expires-at-epoch",str(self.deadline),"--operation-id",id or uid()]
                if flag:args.append("--approve-loopback-run")
                return args
            self.assertEqual(self.cli(*enqueue(flag=False),ok=False)["error"],"worker.approval_required")
            self.assertEqual(self.cli(*enqueue(sha="0"*64),ok=False)["error"],"worker.route_hash")
            external,sha=route_body(server,external=True);work.write_bytes(external)
            self.assertEqual(self.cli(*enqueue(sha=sha),ok=False)["error"],"worker.loopback_only")
            work.write_bytes(self.body);work.chmod(0o644)
            self.assertIn("error",self.cli(*enqueue(),ok=False))
            work.chmod(0o600);op=uid()
            approval=self.cli(*enqueue(id=op));self.assertEqual(self.cli(*enqueue(id=op)),approval)
            self.assertEqual(server.calls,[])
            self.assertEqual(self.queued()["state"],"queued")
            self.assertEqual(self.cli("run","--cycles","1","--max-approved-jobs","1",ok=False)["error"],"worker.explicit_provider_budget")
            # Tampering the original synthetic manifest prevents any dispatch,
            # despite the already approved private case/route document.
            import sqlite3
            with sqlite3.connect(self.root/"fixture-uploads.db") as db:
                db.execute("UPDATE fixture_uploads SET manifest=?",(b"{}",))
            self.cli("run","--cycles","1","--enable-loopback-provider","--max-approved-jobs","1")
            self.assertEqual(self.queued()["state"],"blocked");self.assertEqual(server.calls,[])

    def test_manual_run_on_different_route_is_not_approved_worker_run(self):
        with peer() as approved,peer() as manual:
            cid=self.fixture(approved)
            original=deepcopy(self.approval)
            with RuntimeStand.open(self.root,runtime_binary=self.binary) as stand,StandResearch(stand) as svc:
                actual=asyncio.run(svc.run(cid,route(manual),authorize_route=True))
                self.assertEqual(actual["task_state"],"SUCCEEDED")
                self.assertNotEqual(actual["run"]["route_digest"],original["route_digest"])
            self.assertEqual(len(manual.calls),4);self.assertEqual(approved.calls,[])
            self.cli("run","--cycles","1","--enable-loopback-provider","--max-approved-jobs","1")
            observed=self.queued();self.assertEqual(observed["state"],"needs_reconcile")
            self.assertEqual(observed["reason"],"recorded_run_route_mismatch")
            self.assertFalse(observed["recorded_run_matches_approval"])
            self.assertEqual(observed["approval_digest"],original["approval_digest"])
            self.assertEqual(observed["current_case"]["task_state"],"SUCCEEDED")
            self.assertEqual(approved.calls,[]);self.assertEqual(len(manual.calls),4)

    def test_manual_same_route_is_not_worker_deadline_authorization(self):
        with peer() as server:
            self.fixture(server)
            with RuntimeStand.open(self.root,runtime_binary=self.binary) as stand,StandResearch(stand) as svc:
                with patch.dict(os.environ,{"ARES_STAND_KEY":KEY}):
                    r=asyncio.run(svc.run(self.cid,route(server),authorize_route=True))
                self.assertEqual(r["task_state"],"SUCCEEDED")
                self.assertEqual(r["run"]["route_digest"],self.approval["route_digest"])
                self.assertNotIn("worker_approval_deadline_epoch",r["run"])
                self.assertEqual(len(server.calls),4)
            self.cli("run","--cycles","1","--enable-loopback-provider","--max-approved-jobs","1")
            job=self.queued()
            self.assertEqual(job["state"],"needs_reconcile")
            self.assertFalse(job["recorded_run_matches_approval"])
            self.assertEqual(len(server.calls),4)

    def test_unknown_transport_never_reissues_after_restart(self):
        with peer("unknown") as server:
            self.fixture(server)
            self.cli("run","--cycles","1","--enable-loopback-provider","--max-approved-jobs","1")
            self.assertEqual(len(server.calls),1)
            row=self.queued();self.assertEqual(row["state"],"needs_reconcile",row)
            self.assertGreater(row["unsettled_calls"],0)
            self.cli("run","--cycles","1","--enable-loopback-provider","--max-approved-jobs","1")
            self.assertEqual(len(server.calls),1)
            with RuntimeStand.open(self.root,runtime_binary=self.binary) as stand,StandResearch(stand) as svc:
                self.assertIsNone(svc.status(self.cid)["parser_release"])
                self.assertEqual(stand.active_pin(),self.old)
                self.assertEqual(stand.observation(self.unknown["observation_id"])["outcome"],"unknown_format")

    def test_expired_claim_proven_no_run_intent_recovers_but_started_never_retries(self):
        with peer() as server:
            self.fixture(server);oldrun=uid()
            with RuntimeStand.open(self.root,runtime_binary=self.binary) as stand:
                j=WorkerJournal(stand)
                j.start_run(oldrun,WorkerLimits(max_approved_jobs=1,enable_loopback_provider=True),int(time.time())-800)
                job=j.candidates(1)[0];claim=j.claim(job,oldrun,int(time.time())-800)
                self.assertEqual(claim["state"],"claimed")
            self.cli("run","--cycles","1")
            self.assertEqual(self.queued()["state"],"queued")
            self.assertEqual(self.queued()["reason"],"proven_no_run_intent")
            self.assertEqual(server.calls,[])
            # Explicit fault injection: worker died after the real one-shot
            # durable intention was written but before any known outcome.
            with RuntimeStand.open(self.root,runtime_binary=self.binary) as stand,StandResearch(stand) as svc:
                j=WorkerJournal(stand);rid=uid()
                j.start_run(rid,WorkerLimits(max_approved_jobs=1,enable_loopback_provider=True),int(time.time())-800)
                job=j.candidates(1)[0];j.claim(job,rid,int(time.time())-800)
                c=svc._case(self.cid);c["run"]={"state":"started","route_digest":self.approval["route_digest"],"engine":"local",
                                                 "external_model_authorized":False,"synthetic_origin_manifest_digest":None}
                svc._save(c)
            self.cli("run","--cycles","1","--enable-loopback-provider","--max-approved-jobs","1")
            self.assertEqual(self.queued()["state"],"needs_reconcile");self.assertEqual(server.calls,[])

    def test_expiry_after_slow_preflight_before_claim(self):
        with peer() as server:
            self.fixture(server)
            with RuntimeStand.open(self.root,runtime_binary=self.binary) as stand,StandResearch(stand) as svc:
                j=WorkerJournal(stand);rid=uid();now=int(time.time())
                j.start_run(rid,WorkerLimits(max_approved_jobs=1,enable_loopback_provider=True),now)
                job=j.candidates(1)[0]
                # A valid time captured before slow preflight must not authorize
                # a claim after the required window has expired.
                with patch("ares_core.stand_worker._now",return_value=self.deadline):
                    self.assertFalse(_execute(j,svc,job,rid,now,Event()))
                self.assertEqual(svc.status(self.cid)["task_state"],"REQUESTED")
                self.assertIsNone(svc.status(self.cid)["run"]);self.assertEqual(svc.status(self.cid)["calls"],[])
                with stand.session.atomic() as db:self.assertEqual(j._job(db,self.cid)["state"],"expired")
            self.assertEqual(server.calls,[])

    def test_expiry_after_durable_claim_before_run(self):
        with peer() as server:
            self.fixture(server)
            with RuntimeStand.open(self.root,runtime_binary=self.binary) as stand,StandResearch(stand) as svc:
                j=WorkerJournal(stand);rid=uid();now=int(time.time())
                j.start_run(rid,WorkerLimits(max_approved_jobs=1,enable_loopback_provider=True),now)
                job=j.candidates(1)[0]
                with patch("ares_core.stand_worker._now",side_effect=[now,self.deadline]):
                    self.assertTrue(_execute(j,svc,job,rid,now,Event()))
                self.assertEqual(svc.status(self.cid)["task_state"],"REQUESTED")
                self.assertIsNone(svc.status(self.cid)["run"]);self.assertEqual(svc.status(self.cid)["calls"],[])
                with stand.session.atomic() as db:
                    current=j._job(db,self.cid);self.assertEqual(current["state"],"expired")
                    self.assertIsNotNone(current["claim"])
            self.assertEqual(server.calls,[])

    def test_absolute_worker_approval_clock_fences_model_intent(self):
        from ares_core.stand_research import _WorkerApprovalClock, StandResearchError
        with peer() as server:
            self.fixture(server)
            r=route(server);clock=_WorkerApprovalClock(r.admission,int(time.time())-1)
            self.assertEqual(clock.remaining(),0)
            with RuntimeStand.open(self.root,runtime_binary=self.binary) as stand,StandResearch(stand) as svc:
                with self.assertRaisesRegex(StandResearchError,"worker_approval_deadline"):
                    asyncio.run(svc.run(self.cid,r,authorize_route=True,worker_approval_deadline_epoch=int(time.time())-1))
                self.assertIsNone(svc.status(self.cid)["run"])
                # Explicit fault injection of expiry after durable run intent,
                # before the real K05/F04 admission boundary.
                with patch.object(_WorkerApprovalClock,"remaining",return_value=0):
                    result=asyncio.run(svc.run(self.cid,r,authorize_route=True,worker_approval_deadline_epoch=self.deadline))
                self.assertEqual(result["calls"],[])
                self.assertEqual(result["run"]["worker_approval_deadline_epoch"],self.deadline)
                self.assertEqual(result["run"]["synthetic_origin_manifest_digest"],self.approval["synthetic_origin_manifest_digest"])
            self.assertEqual(server.calls,[])

    def test_two_approved_jobs_share_one_actual_local_provider_window(self):
        from ares_core.fixture_ingress import FixtureIngress,FixtureApproval
        from ares_core.study_live import SuiteRateGate
        from ares_core.stand_worker import _WorkerRateGates
        with peer() as server:
            self.fixture(server,rpm=4)
            with RuntimeStand.open(self.root,runtime_binary=self.binary) as stand,StandResearch(stand) as svc:
                inp=self.root.parent/"input";second_raw=canonical_json({**json.loads(self.raw),"bytes":"712"}).decode();raw=second_raw.encode()+b"\n"
                (inp/"second.txt").write_bytes(raw)
                ingress=FixtureIngress(stand.root/"fixture-uploads.db",inp,stand.flow,
                    scope=stand.scope,source=stand.source,operator_id=stand.operator_id)
                ap=FixtureApproval(stand.scope,stand.source,uid(),stand.operator_id,hashlib.sha256(raw).hexdigest(),
                    "synthetic_fixture",True,4096,1)
                receipt=ingress.ingest_file(ap,"second.txt")
                second=stand.observation(receipt["rows"][0]["observation_id"])
                f=stand.collect()[0]
                doc=json.loads(self.owner_plan[0]);doc["observation_id"]=second["observation_id"];doc["feedback_ref"]=f["feedback_ref"]
                doc["input_sha256"]=hashlib.sha256(second_raw.encode()).hexdigest();doc["training"][0]["raw"]=second_raw
                approved=svc.prepare(*wire(doc),*self.owner_plan[2:],model_material_authorized=True)
                self.assertNotEqual(approved["case_id"],self.cid)
                WorkerJournal(stand).approve(svc,approved["case_id"],self.body,self.sha,self.deadline,uid(),
                    authorize_loopback=True,now=int(time.time()))
            # Deterministic rate clock: no artificial minute in the test, but
            # both real HTTP jobs genuinely pass the same shared rate check.
            tick=[0.0];waits=[];gates=[]
            def wait(seconds):
                waits.append(seconds);tick[0]+=seconds
            def gate(rpm,seconds,max_calls):
                g=SuiteRateGate(rpm,seconds,max_calls,now=lambda:tick[0],wait=wait);gates.append(g);return g
            def execute():
                from ares_core.stand_worker import StandWorker
                with patch("ares_core.stand_worker.SuiteRateGate",side_effect=gate),patch.dict(os.environ,{"ARES_STAND_KEY":KEY}):
                    return StandWorker(self.root,runtime_binary=self.binary).run(
                        WorkerLimits(poll_seconds=1,cycles=2,enable_loopback_provider=True,max_approved_jobs=2))
            result=execute()
            self.assertEqual(result["jobs_started_observed"],2)
            self.assertEqual(server.errors,[]);self.assertEqual(len(server.calls),8)
            self.assertEqual(len(gates),1);self.assertEqual(gates[0].handoffs,8)
            self.assertGreaterEqual(sum(waits),60)
            self.assertEqual([x["state"] for x in status(self.root)["recent_jobs"]],
                ["awaiting_owner_publication","awaiting_owner_publication"])

    def test_exclusive_daemon_graceful_stop_and_observed_lock(self):
        with RuntimeStand.create(self.root,SOURCE,demo_profile=True,runtime_binary=self.binary):pass
        with _daemon_lock(self.root):
            with self.assertRaisesRegex(WorkerError,"already_running"):
                StandWorker(self.root,runtime_binary=self.binary).run(WorkerLimits(cycles=1))
        proc=subprocess.Popen([sys.executable,"-m","ares_core.stand_worker","--root",str(self.root),"--runtime",str(self.binary),
              "run","--poll-seconds","1"],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            deadline=time.monotonic()+10
            while time.monotonic()<deadline:
                try:
                    s=status(self.root)
                    if s["available"] and s["daemon_lock"]=="held" and s["latest_recorded_run"]["state"]=="running":break
                except Exception:pass
                time.sleep(.1)
            else:self.fail("actual worker lock and durable run not observed")
            self.assertEqual(self.cli("run","--cycles","1",ok=False)["error"],"worker.already_running")
            proc.send_signal(signal.SIGTERM)
            out,err=proc.communicate(timeout=10);self.assertEqual(proc.returncode,0,err.decode())
            self.assertTrue(json.loads(out)["stopped"])
            self.assertEqual(status(self.root)["daemon_lock"],"free")
            self.assertEqual(status(self.root)["latest_recorded_run"]["state"],"stopped")
        finally:
            if proc.poll() is None:proc.kill();proc.communicate(timeout=5)
