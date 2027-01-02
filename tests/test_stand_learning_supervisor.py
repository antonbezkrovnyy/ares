import json
from copy import deepcopy
import subprocess
import sys
from unittest import TestCase,skipUnless
from uuid import uuid4
from ares_core.contracts import content_digest
from ares_core.f07_pilot import runtime_binary
from ares_core.knowledge_pilot import _complete,_row
from ares_core.runtime_stand import RuntimeStand
from ares_core.stand_learning_execution import wire
from ares_core.stand_learning_activation import POLICY as ACTIVATION
from ares_core.stand_learning_supervisor import POLICY,LearningSupervisor
from ares_core.stand_worker import _daemon_lock
from test_stand_research import KEY
import test_stand_learning_execution as execution_fixture

@skipUnless(runtime_binary(),"actual Rust runtime required")
class LearningSupervisorTests(TestCase):
    def setUp(self,*,postgres_schema=None):
        x=execution_fixture.LearningExecutionTests("test_auto_three_owners_and_independent_native_gate_no_activation")
        x.defer_learning=True;x.setUp(postgres_schema=postgres_schema);self.addCleanup(x.doCleanups);self.x=x;self.f=x.f
        ident={k:x.policy[k] for k in ("scope","source","operator_id")}
        activation={"format":ACTIVATION,**ident,"execution_policy_digest":content_digest(x.policy),"profile_digest":x.work["profile_digest"],"previous_pin":self.f.pin,"input_sha256":self.f.policy["profiles"][0]["input_sha256"],"expected":_complete(_row(user="stand-teaching",bytes="711")),"expires_at_epoch":self.f.policy["expires_at_epoch"],"rollback_on_replay_failure":True}
        self.policy={"format":POLICY,**ident,"collect_limit":32,"learning":self.f.policy,"execution":x.policy,"activation":activation}
        self.path=self.f.folder/"supervisor.json"

    def cli(self,*args,ok=True):
        p=subprocess.run([sys.executable,"-m","ares_core.stand_learning_supervisor","--root",str(self.f.root),"--runtime",str(self.f.binary),*args],capture_output=True,timeout=300)
        self.assertEqual(p.returncode,0 if ok else 1,p.stdout.decode())
        for x in (KEY.encode(),b"stand-teaching",b"private-blind",b"private-adaptive"):self.assertNotIn(x,p.stdout+p.stderr)
        return json.loads(p.stdout)

    def approve(self,doc=None,yes=True,ok=True):
        body,sha=wire(self.policy if doc is None else doc);self.path.write_bytes(body);self.path.chmod(0o600)
        args=["approve","--policy",str(self.path),"--sha256",sha]
        if yes:args.append("--approve-synthetic-supervision")
        return self.cli(*args,ok=ok)

    def assert_no_policy_or_task(self):
        with RuntimeStand.open(self.f.root,runtime_binary=self.f.binary) as s:
            sup=LearningSupervisor(s)
            with s.session.atomic() as db:
                self.assertIsNone(sup._row(db));self.assertIsNone(sup.learning._policy(db));self.assertIsNone(sup.execution._row(db));self.assertIsNone(sup.activation._row(db))
                self.assertEqual(db.execute("SELECT count(*) FROM f02_history WHERE kind='task'").fetchone()[0],0)
        self.assertEqual(self.x.posts,[])

    def test_one_atomic_approval_full_chain_restarts_without_new_calls(self):
        self.assertFalse(self.cli("status")["enabled"])
        self.assertEqual(self.cli("tick")["latest_recorded_status"]["phase"],"disabled")
        self.approve(yes=False,ok=False);self.assert_no_policy_or_task()
        first=self.approve();self.assertEqual(first["phase"],"awaiting_evidence",first)
        self.assertEqual(self.approve(),first);self.assertEqual(self.x.posts,[])
        # Restart immediately after actual F02 task preparation, again after
        # first K18 operation, then run through independently gated activation.
        first=self.cli("run","--max-polls","1")["latest_recorded_status"]
        self.assertEqual(first["phase"],"executing",first)
        self.assertEqual(first["learning"]["queue_states"]["prepared"],1)
        second=self.cli("tick")["latest_recorded_status"]
        self.assertEqual(second["phase"],"executing",second)
        final=self.cli("run","--max-polls","64","--poll-seconds","1")["latest_recorded_status"]
        self.assertEqual(final["phase"],"completed",{"status":final,"posts":len(self.x.posts),"errors":self.x.errors})
        self.assertEqual(len(self.x.posts),20);self.assertEqual(self.x.errors,[])
        self.assertEqual(final["execution"]["state"],"assembled")
        self.assertEqual(final["activation"]["state"],"completed")
        self.assertEqual(final["active_pin"],final["activation"]["target_pin"])
        self.assertEqual(final["activation"]["replay_proof"]["attempt"],2)
        self.assertEqual(self.cli("tick")["latest_recorded_status"],final)
        with RuntimeStand.open(self.f.root,runtime_binary=self.f.binary) as s:
            self.assertEqual(s.ingest(str(uuid4()),0,self.f.raw)["outcome"],"complete")
        self.assertEqual(len(self.x.posts),20)

    def test_invalid_last_policy_rolls_back_all_three_approvals(self):
        wrong=deepcopy(self.policy);wrong["activation"]["expires_at_epoch"]=self.f.policy["expires_at_epoch"]+1
        self.approve(wrong,ok=False)
        self.assert_no_policy_or_task()
        self.assertTrue(self.approve()["enabled"])

    def test_revoke_after_prepare_disables_descendant_authority(self):
        self.approve()
        self.assertEqual(self.cli("tick")["latest_recorded_status"]["phase"],"executing")
        revoked=self.cli("revoke","--approve")
        self.assertFalse(revoked["enabled"]);self.assertEqual(revoked["phase"],"revoked")
        self.assertFalse(self.approve()["enabled"])
        self.assertEqual(self.cli("tick")["latest_recorded_status"]["phase"],"revoked")
        self.assertEqual(self.x.posts,[])
        self.assertEqual(revoked["active_pin"],self.f.pin)

    def test_unknown_peer_receipt_is_never_redispatched(self):
        self.approve();self.x.peer_unknown=True
        for _ in range(10):
            final=self.cli("tick")["latest_recorded_status"]
            if not final["enabled"]:break
        self.assertEqual(final["phase"],"needs_review",final)
        self.assertTrue(final["operator_reconcile_required"])
        self.assertEqual(final["execution"]["state"],"needs_reconcile")
        self.assertEqual(len(self.x.posts),1)
        self.assertEqual(self.cli("tick")["latest_recorded_status"],final)
        self.assertEqual(len(self.x.posts),1)
        self.assertEqual(final["active_pin"],self.f.pin)

    def test_shared_worker_lock_excludes_competing_daemon(self):
        before=self.approve()
        with _daemon_lock(self.f.root):
            self.cli("tick",ok=False)
        self.assertEqual(self.cli("status"),before)
        self.assertEqual(self.x.posts,[])
