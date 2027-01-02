import json
import subprocess
import sys
from unittest import TestCase,skipUnless
from unittest.mock import patch
from uuid import uuid4
from ares_core.f07_pilot import runtime_binary
from ares_core.knowledge_pilot import _complete,_row
from ares_core.runtime_stand import RuntimeStand
from ares_core.stand_learning_activation import LearningActivation,POLICY
from ares_core.stand_learning_execution import wire
import test_stand_learning_execution as execution_fixture


class Lost(BaseException):
    pass


@skipUnless(runtime_binary(),"actual Rust runtime required")
class LearningActivationTests(TestCase):
    def setUp(self,*,postgres_schema=None):
        x=execution_fixture.LearningExecutionTests("test_auto_three_owners_and_independent_native_gate_no_activation")
        x.setUp(postgres_schema=postgres_schema)
        self.addCleanup(x.doCleanups)
        self.x=x
        self.f=x.f
        ex=x.approve()
        self.assertEqual(ex["receipt"]["state"],"approved")
        ident={k:x.policy[k] for k in ("scope","source","operator_id")}
        self.policy={"format":POLICY,**ident,"execution_policy_digest":ex["receipt"]["policy_digest"],"profile_digest":x.work["profile_digest"],
            "previous_pin":self.f.pin,"input_sha256":self.f.policy["profiles"][0]["input_sha256"],
            "expected":_complete(_row(user="stand-teaching",bytes="711")),"expires_at_epoch":self.f.policy["expires_at_epoch"],
            "rollback_on_replay_failure":True}
        self.path=self.f.folder/"activation.json"

    def cli(self,*args,ok=True):
        p=subprocess.run([sys.executable,"-m","ares_core.stand_learning_activation","--root",str(self.f.root),"--runtime",str(self.f.binary),*args],capture_output=True,timeout=300)
        self.assertEqual(p.returncode,0 if ok else 1,p.stdout.decode())
        for x in (b"stand-teaching",b"private-blind",b"private-adaptive"):
            self.assertNotIn(x,p.stdout+p.stderr)
        return json.loads(p.stdout)

    def approve(self,yes=True):
        body,sha=wire(self.policy)
        self.path.write_bytes(body)
        self.path.chmod(0o600)
        args=["approve","--policy",str(self.path),"--sha256",sha]
        if yes:
            args.append("--approve-synthetic-activation-and-replay")
        return self.cli(*args,ok=yes)

    def assemble(self):
        r=self.x.cli("run","--max-ticks","32","--poll-seconds","1")["latest_recorded_status"]
        self.assertEqual(r["receipt"]["state"],"assembled",r)
        self.assertEqual(len(self.x.posts),20)
        self.target=r["receipt"]["bundle_pin"]
        self.assertEqual(self.cli("status")["active_pin"],self.f.pin)

    def test_explicit_approval_shadow_and_crash_fenced_cas_replay(self):
        self.assertFalse(self.cli("status")["enabled"])
        self.approve(False)
        self.assertTrue(self.approve()["enabled"])
        self.assertEqual(self.cli("tick")["receipt"]["state"],"approved")
        self.assemble()
        first=self.cli("tick")
        self.assertEqual(first["receipt"]["state"],"activating",first)
        intent=first["receipt"]
        with RuntimeStand.open(self.f.root,runtime_binary=self.f.binary) as stand:
            act=LearningActivation(stand);original=act._save
            def lose(v,**kw):
                if kw.get("state")=="replaying":raise Lost()
                return original(v,**kw)
            with patch.object(act,"_save",side_effect=lose),self.assertRaises(Lost):
                act.tick()
            self.assertEqual(stand.active_pin(),self.target)
            self.assertEqual(stand.bundles.activation_receipt(stand.scope,stand.source,intent["operations"]["activate"])["pin"],self.target)
        recovered=self.cli("tick")
        self.assertEqual(recovered["receipt"]["state"],"replaying",recovered)
        with RuntimeStand.open(self.f.root,runtime_binary=self.f.binary) as stand:
            act=LearningActivation(stand);original=act._save
            def lose(v,**kw):
                if kw.get("state")=="completed":raise Lost()
                return original(v,**kw)
            with patch.object(act,"_save",side_effect=lose),self.assertRaises(Lost):
                act.tick()
            self.assertEqual(stand.observation(intent["observation_id"])["attempt"],2)
        final=self.cli("tick")
        self.assertEqual(final["receipt"]["state"],"completed",final)
        self.assertEqual(final["receipt"]["operations"],intent["operations"])
        self.assertEqual(final["receipt"]["replay_proof"]["operation_id"],intent["operations"]["replay"])
        with RuntimeStand.open(self.f.root,runtime_binary=self.f.binary) as stand:
            hist=stand.flow.history(stand.scope,intent["observation_id"])
            self.assertEqual(len(hist),2);self.assertEqual(hist[-1]["outcome"],"complete")
            self.assertEqual(stand.ingest(str(uuid4()),0,self.f.raw)["outcome"],"complete")
        self.assertEqual(self.cli("tick")["receipt"],final["receipt"])
        self.assertEqual(len(self.x.posts),20)

    def test_shadow_expectation_mismatch_blocks_before_pointer(self):
        self.policy["expected"]["core"]["subject"]="independently-wrong"
        self.approve();self.assemble()
        r=self.cli("tick")
        self.assertEqual(r["receipt"]["state"],"blocked",r)
        self.assertEqual(r["receipt"]["reason"],"learning.activation_shadow_failed")
        self.assertEqual(r["active_pin"],self.f.pin)
        self.assertEqual(len(self.x.posts),20)

    def test_expired_actual_replay_material_rolls_back_only_our_target(self):
        self.approve();self.assemble()
        intent=self.cli("tick")["receipt"]
        self.assertEqual(intent["state"],"activating",intent)
        active=self.cli("tick");self.assertEqual(active["receipt"]["state"],"replaying",active)
        with RuntimeStand.open(self.f.root,runtime_binary=self.f.binary) as stand:
            act=LearningActivation(stand);obs=stand.observation(intent["observation_id"])
            # Actual RuntimeFlow expiry sweep under deterministic test clock.
            with patch.object(stand.flow,"_now",return_value=obs["expires"]+1):
                r=act.tick();self.assertEqual(r["receipt"]["state"],"rolling_back",r)
                self.assertEqual(stand.observation(intent["observation_id"])["availability"],"expired")
        final=self.cli("tick")
        self.assertEqual(final["receipt"]["state"],"rolled_back",final)
        self.assertEqual(final["active_pin"],self.f.pin)
        with RuntimeStand.open(self.f.root,runtime_binary=self.f.binary) as stand:
            receipt=stand.bundles.activation_receipt(stand.scope,stand.source,intent["operations"]["rollback"])
            self.assertEqual(receipt,{"kind":"rollback","expected_bundle_id":self.target["bundle_id"],"pin":self.f.pin})
            self.assertEqual(stand.observation(intent["observation_id"])["attempt"],1)
        self.assertEqual(len(self.x.posts),20)
