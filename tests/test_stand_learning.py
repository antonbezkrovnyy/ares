import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless
from unittest.mock import patch
from uuid import uuid4

from ares_core.contracts import canonical_json, load_json
from ares_core.domains import SOURCE
from ares_core.f07_pilot import runtime_binary
from ares_core.runtime_stand import RuntimeStand
from ares_core.stand_learning import DYNAMIC, POLICY, LearningJournal
from ares_core.stand_research import StandResearch
from test_stand_research import prepare


def uid():
    return str(uuid4())


def wire(v):
    body=canonical_json(v)
    return body,hashlib.sha256(body).hexdigest()


@skipUnless(runtime_binary() is not None,"actual compiled Rust required")
class LearningTests(TestCase):
    def setUp(self):
        temp=TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder=Path(temp.name)
        self.root=self.folder/"stand"
        self.binary=runtime_binary()

    def cli(self,*args):
        p=subprocess.run([sys.executable,"-m","ares_core.stand_learning","--root",str(self.root),"--runtime",str(self.binary),*args],
                         capture_output=True,text=True,timeout=60)
        self.assertEqual(p.returncode,0,p.stdout+p.stderr)
        return json.loads(p.stdout)

    def fixture(self,classification="synthetic_fixture",max_decisions=32,*,postgres_schema=None):
        with RuntimeStand.create(self.root,SOURCE,demo_profile=True,runtime_binary=self.binary) as stand:
            if postgres_schema is not None:
                from ares_core.stand_knowledge_backend import configure_postgres
                self.assertEqual(configure_postgres(stand,postgres_schema)["state"],"active")
            with StandResearch(stand) as svc:
                _,unknown,raw,pin,docs=prepare(stand,svc,do_prepare=False,ingress_class=classification)
            plan=load_json(docs[0])
            suite=load_json(docs[2])
            self.unknown=unknown
            self.raw=raw
            self.pin=pin
            self.policy={"format":POLICY,"scope":stand.scope,"source":SOURCE,"operator_id":stand.operator_id,
                "expires_at_epoch":int(time.time())+600,"max_decisions":max_decisions,
                "profiles":[{"input_sha256":plan["input_sha256"],"runtime_pin":pin,
                            "plan_template":{k:v for k,v in plan.items() if k not in DYNAMIC},"suite":suite}]}
        self.body,self.sha=wire(self.policy)
        self.path=self.folder/"learning.json"
        self.path.write_bytes(self.body)
        self.path.chmod(0o600)

    def approve(self):
        return self.cli("approve","--policy",str(self.path),"--sha256",self.sha,"--approve-synthetic-plans")

    def assert_no_provider_effect(self,stand):
        with stand.session.atomic() as db:
            table=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='f04_call'").fetchone()
            self.assertTrue(not table or db.execute("SELECT count(*) FROM f04_call").fetchone()[0]==0)
        self.assertEqual(stand.active_pin(),self.pin)

    def test_exact_synthetic_unknown_prepares_one_durable_task_and_reopens(self):
        self.fixture()
        self.assertFalse(self.cli("tick")["enabled"])
        self.approve()
        first=self.cli("run","--cycles","1")["latest_recorded_status"]
        self.assertEqual(first["queue_states"]["prepared"],1,first)
        row=first["recent_work"][0]
        second=self.cli("tick")
        self.assertEqual(second["recent_work"],[row])
        with RuntimeStand.open(self.root,runtime_binary=self.binary) as stand,StandResearch(stand) as svc:
            case=svc.status(row["feedback_ref"]["entity"]["id"])
            self.assertEqual((case["task_id"],case["task_state"],case["run"]),(row["task_id"],"REQUESTED",None))
            self.assert_no_provider_effect(stand)
            stand.ingest(uid(),0,self.raw)
        third=self.cli("tick")
        self.assertEqual(third["queue_states"]["prepared"],1)
        self.assertEqual(third["recent_work"],[row])
        self.assertTrue(self.cli("revoke","--approve")["revoked"])
        self.assertFalse(self.approve()["enabled"])
        self.assertFalse(self.cli("tick")["enabled"])

    def test_same_bytes_without_fixture_approval_never_become_synthetic(self):
        self.fixture(classification=None)
        self.approve()
        r=self.cli("tick")
        self.assertEqual(r["queue_states"]["awaiting_evidence"],1,r)
        self.assertEqual(r["recent_work"][0]["reason"],"synthetic_origin_required")
        with RuntimeStand.open(self.root,runtime_binary=self.binary) as stand:
            self.assertEqual(stand.feedback(self.unknown["observation_id"],1)["status"],"awaiting_plan")
            self.assert_no_provider_effect(stand)

    def test_no_exact_profile_remains_unplanned(self):
        self.fixture()
        self.approve()
        with RuntimeStand.open(self.root,runtime_binary=self.binary) as stand:
            other=stand.ingest(uid(),0,"new unrelated unrecognized synthetic bytes")
            self.assertEqual(other["outcome"],"unknown_format")
        r=self.cli("tick")
        self.assertEqual(r["queue_states"]["prepared"],1,r)
        self.assertEqual(r["queue_states"]["awaiting_evidence"],1,r)
        self.assertTrue(any(x["reason"]=="no_exact_profile" and x["task_id"] is None for x in r["recent_work"]))
        with RuntimeStand.open(self.root,runtime_binary=self.binary) as stand:
            self.assertEqual(stand.feedback(other["observation_id"],1)["status"],"awaiting_plan")
            self.assert_no_provider_effect(stand)

    def test_lost_prepare_receipt_reopens_same_task(self):
        self.fixture()
        self.approve()
        with RuntimeStand.open(self.root,runtime_binary=self.binary) as stand:
            j=LearningJournal(stand)
            original=j._update
            def lose(work,state,reason,**changes):
                if state=="prepared":
                    raise KeyboardInterrupt
                return original(work,state,reason,**changes)
            with patch.object(j,"_update",side_effect=lose),self.assertRaises(KeyboardInterrupt):
                j.tick()
            case=stand.feedback(self.unknown["observation_id"],1)
            self.assertEqual(case["status"],"open")
            task_id=case["task_ref"]["id"]
            self.assert_no_provider_effect(stand)
        r=self.cli("tick")
        self.assertEqual(r["queue_states"]["prepared"],1,r)
        self.assertEqual(r["recent_work"][0]["task_id"],task_id)
        self.assertEqual(self.cli("tick")["recent_work"],r["recent_work"])

    def test_capacity_is_explicit_and_never_skips_pending_page(self):
        self.fixture(max_decisions=1)
        self.approve()
        first=self.cli("tick")
        self.assertTrue(first["capacity_reached"])
        with RuntimeStand.open(self.root,runtime_binary=self.binary) as stand:
            other=stand.ingest(uid(),0,"new unrelated unrecognized synthetic bytes")
            self.assertEqual(other["outcome"],"unknown_format")
        r=self.cli("tick")
        self.assertEqual(r["cursor"],first["cursor"])
        self.assertTrue(r["capacity_reached"])
        with RuntimeStand.open(self.root,runtime_binary=self.binary) as stand:
            self.assertEqual(stand.feedback(other["observation_id"],1)["status"],"awaiting_plan")
            self.assert_no_provider_effect(stand)
