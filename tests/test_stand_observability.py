"""Read-only observed operational state against actual Rust and local F04."""
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
import hashlib,json,sqlite3,sys,subprocess,unittest
from uuid import uuid4
from ares_core.domains import SOURCE,baseline_record,demo_record,baseline_rules
from ares_core.f07_pilot import runtime_binary
from ares_core.runtime_stand import RuntimeStand,StandError,_DEFAULT
from ares_core.runtime_flow import RuntimeFlow
from ares_core.stand_observability import snapshot,prometheus,ObservationError
from ares_core.gateway import ProviderResult
from ares_core.research_reconcile import TaskPlan
from test_gateway import Harness,protected,money
import test_runtime_stand as support
def uid():return str(uuid4())
def hashes(root):return {n:hashlib.sha256((root/n).read_bytes()).hexdigest() for n in ("runtime.db","state.db","bundles.db")}

@unittest.skipUnless(runtime_binary(),"actual Rust Runtime required")
class ObservationTests(unittest.TestCase):
    def test_empty_cli_and_wal_no_side_effects(self):
        with TemporaryDirectory() as work:
            root=Path(work)/"stand"
            with RuntimeStand.create(root,SOURCE,demo_profile=True):
                with self.assertRaisesRegex(StandError,"stand.busy"):snapshot(root)
            before=hashes(root);files={p.name for p in root.iterdir() if not p.name.endswith(("-wal","-shm"))};r=snapshot(root)
            self.assertEqual(r["runtime"]["accepted_observations"],0);self.assertIsNone(r["runtime"]["refused_deliveries"])
            self.assertFalse(r["model_accounting"]["available"]);self.assertEqual(r["bundle"]["readiness"],"no_active_bundle")
            cmd=[sys.executable,"-m","ares_core.runtime_stand","--root",str(root),"observe","--format","prometheus"]
            text=subprocess.run(cmd,check=True,capture_output=True,text=True).stdout
            self.assertIn("ares_runtime_accepted_observations 0",text);self.assertIn("ares_model_accounting_available 0",text)
            self.assertNotIn("ares_model_actual_input_tokens ",text);self.assertEqual(hashes(root),before)
            self.assertEqual({p.name for p in root.iterdir() if not p.name.endswith(("-wal","-shm"))},files)
            db=sqlite3.connect(root/"runtime.db")
            try:
                db.execute("PRAGMA journal_mode=WAL");db.execute("CREATE TABLE fault_fixture(x)");db.execute("INSERT INTO fault_fixture VALUES(1)");db.commit()
                self.assertGreater((root/"runtime.db-wal").stat().st_size,0)
                bytes_before={p.name:p.read_bytes() for p in root.iterdir() if p.is_file() and not p.name.endswith("-shm")}
                observed=snapshot(root);self.assertEqual(observed["runtime"]["accepted_observations"],0)
                self.assertEqual({p.name:p.read_bytes() for p in root.iterdir() if p.is_file() and not p.name.endswith("-shm")},bytes_before)
            finally:db.close()
    def test_actual_native_scope_buffer_feedback_export(self):
        with TemporaryDirectory() as work:
            root=Path(work)/"stand";policy=replace(_DEFAULT,ttl_seconds=30)
            with RuntimeStand.create(root,SOURCE,policy=policy) as stand:
                pin,suite=support.provision(stand);stand.flow.clock=lambda:100;upload=uid();private="SENSITIVE_LOCAL_FIXTURE"
                known=stand.ingest(upload,0,baseline_record(user=private));stand.ingest(upload,0,baseline_record(user=private))
                stand.ingest(upload,1,demo_record(user=private));[sig]=stand.collect()
                stand.flow.intake(stand.scope,SOURCE,upload,2,baseline_record(user=private))
                stand.ingest(upload,3,demo_record(user=private,bytes="48"));stand.flow.prepare_output(stand.scope,SOURCE,uid());stand.export(uid())
                foreign={**stand.scope,"environment_id":uid()}
                other_suite=[{**x,"scope":foreign,"observation_id":uid()} for x in suite]
                frozen=stand.bundles.freeze_examples(foreign,SOURCE,other_suite)
                other=stand.bundles.admit(foreign,SOURCE,baseline_rules(),frozen)
                stand.bundles.activate(foreign,SOURCE,other["bundle_id"],None,uid())
                def evaluate(p,raw,sc,source,obs):return stand.runtime.evaluate(stand.bundles.artifact(p),[{"scope":sc,"source":source,"observation_id":obs,"raw":raw}])[0]
                with RuntimeFlow(root/"runtime.db",root/"events",stand.bundles.pin,evaluate,policy=policy,clock=lambda:100) as flow:
                    self.assertEqual(flow.ingest(foreign,SOURCE,uid(),0,baseline_record())["outcome"],"complete")
                stand.store.session(foreign,uid()).create_task(uid(),owner_domain="parser",kind="research_parser",operation_id=uid())
                task=stand.reconciler.related_task(sig["feedback_ref"]["entity"]["id"],"parser",TaskPlan("research_parser"))
                task=stand.session.transition_task(task["task_id"],"READY",expected_revision=task["revision"],operation_id=uid())
                task=stand.session.start_attempt(task["task_id"],uid(),expected_revision=task["revision"],operation_id=uid())
                stand.session.transition_task(task["task_id"],"BLOCKED",expected_revision=task["revision"],epoch=task["current_epoch"],operation_id=uid(),reason_code=private)
                scope=stand.scope
            before=hashes(root);r=snapshot(root,now=131);runtime=r["runtime"]
            self.assertEqual((runtime["accepted_observations"],runtime["accepted_duplicate_deliveries"]),(4,1))
            self.assertEqual(runtime["latest_outcomes"]["unknown_format"],2)
            self.assertEqual(runtime["buffer"]["physically_retained_count"],3);self.assertEqual(runtime["buffer"]["expired_unswept_count"],3)
            self.assertEqual(runtime["buffer"]["recoverable_by_retention_count"],0);self.assertEqual(runtime["availability"]["expired"],0)
            self.assertEqual(runtime["export"]["confirmed_current_interpretations"],1);self.assertEqual(r["feedback"]["unconsumed_failure_journal_entries"],1)
            self.assertEqual(r["control"]["task_states"]["BLOCKED"],1);self.assertEqual(r["control"]["task_states"]["REQUESTED"],0)
            self.assertEqual(r["control"]["waiting_or_terminal_failure_reasons"],{"other":1})
            self.assertEqual(r["bundle"]["readiness"],"local_metadata_consistent");self.assertEqual(r["bundle"]["admitted_records"],1)
            for val in (private,scope["tenant_id"],pin["bundle_id"],known["observation_id"],SOURCE):self.assertNotIn(val,prometheus(r))
            self.assertNotIn(private,json.dumps(r));self.assertNotIn(foreign["environment_id"],json.dumps(r));self.assertEqual(hashes(root),before)
            with RuntimeStand.open(root) as stand:stand.flow.clock=lambda:131;self.assertEqual(stand.status()["runtime"]["availability"]["expired"],3)
    def test_actual_f04_settled_and_late_unknown(self):
        with TemporaryDirectory() as work:
            root=Path(work)/"stand"
            with RuntimeStand.create(root,SOURCE,demo_profile=True) as stand:
                h=Harness(stand.store,scope=stand.scope,principal=stand.operator_id)
                a,r=h.request();h.gw.invoke(r,admission_id=a["admission_id"])
                b,unknown=h.request();h.gw.reserve(unknown,admission_id=b["admission_id"]);h.gw.dispatch(unknown,admission_id=b["admission_id"]);h.gw.mark_unknown(unknown.call_id)
                foreign=Harness(stand.store);a2,r2=foreign.request();foreign.gw.invoke(r2,admission_id=a2["admission_id"])
            before=hashes(root);result=snapshot(root,now=int(h.clock().timestamp()));m=result["model_accounting"]
            self.assertEqual(m["calls"],2);self.assertEqual(m["call_states"]["unknown"],1);self.assertEqual(m["known_settled_input_tokens"],3)
            self.assertIsNone(m["actual_input_tokens"]);self.assertEqual(m["outstanding_reserved_input_tokens"],8)
            self.assertEqual(m["costs_by_payer_currency"],[{"payer":"ares","currency":"USD","known_settled":"0.00001","outstanding_max_reserved":"0.05","actual":None}])
            self.assertEqual(result["control"]["effects"]["UNKNOWN"],1);self.assertEqual(hashes(root),before)
            with RuntimeStand.open(root) as stand:
                follow=Harness(stand.store,scope=stand.scope,principal=stand.operator_id,clock=h.clock,policy=False)
                follow.gw.reconcile(unknown.call_id,result=ProviderResult(protected(stand.scope),4,1,money("0.000012")))
            final=snapshot(root,now=int(h.clock().timestamp()))["model_accounting"]
            self.assertTrue(final["accounting_complete"]);self.assertEqual(final["actual_input_tokens"],7)
    def test_bad_active_record_and_executable(self):
        with TemporaryDirectory() as work:
            root=Path(work)/"stand"
            with RuntimeStand.create(root,SOURCE,demo_profile=True) as stand:support.provision(stand)
            fake=Path(work)/"fake";fake.write_bytes(b"wrong");fake.chmod(0o700)
            self.assertEqual(snapshot(root,runtime_binary=fake)["bundle"]["readiness"],"binary_mismatch")
            with sqlite3.connect(root/"bundles.db") as db:db.execute("UPDATE bundles SET digest=?",("0"*64,))
            before=hashes(root);self.assertEqual(snapshot(root)["bundle"]["readiness"],"active_record_integrity_failed");self.assertEqual(hashes(root),before)
