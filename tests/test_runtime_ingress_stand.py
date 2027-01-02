import hashlib,json,subprocess,sys,time,unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from ares_core.bundle_registry import BundleError
from ares_core.contracts import canonical_json
from ares_core.domains import SOURCE,baseline_record,baseline_rules,demo_record,demo_rules,demo_examples,RuleSet
from ares_core.f07_pilot import runtime_binary
from ares_core.runtime_delivery_horizon import HorizonPolicy
from ares_core.runtime_retention import RetirementPolicy
from ares_core.runtime_flow import FlowBusy,FlowError
from ares_core.runtime_ingress_stand import RuntimeIngressStand
from ares_core.runtime_stand import RuntimeStand,StandError,_DEFAULT,HORIZON_FORMAT
from test_runtime_stand import provision,examples,uid
import test_stand_ingress as ingress
from test_stand_delivery_horizon import event,now

@unittest.skipUnless(runtime_binary(),'actual Rust runtime required')
class RuntimeIngressStandTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup);self.folder=Path(tmp.name);self.root=self.folder/'stand'
        self.binary=runtime_binary()
        with RuntimeStand.create(self.root,SOURCE,demo_profile=True,runtime_binary=self.binary) as owner:self.pin,self.suite=provision(owner)
    def open(self):return RuntimeIngressStand.open(self.root,runtime_binary=self.binary,busy_timeout_seconds=.1)
    def configure(self):
        with RuntimeStand.open(self.root,runtime_binary=self.binary) as s:policy=HorizonPolicy(RetirementPolicy(s.scope,s.source,s.operator_id,1,6),300,5)
        path=self.folder/'policy.json';path.write_bytes(canonical_json(policy.body()));path.chmod(0o600)
        return [sys.executable,'-m','ares_core.stand_delivery_horizon','--root',str(self.root),'--runtime',str(self.binary),'--policy',str(path),'--policy-sha256',hashlib.sha256(path.read_bytes()).hexdigest(),'--approve-v2-expiring-delivery-horizon','--approve-discard-unexported-complete']
    def test_existing_only_no_owner_db_and_no_creation(self):
        bundle=(self.root/'bundles.db').read_bytes()
        state=self.root/'state.db';hidden=self.root/'state.hidden';state.rename(hidden)
        try:
            with self.open() as p:
                self.assertEqual(p.ingest_bytes(uid(),0,baseline_record().encode())['outcome'],'complete')
                self.assertFalse(state.exists())
                self.assertFalse((self.root/'research').exists())
                self.assertEqual((self.root/'bundles.db').read_bytes(),bundle)
        finally:hidden.rename(state)
        runtime=self.root/'runtime.db';hidden=self.root/'runtime.hidden';runtime.rename(hidden)
        try:
            with self.assertRaises((FileNotFoundError,StandError,FlowError)):self.open()
            self.assertFalse(runtime.exists())
        finally:hidden.rename(runtime)
    def test_pending_initial_retains_old_pin_during_actual_activation(self):
        with RuntimeStand.open(self.root,runtime_binary=self.binary) as owner,self.open() as p:
            merged={k:baseline_rules().to_dict()[k]+demo_rules().to_dict()[k] for k in baseline_rules().to_dict()}
            suite=examples(owner,demo_examples,'mixed.json.')
            next(e for e in suite if e['id']=='mixed.json.trailing')['expected']={'outcome':'unknown_format','diagnostics':['parser.no_match']}
            new=owner.admit_native(RuleSet.from_dict(merged),self.suite+suite,self.pin['bundle_id'])
            raw=demo_record();delivery=uid();first=p.flow.intake(p.scope,p.source,delivery,0,raw)
            self.assertEqual((first['outcome'],first['pin']),('received',self.pin))
            owner.activate_native(new['bundle_id'],self.pin['bundle_id'],uid())
            resumed=p.ingest_bytes(delivery,0,raw.encode())
            self.assertTrue(resumed['duplicate']);self.assertEqual((resumed['observation_id'],resumed['attempt'],resumed['pin'],resumed['outcome']),(first['observation_id'],1,self.pin,'unknown_format'))
            fresh=p.ingest_bytes(uid(),0,raw.encode());self.assertEqual((fresh['pin'],fresh['outcome']),(new,'complete'))
            self.assertEqual(len(owner.collect()),1)
    def test_transient_artifact_error_keeps_pending_and_exact_retry(self):
        with self.open() as p:
            delivery=uid();raw=baseline_record().encode()
            with patch.object(p.bundles,'artifact',side_effect=BundleError('bundle.unavailable')):
                with self.assertRaises(FlowBusy):p.ingest_bytes(delivery,0,raw)
            first=p.flow.db.execute('SELECT id,outcome,active_attempt FROM obs WHERE upload=?',(delivery,)).fetchone()
            self.assertEqual((first['outcome'],first['active_attempt']),('received',1))
            result=p.ingest_bytes(delivery,0,raw)
            self.assertEqual((result['observation_id'],result['attempt'],result['outcome'],result['duplicate']),(first['id'],1,'complete',True))
    def test_v2_owner_lock_no_intake_stall_and_bounded_sqlite_writer_busy(self):
        cmd=self.configure();r=subprocess.run(cmd,capture_output=True,text=True,timeout=15);self.assertEqual(r.returncode,0,r.stdout)
        with RuntimeStand.open(self.root,runtime_binary=self.binary) as owner:
            # Start actual listener *after* obtaining owner lock; preflight must not wait.
            with ingress.running(self.root,v2=True) as (port,logs):
                a=event(now());code,report=ingress.http(port,ingress.wire([a]),path='/v2/events')
                self.assertEqual((code,report['new'],report['all_settled']),(200,1,True),report)
                b=event(now())
                with owner.flow._tx():
                    started=time.monotonic()
                    code,report=ingress.http(port,ingress.wire([b]),path='/v2/events')
                    self.assertLess(time.monotonic()-started,3.0)
                    self.assertEqual(code,503,report)
                code,report=ingress.http(port,ingress.wire([b]),path='/v2/events')
                self.assertEqual((code,report['new'],report['all_settled']),(200,1,True),report)
                self.assertEqual(owner.status()['runtime']['accepted'],2)
            self.assertIn(b'maintenance_deferred_owner_busy',logs)
    def test_live_listener_fences_delivery_horizon_upgrade(self):
        cmd=self.configure()
        with ingress.running(self.root) as (port,_):
            p=subprocess.run(cmd,capture_output=True,text=True,timeout=15)
            self.assertEqual(p.returncode,1,p.stdout)
            self.assertEqual(json.loads(p.stdout)['error'],'ingress.already_running')
            self.assertNotEqual(json.loads((self.root/'stand.json').read_text())['format'],HORIZON_FORMAT)
            self.assertEqual(ingress.http(port,ingress.wire([ingress.row(baseline_record().encode())]))[0],200)
        p=subprocess.run(cmd,capture_output=True,text=True,timeout=15);self.assertEqual(p.returncode,0,p.stdout)
    def test_same_content_config_inode_replacement_refused(self):
        config=self.root/'stand.json'
        with self.open() as p:
            replacement=self.root/'new-stand.json'
            replacement.write_bytes(config.read_bytes());replacement.chmod(0o600);replacement.replace(config)
            with self.assertRaisesRegex(StandError,'ingress.stand_identity_changed'):
                p.ingest_bytes(uid(),0,baseline_record().encode())
            self.assertEqual(p.flow.db.execute('SELECT count(*) FROM obs').fetchone()[0],0)
        with self.open() as p:
            self.assertEqual(p.ingest_bytes(uid(),0,baseline_record().encode())['outcome'],'complete')

    def test_v2_ingress_finishes_while_actual_local_model_response_is_held(self):
        import asyncio
        from concurrent.futures import ThreadPoolExecutor
        from threading import Event
        from ares_core.stand_research import StandResearch
        import test_stand_research as reference

        root=self.folder/'slow-stand'
        with RuntimeStand.create(root,SOURCE,demo_profile=True,runtime_binary=self.binary) as owner,StandResearch(owner) as svc:
            initial,unknown,_,old,_=reference.prepare(owner,svc,ingress_class='synthetic_fixture')
            policy=HorizonPolicy(RetirementPolicy(owner.scope,owner.source,owner.operator_id,300,32),600,5)
        path=self.folder/'slow-policy.json';path.write_bytes(canonical_json(policy.body()));path.chmod(0o600)
        cmd=[sys.executable,'-m','ares_core.stand_delivery_horizon','--root',str(root),'--runtime',str(self.binary),'--policy',str(path),
             '--policy-sha256',hashlib.sha256(path.read_bytes()).hexdigest(),'--approve-v2-expiring-delivery-horizon','--approve-discard-unexported-complete']
        activated=subprocess.run(cmd,capture_output=True,text=True,timeout=15);self.assertEqual(activated.returncode,0,activated.stdout)
        entered=Event();release=Event()
        with reference.peer() as server,ThreadPoolExecutor(max_workers=1) as pool:
            handler=server.RequestHandlerClass
            original=handler.do_POST
            def held_response(request):
                if not entered.is_set():
                    entered.set()
                    if not release.wait(12):
                        request.send_error(503);return
                original(request)
            def run_research():
                with RuntimeStand.open(root,runtime_binary=self.binary) as owner,StandResearch(owner) as svc:
                    return asyncio.run(svc.run(initial['case_id'],reference.route(server),authorize_route=True))
            with patch.object(handler,'do_POST',held_response):
                job=pool.submit(run_research)
                try:
                    self.assertTrue(entered.wait(10),'local HTTP provider request did not begin')
                    self.assertFalse(job.done())
                    with self.assertRaisesRegex(StandError,'stand.busy'):
                        RuntimeStand.open(root,runtime_binary=self.binary)
                    with ingress.running(root,v2=True) as (port,logs):
                        row=event(now())
                        started=time.monotonic()
                        code,report=ingress.http(port,ingress.wire([row]),path='/v2/events')
                        self.assertLess(time.monotonic()-started,5.0)
                        self.assertEqual((code,report['new'],report['all_settled'],report['outcomes']),(200,1,True,{'complete':1}),report)
                        self.assertFalse(job.done(),'model request finished before the ingress receipt')
                        self.assertFalse(release.is_set())
                        self.assertEqual(server.calls,[]) # provider has not responded at all
                    self.assertIn(b'maintenance_deferred_owner_busy',logs)
                finally:
                    release.set()
                result=job.result(timeout=30)
            self.assertEqual(result['task_state'],'SUCCEEDED')
            self.assertEqual(len(server.calls),4)
            self.assertEqual(server.errors,[])
        with RuntimeStand.open(root,runtime_binary=self.binary) as owner:
            self.assertEqual(owner.active_pin(),old)
            self.assertEqual(owner.observation(unknown['observation_id'])['outcome'],'unknown_format')
            self.assertEqual(owner.status()['runtime']['accepted'],3)

    def test_existing_only_refuses_missing_schema_without_repair(self):
        import sqlite3
        with sqlite3.connect(self.root/'runtime.db') as db:
            db.execute('DROP TRIGGER research_failure_insert')
        with self.assertRaisesRegex(FlowError,'runtime.not_provisioned'):
            self.open()
        with sqlite3.connect(self.root/'runtime.db') as db:
            self.assertIsNone(db.execute("SELECT 1 FROM sqlite_master WHERE name='research_failure_insert'").fetchone())

    def test_listener_refuses_same_content_bundle_and_runtime_inode_replacements(self):
        from shutil import copyfile
        for filename in ('bundles.db','runtime.db'):
            with self.subTest(filename=filename),ingress.running(self.root) as (port,_):
                # Existing-only preflight pins the actual DB files, not just
                # their public identity or contents.
                target=self.root/filename
                replacement=self.root/(filename+'.replacement')
                copyfile(target,replacement);replacement.chmod(0o600);replacement.replace(target)
                code,report=ingress.http(port,ingress.wire([ingress.row(baseline_record().encode())]))
                self.assertEqual((code,report['durable_accepted'],report['all_durable']),(503,0,False),report)
            with self.open() as p:
                self.assertEqual(p.flow.db.execute('SELECT count(*) FROM obs').fetchone()[0],0)
        with ingress.running(self.root) as (port,_):
            self.assertEqual(ingress.http(port,ingress.wire([ingress.row(baseline_record().encode())]))[0],200)

    def test_v2_existing_projection_refusal_preserved_during_owner_lock(self):
        cmd=self.configure();r=subprocess.run(cmd,capture_output=True,text=True,timeout=15);self.assertEqual(r.returncode,0,r.stdout)
        with RuntimeStand.open(self.root,runtime_binary=self.binary) as owner:
            # Existing projection history is a permanent maintenance refusal;
            # concurrent ingress must not retire it or bypass the refusal.
            path=self.root/'projections.db';path.touch(mode=0o600)
            with ingress.running(self.root,v2=True) as (port,_):
                code,report=ingress.http(port,ingress.wire([event(now())]),path='/v2/events')
                self.assertEqual((code,report['reason'],report['durable_accepted']),(503,'retirement.projection_journal_present',0),report)
                self.assertEqual(owner.status()['runtime']['accepted'],0)
