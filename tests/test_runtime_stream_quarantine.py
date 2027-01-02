"""Actual native stream, owner policy, durable F07 quarantine and independent worker."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest import TestCase,skipUnless,mock
from uuid import uuid4

from ares_core.contracts import canonical_json
from ares_core.domains import SOURCE,baseline_record,baseline_rules
from ares_core.f07_pilot import runtime_binary,RustRuntime
from ares_core.runtime_flow import RuntimeFlow,FlowBusy
from ares_core.runtime_ingress_stand import RuntimeIngressStand
from ares_core.runtime_stand import RuntimeStand,CONFIG
from ares_core.runtime_stream import StreamPool
from ares_core import runtime_stream as stream
from ares_core import runtime_stream_guard as guard
from ares_core.stand_runtime_stream import enable
from ares_core.stand_ingress import VectorIngress,exclusive_ingress
from ares_core.stand_worker import StandWorker,WorkerLimits,WorkerJournal
from test_runtime_stand import provision


def uid():return str(uuid4())


class Lost(BaseException):pass


@skipUnless(sys.platform.startswith('linux') and runtime_binary(),'actual native stream required')
class StreamQuarantineTests(TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.folder=Path(tmp.name)
        self.root=self.folder/'stand';self.bin=runtime_binary()
        with RuntimeStand.create(self.root,SOURCE,demo_profile=True,runtime_binary=self.bin) as owner:
            self.old,self.suite=provision(owner);self.scope=owner.scope
            self.policy={'format':guard.FORMAT,'scope':owner.scope,'source':owner.source,
                         'operator_id':owner.operator_id,'runtime_sha256':owner.runtime_sha256,
                         'policy':{'max_cached_bundles':2,'idle_ms':30000,'request_ms':3000,
                                   'shutdown_ms':1000,'max_requests_per_child':16}}
        self.path=self.folder/'stream.json';self.write_policy(self.policy)
    def write_policy(self,doc):
        raw=canonical_json(doc);self.path.write_bytes(raw);self.path.chmod(0o600)
        self.sha=hashlib.sha256(raw).hexdigest()
    def owner(self):return RuntimeStand.open(self.root,runtime_binary=self.bin)
    def ingress(self):return RuntimeIngressStand.open(self.root,runtime_binary=self.bin,busy_timeout_seconds=.1)
    def approve(self):return enable(self.root,self.bin,self.path,self.sha,approve=True)
    def config(self):return json.loads((self.root/CONFIG).read_bytes())
    def daemon(self):
        d=VectorIngress(self.root,binary=self.bin,source=SOURCE,bind='127.0.0.1',port=0,batch_rows=4,
                        idle_seconds=10,poll_seconds=.1,approved=True,emit=lambda _:None)
        self.assertTrue(d.preflight())
        self.addCleanup(d.stream_pool.close)
        return d
    def new_pin(self):
        with self.owner() as s:
            new=s.admit_native(baseline_rules(),self.suite,self.old['bundle_id'])
            s.activate_native(new['bundle_id'],self.old['bundle_id'],uid());return new
    def test_cold_default_and_owner_enable_explicit_authorization(self):
        self.assertNotIn('runtime_stream',self.config())
        with self.owner() as s:
            self.assertEqual(s.ingest(uid(),0,baseline_record())['outcome'],'complete')
            self.assertEqual(s.flow.stream_quarantine_status(s.scope,s.source),{'mode':'cold','quarantined':False})
        with self.assertRaisesRegex(guard.StreamGuardError,'approval_required'):
            enable(self.root,self.bin,self.path,self.sha,approve=False)
        with self.assertRaisesRegex(guard.StreamGuardError,'policy_digest'):
            enable(self.root,self.bin,self.path,'0'*64,approve=True)
        other={**self.policy,'operator_id':uid()};self.write_policy(other)
        with self.assertRaisesRegex(guard.StreamGuardError,'scope_denied'):self.approve()
        self.write_policy(self.policy)
        with exclusive_ingress(self.root):
            with self.assertRaisesRegex(Exception,'ingress.already_running'):self.approve()
        self.assertNotIn('runtime_stream',self.config())
        self.assertEqual(self.approve()['mode'],'prepared_stream')
        self.assertEqual(self.approve()['mode'],'prepared_stream')
        with self.owner() as s:self.assertFalse(s.flow.stream_quarantine_status(s.scope,s.source)['quarantined'])
    def test_marker_first_crash_old_and_new_paths_closed_exact_repair(self):
        actual=guard.configure
        def crash(flow,marker,*,apply=True):
            if apply:raise Lost()
            return actual(flow,marker,apply=apply)
        with mock.patch.object(guard,'configure',side_effect=crash),self.assertRaises(Lost):self.approve()
        marker=self.config()['runtime_stream']
        self.assertEqual(marker['policy_sha256'],self.sha)
        # Exact pre-stream config key predicate is false; older supported
        # launchers reject this marker before opening their runtime DB.
        old_keys={'format','scope','source','operator_id','policy','runtime_sha256'}
        self.assertNotEqual(set(self.config()),old_keys)
        with self.assertRaisesRegex(guard.StreamGuardError,'runtime.stream_mode_mismatch'):self.owner()
        with self.assertRaisesRegex(guard.StreamGuardError,'runtime.stream_mode_mismatch'):self.ingress()
        self.write_policy({**self.policy,'policy':{**self.policy['policy'],'idle_ms':30001}})
        with self.assertRaisesRegex(guard.StreamGuardError,'runtime.stream_mode_conflict'):self.approve()
        self.write_policy(self.policy)
        self.assertEqual(self.approve()['mode'],'prepared_stream')
        self.assertEqual(self.config()['runtime_stream'],marker)
        with self.owner() as s:
            args=(self.root/'runtime.db',self.root/'events',s.bundles.pin,
                  mock.Mock(side_effect=AssertionError('cold evaluator')))
            with self.assertRaisesRegex(guard.StreamGuardError,'runtime.stream_mode_required'):
                RuntimeFlow.open_existing(*args,policy=s.policy,busy_timeout_seconds=.1)
    def test_actual_ingress_warm_pin_transport_loss_independent_stream_worker(self):
        # Even a direct F07 attachment opened cold before the marker cannot
        # evaluate this source after its DB mode has been committed.
        with self.owner() as s:
            policy=s.policy;pin_provider=s.bundles.pin
        cold=RuntimeFlow.open_existing(self.root/'runtime.db',self.root/'events',pin_provider,
             mock.Mock(side_effect=AssertionError('cold fallback')),policy=policy,busy_timeout_seconds=.1)
        self.addCleanup(cold.close)
        self.approve();d=self.daemon()
        known=uid();raw=baseline_record().encode()
        with mock.patch.object(RustRuntime,'evaluate',side_effect=AssertionError('cold fallback')):
            self.assertEqual(d.deliver([(known,raw)])[0],200)
            self.assertEqual(d.stream_pool.status()['counters']['starts'],1)
            lost=uid();actual=stream._write_exact;calls=[]
            def kill(fd,data,deadline):
                actual(fd,data,deadline);calls.append(1)
                if len(calls)==1:
                    child=next(iter(d.stream_pool.children.values()))[1]
                    child.proc.kill();child.proc.wait(timeout=2)
            with mock.patch.object(stream,'_write_exact',side_effect=kill):
                self.assertEqual(d.deliver([(lost,raw)])[0],503)
            with self.ingress() as s:
                row=s.flow.db.execute('SELECT id,outcome,active_attempt FROM obs WHERE upload=?',(lost,)).fetchone()
                oid=row['id'];self.assertEqual((row['outcome'],row['active_attempt']),('received',1))
                self.assertFalse(s.flow.stream_quarantine_status(s.scope,s.source)['quarantined'])
            with self.assertRaisesRegex(FlowBusy,'runtime.stream_mode_required'):cold.process(self.scope,oid)
            new=self.new_pin()
            w=StandWorker(self.root,runtime_binary=self.bin).run(WorkerLimits(poll_seconds=1,cycles=1))
            self.assertEqual(w['recovered_initial_attempts_observed'],1)
            with self.owner() as s:
                old=s.observation(oid);self.assertEqual((old['pin'],old['outcome'],old['attempt']),(self.old,'complete',1))
            self.assertEqual(d.deliver([(lost,raw)])[0],200)
            fresh=uid();self.assertEqual(d.deliver([(fresh,raw)])[0],200)
            self.assertEqual(d.stream_pool.status()['counters']['starts'],2)
            with self.owner() as s:
                fid=s.flow.db.execute('SELECT id FROM obs WHERE upload=?',(fresh,)).fetchone()[0]
                self.assertEqual(s.observation(fid)['pin'],new)
    def test_protocol_fault_atomically_quarantines_all_paths_and_survives_restart(self):
        self.approve();d=self.daemon();raw=baseline_record().encode()
        terminal=uid();self.assertEqual(d.deliver([(terminal,raw)])[0],200)
        lost=uid()
        with mock.patch.object(stream._Child,'request',return_value=[{'bad':'shape'}]):
            code,report=d.deliver([(lost,raw)])
            self.assertEqual((code,report['reason']),(503,'runtime.stream_quarantined'))
        self.assertTrue(d.stream_pool.status()['poisoned'])
        # New owner and independent collector must not invoke even native
        # stream evaluation (or cold) while protocol/integrity-paused.
        with (mock.patch.object(StreamPool,'evaluate',side_effect=AssertionError('stream evaluator')),
              mock.patch.object(RustRuntime,'evaluate',side_effect=AssertionError('cold fallback'))):
            with self.owner() as s:
                row=s.flow.db.execute('SELECT id,outcome,active_attempt FROM obs WHERE upload=?',(lost,)).fetchone()
                oid=row['id'];self.assertEqual((row['outcome'],row['active_attempt']),('received',1))
                status=s.flow.stream_quarantine_status(s.scope,s.source);self.assertTrue(status['quarantined'])
                self.assertNotIn(oid,json.dumps(status));self.assertNotIn(lost,json.dumps(status))
                self.assertEqual(s.recover_initial(),0)
                with self.assertRaisesRegex(FlowBusy,'runtime.stream_quarantined'):
                    s._evaluate(self.old,baseline_record(),s.scope,s.source,oid)
                self.assertEqual(s.observation(oid)['pin'],self.old)
                self.assertEqual(s.flow.db.execute('SELECT count(*) FROM research_failures').fetchone()[0],0)
            with mock.patch.object(WorkerJournal,'candidates',side_effect=AssertionError('model dispatch')):
                w=StandWorker(self.root,runtime_binary=self.bin).run(WorkerLimits(poll_seconds=1,cycles=1))
                self.assertEqual((w['recovered_initial_attempts_observed'],w['jobs_started_observed']),(0,0))
            new=self.new_pin();self.assertNotEqual(new,self.old)
            # New independent daemon/attachment, not merely poisoned old pool.
            other=self.daemon();self.assertEqual(other.deliver([(terminal,raw)])[0],200)
            self.assertEqual(other.deliver([(lost,raw)])[0],503)
            self.assertEqual(other.deliver([(uid(),raw)])[0],503)
            with self.owner() as s:
                self.assertTrue(s.flow.stream_quarantine_status(s.scope,s.source)['quarantined'])
                self.assertEqual(s.flow.db.execute('SELECT count(*) FROM obs').fetchone()[0],2)
                self.assertEqual(s.observation(oid)['outcome'],'received')
                self.assertEqual(s.active_pin(),new)
    def test_quarantine_insert_rollback_keeps_stream_mode_no_cold_fallback(self):
        self.approve();d=self.daemon();raw=baseline_record().encode();lost=uid()
        actual=guard.record
        def crash(*args):
            actual(*args);raise Lost()
        with mock.patch.object(stream._Child,'request',return_value=[{'bad':'shape'}]),mock.patch.object(guard,'record',side_effect=crash):
            with self.assertRaises(Lost):d.deliver([(lost,raw)])
        with self.owner() as s:
            row=s.flow.db.execute('SELECT id,outcome FROM obs WHERE upload=?',(lost,)).fetchone()
            self.assertEqual(row['outcome'],'received')
            self.assertFalse(s.flow.stream_quarantine_status(s.scope,s.source)['quarantined'])
            self.assertEqual(s.observation(row['id'])['pin'],self.old)
        other=self.daemon()
        with mock.patch.object(RustRuntime,'evaluate',side_effect=AssertionError('cold fallback')),mock.patch.object(stream._Child,'request',return_value=[{'bad':'shape'}]):
            self.assertEqual(other.deliver([(lost,raw)])[0],503)
        with self.owner() as s:self.assertTrue(s.flow.stream_quarantine_status(s.scope,s.source)['quarantined'])

    def test_existing_approved_learning_supervisor_cannot_advance_when_quarantined(self):
        # Reuse actual supervised synthetic case and independently approved
        # policies; no execution or provider call yet.
        from test_stand_learning_supervisor import LearningSupervisorTests
        from ares_core.stand_learning_supervisor import LearningSupervisor
        f=LearningSupervisorTests("test_revoke_after_prepare_disables_descendant_authority")
        f.setUp();self.addCleanup(f.doCleanups)
        self.assertTrue(f.approve()["enabled"])
        root=f.f.root;binary=f.f.binary
        with RuntimeStand.open(root,runtime_binary=binary) as s:
            doc={'format':guard.FORMAT,'scope':s.scope,'source':s.source,'operator_id':s.operator_id,
                 'runtime_sha256':s.runtime_sha256,'policy':self.policy['policy']}
            prior=s.active_pin()
        path=self.folder/'learning-stream.json';b=canonical_json(doc);path.write_bytes(b);path.chmod(0o600)
        enable(root,binary,path,hashlib.sha256(b).hexdigest(),approve=True)
        with RuntimeStand.open(root,runtime_binary=binary) as s:
            with mock.patch.object(stream._Child,'request',return_value=[{'bad':'shape'}]),self.assertRaises(FlowBusy):
                s.ingest(uid(),0,baseline_record())
            sup=LearningSupervisor(s)
            self.assertEqual(sup.status()['phase'],'needs_review')
            self.assertTrue(sup.status()['operator_reconcile_required'])
            with (mock.patch.object(sup.learning,'tick',side_effect=AssertionError('admission')),
                  mock.patch.object(sup.execution,'tick',side_effect=AssertionError('execution')),
                  mock.patch.object(sup.activation,'tick',side_effect=AssertionError('activation'))):
                self.assertFalse(sup.tick()['enabled'])
            self.assertEqual(s.active_pin(),prior)
        self.assertEqual(f.x.posts,[])

    def test_actual_v2_http_daemon_uses_same_pool_and_marker_survives_horizon_upgrade(self):
        from ares_core.runtime_delivery_horizon import HorizonPolicy
        from ares_core.runtime_retention import RetirementPolicy
        from test_stand_delivery_horizon import event,now
        from test_stand_ingress import running,http,wire
        self.approve();marker=self.config()['runtime_stream']
        with self.owner() as s:
            horizon=HorizonPolicy(RetirementPolicy(s.scope,s.source,s.operator_id,2,64),300,5)
        path=self.folder/'horizon.json';b=canonical_json(horizon.body());path.write_bytes(b);path.chmod(0o600)
        cmd=[sys.executable,'-m','ares_core.stand_delivery_horizon','--root',str(self.root),
             '--runtime',str(self.bin),'--policy',str(path),'--policy-sha256',hashlib.sha256(b).hexdigest(),
             '--approve-v2-expiring-delivery-horizon','--approve-discard-unexported-complete']
        activated=subprocess.run(cmd,capture_output=True,timeout=15)
        self.assertEqual(activated.returncode,0,activated.stdout)
        self.assertEqual(self.config()['runtime_stream'],marker)
        with running(self.root,v2=True) as (port,logs):
            for raw in (baseline_record().encode(),b'PRIVATE_SYNTHETIC_STREAM_HTTP'):
                code,r=http(port,wire([event(now(),raw)]),path='/v2/events')
                self.assertEqual((code,r['new'],r['all_settled']),(200,1,True))
        self.assertNotIn(b'PRIVATE_SYNTHETIC_STREAM_HTTP',logs)
        stopped=[json.loads(line) for line in logs.splitlines() if json.loads(line).get('status')=='stopped'][-1]
        self.assertEqual(stopped['runtime_stream_pool']['counters']['starts'],1)
        self.assertEqual(stopped['runtime_stream_pool']['counters']['responses'],2)
        with self.owner() as s:
            self.assertEqual(s.status()['runtime_stream']['mode'],'prepared_stream')
            self.assertEqual(s.status()['runtime']['accepted'],2)

    def test_partial_worker_recovery_count_before_transport_loss(self):
        self.approve();raw=baseline_record()
        with self.owner() as s:
            a=s.flow.intake(s.scope,s.source,uid(),0,raw)
            b=s.flow.intake(s.scope,s.source,uid(),0,raw)
            actual=stream._write_exact;calls=[]
            def kill_second(fd,data,deadline):
                actual(fd,data,deadline);calls.append(1)
                if len(calls)==3:
                    child=next(iter(s.stream_pool.children.values()))[1]
                    child.proc.kill();child.proc.wait(timeout=2)
            with mock.patch.object(stream,'_write_exact',side_effect=kill_second):
                self.assertEqual(s.recover_initial(limit=2),1)
            self.assertTrue(s.flow.stream_recovery_deferred)
            self.assertEqual(s.observation(a['observation_id'])['outcome'],'complete')
            pending=s.observation(b['observation_id'])
            self.assertEqual((pending['outcome'],pending['pin']),('received',self.old))
            self.assertEqual(s.recover_initial(limit=2),1)
            self.assertFalse(s.flow.stream_recovery_deferred)
