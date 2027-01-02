"""One-incident operator recovery, using the actual pinned Rust executable."""
import hashlib,json,sqlite3,subprocess,sys
from unittest import TestCase,skipUnless,mock
from ares_core.contracts import canonical_json
from ares_core.domains import baseline_record
from ares_core.f07_pilot import runtime_binary,RustRuntime
from ares_core.runtime_stream import StreamPool
from ares_core import runtime_stream as stream,runtime_stream_guard as guard
from ares_core.runtime_flow import RuntimeFlow,FlowBusy
from ares_core.stand_ingress import exclusive_ingress
from ares_core.stand_worker import StandWorker,WorkerLimits
from ares_core import stand_stream_recovery as recovery
import test_runtime_stream_quarantine as fixture

@skipUnless(sys.platform.startswith('linux') and runtime_binary(),'actual native stream required')
class StreamRecoveryTests(TestCase):
    setUp=fixture.StreamQuarantineTests.setUp
    write_policy=fixture.StreamQuarantineTests.write_policy
    owner=fixture.StreamQuarantineTests.owner
    ingress=fixture.StreamQuarantineTests.ingress
    approve=fixture.StreamQuarantineTests.approve
    config=fixture.StreamQuarantineTests.config
    daemon=fixture.StreamQuarantineTests.daemon
    new_pin=fixture.StreamQuarantineTests.new_pin
    def fault(self,upload=None):
        d=self.daemon();upload=upload or fixture.uid()
        with mock.patch.object(stream._Child,'request',return_value=[{'bad':'shape'}]):
            self.assertEqual(d.deliver([(upload,baseline_record().encode())])[0],503)
        with self.owner() as s:
            row=s.flow.db.execute('SELECT id FROM obs WHERE upload=?',(upload,)).fetchone()
            q=guard.quarantine(s.flow.db,canonical_json(s.scope),s.source)
        return upload,row['id'],q
    def approval(self,q):
        doc=recovery.inspect(self.root,self.bin,q[1])
        self.assertNotIn(q[0]['observation_id'],json.dumps(doc))
        return {**doc,'operation_id':fixture.uid(),'investigation_sha256':'a'*64,'decision':'resume_after_local_investigation'}
    def write(self,doc):
        path=self.folder/'recovery.json';b=canonical_json(doc);path.write_bytes(b);path.chmod(0o600)
        return path,hashlib.sha256(b).hexdigest()
    def recover(self,doc,*,approve=True,sha=None):
        path,digest=self.write(doc)
        return recovery.recover(self.root,self.bin,path,sha or digest,approve=approve)
    def test_owner_recovery_two_pins_and_same_pending_attempt(self):
        self.approve();upload,oid,q=self.fault();new=self.new_pin();doc=self.approval(q);marker=self.config()
        with self.assertRaisesRegex(guard.StreamGuardError,'recovery_approval'):self.recover(doc,approve=False)
        with self.assertRaisesRegex(guard.StreamGuardError,'recovery_approval'):self.recover(doc,sha='0'*64)
        for k,v in (('quarantine_digest','0'*64),('active_pin',self.old),('operator_id',fixture.uid()),('investigation_sha256','bad')):
            with self.assertRaises(guard.StreamGuardError):self.recover({**doc,k:v})
        with exclusive_ingress(self.root),self.assertRaisesRegex(Exception,'ingress.already_running'):self.recover(doc)
        with mock.patch.object(stream._Child,'request',return_value=[{'bad':'shape'}]),self.assertRaises(Exception):self.recover(doc)
        with mock.patch.object(RustRuntime,'gate',return_value={'passed':False}),self.assertRaises(Exception):self.recover(doc)
        with self.owner() as s:
            self.assertEqual(guard.quarantine(s.flow.db,canonical_json(s.scope),s.source),q)
            self.assertFalse(guard.table(s.flow.db,'runtime_stream_recovery'))
        path,sha=self.write(doc)
        cmd=[sys.executable,'-m','ares_core.stand_runtime_stream','--root',str(self.root),'--runtime',str(self.bin),'recover','--approval',str(path),'--approval-sha256',sha,'--approve-quarantine-recovery']
        output=subprocess.run(cmd,capture_output=True,timeout=60)
        self.assertEqual(output.returncode,0,output.stdout)
        result=json.loads(output.stdout)
        self.assertEqual((result['verified_pin_count'],result['control_count'],result['pending_at_clear'],result['resume']),(2,2*len(self.suite),True,'initial_worker'))
        self.assertNotIn(oid,output.stdout.decode());self.assertNotIn(baseline_record(),output.stdout.decode())
        self.assertEqual(self.config(),marker)
        with self.owner() as s:
            self.assertEqual(s.active_pin(),new)
            obs=s.observation(oid);self.assertEqual((obs['outcome'],obs['attempt'],obs['pin']),('received',1,self.old))
            self.assertEqual(s.flow.db.execute('SELECT count(*) FROM runtime_stream_recovery').fetchone()[0],1)
            for sql in ('UPDATE runtime_stream_recovery SET digest=digest','DELETE FROM runtime_stream_recovery'):
                with self.assertRaises(sqlite3.IntegrityError),s.flow._tx():s.flow.db.execute(sql)
        with mock.patch.object(RustRuntime,'evaluate',side_effect=AssertionError('cold fallback')):
            w=StandWorker(self.root,runtime_binary=self.bin).run(WorkerLimits(poll_seconds=1,cycles=1))
            self.assertEqual(w['recovered_initial_attempts_observed'],1)
            d=self.daemon();fresh=fixture.uid();self.assertEqual(d.deliver([(fresh,baseline_record().encode())])[0],200)
            again=self.recover(doc)
        self.assertTrue(again['historical_receipt']);self.assertEqual(again['recovery_receipt_digest'],result['recovery_receipt_digest'])
        with self.owner() as s:
            self.assertEqual((s.observation(oid)['outcome'],s.observation(oid)['pin'],s.observation(oid)['attempt']),('complete',self.old,1))
            fid=s.flow.db.execute('SELECT id FROM obs WHERE upload=?',(fresh,)).fetchone()[0]
            self.assertEqual(s.observation(fid)['pin'],new)
    def test_atomic_clear_crash_lost_response_and_new_incident(self):
        self.approve()
        with mock.patch.object(RuntimeFlow,'_now',return_value=1000):
            upload,oid,q=self.fault();doc=self.approval(q)
            with self.owner() as s,s.flow._tx():
                s.flow.db.execute("CREATE TRIGGER test_fail_clear BEFORE DELETE ON runtime_stream_quarantine BEGIN SELECT RAISE(ABORT,'test fault'); END")
            with self.assertRaises(sqlite3.IntegrityError):self.recover(doc)
            with self.owner() as s,s.flow._tx():
                self.assertEqual(guard.quarantine(s.flow.db,canonical_json(s.scope),s.source),q)
                self.assertFalse(guard.table(s.flow.db,'runtime_stream_recovery'));s.flow.db.execute('DROP TRIGGER test_fail_clear')
            with mock.patch.object(recovery,'_projection',side_effect=fixture.Lost),self.assertRaises(fixture.Lost):self.recover(doc)
            with mock.patch.object(recovery,'_controls',side_effect=AssertionError('repeat controls')):r=self.recover(doc)
            self.assertTrue(r['historical_receipt'])
            upload2,oid2,q2=self.fault(upload)
            self.assertEqual((upload2,oid2,q[0]['created_at_epoch']),(upload,oid,q2[0]['created_at_epoch']))
            self.assertNotEqual(q2[0]['incident_id'],q[0]['incident_id']);self.assertNotEqual(q2[1],q[1])
            with self.assertRaisesRegex(guard.StreamGuardError,'recovery_binding'):self.recover(doc)
            with self.assertRaisesRegex(guard.StreamGuardError,'recovery_conflict'):
                self.recover({**self.approval(q2),'operation_id':doc['operation_id']})
            self.assertFalse(self.recover(self.approval(q2))['quarantined'])
        with self.owner() as s:self.assertEqual(s.flow.db.execute('SELECT count(*) FROM runtime_stream_recovery').fetchone()[0],2)
    def test_expired_input_clears_pause_without_reconstruction(self):
        self.approve();_,oid,q=self.fault();doc=self.approval(q)
        with self.owner() as s:
            expires=s.observation(oid)['expires']
        with mock.patch.object(RuntimeFlow,'_now',return_value=expires+1):
            result=self.recover(doc);self.assertFalse(result['pending_at_clear']);self.assertEqual(result['resume'],'none_input_lost')
            with self.owner() as s:
                obs=s.observation(oid);self.assertEqual((obs['outcome'],obs['attempt'],obs['pin']),('lost',1,self.old))
                self.assertEqual(s.recover_initial(),0)
                self.assertIsNone(s.flow.db.execute('SELECT raw FROM obs WHERE id=?',(oid,)).fetchone()[0])
    def test_corrupt_pending_input_refuses_clear(self):
        self.approve();_,oid,q=self.fault();doc=self.approval(q)
        with self.owner() as s,s.flow._tx():s.flow.db.execute('UPDATE obs SET raw=? WHERE id=?',(b'bad',oid))
        with self.assertRaisesRegex(guard.StreamGuardError,'recovery_pending'):self.recover(doc)
        with self.owner() as s:
            self.assertEqual(guard.quarantine(s.flow.db,canonical_json(s.scope),s.source),q)
            self.assertFalse(guard.table(s.flow.db,'runtime_stream_recovery'))
    def test_legacy_receipt_and_owner_replay_resume_only(self):
        self.approve();raw=baseline_record()
        with self.owner() as s:
            initial=s.ingest(fixture.uid(),0,raw);oid=initial['observation_id'];op=fixture.uid()
            with mock.patch.object(stream._Child,'request',return_value=[{'bad':'shape'}]),self.assertRaises(FlowBusy):
                s.flow.replay(s.scope,oid,op,raw=raw)
            key=(canonical_json(s.scope),s.source);q=guard.quarantine(s.flow.db,*key)
            # Exact predecessor receipt shape: no occurrence UUID.
            legacy={k:v for k,v in q[0].items() if k!='incident_id'}
            from ares_core.contracts import content_digest
            with s.flow._tx():
                s.flow.db.execute('UPDATE runtime_stream_quarantine SET body=?,digest=? WHERE scope=? AND source=?',
                    (canonical_json(legacy),content_digest(legacy),*key))
            q=guard.quarantine(s.flow.db,*key)
        result=self.recover(self.approval(q));self.assertEqual(result['resume'],'owner_replay_only')
        with self.owner() as s:
            self.assertEqual(s.recover_initial(),0)
            obs=s.observation(oid);self.assertEqual((obs['outcome'],obs['attempt'],obs['pin']),('received',2,self.old))
            done=s.flow.replay(s.scope,oid,op,raw=raw)
            self.assertEqual((done['outcome'],done['attempt'],done['pin']),('complete',2,self.old))
