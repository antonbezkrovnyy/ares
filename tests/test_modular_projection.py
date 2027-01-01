"""Real Rust mixed events, exact projection retention and crash readback."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import hashlib,json,unittest
from uuid import uuid4
from ares_core.contracts import canonical_json,load_json
from ares_core.domains import SOURCE,baseline_record,demo_record
from ares_core.f07_pilot import runtime_binary
from ares_core.projection import LocalProjectionSink,ProjectionPolicy,ProjectionService,ProjectionError
from ares_core.runtime_flow import FlowError
from ares_core.runtime_stand import RuntimeStand
from test_multimodule_reconcile import combined_native,suites
def uid():return str(uuid4())
class Crash(BaseException):pass
class LosingSink:
    def __init__(self,sink,when="first",crash=False):
        self.sink=sink;self.scope=sink.scope;self.source=sink.source;self.destination_id=sink.destination_id
        self.when=when;self.crash=crash;self.puts=[];self.lost=False
    def read(self,*a):return self.sink.read(*a)
    def delete_exact(self,*a):return self.sink.delete_exact(*a)
    def put_once(self,key,body):
        self.puts.append(key);self.sink.put_once(key,body)
        if not self.lost and (self.when=="first" or key.endswith("-manifest.json")):
            self.lost=True
            if self.crash:raise Crash()
            raise OSError("lost ack")

@unittest.skipUnless(runtime_binary(),"actual Rust Runtime required")
class ModularProjectionTests(unittest.TestCase):
    def setUp(self):
        t=TemporaryDirectory();self.addCleanup(t.cleanup);self.root=Path(t.name)/"stand";self.out=Path(t.name)/"sink"
        self.policy=ProjectionPolicy(20,16,1024*1024,8)
    def make(self,many=True):
        stand=RuntimeStand.create(self.root,SOURCE,demo_profile=True);old,new=suites(stand.scope)
        pin=stand.admit_native(combined_native(),old+new);stand.activate_native(pin["bundle_id"],None,uid());stand.flow.clock=lambda:100
        raw=baseline_record(user="PRIVATE_TYPED_VALUE");upload=uid();known=stand.ingest(upload,0,raw);failed=None
        if many:
            stand.ingest(upload,1,demo_record());stand.ingest(upload,1,demo_record());stand.ingest(upload,2,demo_record())
            stand.ingest(upload,3,demo_record(user="different"));failed=stand.ingest(upload,4,"RETAINED_RAW_NOT_A_PROJECTION")
        LocalProjectionSink.create(self.out,stand.scope,stand.source).close();return stand,pin,known,raw,failed
    def service(self,stand,sink,policy=None,authorize=lambda *_:True):
        return ProjectionService(stand.flow,stand.root/"projections.db",stand.scope,SOURCE,sink,policy or self.policy,authorize=authorize)
    def test_actual_mixed_exact_readback_independent_retention(self):
        stand,pin,known,raw,failed=self.make()
        with stand,LocalProjectionSink(self.out) as sink,self.service(stand,sink) as svc:
            exact=[r["event"] for r in stand.flow.projection_snapshot(stand.scope,SOURCE,max_events=16)]
            self.assertEqual(len(exact),4);op=uid();p=svc.prepare(op)
            self.assertEqual((p["state"],p["parts"]),("prepared",4));self.assertEqual(svc.prepare(op),p)
            with self.assertRaisesRegex(ProjectionError,"operation_conflict"):svc.prepare(op,[known["observation_id"]])
            receipt=svc.publish(op);self.assertEqual(receipt["state"],"confirmed");self.assertEqual(svc.publish(op),receipt)
            self.assertEqual(svc.read(op),exact);m=svc.manifest(op)["manifest"]
            self.assertEqual(sum(x["rows"] for x in m["parts"] if x["kind"]=="module"),5)
            self.assertTrue(any(e["schema_version"]=="1.1.0" and e["modules"]==[] for e in exact))
            self.assertNotIn("PRIVATE_TYPED_VALUE",json.dumps(m));self.assertNotIn(b"PRIVATE_TYPED_VALUE",(stand.root/"projections.db").read_bytes())
            for p in self.out.glob("*.json"):self.assertNotIn("RETAINED_RAW_NOT_A_PROJECTION",p.read_text())
            export=stand.export(uid());self.assertEqual(load_json(stand.confirmed_export(export["operation_id"])[1]),exact)
            stand.flow.clock=lambda:120
            with self.assertRaisesRegex(ProjectionError,"expired"):svc.read(op)
            self.assertTrue(svc.status(op)["retention_elapsed"]);[expiry]=svc.expire_due(limit=2)
            self.assertEqual(expiry["state"],"expired");self.assertEqual(svc.expire(op),expiry)
            self.assertEqual(sorted(p.name for p in self.out.iterdir()),[".operator.lock","sink.json"])
            self.assertEqual(stand.observation(failed["observation_id"])["availability"],"retained")
            self.assertEqual([r["event"] for r in stand.flow.projection_snapshot(stand.scope,SOURCE,max_events=16)],exact)
    def test_lost_ack_and_exact_historical_revision_after_crash(self):
        stand,pin,known,raw,_=self.make(False)
        with stand,LocalProjectionSink(self.out) as sink:
            lost=LosingSink(sink,crash=True)
            with self.service(stand,lost) as svc:
                op=uid();svc.prepare(op)
                with self.assertRaises(Crash):svc.publish(op)
                self.assertEqual(svc.status(op)["state"],"prepared")
            stand.flow.clock=lambda:101
            self.assertEqual(stand.flow.replay(stand.scope,known["observation_id"],uid(),raw=raw,expected_pin=pin)["attempt"],2)
        with RuntimeStand.open(self.root) as stand,LocalProjectionSink(self.out) as sink:
            stand.flow.clock=lambda:102;lost=LosingSink(sink)
            with self.service(stand,lost) as svc:
                receipt=svc.publish(op);self.assertEqual(receipt["state"],"confirmed");self.assertEqual(svc.read(op)[0]["interpretation_revision"],1)
                self.assertEqual(svc.publish(op),receipt);self.assertEqual(len(lost.puts),len(set(lost.puts)))
                self.assertEqual(stand.flow.projection_snapshot(stand.scope,SOURCE,max_events=16)[0]["event"]["interpretation_revision"],2)
    def test_manifest_crash_readback_and_missing_or_tampered_refused(self):
        stand,pin,known,raw,_=self.make(False)
        with stand,LocalProjectionSink(self.out) as sink:
            with self.service(stand,LosingSink(sink,"manifest",True)) as svc:
                op=uid();svc.prepare(op)
                with self.assertRaises(Crash):svc.publish(op)
            with self.service(stand,sink) as svc,patch.object(stand.flow,"projection_snapshot",side_effect=AssertionError("must reuse sink proof")):
                self.assertEqual(svc.publish(op)["state"],"confirmed");self.assertEqual(len(svc.read(op)),1)
                part=next(x for x in svc.manifest(op)["manifest"]["parts"] if x["kind"]=="module")
                path=self.out/part["key"];body=path.read_bytes();path.unlink()
                with self.assertRaisesRegex(ProjectionError,"incomplete"):svc.read(op)
                with self.assertRaisesRegex(ProjectionError,"incomplete"):svc.publish(op)
                self.assertFalse(path.exists());path.write_bytes(b"bad");path.chmod(0o600)
                stand.flow.clock=lambda:120;self.assertEqual(svc.expire(op)["state"],"expiry_pending");self.assertEqual(path.read_bytes(),b"bad")
                path.write_bytes(body);self.assertEqual(svc.expire(op)["state"],"expired")
    def test_authorization_scope_and_limits(self):
        stand,pin,known,raw,failed=self.make()
        with stand,LocalProjectionSink(self.out) as sink:
            with self.service(stand,sink,authorize=lambda *_:False) as svc,patch.object(stand.flow,"projection_snapshot",side_effect=AssertionError("denied before input")):
                with self.assertRaisesRegex(ProjectionError,"denied"):svc.prepare(uid())
            foreign={**stand.scope,"environment_id":uid()}
            with self.assertRaisesRegex(FlowError,"interpretation_unavailable"):stand.flow.projection_snapshot(foreign,SOURCE,max_events=16,exact_refs=[[known["observation_id"],1]])
            with self.service(stand,sink,policy=ProjectionPolicy(20,1,1024*1024,8)) as svc:
                with self.assertRaisesRegex(FlowError,"selection_limit"):svc.prepare(uid())
            with self.service(stand,sink,policy=ProjectionPolicy(20,16,64,8)) as svc:
                with self.assertRaisesRegex(ProjectionError,"byte_limit"):svc.prepare(uid(),[known["observation_id"]])
            self.assertEqual(sorted(p.name for p in self.out.iterdir()),[".operator.lock","sink.json"])
