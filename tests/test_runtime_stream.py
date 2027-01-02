"""Experimental native evaluator pool tests; no RuntimeFlow/worker wiring."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import time
from tempfile import TemporaryDirectory
from threading import Thread
from unittest import TestCase,skipUnless,mock
from uuid import uuid4

from ares_core.contracts import canonical_json,MAX_WIRE_BYTES
from ares_core.domains import SOURCE,baseline_examples,baseline_record,baseline_rules
from ares_core.f07_pilot import runtime_binary,RustRuntime
from ares_core.runtime_stand import RuntimeStand,_DEFAULT
from ares_core.runtime_stream import StreamPool,StreamPolicy,StreamProtocolError,StreamTransportError
import ares_core.runtime_stream as stream

ROOT=Path(__file__).resolve().parents[1]
def uid():return str(uuid4())
def sha(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def policy(**kw):
    return StreamPolicy(**{**dict(max_cached_bundles=1,idle_seconds=30,request_seconds=3,
                                 shutdown_seconds=1,max_requests_per_child=16),**kw})
def fixture(name):
    artifact=json.loads((ROOT/'schemas/f07/fixtures'/f'{name}-bundle.json').read_bytes())
    examples=json.loads((ROOT/'schemas/f05/fixtures'/f'{name}-examples.json').read_bytes())
    m=artifact['manifest']
    pin={'scope':examples[0]['scope'],'source_id':examples[0]['source'],
         **{k:m[k] for k in ('bundle_id','artifact_digest','runtime_version')}}
    # A pool pin is installation/source scoped, unlike the CLI's fixture
    # coverage that intentionally exercises mixed-source dispatch.
    rows=[{k:x[k] for k in ('scope','source','observation_id','raw')} for x in examples
          if x['scope']==pin['scope'] and x['source']==pin['source_id']]
    return pin,artifact,rows

@skipUnless(sys.platform.startswith('linux'),'Linux private pipe process required')
class FakeTests(TestCase):
    def setUp(self):
        t=TemporaryDirectory();self.addCleanup(t.cleanup);self.root=Path(t.name)
        self.pin,self.artifact,_=fixture('baseline')
    def fake(self,code):
        path=self.root/(uid()+'.py')
        path.write_text('#!'+sys.executable+'\nimport os,sys,struct,time\nr=sys.stdin.buffer;w=sys.stdout.buffer\nwhile True:\n h=r.read(4)\n if not h:break\n n=struct.unpack("!I",h)[0];p=r.read(n)\n '+code+'\n')
        path.chmod(0o700);return path
    def test_bad_frame_poison_no_respawn(self):
        for code in (f'w.write(struct.pack("!I",{MAX_WIRE_BYTES+1}));w.flush()',
                     'w.write(struct.pack("!I",1)+b"x");w.flush()',
                     'b=b\'{"error":"PRIVATE_RAW"}\';w.write(struct.pack("!I",len(b))+b);w.flush()',
                     'b=b"[{}]";w.write(struct.pack("!I",len(b))+b);w.flush()'):
            with self.subTest(code=code):
                f=self.fake(code)
                with StreamPool(f,sha(f),policy()) as pool:
                    with self.assertRaises(StreamProtocolError) as err:pool.evaluate(self.pin,self.artifact,[])
                    self.assertNotIn('PRIVATE_RAW',str(err.exception))
                    self.assertTrue(pool.status()['poisoned']);self.assertEqual(pool.status()['cached_children'],0)
                    with self.assertRaises(StreamProtocolError):pool.evaluate(self.pin,self.artifact,[])
                    self.assertEqual(pool.status()['counters']['starts'],1)
    def test_timeout_retry_and_cache_limits_secret_not_inherited(self):
        f=self.fake('sys.stderr.write("PRIVATE_RAW");sys.stderr.flush();time.sleep(10)')
        with StreamPool(f,sha(f),policy(request_seconds=.1)) as pool:
            for i in range(2):
                start=time.monotonic()
                with self.assertRaises(StreamTransportError) as err:pool.evaluate(self.pin,self.artifact,[])
                self.assertNotIn('PRIVATE_RAW',str(err.exception))
                self.assertLess(time.monotonic()-start,3)
                self.assertFalse(pool.status()['poisoned']);self.assertEqual(pool.status()['cached_children'],0)
            self.assertEqual(pool.status()['counters']['starts'],2)
        f=self.fake('b=b"[]" if "STREAM_TEST_SECRET" not in os.environ else b"x";w.write(struct.pack("!I",len(b))+b);w.flush()')
        with mock.patch.dict(os.environ,{'STREAM_TEST_SECRET':'do-not-inherit'}),StreamPool(f,sha(f),policy(max_requests_per_child=2)) as pool:
            self.assertEqual(pool.evaluate(self.pin,self.artifact,[]),[]);self.assertEqual(pool.evaluate(self.pin,self.artifact,[]),[])
            self.assertEqual(pool.status()['counters']['starts'],1)
            self.assertEqual(pool.evaluate(self.pin,self.artifact,[]),[]);self.assertEqual(pool.status()['counters']['starts'],2)
            nextpin,nextartifact,_=fixture('graph')
            self.assertEqual(pool.evaluate(nextpin,nextartifact,[]),[]);self.assertEqual(pool.status()['cached_children'],1)
            child=next(iter(pool.children.values()))[1];proc=child.proc;tmp=Path(child.tmp.name)
            child.last_used=time.monotonic()-100;pool.sweep()
            self.assertIsNotNone(proc.poll());self.assertFalse(tmp.exists());self.assertEqual(pool.status()['cached_children'],0)
    def test_complete_row_identity_mismatch_poisons(self):
        pin,artifact,rows=fixture('baseline')
        invalid=canonical_json([{"outcome":"complete","matched_parsers":[],"diagnostics":[],"event":{}}])
        f=self.fake(f"b={invalid!r};w.write(struct.pack('!I',len(b))+b);w.flush()")
        with StreamPool(f,sha(f),policy()) as pool:
            with self.assertRaisesRegex(StreamProtocolError,'runtime.stream_response_identity'):
                pool.evaluate(pin,artifact,rows[:1])
            self.assertTrue(pool.status()['poisoned'])

    def test_native_closed_exit2_poisons_but_truncated_transport_is_uncertain(self):
        f=self.fake('sys.exit(2)')
        with StreamPool(f,sha(f),policy()) as pool:
            with self.assertRaisesRegex(StreamProtocolError,'runtime.stream_native_exit'):
                pool.evaluate(self.pin,self.artifact,[])
            self.assertTrue(pool.status()['poisoned'])
        f=self.fake('w.write(struct.pack("!I",8)+b"[]");w.flush();sys.exit(0)')
        with StreamPool(f,sha(f),policy()) as pool:
            with self.assertRaises(StreamTransportError):
                pool.evaluate(self.pin,self.artifact,[])
            self.assertFalse(pool.status()['poisoned'])
            self.assertEqual(pool.status()['cached_children'],0)
    def test_single_owner_thread_rejects_competing_call(self):
        f=self.fake('b=b"[]";w.write(struct.pack("!I",len(b))+b);w.flush()')
        with StreamPool(f,sha(f),policy()) as pool:
            errors=[]
            def run():
                try:pool.evaluate(self.pin,self.artifact,[])
                except Exception as e:errors.append(str(e))
            t=Thread(target=run);t.start();t.join()
            self.assertEqual(errors,['runtime.stream_owner'])
            self.assertEqual(pool.evaluate(self.pin,self.artifact,[]),[])


@skipUnless(sys.platform.startswith('linux') and runtime_binary(),'actual native stream required')
class NativeStreamTests(TestCase):
    def setUp(self):
        self.bin=runtime_binary()
    def test_actual_parity_private_artifacts_and_warm_pin_cache(self):
        with StreamPool(self.bin,sha(self.bin),policy(max_cached_bundles=2)) as pool:
            for name in ('baseline','json','template','multimodule','graph'):
                pin,artifact,rows=fixture(name)
                for batch in (rows,rows[:1],[]):
                    self.assertEqual(pool.evaluate(pin,artifact,batch),
                                     RustRuntime(self.bin,isolated_environment=True).evaluate(artifact,batch))
            self.assertEqual(pool.status()['counters']['starts'],5)
            self.assertEqual(pool.status()['counters']['responses'],15)
            self.assertEqual(pool.status()['cached_children'],2)
            pin,artifact,rows=fixture('graph');rows=[{**rows[0],'raw':'PRIVATE_SYNTHETIC_STREAM_RAW'}]
            self.assertEqual(pool.evaluate(pin,artifact,rows),RustRuntime(self.bin,isolated_environment=True).evaluate(artifact,rows))
            child=pool.children[canonical_json(pin)][1]
            tmp=Path(child.tmp.name);self.assertEqual(tmp.stat().st_mode&0o777,0o700)
            self.assertEqual(set(x.name for x in tmp.iterdir()),{'bundle.json'})
            f=tmp/'bundle.json';self.assertEqual(f.stat().st_mode&0o777,0o600)
            self.assertEqual(f.read_bytes(),canonical_json(artifact))
            self.assertNotIn(b'PRIVATE_SYNTHETIC_STREAM_RAW',f.read_bytes())
        self.assertFalse(tmp.exists());self.assertEqual(pool.status()['cached_children'],0)
    def test_exact_pins_hot_switch_and_killed_child_explicit_retry(self):
        with TemporaryDirectory() as td:
            root=Path(td)/'stand'
            with RuntimeStand.create(root,SOURCE,policy=_DEFAULT,runtime_binary=self.bin) as s:
                scope=s.scope;examples=[{**e,'scope':scope,'observation_id':uid()} for e in baseline_examples()]
                old=s.admit_native(baseline_rules(),examples);s.activate_native(old['bundle_id'],None,uid());old_artifact=s.bundles.artifact(old)
                new=s.admit_native(baseline_rules(),examples,old['bundle_id']);s.activate_native(new['bundle_id'],old['bundle_id'],uid());new_artifact=s.bundles.artifact(new)
            self.assertNotEqual(old['bundle_id'],new['bundle_id'])
            rows=[{'scope':scope,'source':SOURCE,'observation_id':uid(),'raw':x} for x in (baseline_record(),'unknown synthetic')]
            with StreamPool(self.bin,sha(self.bin),policy(max_cached_bundles=2)) as pool:
                old_expected=RustRuntime(self.bin,isolated_environment=True).evaluate(old_artifact,rows)
                new_expected=RustRuntime(self.bin,isolated_environment=True).evaluate(new_artifact,rows)
                self.assertEqual(pool.evaluate(old,old_artifact,rows),old_expected)
                self.assertEqual(pool.evaluate(new,new_artifact,rows),new_expected)
                self.assertEqual(pool.evaluate(old,old_artifact,rows),old_expected)
                self.assertEqual(pool.status()['counters']['starts'],2)
                actual=stream._write_exact;calls=[]
                def kill(fd,data,deadline):
                    actual(fd,data,deadline);calls.append(1)
                    if len(calls)==1:
                        child=pool.children[canonical_json(old)][1];child.proc.kill();child.proc.wait(timeout=2)
                with mock.patch.object(stream,'_write_exact',side_effect=kill):
                    with self.assertRaises(StreamTransportError):pool.evaluate(old,old_artifact,rows)
                self.assertEqual(pool.status()['counters']['starts'],2) # no in-call retry/fallback
                self.assertFalse(pool.status()['poisoned'])
                self.assertEqual(pool.evaluate(old,old_artifact,rows),old_expected)
                self.assertEqual(pool.status()['counters']['starts'],3)
    def test_bundle_change_and_native_startup_pin_rejection_poison(self):
        pin,artifact,rows=fixture('baseline')
        with StreamPool(self.bin,sha(self.bin),policy()) as pool:
            pool.evaluate(pin,artifact,rows[:1])
            altered=json.loads(canonical_json(artifact));altered['artifact']['parsers'][0]['source']='tampered'
            with self.assertRaisesRegex(StreamProtocolError,'runtime.stream_artifact_changed'):
                pool.evaluate(pin,altered,rows[:1])
            self.assertTrue(pool.status()['poisoned'])
        with StreamPool(self.bin,sha(self.bin),policy()) as pool:
            with self.assertRaisesRegex(StreamProtocolError,'runtime.stream_native_exit'):
                pool.evaluate(pin,altered,rows[:1])
            self.assertTrue(pool.status()['poisoned'])
    def test_binary_path_replacement_does_not_change_live_child_or_spawn_unverified(self):
        with TemporaryDirectory() as td:
            path=Path(td)/'runtime';shutil.copy2(self.bin,path)
            pin,artifact,rows=fixture('baseline')
            nextpin,nextartifact,nextrows=fixture('graph')
            with StreamPool(path,sha(path),policy(max_cached_bundles=2)) as pool:
                first=pool.evaluate(pin,artifact,rows[:1])
                replacement=Path(td)/'replacement';replacement.write_text('#!/bin/sh\nexit 0\n');replacement.chmod(0o700)
                replacement.replace(path)
                self.assertEqual(pool.evaluate(pin,artifact,rows[:1]),first)
                with self.assertRaisesRegex(StreamProtocolError,'runtime.stream_binary'):
                    pool.evaluate(nextpin,nextartifact,nextrows[:1])
                self.assertTrue(pool.status()['poisoned'])
                self.assertEqual(pool.status()['counters']['starts'],1)
    def test_pin_scope_mismatch_rejected_before_spawn(self):
        pin,artifact,rows=fixture('baseline')
        with StreamPool(self.bin,sha(self.bin),policy()) as pool:
            wrong={**rows[0],'source':'other'}
            with self.assertRaisesRegex(StreamProtocolError,'runtime.stream_record_scope'):
                pool.evaluate(pin,artifact,[wrong])
            self.assertEqual(pool.status()['cached_children'],0)
            self.assertEqual(pool.status()['counters'].get('starts',0),0)
