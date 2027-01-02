"""Actual native V2 HTTP and transactional owner provenance, synthetic inputs only."""
from contextlib import contextmanager
from dataclasses import replace
import hashlib,json,os,select,sqlite3,subprocess,sys,time,unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from ares_core.contracts import canonical_json,content_digest
from ares_core.domains import SOURCE
from ares_core.f07_pilot import runtime_binary
from ares_core.runtime_stand import RuntimeStand,_DEFAULT
from ares_core.runtime_ingress_stand import RuntimeIngressStand
from ares_core.runtime_flow import FlowError
from ares_core.runtime_delivery_horizon import HorizonPolicy,configure as configure_horizon
from ares_core.runtime_retention import RetirementPolicy
from ares_core.stand_retention import _upgrade
from ares_core.runtime_stand import HORIZON_FORMAT
from ares_core import runtime_live_origin as origin
from test_stand_ingress import provision,http,wire,uid
from test_stand_delivery_horizon import event,now


@contextmanager
def receiver(root,pd,collector,*,port=0):
    cmd=[sys.executable,'-m','ares_core.stand_ingress','--root',str(root),'--runtime',str(runtime_binary()),
         '--source',SOURCE,'--port',str(port),'--batch-rows','4','--idle-timeout-seconds','1','--poll-seconds','.05',
         '--approve-local-processing','--delivery-v2','--live-origin-policy-digest',pd,'--collector-config-sha256',collector]
    p=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT);out=bytearray();ready=None
    try:
        until=time.monotonic()+15
        while ready is None and time.monotonic()<until:
            readable,_,_=select.select([p.stdout],[],[],max(0,until-time.monotonic()))
            if not readable:break
            chunk=os.read(p.stdout.fileno(),65536)
            if not chunk:break
            out.extend(chunk)
            for line in out.splitlines():
                try:record=json.loads(line)
                except ValueError:continue
                if record.get('status')=='listening':ready=record
        if ready is None:raise AssertionError(out.decode())
        yield ready['port'],out
    finally:
        if p.poll() is None:p.terminate()
        try:rest,_=p.communicate(timeout=10)
        except subprocess.TimeoutExpired:p.kill();rest,_=p.communicate()
        out.extend(rest)
        if p.returncode!=0:raise AssertionError(out.decode())


@unittest.skipUnless(runtime_binary(),'actual native runtime required')
class LiveOriginTests(unittest.TestCase):
    def setUp(self):
        td=TemporaryDirectory();self.addCleanup(td.cleanup);self.base=Path(td.name);self.root=self.base/'stand'
        provision(self.root,replace(_DEFAULT,ttl_seconds=60,max_observations=20))
        with RuntimeStand.open(self.root) as s:
            hp=HorizonPolicy(RetirementPolicy(s.scope,s.source,s.operator_id,10,20),30,2)
            _upgrade(s,HORIZON_FORMAT);configure_horizon(s.flow,hp)
            self.scope=s.scope
            self.policy={'format':origin.POLICY,'scope':s.scope,'source':s.source,'operator_id':s.operator_id,
                'runtime_stream_id':s.flow.research_stream_id,'generation_id':uid(),'classification':'synthetic_live_test',
                'collector_config_sha256':'a'*64,'expires_at_epoch':int(time.time())+600,'max_raw_ttl_seconds':20,
                'local_capture_authorized':True}
        self.pd=content_digest(self.policy)
        self.path=self.base/'origin.json';self.path.write_bytes(canonical_json(self.policy));self.path.chmod(0o600)
        self.sha=hashlib.sha256(self.path.read_bytes()).hexdigest()

    def cli(self,*args,ok=True):
        p=subprocess.run([sys.executable,'-m','ares_core.stand_live_origin','--root',str(self.root),
            '--runtime',str(runtime_binary()),*args],capture_output=True,timeout=15)
        self.assertEqual(p.returncode,0 if ok else 1,p.stdout.decode())
        return json.loads(p.stdout)

    def approve(self,ok=True):
        return self.cli('approve','--policy',str(self.path),'--sha256',self.sha,'--approve-local-live-origin',ok=ok)

    def rows(self,s):
        return tuple(s.flow.db.execute('SELECT count(*) FROM '+name).fetchone()[0] for name in ('obs','live_delivery_epoch','live_origin_receipt'))

    def test_native_http_origin_duplicate_revocation_never_fixture_relabel(self):
        self.assertFalse(self.cli('status')['configured']);self.assertTrue(self.approve()['active'])
        a=event(now(),b'unknown synthetic live test')
        with receiver(self.root,self.pd,'a'*64) as (port,logs):
            self.assertEqual(http(port,wire([a]),path='/v2/events')[0],200)
            self.assertEqual(http(port,wire([a]),path='/v2/events')[1]['duplicates'],1)
            with RuntimeStand.open(self.root) as s:
                self.assertEqual(self.rows(s),(1,1,1))
                observation=s.flow.db.execute('SELECT id FROM obs').fetchone()[0]
                r=origin.read(s.flow,s.scope,s.source,observation)
                self.assertEqual(r['classification'],'synthetic_live_test')
                self.assertEqual(r['raw_expiry_epoch']-r['received_at_epoch'],20)
                self.assertEqual(r['delivery_time_ms'],a['received_at_ms'])
                self.assertEqual(r['upload_id'],a['id']);self.assertEqual(r['pin']['bundle_id'],s.active_pin()['bundle_id'])
                self.assertFalse((s.root/'fixture-uploads.db').exists())
            self.cli('revoke','--approve')
            self.assertEqual(http(port,wire([a]),path='/v2/events')[1]['duplicates'],1)
            code,report=http(port,wire([event(now(),b'new no authority')]),path='/v2/events')
            self.assertEqual((code,report['reason'],report['uncertain']),(503,'live_origin.policy_inactive',0))
        self.assertNotIn(b'unknown synthetic live test',logs)
        self.assertNotIn(b'new no authority',logs)
        self.assertFalse(self.approve()['active'])
        with RuntimeStand.open(self.root) as s:
            self.assertEqual(self.rows(s),(1,1,1));self.assertEqual(origin.read(s.flow,s.scope,s.source,observation),r)

    def test_no_binding_old_v2_trigger_and_atomic_rollback(self):
        self.approve();a=event(now(),b'unknown synthetic')
        with RuntimeIngressStand.open(self.root,runtime_binary=runtime_binary(),busy_timeout_seconds=1) as ingress:
            with self.assertRaisesRegex(FlowError,'live_origin.binding_required'):
                ingress.ingest_bytes(a['id'],0,b'unknown synthetic',delivery_time_ms=a['received_at_ms'])
            binding=origin.bind(ingress.flow,ingress.scope,ingress.source,ingress.operator_id,self.pd,'a'*64)
            with self.assertRaises(origin.OriginError):
                origin.bind(ingress.flow,ingress.scope,ingress.source,ingress.operator_id,self.pd,'b'*64)
            real=origin.record
            def fail(*args,**kw):
                real(*args,**kw);raise RuntimeError('after origin write')
            with patch.object(origin,'record',side_effect=fail):
                with self.assertRaises(RuntimeError):
                    ingress.ingest_bytes(a['id'],0,b'unknown synthetic',delivery_time_ms=a['received_at_ms'],live_context=binding)
            self.assertEqual(self.rows(ingress),(0,0,0))
            with patch.object(origin,'gate_new',return_value=None): # old adapter never knew origin
                with self.assertRaisesRegex(sqlite3.IntegrityError,'live_origin.binding_required'):
                    ingress.ingest_bytes(a['id'],0,b'unknown synthetic',delivery_time_ms=a['received_at_ms'])
            self.assertEqual(self.rows(ingress),(0,0,0))
            receipt=ingress.ingest_bytes(a['id'],0,b'unknown synthetic',delivery_time_ms=a['received_at_ms'],live_context=binding)
            self.assertTrue(receipt['ack']);self.assertEqual(self.rows(ingress),(1,1,1))

    def test_existing_unattested_v2_cannot_be_relabelled(self):
        a=event(now(),b'unknown preexisting')
        with RuntimeIngressStand.open(self.root,runtime_binary=runtime_binary(),busy_timeout_seconds=1) as s:
            self.assertTrue(s.ingest_bytes(a['id'],0,b'unknown preexisting',delivery_time_ms=a['received_at_ms'])['ack'])
        self.assertEqual(self.approve(ok=False)['error'],'live_origin.fresh_source_required')
        self.assertFalse(self.cli('status')['configured'])
