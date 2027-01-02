"""Actual V2 owner CLI and native Rust HTTP transport."""
from dataclasses import replace
import hashlib,json,os,subprocess,sys,time,unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from ares_core.contracts import canonical_json
from ares_core.domains import SOURCE,baseline_record
from ares_core.f07_pilot import runtime_binary
from ares_core.runtime_stand import RuntimeStand,HORIZON_FORMAT,StandError
from ares_core.stand_retention import _upgrade
from ares_core.runtime_retention import RetirementPolicy
from ares_core.runtime_delivery_horizon import HorizonPolicy
from ares_core.stand_ingress import VectorIngress,decode_batch,IngressError
from test_delivery_horizon import identity
from test_stand_ingress import provision, running, http, wire, row
from ares_core.runtime_stand import _DEFAULT


def event(birth,raw=None):return {**row(baseline_record().encode() if raw is None else raw,identity(birth)),'received_at_ms':birth}
def now():return int(time.time()*1000)

@unittest.skipUnless(runtime_binary(),'build actual Rust Runtime')
class NativeHorizonTests(unittest.TestCase):
    def test_owner_cli_mixed_stale_future_and_native_retry(self):
        with TemporaryDirectory() as td:
            root=Path(td)/'stand';provision(root,replace(_DEFAULT,ttl_seconds=1,max_observations=10))
            with RuntimeStand.open(root) as s:
                policy=HorizonPolicy(RetirementPolicy(s.scope,s.source,s.operator_id,1,6),10,1)
            path=Path(td)/'policy.json';path.write_bytes(canonical_json(policy.body()));path.chmod(0o600)
            cmd=[sys.executable,'-m','ares_core.stand_delivery_horizon','--root',str(root),'--policy',str(path),'--policy-sha256',hashlib.sha256(path.read_bytes()).hexdigest(),'--approve-v2-expiring-delivery-horizon','--approve-discard-unexported-complete']
            # Simulate crash after durable v3 marker, before policy transaction.
            with RuntimeStand.open(root) as s:_upgrade(s,HORIZON_FORMAT)
            with self.assertRaisesRegex(StandError,'delivery.horizon_not_configured'):RuntimeStand.open(root)
            activated=subprocess.run(cmd,capture_output=True,text=True,timeout=15);self.assertEqual(activated.returncode,0,activated.stdout)
            self.assertEqual(json.loads((root/'stand.json').read_text())['format'],HORIZON_FORMAT)
            birth=now();stale=event(birth-12000);fresh=event(birth);future=event(birth+6000);suffix=event(birth)
            with running(root,v2=True) as (port,logs):
                self.assertEqual(http(port,wire([fresh]))[0],404) # V1 route closed
                self.assertEqual(http(port,wire([{**fresh,'received_at_ms':birth+1}]),path='/v2/events')[0],400)
                code,report=http(port,wire([stale,fresh,future,suffix]),path='/v2/events')
                self.assertEqual((code,report['new'],report['stale_rejected'],report['all_settled']),(503,1,1,False))
                self.assertEqual(report['reason'],'delivery.clock_future')
                code,report=http(port,wire([stale,fresh,suffix]),path='/v2/events')
                self.assertEqual((code,report['new'],report['duplicates'],report['stale_rejected'],report['all_settled']),(200,1,1,1,True))
                self.assertNotIn('all_durable',report)
                self.assertEqual(http(port,wire([{**fresh,'raw_b64':row(b'changed')['raw_b64']}]),path='/v2/events')[0],409)
            with RuntimeStand.open(root) as s:
                self.assertEqual(s.status()['runtime']['retirement']['accepted_lifetime'],2)
                self.assertEqual(s.status()['runtime']['delivery_horizon']['stale_delivery_attempts'],2)
                self.assertEqual(s.flow.db.execute('SELECT count(*) FROM live_delivery_epoch').fetchone()[0],2)
            prior=os.environ.get('ARES_HORIZON_PRIOR_SRC')
            if prior:
                old=subprocess.run([sys.executable,'-m','ares_core.runtime_stand','--root',str(root),'status'],env={**os.environ,'PYTHONPATH':prior},capture_output=True,text=True,timeout=15)
                self.assertEqual(old.returncode,1);self.assertIn(json.loads(old.stdout),({'error':'stand.config_invalid'},{'error':'stand.failed_closed'}))
    def test_live_monotonic_clock_jump_guard(self):
        opts=dict(root=Path('.'),binary=Path('/unused'),source=SOURCE,bind='127.0.0.1',port=0,batch_rows=1,idle_seconds=1,poll_seconds=.1,approved=True,v2=True)
        ingress=VectorIngress(**opts);ingress.horizon_policy=type('P',(),{'clock_skew_seconds':1})()
        ingress.clock_anchor=(100.,20.)
        for wall,mono in ((120.,21.),(90.,21.)):
            with patch('ares_core.stand_ingress.time.time',return_value=wall),patch('ares_core.stand_ingress.time.monotonic',return_value=mono):self.assertFalse(ingress._clock_ok())
        with patch('ares_core.stand_ingress.time.time',return_value=101.),patch('ares_core.stand_ingress.time.monotonic',return_value=21.):self.assertTrue(ingress._clock_ok())
