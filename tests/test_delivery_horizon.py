"""Finite V2 receipts expire without resurrecting old delivery IDs."""
from dataclasses import replace
from unittest import TestCase,mock
from uuid import uuid4
from ares_core.domains import SOURCE,baseline_record
from ares_core.runtime_flow import FlowError
from ares_core.runtime_retention import RetirementPolicy,retire
from ares_core.runtime_delivery_horizon import HorizonPolicy,configure,maintain,status
from ares_core.contracts import canonical_json
import test_runtime_flow as fixture
from test_runtime_flow import uid,SimulatedCrash


def identity(ms):
    stamp=f'{ms:012x}';return stamp[:8]+'-'+stamp[8:]+str(uuid4())[13:]

class HorizonTests(TestCase):
    setUp=fixture.RuntimeFlowTests.setUp;open=fixture.RuntimeFlowTests.open;restart=fixture.RuntimeFlowTests.restart;pin=fixture.RuntimeFlowTests.pin;evaluate=fixture.RuntimeFlowTests.evaluate;ingest=fixture.RuntimeFlowTests.ingest
    def config(self,*,hot=2,tomb=3):
        self.policy=replace(self.policy,ttl_seconds=1,max_observations=hot)
        self.restart()
        return HorizonPolicy(RetirementPolicy(self.scope,SOURCE,uid(),1,tomb),5,1)
    def send(self,id_,birth,raw=None):return self.flow.ingest_bytes(self.scope,SOURCE,id_,0,(baseline_record() if raw is None else raw).encode(),delivery_time_ms=birth)
    def test_churn_across_restart_stale_exact_id_and_legacy_receipt(self):
        p=self.config(tomb=4);legacy=self.ingest(baseline_record());self.now+=1
        self.assertEqual(retire(self.flow,p.retirement,limit=1,apply=True)['retired_this_batch'],1)
        configure(self.flow,p);old=[]
        for i in range(12):
            birth=self.now*1000;id_=identity(birth);x=self.send(id_,birth);self.assertEqual(x['outcome'],'complete');old.append((id_,birth,x))
            self.now+=2;maintain(self.flow,p,limit=2);self.restart()
        id_,birth,x=old[0];before=len(self.invocations)
        self.assertEqual(self.send(id_,birth)['outcome'],'stale_rejected')
        with self.assertRaisesRegex(FlowError,'delivery.identity_time_mismatch'):self.send(id_,self.now*1000)
        self.assertEqual(len(self.invocations),before)
        self.assertEqual(self.flow.db.execute('SELECT count(*) FROM retired_delivery WHERE observation=?',(legacy['observation_id'],)).fetchone()[0],1)
        with self.assertRaisesRegex(FlowError,'delivery.v2_required'):self.ingest(baseline_record())
        last_id,last_birth,last=old[-1];again=self.send(last_id,last_birth);self.assertTrue(again['duplicate']);self.assertEqual(again['observation_id'],last['observation_id'])
        with self.assertRaisesRegex(FlowError,'delivery_identity_conflict'):self.send(last_id,last_birth,'changed')
        r=self.flow.report(self.scope,SOURCE);self.assertEqual(r['retirement']['accepted_lifetime'],13);self.assertGreater(r['delivery_horizon']['expired_v2_tombstones'],0)
        self.assertEqual(r['delivery_horizon']['stale_delivery_attempts'],1)
        self.assertLessEqual(r['retirement']['tombstones'],4)
    def test_clock_regression_future_and_atomic_epoch(self):
        p=self.config();configure(self.flow,p);birth=self.now*1000;id_=identity(birth);self.send(id_,birth)
        self.now+=2;maintain(self.flow,p,limit=2);self.restart();self.now-=2
        back=self.send(identity(self.now*1000),self.now*1000);self.assertEqual(back['reason'],'delivery.clock_regression')
        self.assertEqual(maintain(self.flow,p,limit=2)['blocked_reason'],'delivery.clock_regression')
        self.now+=2;future=(self.now+2)*1000
        self.assertEqual(self.send(identity(future),future)['reason'],'delivery.clock_future')
        self.now+=1;self.assertEqual(self.send(identity(future),future)['outcome'],'complete')
        self.now+=1;maintain(self.flow,p,limit=2);birth=self.now*1000;new=identity(birth)
        actual=self.flow._describe
        with mock.patch.object(self.flow,'_describe',side_effect=SimulatedCrash):
            with self.assertRaises(SimulatedCrash):self.send(new,birth)
        self.assertEqual(self.flow.db.execute('SELECT count(*) FROM live_delivery_epoch WHERE upload=?',(new,)).fetchone()[0],0)
        self.restart();self.assertEqual(self.send(new,birth)['outcome'],'complete')

    def test_persisted_same_boot_forward_step_pauses_without_gc(self):
        p=self.config();boot=uid();first=self.now*1000
        with mock.patch.object(self.flow,'_delivery_clock',return_value=(first,boot,1000)):
            configure(self.flow,p);self.assertEqual(self.send(identity(first),first)['outcome'],'complete')
        self.restart();self.now+=20;future=self.now*1000
        with mock.patch.object(self.flow,'_delivery_clock',return_value=(future,boot,2000)):
            self.assertEqual(maintain(self.flow,p,limit=1)['blocked_reason'],'delivery.clock_step')
            self.assertEqual(self.send(identity(future),future)['reason'],'delivery.clock_step')
        self.assertEqual(self.flow.report(self.scope,SOURCE)['accepted'],1)
        self.assertEqual(self.flow.report(self.scope,SOURCE)['delivery_horizon']['expired_v2_tombstones'],0)
        self.now=first//1000+1
        with mock.patch.object(self.flow,'_delivery_clock',return_value=(first+1000,boot,2000)):
            self.assertEqual(self.send(identity(first+1000),first+1000)['outcome'],'complete')
