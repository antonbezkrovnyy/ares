"""Finite retirement: exact receipt, bounded storage, no silent disposition."""
from dataclasses import replace
from unittest import TestCase,mock
from ares_core.domains import SOURCE,baseline_record
from ares_core.runtime_flow import FlowError
from ares_core.runtime_retention import RetirementPolicy,retire
import test_runtime_flow as fixture
from test_runtime_flow import uid,SimulatedCrash

class RetirementTests(TestCase):
    setUp=fixture.RuntimeFlowTests.setUp;open=fixture.RuntimeFlowTests.open;restart=fixture.RuntimeFlowTests.restart;pin=fixture.RuntimeFlowTests.pin;evaluate=fixture.RuntimeFlowTests.evaluate;ingest=fixture.RuntimeFlowTests.ingest;new_bundle=fixture.RuntimeFlowTests.new_bundle
    def config(self,*,hot=2,tomb=5):
        self.policy=replace(self.policy,ttl_seconds=2,max_observations=hot)
        self.restart()
        return RetirementPolicy(self.scope,SOURCE,uid(),1,tomb)
    def test_hot_churn_durable_exact_tombstones_and_bounded_pressure(self):
        p=self.config();old=[]
        for _ in range(5):
            upload=uid();got=self.ingest(baseline_record(),upload);self.assertEqual(got['outcome'],'complete');old.append((upload,got))
            self.now+=2
            self.assertEqual(retire(self.flow,p,limit=1,apply=False)['eligible_this_batch'],1)
            self.assertEqual(self.flow.report(self.scope,SOURCE)['accepted'],1)
            self.assertEqual(retire(self.flow,p,limit=1,apply=True)['retired_this_batch'],1)
            self.restart()
        upload,first=old[0];before=len(self.invocations)
        again=self.ingest(baseline_record(),upload)
        self.assertEqual({k:v for k,v in again.items() if k not in ('duplicate','duplicates')},{k:v for k,v in first.items() if k not in ('duplicate','duplicates')})
        self.assertTrue(again['duplicate']);self.assertEqual(again['duplicates'],1);self.assertEqual(len(self.invocations),before)
        with self.assertRaisesRegex(FlowError,'delivery_identity_conflict'):self.ingest('other',upload)
        with self.assertRaisesRegex(FlowError,'observation_retired'):self.flow.status(self.scope,first['observation_id'])
        with self.assertRaisesRegex(FlowError,'observation_not_found'):self.flow.status({**self.scope,'tenant_id':uid()},first['observation_id'])
        r=self.flow.report(self.scope,SOURCE);self.assertEqual(r['retirement']['accepted_lifetime'],5);self.assertEqual(r['retirement']['duplicate_deliveries_lifetime'],1)
        self.assertEqual(r['retirement']['tombstones_remaining'],0)
        for _ in range(2):self.assertTrue(self.ingest(baseline_record())['ack'])
        self.now+=2
        self.assertEqual(retire(self.flow,p,limit=2,apply=True)['blocked_reason'],'retirement.tombstone_capacity')
        self.assertEqual(self.ingest(baseline_record())['reason'],'storage.metadata_limit')
    def test_only_unreferenced_initial_complete_beyond_original_ttl(self):
        p=self.config(hot=20);pending=self.ingest(baseline_record());confirmed=self.ingest(baseline_record());unknown=self.ingest('unresolved');replayed=self.ingest(baseline_record());eligible=self.ingest(baseline_record());fresh=self.ingest(baseline_record())
        po,co=uid(),uid();self.flow.prepare_output(self.scope,SOURCE,po,[pending['observation_id']]);self.flow.export(self.scope,SOURCE,co,[confirmed['observation_id']])
        rr=self.flow.replay(self.scope,replayed['observation_id'],uid(),raw=baseline_record());self.assertEqual(rr['attempt'],2)
        self.assertEqual(retire(self.flow,p,limit=10,apply=True)['retired_this_batch'],0)
        self.now+=2;newest=self.ingest(baseline_record())
        self.assertEqual(retire(self.flow,p,limit=10,apply=True)['retired_this_batch'],2)
        for v in (eligible,fresh):
            with self.assertRaisesRegex(FlowError,'observation_retired'):self.flow.status(self.scope,v['observation_id'])
        for v in (pending,confirmed,unknown,replayed,newest):self.flow.status(self.scope,v['observation_id'])
        self.assertEqual(self.flow.publish_output(self.scope,SOURCE,po)['status'],'confirmed');self.flow.confirmed_output(self.scope,SOURCE,co)
        with self.assertRaisesRegex(ValueError,'retirement.policy_conflict'):retire(self.flow,replace(p,max_tombstones=6),limit=1,apply=True)
    def test_retirement_transaction_rollback_and_restart(self):
        p=self.config();a=self.ingest(baseline_record());b=self.ingest(baseline_record());self.now+=2;actual=self.flow._describe;calls=[]
        def fail_second(oid):
            calls.append(oid)
            if len(calls)==2:raise SimulatedCrash
            return actual(oid)
        with mock.patch.object(self.flow,'_describe',side_effect=fail_second):
            with self.assertRaises(SimulatedCrash):retire(self.flow,p,limit=2,apply=True)
        self.restart();self.assertEqual(self.flow.report(self.scope,SOURCE)['accepted'],2);self.assertNotIn('retirement',self.flow.report(self.scope,SOURCE));self.assertEqual(retire(self.flow,p,limit=2,apply=True)['retired_this_batch'],2)
    def test_installation_bound_cross_scope_and_invalid_output_refs(self):
        p=self.config(hot=10,tomb=1);foreign={**self.scope,'tenant_id':uid()};q=replace(p,scope=foreign)
        a=self.ingest(baseline_record());b=self.ingest(baseline_record(),scope=foreign)
        self.now+=2
        self.assertEqual(retire(self.flow,p,limit=1,apply=True)['retired_this_batch'],1)
        self.assertEqual(retire(self.flow,q,limit=1,apply=True)['blocked_reason'],'retirement.tombstone_capacity')
        self.assertEqual(self.flow.status(foreign,b['observation_id'])['outcome'],'complete')
        with self.assertRaisesRegex(ValueError,'retirement.installation_policy_conflict'):
            retire(self.flow,replace(q,source='other',max_tombstones=2),limit=1,apply=True)
        self.flow.prepare_output(foreign,SOURCE,uid(),[b['observation_id']]);self.flow.db.execute("UPDATE outputs SET refs=?",(b'[]',))
        with self.assertRaisesRegex(ValueError,'retirement.output_ref_integrity'):
            retire(self.flow,q,limit=1,apply=True)
        self.assertEqual(self.flow.status(foreign,b['observation_id'])['outcome'],'complete')
