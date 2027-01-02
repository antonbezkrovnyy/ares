"""Actual V2 native ingestion, per-occurrence raw manifest, no external model."""
from pathlib import Path
import unittest
from ares_core.contracts import canonical_json,digest_bytes
from ares_core.f07_pilot import runtime_binary
from ares_core.runtime_stand import RuntimeStand
from ares_core.runtime_ingress_stand import RuntimeIngressStand
from ares_core import runtime_live_origin as origin
from ares_core.stand_live_raw import LiveRawJournal,LiveRawError,POLICY
from test_stand_live_origin import LiveOriginTests
from test_stand_delivery_horizon import event,now

@unittest.skipUnless(runtime_binary(),'actual native runtime required')
class LiveRawJournalTests(unittest.TestCase):
    def setUp(self):
        f=LiveOriginTests('test_native_http_origin_duplicate_revocation_never_fixture_relabel');f.setUp();self.addCleanup(f.doCleanups);f.approve();self.f=f
        with RuntimeStand.open(f.root) as s:s.reconciler.configure_live_occurrence_mode(s.source,s.operator_id,f.pd,authorize=True)
    def load_events(self):
        f=self.f;self.raw='unrecognized fixture: distinctive dummy value 814729';a=event(now(),self.raw.encode());b=event(now(),self.raw.encode());c=event(now(),b'unknown third event')
        with RuntimeIngressStand.open(f.root,runtime_binary=runtime_binary(),busy_timeout_seconds=1) as ingress:
            binding=origin.bind(ingress.flow,ingress.scope,ingress.source,ingress.operator_id,f.pd,'a'*64)
            for x,raw in ((a,self.raw),(a,self.raw),(b,self.raw),(c,'unknown third event')):
                self.assertTrue(ingress.ingest_bytes(x['id'],0,raw.encode(),delivery_time_ms=x['received_at_ms'],live_context=binding)['ack'])
            self.assertEqual(f.rows(ingress),(3,3,3))
    def policy(self,s,**changes):
        p={'format':POLICY,'scope':s.scope,'source':s.source,'operator_id':s.operator_id,'runtime_stream_id':s.flow.research_stream_id,'origin_policy_digest':self.f.pd,'provider_policy_digest':'b'*64,'expires_at_epoch':self.f.policy['expires_at_epoch'],'max_decisions':8,'max_manifests':3,'max_sample_bytes':4096,'raw_teaching_authorized':True,**changes}
        data=canonical_json(p);return data,digest_bytes(data)
    def test_equal_events_independent_manifests_and_idempotent_delivery(self):
        self.load_events()
        with RuntimeStand.open(self.f.root) as s:
            j=LiveRawJournal(s);j.install(*self.policy(s),authorize=True)
            out=j.tick(limit=16);self.assertEqual(out['manifests'],3);self.assertTrue(out['capacity_reached']);m=j.scan(limit=10)
            self.assertEqual(len({x['observation_id'] for x in m}),3);self.assertEqual(len({x['manifest_digest'] for x in m}),3)
            self.assertEqual(j.scan(after=m[0]['sequence'],limit=1),m[1:2])
            a,b=(j.binding(x['manifest_digest']) for x in m[:2])
            self.assertEqual(a['manifest']['input_digest'],b['manifest']['input_digest'])
            self.assertNotEqual(a['manifest']['observation_id'],b['manifest']['observation_id'])
            self.assertNotEqual(a['manifest']['feedback_digest'],b['manifest']['feedback_digest'])
            self.assertNotIn(self.raw,str(a))
            with self.assertRaises(LiveRawError):j.training(m[0]['manifest_digest'],provider_policy_digest='c'*64,authorize=True)
            with self.assertRaises(LiveRawError):j.training(m[0]['manifest_digest'],provider_policy_digest='b'*64,authorize=False)
            self.assertEqual(j.training(m[0]['manifest_digest'],provider_policy_digest='b'*64,authorize=True),[self.raw])
            self.assertEqual(j.tick(limit=16),out)
        with RuntimeStand.open(self.f.root) as s:
            j=LiveRawJournal(s);self.assertEqual(j.scan(limit=10),m);j.revoke(authorize=True)
            with self.assertRaises(LiveRawError):j.training(m[0]['manifest_digest'],provider_policy_digest='b'*64,authorize=True)
        for path in self.f.root.glob('**/state.db*'):
            self.assertNotIn(self.raw.encode(),path.read_bytes())
    def test_capacity_stops_before_new_observation(self):
        self.load_events()
        with RuntimeStand.open(self.f.root) as s:
            j=LiveRawJournal(s);j.install(*self.policy(s,max_manifests=1),authorize=True)
            status=j.tick(limit=16);self.assertEqual(status['manifests'],1);self.assertEqual(status['decisions'],1);self.assertEqual(j.tick(limit=16),status)
