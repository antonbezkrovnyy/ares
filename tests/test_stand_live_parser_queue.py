import time
from unittest import TestCase,skipUnless,mock
from ares_core.contracts import canonical_json,content_digest,digest_bytes,load_json
from ares_core.f07_pilot import runtime_binary
from ares_core.runtime_stand import RuntimeStand
from ares_core.runtime_ingress_stand import RuntimeIngressStand
from ares_core import runtime_live_origin as origin
from ares_core.stand_live_raw import LiveRawJournal,POLICY as RAW
from ares_core.stand_live_parser_queue import OccurrenceQueue,POLICY,QueueError
import test_stand_live_origin as fixture

def wire(v):
    body=canonical_json(v);return body,digest_bytes(body)
@skipUnless(runtime_binary(),'actual native runtime required')
class OccurrenceQueueTests(TestCase):
    def setUp(self):
        f=fixture.LiveOriginTests('test_native_http_origin_duplicate_revocation_never_fixture_relabel');f.setUp();self.addCleanup(f.doCleanups);self.f=f
        f.policy['max_raw_ttl_seconds']=60;f.path.write_bytes(canonical_json(f.policy));f.sha=digest_bytes(f.path.read_bytes());f.pd=content_digest(f.policy);f.approve()
        with self.owner() as s:
            with self.assertRaisesRegex(QueueError,'occurrence_mode_required'):OccurrenceQueue(s)._mode()
            s.reconciler.configure_live_occurrence_mode(s.source,s.operator_id,f.pd,authorize=True)
            self.mode=s.reconciler.occurrence_mode(s.source)
            self.raw_policy={'format':RAW,**{k:f.policy[k] for k in ('scope','source','operator_id','runtime_stream_id')},'origin_policy_digest':f.pd,'provider_policy_digest':'b'*64,'expires_at_epoch':int(time.time())+500,'max_decisions':20,'max_manifests':20,'max_sample_bytes':4096,'raw_teaching_authorized':True}
            LiveRawJournal(s).install(*wire(self.raw_policy),authorize=True)
            self.policy={'format':POLICY,**{k:f.policy[k] for k in ('scope','source','operator_id','runtime_stream_id')},'source_mode_digest':content_digest(self.mode),'origin_policy_digest':f.pd,'raw_policy_digest':content_digest(self.raw_policy),'provider_policy_digest':'b'*64,'max_jobs':20,'max_parallel_jobs':12,'expires_at_epoch':int(time.time())+400}
    def owner(self):return RuntimeStand.open(self.f.root,runtime_binary=runtime_binary())
    def ingest(self,n):
        f=self.f;raw=b'private synthetic repeated exact unknown bytes';ids=[]
        with RuntimeIngressStand.open(f.root,runtime_binary=runtime_binary(),busy_timeout_seconds=1) as ingress:
            binding=origin.bind(ingress.flow,ingress.scope,ingress.source,ingress.operator_id,f.pd,'a'*64)
            for i in range(n):
                event=fixture.event(fixture.now(),raw);ids.append(event['id']);r=ingress.ingest_bytes(event['id'],0,raw,delivery_time_ms=event['received_at_ms'],live_context=binding);self.assertTrue(r['ack']);self.assertEqual(r['outcome'],'unknown_format')
                if i==0:self.assertTrue(ingress.ingest_bytes(event['id'],0,raw,delivery_time_ms=event['received_at_ms'],live_context=binding)['duplicate'])
        return ids
    def test_thirteen_equal_occurrences_twelve_claims_backlog_restart(self):
        self.ingest(13)
        with self.owner() as s:
            raw=LiveRawJournal(s);raw.tick(limit=20);q=OccurrenceQueue(s)
            with self.assertRaises(QueueError):q.install(*wire({**self.policy,'source_mode_digest':'a'*64}),authorize=True)
            q.install(*wire(self.policy),authorize=True);out=q.scan(limit=20);self.assertEqual(out['counts']['queued'],13,out)
            claims=[q.claim(authorize=True) for _ in range(12)];self.assertTrue(all(claims));self.assertEqual(len({x['observation_id'] for x in claims}),12);self.assertIsNone(q.claim(authorize=True));self.assertEqual(q.status()['counts']['queued'],1)
            with s.session.atomic() as db:
                self.assertEqual(db.execute('SELECT count(DISTINCT feedback) FROM k06_occurrences WHERE scope=?',(s.session.scope_key,)).fetchone()[0],13)
                data=str([tuple(x) for x in db.execute('SELECT * FROM stand_live_parser_job')]);self.assertNotIn('private synthetic repeated',data)
                self.assertEqual(db.execute("SELECT count(*) FROM f02_history WHERE kind='task'").fetchone()[0],0) # claim-only test, no F03/provider
        with self.owner() as s:
            q=OccurrenceQueue(s);self.assertEqual(q.scan(limit=20)['counts']['claimed'],12);self.assertIsNone(q.claim(authorize=True));v=claims[0]
            with self.assertRaises(QueueError):q.close_claim(v['observation_id'],v['attempt'],fixture.uid(),v['revision'],state='blocked',authorize=True)
            q.close_claim(v['observation_id'],v['attempt'],v['claim_id'],v['revision'],state='needs_reconcile',authorize=True)
            self.assertIsNone(q.claim(authorize=True)) # never release ambiguous slot automatically
            v=claims[1];q.close_claim(v['observation_id'],v['attempt'],v['claim_id'],v['revision'],state='blocked',authorize=True)
            last=q.claim(authorize=True);self.assertIsNotNone(last);self.assertEqual(q.status()['counts']['claimed'],11);self.assertEqual(q.status()['counts']['needs_reconcile'],1);self.assertEqual(q.status()['counts']['queued'],0)
            self.assertNotEqual(last['observation_id'],v['observation_id']);self.assertTrue(q.status()['actual_provider_slots_unobserved'])
    def test_capacity_cursor_and_revocation(self):
        self.ingest(3)
        with self.owner() as s:
            LiveRawJournal(s).tick(limit=20);q=OccurrenceQueue(s);p={**self.policy,'max_jobs':2,'max_parallel_jobs':2};q.install(*wire(p),authorize=True)
            a=q.scan(limit=20);self.assertEqual(a['counts']['queued'],2);self.assertTrue(a['capacity_reached']);b=q.scan(limit=20);self.assertEqual(a['cursor'],b['cursor']);self.assertGreater(b['counters']['capacity_blocked'],a['counters']['capacity_blocked'])
            v=q.claim(authorize=True);self.assertIsNotNone(v);origin.revoke(s.flow,s.scope,s.source,operator_id=s.operator_id,authorize=True)
            with mock.patch.object(q.raw,'binding',side_effect=AssertionError('no material after revoke')):
                self.assertFalse(q.status()['enabled']);self.assertRaises(QueueError,q.claim,authorize=True)
            self.assertEqual(q.status()['counts']['claimed'],1)

    def test_tampered_closed_job_denied_even_with_recomputed_digest(self):
        self.ingest(1)
        with self.owner() as s:
            LiveRawJournal(s).tick(limit=20);q=OccurrenceQueue(s);q.install(*wire(self.policy),authorize=True);q.scan(limit=20)
            with s.session.atomic() as db:
                row=db.execute('SELECT body FROM stand_live_parser_job').fetchone();v=load_json(row[0]);v['extra']='must not be accepted';db.execute('UPDATE stand_live_parser_job SET body=?,digest=?',(canonical_json(v).decode(),content_digest(v)))
            with self.assertRaisesRegex(QueueError,'job_integrity'):q.claim(authorize=True)
            self.assertEqual(q.status()['counts']['claimed'],0)
