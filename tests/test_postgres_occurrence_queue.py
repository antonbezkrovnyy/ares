"""Real-PostgreSQL P1 acceptance; never substitutes SQLite for PG."""
import os
import unittest
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

from ares_core.contracts import content_digest
from ares_core.postgres import PostgreSQLStateStore, migrate_postgres
from ares_core.postgres_occurrence_queue import PostgreSQLOccurrenceQueue
from ares_core.state import StateError

DSN=os.environ.get('ARES_TEST_POSTGRES_DSN')
uid=lambda: str(uuid4())
D='f'*64

@unittest.skipUnless(DSN,'ARES_TEST_POSTGRES_DSN is not configured')
class OccurrencePostgres(unittest.TestCase):
    def setUp(self):
        import psycopg
        from psycopg import sql
        self.schema='p1_test_'+uuid4().hex
        def cleanup():
            with psycopg.connect(DSN,autocommit=True) as db:
                db.execute(sql.SQL('DROP SCHEMA {} CASCADE').format(sql.Identifier(self.schema)))
        migrate_postgres(DSN,schema=self.schema)
        self.addCleanup(cleanup)
        self.scope={'installation_id':uid(),'tenant_id':uid(),'environment_id':uid()}
        self.stream,self.operator,self.source=uid(),uid(),'synthetic.audit'
        self.store=self.enterContext(PostgreSQLStateStore(DSN,schema=self.schema))
        self.now=100
        self.q=self.queue(self.store)
        self.mode={'format':'ares.k06.live-occurrence-mode/1','scope':self.scope,'stream_id':self.stream,
                   'source':self.source,'operator_id':self.operator,'origin_policy_digest':D,'generation_id':uid(),
                   'collector_config_sha256':D,'classification':'synthetic_live_test','identity_mode':'per_occurrence_v1'}
        self.q.install(self.mode,queue_policy_digest=D,raw_policy_digest=D,provider_policy_digest=D,
                       max_jobs=2,max_parallel=1,expires=300,authorize=True)

    def queue(self,store,scope=None):
        return PostgreSQLOccurrenceQueue(store.session(scope or self.scope,self.operator),self.stream,
                                         self.source,self.operator,clock=lambda:self.now)

    def record(self,previous,seq,expiry=250):
        oid,fid=uid(),uid()
        src={k:self.mode[k] for k in ('scope','source','operator_id','generation_id','classification','collector_config_sha256','origin_policy_digest')}
        src.update(runtime_stream_id=self.stream,expires_at_epoch=300,max_raw_ttl_seconds=200)
        pin={'scope':self.scope,'source_id':self.source,'bundle_id':D,'artifact_digest':D,'runtime_version':'1.0.0'}
        f={'scope':self.scope,'stream_id':self.stream,'source':self.source,'pin':{k:pin[k] for k in ('scope','source_id','bundle_id','artifact_digest')},'outcome':'unknown_format',
           'input_digest':D,'diagnostics_digest':D,'matches_digest':D,'identity_mode':'per_occurrence_v1',
           'mode_digest':content_digest(self.mode),'observation_id':oid,'attempt':1}
        ref={'entity':{'scope':self.scope,'kind':'runtime_feedback','id':fid},'revision':1,'content_digest':content_digest(f)}
        m={'format':'ares.local.live-raw.manifest/1','scope':self.scope,'source':self.source,'operator_id':self.operator,
           'runtime_stream_id':self.stream,'classification':'live_raw_teaching','raw_source':src,'source_policy_digest':D,
           'provider_policy_digest':D,'observation_id':oid,'attempt':1,'origin_digest':D,'input_digest':D,
           'feedback_digest':content_digest(ref),'pin':pin,'expires_at_epoch':expiry,'input_bytes':12,'raw_persisted_here':False}
        return dict(previous_cursor=previous,sequence=seq,manifest=m,manifest_digest=content_digest(m),
                    feedback_id=fid,feedback_origin=f,authorize=True)

    def test_exact_import_quota_and_concurrent_claim_receipt(self):
        a,b,c=self.record(0,5),self.record(5,9),self.record(9,10)
        first=self.q.import_committed(**a)
        self.assertEqual(self.q.import_committed(**a),first)
        self.q.import_committed(**b)
        self.assertIsNone(self.q.import_committed(**c))
        self.assertEqual(self.q.status()['cursor'],9)
        ops=[uid(),uid()]
        def worker(op):
            with PostgreSQLStateStore(DSN,schema=self.schema) as s:
                return self.queue(s).claim(op,lease_seconds=10,authorize=True)
        with ThreadPoolExecutor(max_workers=2) as pool:
            result=list(pool.map(worker,ops))
        self.assertEqual(sum(r is not None for r in result),1)
        ix=next(i for i,r in enumerate(result) if r is not None)
        claim=result[ix]
        self.assertEqual(worker(ops[ix]),claim)
        with self.assertRaises(StateError):
            self.q.claim(ops[ix],lease_seconds=11,authorize=True)
        self.now=111
        self.assertIsNone(self.q.claim(uid(),lease_seconds=10,authorize=True))
        self.assertEqual(self.q.status()['counts'],{'queued':1,'needs_reconcile':1})
        with self.assertRaises(StateError):
            self.q.close(uid(),observation=claim['observation'],claim_id=claim['claim_id'],revision=claim['revision'],authorize=True)

    def test_expiry_scope_revocation_and_atomic_rollback(self):
        with self.assertRaises(StateError):
            self.queue(self.store,{'installation_id':uid(),'tenant_id':uid(),'environment_id':uid()}).status()
        a=self.record(0,4,expiry=99)
        self.assertEqual(self.q.import_committed(**a)['state'],'expired')
        b=self.record(4,5)
        with self.assertRaises(RuntimeError):
            with self.store.session(self.scope,self.operator).atomic():
                self.q.import_committed(**b)
                raise RuntimeError('crash')
        self.assertEqual(self.q.status()['cursor'],4)
        self.q.import_committed(**b)
        claim=self.q.claim(uid(),lease_seconds=10,authorize=True)
        op=uid()
        first=self.q.close(op,observation=claim['observation'],claim_id=claim['claim_id'],revision=claim['revision'],authorize=True)
        self.assertEqual(self.q.close(op,observation=claim['observation'],claim_id=claim['claim_id'],revision=claim['revision'],authorize=True),first)
        self.q.revoke(authorize=True)
        with self.assertRaises(StateError):
            self.q.claim(uid(),lease_seconds=10,authorize=True)
        self.assertEqual(self.q.status()['provider_handoffs'],0)

    def test_source_mode_fence_and_f02_shared_tx(self):
        sess=self.store.session(self.scope,self.operator)
        op,tid=uid(),uid()
        with self.assertRaises(RuntimeError):
            with sess.atomic():
                self.q.import_committed(**self.record(0,1))
                sess.create_task(tid,owner_domain='parser',kind='synthetic',operation_id=op)
                raise RuntimeError('rollback')
        self.assertEqual(self.q.status()['cursor'],0)
        with self.assertRaises(StateError):
            sess.get_task(tid)
        with self.assertRaises(Exception):
            with sess._native_occurrence_atomic() as db:
                db.execute('INSERT INTO k06_feedback VALUES (%s,%s,%s,%s)',
                           (sess.scope_key,uid(),D,'{"stream_id":"'+self.stream+'","source":"'+self.source+'"}'))
