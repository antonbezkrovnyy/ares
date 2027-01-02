"""Actual PG grant + native F07 expiry/retirement/duplicate horizon."""
import hashlib,time,unittest
from dataclasses import replace
from unittest import mock
from ares_core.contracts import canonical_json,content_digest,load_json
from ares_core.f07_pilot import runtime_binary
from ares_core.runtime_ingress_stand import RuntimeIngressStand
from ares_core.runtime_flow import FlowError
from ares_core.runtime_retention import status
from ares_core import runtime_live_origin as origin
from ares_core.postgres_control_binding import configure,verify_binding,local_read
from ares_core.postgres_f07_bridge import scan_once
from ares_core.postgres_expired_retirement import approve_retirement,export_retirement
from ares_core.runtime_pg_expired_retirement import GRANT_FILE
from ares_core.postgres_occurrence_control import PostgreSQLOccurrenceControl
from ares_core.research_reconcile import TaskPlan
from ares_core.scheduler import Scheduler
from ares_core.engine_fixture import fixture_ref
from test_stand_delivery_horizon import event,now
import test_postgres_occurrence_control as fixture

@unittest.skipUnless(fixture.DSN and runtime_binary(),'actual PostgreSQL and Rust required')
class ExpiredRetirement(unittest.TestCase):
    def test_exact_grants_expiry_active_guard_watermark_tombstone_gc(self):
        f=fixture.P2Postgres('test_actual_lexical_material_prepares_real_domain_and_pg_admission')
        self.addCleanup(f.doCleanups)
        live=fixture.live_fixture;old_approve=live.LiveOriginTests.approve;old_horizon=live.configure_horizon
        def approve(x,*args,**kw):
            x.policy['max_raw_ttl_seconds']=2;x.pd=content_digest(x.policy);x.path.write_bytes(canonical_json(x.policy));x.sha=hashlib.sha256(x.path.read_bytes()).hexdigest()
            return old_approve(x,*args,**kw)
        def horizon(flow,p):
            return old_horizon(flow,replace(p,retirement=replace(p.retirement,min_completed_age_seconds=1,max_tombstones=6),delivery_horizon_seconds=8))
        with mock.patch.object(live.LiveOriginTests,'approve',approve),mock.patch.object(live,'configure_horizon',side_effect=horizon):f.setUp()
        configure(f.root,f.store,**{**f.kw,'max_jobs':4,'max_parallel':2})
        approved=approve_retirement(f.root,f.store,authorize=True)
        self.assertEqual(approved,approve_retirement(f.root,f.store,authorize=True))
        def send(ingress,delivery,raw):
            binding=origin.bind(ingress.flow,ingress.scope,ingress.source,ingress.operator_id,f.f.pd,'a'*64)
            return ingress.ingest_bytes(delivery['id'],0,raw,delivery_time_ms=delivery['received_at_ms'],live_context=binding)
        a,b,c=b'private-retire-active',b'private-retire-terminal',b'private-retire-unscanned'
        ea,eb,ec=event(now(),a),event(now(),b),event(now(),c)
        with RuntimeIngressStand.open(f.root,runtime_binary=runtime_binary(),busy_timeout_seconds=1) as ingress:
            ra=send(ingress,ea,a);rb=send(ingress,eb,b)
            self.assertTrue(ra['ack'] and rb['ack'])
        self.assertEqual(scan_once(f.root,f.store)['processed'],2)
        _,_,q=verify_binding(f.root,f.store)
        first=q.claim(fixture.uid(),lease_seconds=10,authorize=True)
        self.assertEqual(first['observation'],ra['observation_id'])
        plan=TaskPlan('investigate',(fixture_ref(q.scope,'synthetic_fixture',999,{'fixture':'offline'}),),{'criterion':'offline-test-only'})
        task=PostgreSQLOccurrenceControl(q,Scheduler(q.session,capacities={'research':2})).prepare(first,plan,authorize=True)
        with RuntimeIngressStand.open(f.root,runtime_binary=runtime_binary(),busy_timeout_seconds=1) as ingress:
            rc=send(ingress,ec,c);self.assertTrue(rc['ack'])
        # Before TTL, grant publisher must not authorize deletion.
        early=export_retirement(f.root,f.store,authorize=True);self.assertEqual(early['grants'],0)
        time.sleep(max(0,max(ra['expires'],rb['expires'],rc['expires'])+0.15-time.time()))
        exported=export_retirement(f.root,f.store,authorize=True)
        self.assertEqual(exported['grants'],1,exported);self.assertEqual(exported['watermark'],2)
        batch=load_json((f.root/GRANT_FILE).read_bytes());self.assertEqual(batch['body']['grants'][0]['body']['observation'],rb['observation_id'])
        self.assertNotIn('private-retire-',str(batch))
        with RuntimeIngressStand.open(f.root,runtime_binary=runtime_binary(),busy_timeout_seconds=1) as ingress:
            m=ingress.maintain_horizon(ingress.horizon_policy,limit=20);self.assertEqual(m['retired_pg_unknown_this_batch'],1,m)
            self.assertEqual(ingress.maintain_horizon(ingress.horizon_policy,limit=20)['retired_pg_unknown_this_batch'],0)
            dup=send(ingress,eb,b);self.assertTrue(dup['ack'] and dup['duplicate'])
            self.assertEqual((dup['observation_id'],dup['outcome'],dup['retirement_kind']),(rb['observation_id'],'unknown_format','expired_pg_failure'))
            with self.assertRaisesRegex(FlowError,'delivery_identity_conflict'):send(ingress,eb,b'other')
        # Unscanned row cannot retire before its own exact committed disposition.
        self.assertEqual(scan_once(f.root,f.store)['processed'],1)
        for _ in range(3):
            x=export_retirement(f.root,f.store,authorize=True)
            if x['grants']:break
        self.assertEqual(x['grants'],1,x);self.assertEqual(x['watermark'],3)
        with RuntimeIngressStand.open(f.root,runtime_binary=runtime_binary(),busy_timeout_seconds=1) as ingress:
            self.assertEqual(ingress.maintain_horizon(ingress.horizon_policy,limit=20)['retired_pg_unknown_this_batch'],1)
            dup2=send(ingress,ec,c);self.assertTrue(dup2['duplicate']);self.assertEqual(dup2['outcome'],'unknown_format')
        with local_read(f.root,'runtime.db') as db:
            self.assertEqual(db.execute('SELECT count(*) FROM obs').fetchone()[0],1)
            self.assertEqual(db.execute('SELECT count(*) FROM research_failures').fetchone()[0],1)
            rr=status(db,canonical_json(q.scope),q.source)
            self.assertEqual((rr['retired_complete'],rr['retired_pg_unknown'],rr['retired_pg_unknown_duplicates'],rr['pg_unknown_tombstones']),(0,2,2,2))
        with q.session._native_occurrence_atomic() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM p8_retirement_grant').fetchone()[0],2)
            self.assertEqual(db.execute('SELECT count(*) FROM p2_ingress_disposition').fetchone()[0],3)
            self.assertEqual(db.execute('SELECT count(*) FROM k06_feedback').fetchone()[0],3)
            self.assertEqual(q.session.get_task(task['task_id'])['state'],'READY')
        # Real delivery horizon, not a forged complete outcome or permanent
        # dedup key. GC preserves typed cumulative counters.
        time.sleep(max(0,(max(eb['received_at_ms'],ec['received_at_ms'])+8100)/1000-time.time()))
        with RuntimeIngressStand.open(f.root,runtime_binary=runtime_binary(),busy_timeout_seconds=1) as ingress:
            m=ingress.maintain_horizon(ingress.horizon_policy,limit=20)
            self.assertEqual(m['gc_this_batch'],2,m)
            stale=send(ingress,eb,b);self.assertEqual(stale['outcome'],'stale_rejected');self.assertFalse(stale['ack'])
        with local_read(f.root,'runtime.db') as db:
            rr=status(db,canonical_json(q.scope),q.source)
            self.assertEqual((rr['retired_complete'],rr['retired_pg_unknown'],rr['pg_unknown_tombstones'],rr['expired_pg_unknown_tombstones']),(0,2,0,2))
        self.assertEqual(f.local_business_counts(),(0,0,0,0))

    def test_idle_native_http_owner_sweeps_and_retires_without_new_delivery(self):
        f=fixture.P2Postgres('test_actual_lexical_material_prepares_real_domain_and_pg_admission')
        self.addCleanup(f.doCleanups)
        live=fixture.live_fixture;old_approve=live.LiveOriginTests.approve;old_horizon=live.configure_horizon
        def approve(x,*args,**kw):
            x.policy['max_raw_ttl_seconds']=2;x.pd=content_digest(x.policy);x.path.write_bytes(canonical_json(x.policy));x.sha=hashlib.sha256(x.path.read_bytes()).hexdigest()
            return old_approve(x,*args,**kw)
        def horizon(flow,p):
            return old_horizon(flow,replace(p,retirement=replace(p.retirement,min_completed_age_seconds=1,max_tombstones=6),delivery_horizon_seconds=15))
        with mock.patch.object(live.LiveOriginTests,'approve',approve),mock.patch.object(live,'configure_horizon',side_effect=horizon):f.setUp()
        configure(f.root,f.store,**f.kw)
        approve_retirement(f.root,f.store,authorize=True)
        raw=b'private-idle-native-retirement';delivery=event(now(),raw)
        from test_stand_ingress import http,wire
        from test_stand_live_origin import receiver
        def wait(predicate,reason):
            deadline=time.monotonic()+8
            while time.monotonic()<deadline:
                with local_read(f.root,'runtime.db') as db:
                    if predicate(db):return
                time.sleep(.1)
            self.fail(reason)
        with receiver(f.root,f.f.pd,'a'*64) as (port,logs):
            code,report=http(port,wire([delivery]),path='/v2/events')
            self.assertEqual((code,report['new']),(200,1))
            self.assertEqual(scan_once(f.root,f.store)['processed'],1)
            # No more requests. The existing HTTP owner thread's periodic
            # tick releases actual raw at TTL even without a retirement grant.
            wait(lambda db:db.execute('SELECT count(raw) FROM obs').fetchone()[0]==0,'idle raw TTL not enforced')
            with local_read(f.root,'runtime.db') as db:self.assertEqual(db.execute('SELECT count(*) FROM obs').fetchone()[0],1)
            self.assertEqual(export_retirement(f.root,f.store,authorize=True)['grants'],1)
            wait(lambda db:db.execute('SELECT count(*) FROM obs').fetchone()[0]==0,'idle PG grant not applied')
            # Same original identity retained in existing horizon; no new model.
            code,report=http(port,wire([delivery]),path='/v2/events')
            self.assertEqual((code,report['duplicates']), (200,1))
            self.assertEqual(report['outcomes'],{'unknown_format':1})
        self.assertNotIn(raw,bytes(logs))
