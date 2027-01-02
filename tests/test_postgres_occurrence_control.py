"""P2 actual PostgreSQL+Rust acceptance, synthetic source and offline model only."""
from dataclasses import replace
from datetime import datetime,timedelta,timezone
import hashlib,os,time,unittest
from uuid import uuid4

from ares_core.contracts import canonical_json,content_digest
from ares_core.f07_pilot import runtime_binary
from ares_core.runtime_stand import RuntimeStand,StandError
from ares_core.runtime_ingress_stand import RuntimeIngressStand
from ares_core import runtime_live_origin as origin
from ares_core.postgres import PostgreSQLStateStore,migrate_postgres
from ares_core.postgres_control_binding import configure,verify_binding,local_read
from ares_core.postgres_f07_bridge import scan_once
from ares_core.postgres_occurrence_control import PostgreSQLOccurrenceControl
from ares_core.research_reconcile import TaskPlan
from ares_core.scheduler import Scheduler
from ares_core.gateway import ContextAccess,Limits,ModelGateway,RoutePolicy,ModelRequest,ProviderResult
from ares_core._f04 import timestamp,ControlError
from ares_core.state import StateError
import test_stand_live_origin as live_fixture
from test_stand_delivery_horizon import event,now
from test_gateway import protected,money

DSN=os.environ.get('ARES_TEST_POSTGRES_DSN')
uid=lambda:str(uuid4())


@unittest.skipUnless(DSN and runtime_binary(),'actual PostgreSQL DSN and native Rust required')
class P2Postgres(unittest.TestCase):
    def setUp(self):
        import psycopg
        from psycopg import sql
        self.schema='p2_test_'+uuid4().hex
        migrate_postgres(DSN,schema=self.schema)
        def cleanup():
            with psycopg.connect(DSN,autocommit=True) as db:
                db.execute(sql.SQL('DROP SCHEMA {} CASCADE').format(sql.Identifier(self.schema)))
        self.addCleanup(cleanup)
        f=live_fixture.LiveOriginTests('test_native_http_origin_duplicate_revocation_never_fixture_relabel');f.setUp();self.addCleanup(f.doCleanups)
        # Long enough to run actual Rust checks before admission, retains original TTL.
        f.policy['max_raw_ttl_seconds']=60
        f.pd=content_digest(f.policy);f.path.write_bytes(canonical_json(f.policy))
        f.sha=hashlib.sha256(f.path.read_bytes()).hexdigest()
        f.approve()
        self.f=f;self.root=f.root
        self.store=self.enterContext(PostgreSQLStateStore(DSN,schema=self.schema))
        self.binding=uid()
        self.kw=dict(binding_id=self.binding,max_jobs=2,max_parallel=1,expires=f.policy['expires_at_epoch'],authorize=True)

    def send(self,*samples):
        f=self.f
        with RuntimeIngressStand.open(self.root,runtime_binary=runtime_binary(),busy_timeout_seconds=1) as ingress:
            binding=origin.bind(ingress.flow,ingress.scope,ingress.source,ingress.operator_id,f.pd,'a'*64)
            for raw in samples:
                delivery=event(now(),raw)
                self.assertTrue(ingress.ingest_bytes(delivery['id'],0,raw,delivery_time_ms=delivery['received_at_ms'],live_context=binding)['ack'])

    def local_business_counts(self):
        with local_read(self.root,'state.db') as db:
            return tuple(db.execute('SELECT count(*) FROM '+t).fetchone()[0] for t in
                         ('f02_history','k06_feedback','k06_occurrences','k06_work'))

    def test_native_ingress_pg_bridge_and_actual_gateway_known_effect(self):
        raw=b'unknown synthetic p2 distinguished sample'
        self.send(raw)
        self.assertEqual(self.local_business_counts(),(0,0,0,0))
        marker=configure(self.root,self.store,**self.kw)
        self.assertEqual(configure(self.root,self.store,**self.kw),marker)
        with self.assertRaises(StandError):RuntimeStand.open(self.root)
        self.send(raw,b'another unknown synthetic p2')
        first=scan_once(self.root,self.store)
        self.assertEqual((first['state'],first['processed']),('capacity',2))
        _,_,q=verify_binding(self.root,self.store)
        self.assertEqual(q.status()['counts'],{'queued':2})
        self.assertEqual(self.local_business_counts(),(0,0,0,0))
        # Two deliveries with the same content remain independent PG K06 identities.
        with q.session._native_occurrence_atomic() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM k06_feedback').fetchone()[0],2)
            self.assertNotIn(raw.decode(),str(db.execute('SELECT body FROM p1_job').fetchall()))
        claim=q.claim(uid(),lease_seconds=45,authorize=True)
        from ares_core.engine_fixture import fixture_ref
        plan=TaskPlan('investigate',(fixture_ref(q.scope,'synthetic_fixture',999,{'fixture':'offline'}),),{'criterion':'offline-test-only'})
        scheduler=Scheduler(q.session,capacities={'research':1})
        control=PostgreSQLOccurrenceControl(q,scheduler)
        task=control.prepare(claim,plan,authorize=True)
        self.assertEqual(control.prepare(claim,plan,authorize=True),task)
        op=uid();admitted=control.admit(claim,op,ttl_seconds=10,authorize=True)
        self.assertEqual(control.admit(claim,op,ttl_seconds=10,authorize=True),admitted)
        admission=admitted['admission'];control.assert_current(claim,admission)
        sent=[]
        def offline(r):
            control.assert_current(claim,admission);sent.append(r.call_id)
            return ProviderResult(protected(q.scope),3,2,money('0.000010'))
        gw=ModelGateway(q.session,scheduler,providers={'offline':offline},context_access=lambda r:ContextAccess(True,('synthetic',),True),platform_admin=True,lease_seconds=5)
        limits=Limits(1,3,100,100,money('1.00'))
        for dim,bucket in (('provider','offline'),('tenant',q.scope['tenant_id']),('payer','ares')):
            gw.set_limits(dim,bucket,limits)
        route=gw.install_route(RoutePolicy(uid(),'parser','offline','offline.synthetic','community_hosted','ares',('synthetic',),limits))
        req=ModelRequest(uid(),uid(),q.scope,admission['task_ref'],admission['attempt_id'],admission['epoch'],uid(),route,
                         'offline.synthetic','ares','community_hosted',protected(q.scope),8,6,money('0.05'),
                         timestamp(datetime.now(timezone.utc)+timedelta(seconds=30)),('synthetic',))
        receipt=gw.invoke(req,admission_id=admission['admission_id'])
        self.assertEqual(receipt['state'],'settled')
        # A new independent store reads the same F02/F04 committed effect.
        with PostgreSQLStateStore(DSN,schema=self.schema) as reopened:
            _,_,q2=verify_binding(self.root,reopened)
            sch2=Scheduler(q2.session)
            fresh=ModelGateway(q2.session,sch2,providers={'offline':lambda r:self.fail('duplicate physical handoff')},
                               context_access=lambda r:ContextAccess(True,('synthetic',),True),platform_admin=True)
            self.assertEqual(fresh.invoke(req,admission_id=admission['admission_id']),receipt)
            self.assertEqual(q2.session.get_effect(req.operation_id)['dispatch_count'],1)
            self.assertEqual(PostgreSQLOccurrenceControl(q2,sch2).admit(claim,op,ttl_seconds=10,authorize=True),admitted)
        self.assertEqual(sent,[req.call_id])
        self.assertEqual(self.local_business_counts(),(0,0,0,0))

    def test_binding_refuses_missing_pg_and_reopen_legacy(self):
        configure(self.root,self.store,**self.kw)
        with self.assertRaises(StandError):RuntimeStand.open(self.root)
        other='p2_wrong_'+uuid4().hex
        import psycopg
        from psycopg import sql
        migrate_postgres(DSN,schema=other)
        def cleanup():
            with psycopg.connect(DSN,autocommit=True) as db:db.execute(sql.SQL('DROP SCHEMA {} CASCADE').format(sql.Identifier(other)))
        self.addCleanup(cleanup)
        with PostgreSQLStateStore(DSN,schema=other) as wrong:
            with self.assertRaises(StateError):verify_binding(self.root,wrong)
        # F07 ingress is independent of the legacy control fence.
        self.send(b'unknown after pg bound')
        self.assertEqual(scan_once(self.root,self.store)['processed'],1)

    def test_actual_lexical_material_prepares_real_domain_and_pg_admission(self):
        from ares_core.postgres_live_material import prepare_live_lexical
        from ares_core.stand_live_lexical import TASK
        from ares_core.research_reconcile import TaskPlan
        raw=canonical_json({'kind':'pg-live-lexical-wire','sensor':'isolated-private-sample','reading':17})
        configure(self.root,self.store,**self.kw)
        self.send(raw)
        self.assertEqual(scan_once(self.root,self.store)['processed'],1)
        _,_,q=verify_binding(self.root,self.store)
        claim=q.claim(uid(),lease_seconds=45,authorize=True)
        with self.assertRaises(StateError):
            with prepare_live_lexical(self.root,self.store,claim,authorize_local_material=False):pass
        with prepare_live_lexical(self.root,self.store,claim,scheduler_capacity=1,authorize_local_material=True) as prepared:
            self.assertEqual(prepared.task['kind'],TASK)
            self.assertEqual(prepared.task['input_refs'],prepared.domain.task_inputs)
            self.assertEqual(prepared.task['goal_criteria'],prepared.domain.goal_criteria)
            self.assertEqual(TaskPlan.for_domain(prepared.domain).kind,TASK)
            material=prepared.current()
            self.assertEqual(material['manifest_digest'],claim['manifest_digest'])
            worker=uid();request=uid()
            a=prepared.admit(request,ttl_seconds=10,executor_id=worker,authorize=True)
            self.assertEqual(a['state'],'admitted')
            self.assertEqual(prepared.admit(request,ttl_seconds=10,executor_id=worker,authorize=True),a)
            prepared.control.assert_current(claim,a['admission'])
            self.assertNotIn(raw.decode(),str(prepared.task))
        self.assertEqual(self.local_business_counts(),(0,0,0,0))
