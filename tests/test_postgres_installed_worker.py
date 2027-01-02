"""Local actual PG+Rust helper validation, no Docker/Vector claim."""
import json,unittest,threading
from unittest import mock
from private_pg_dns import private_pg_dns
from ares_core.contracts import canonical_json,content_digest
from ares_core.postgres import PostgreSQLStateStore
from ares_core.postgres_control_binding import configure,verify_binding
from ares_core.postgres_f07_bridge import scan_once
from ares_core.postgres_live_https import provision
import test_postgres_occurrence_control as fixture
import stand_pg_installed_fixture as h

@unittest.skipUnless(fixture.DSN and fixture.runtime_binary(),"actual PostgreSQL DSN and native Rust required")
class LocalHarness(unittest.TestCase):
    def test_worker_concurrent_publish_fault_and_quiet(self):
        f=fixture.P2Postgres('test_actual_lexical_material_prepares_real_domain_and_pg_admission')
        f.setUp();self.addCleanup(f.doCleanups)
        configure(f.root,f.store,**{**f.kw,'max_jobs':8,'max_parallel':2})
        provision(f.root,f.store,h.FAKE_KEY.encode(),timeout=5,expires_at_epoch=f.f.policy['expires_at_epoch'],max_provider_handoffs=16,authorize=True)
        def app_factory():return PostgreSQLStateStore(fixture.DSN,schema=f.schema)
        def sample(kind,i):return canonical_json({'kind':kind,'sensor':h.MARKER+'-'+str(i),'reading':i})
        with mock.patch.object(h,'ROOT',f.root),mock.patch.object(h,'factory',side_effect=app_factory),mock.patch.object(h,'verify_app'):
            f.send(sample(h.ALPHA,1),sample(h.BETA,2))
            self.assertEqual(scan_once(f.root,f.store)['processed'],2)

            try:result=h.work('work',45,database_dsn=fixture.DSN)
            except Exception:
                print('WORK_DIAG',h.snapshot(),flush=True)
                raise
            self.assertEqual(result['fake_handoffs_this_run'],10)
            f.send(sample(h.GAMMA,3));self.assertEqual(scan_once(f.root,f.store)['processed'],1)
            fault=h.work('fault',45,database_dsn=fixture.DSN);self.assertEqual(fault['fake_handoffs_this_run'],1)
            f.send(sample(h.ALPHA,4),sample(h.BETA,5));self.assertEqual(scan_once(f.root,f.store)['processed'],2)
            final=h.work('quiet',45,database_dsn=fixture.DSN);self.assertEqual(final['fake_handoffs_this_run'],0)
            self.assertEqual(final['snapshot']['queue'],{'staged':2,'needs_reconcile':1})
            self.assertEqual(final['snapshot']['runtime_preview']['unique_match'],2)
            self.assertEqual(final['snapshot']['legacy_sqlite_business_rows'],0)

    def test_preexisting_queue_native_recheck_no_provider(self):
        f=fixture.P2Postgres('test_actual_lexical_material_prepares_real_domain_and_pg_admission')
        f.setUp();self.addCleanup(f.doCleanups)
        configure(f.root,f.store,**{**f.kw,'max_jobs':8,'max_parallel':2})
        provision(f.root,f.store,h.FAKE_KEY.encode(),timeout=5,expires_at_epoch=f.f.policy['expires_at_epoch'],max_provider_handoffs=16,authorize=True)
        def app_factory():return PostgreSQLStateStore(fixture.DSN,schema=f.schema)
        def sample(kind,i):return canonical_json({'kind':kind,'sensor':h.MARKER+'-'+str(i),'reading':i})
        budget={'model_calls':8,'tool_calls':16,'max_steps':16,'max_input_tokens':65536,'max_output_tokens':2048,
                'context_results':16,'context_evidence':32,'max_corrections':1,'lease_seconds':45}
        def work(provider):
            with mock.patch('ares_core.provider_https_transport.http.client.HTTPSConnection',side_effect=provider.connect),mock.patch('socket.socket',side_effect=AssertionError('no external socket')),private_pg_dns(fixture.DSN):
                return h.run(f.root,app_factory,budget,parallel=2,poll_seconds=1,stop=threading.Event(),authorize=True,authorize_publication=True,once=True)
        a=sample(h.ALPHA,1);b=sample(h.BETA,2)
        f.send(a,b,a,sample(h.BETA,3))
        self.assertEqual(scan_once(f.root,f.store)['processed'],4)
        provider=h.TLSFixture('work');first=work(provider)
        self.assertEqual(first['staged_this_run'],2);self.assertEqual(len(provider.posts),10)
        quiet=h.TLSFixture('quiet');second=work(quiet)
        self.assertEqual(second['reused_lexical_this_run'],2);self.assertEqual(quiet.posts,[])
        with app_factory() as fresh:
            _,_,q=verify_binding(f.root,fresh)
            self.assertEqual(q.status()['counts'],{'staged':2,'reused_lexical':2})
            with q.session._native_occurrence_atomic() as db:
                rows=db.execute('SELECT body FROM p5_occurrence_recheck').fetchall()
                self.assertEqual(len(rows),2)
                receipts=[json.loads(r[0]) for r in rows]
                self.assertEqual(len({r['observation'] for r in receipts}),2)
                self.assertTrue(all(r['native_outcome']=='unique_match' and r['proof']['provisional_eligible'] and content_digest(r['proof'])==r['proof_digest'] and not r['capture_semantics_verified'] and r['provider_handoffs']==0 for r in receipts))
                self.assertNotIn(h.MARKER,str(receipts))
                self.assertEqual(db.execute('SELECT count(*) FROM k06_feedback').fetchone()[0],4)
                self.assertEqual(db.execute('SELECT count(*) FROM p2_claim_task').fetchone()[0],2)
        third=work(quiet)
        self.assertEqual(third['reused_lexical_this_run'],0);self.assertEqual(quiet.posts,[])
        self.assertEqual(f.local_business_counts(),(0,0,0,0))

    def test_expired_unstarted_and_bound_uncertain_claims(self):
        from ares_core.postgres_occurrence_recheck import finish_unstarted,release_unstarted
        from ares_core.postgres_occurrence_control import PostgreSQLOccurrenceControl
        from ares_core.research_reconcile import TaskPlan
        from ares_core.scheduler import Scheduler
        from ares_core.engine_fixture import fixture_ref
        from ares_core.state import StateError
        f=fixture.P2Postgres('test_actual_lexical_material_prepares_real_domain_and_pg_admission')
        f.setUp();self.addCleanup(f.doCleanups)
        configure(f.root,f.store,**{**f.kw,'max_jobs':4,'max_parallel':2})
        f.send(b'unknown one',b'unknown two')
        self.assertEqual(scan_once(f.root,f.store)['processed'],2)
        _,_,q=verify_binding(f.root,f.store)
        first=q.claim(fixture.uid(),lease_seconds=45,authorize=True)
        second=q.claim(fixture.uid(),lease_seconds=45,authorize=True)
        plan=TaskPlan('investigate',(fixture_ref(q.scope,'synthetic_fixture',999,{'fixture':'offline'}),),{'criterion':'offline-test-only'})
        PostgreSQLOccurrenceControl(q,Scheduler(q.session,capacities={'research':2})).prepare(second,plan,authorize=True)
        q.clock=lambda:max(first['expires'],second['expires'])+1
        self.assertIsNone(q.claim(fixture.uid(),lease_seconds=45,authorize=True))
        self.assertEqual(q.status()['counts'],{'needs_reconcile':2})
        self.assertEqual(release_unstarted(q,authorize=True),1)
        self.assertEqual(release_unstarted(q,authorize=True),0)
        self.assertEqual(q.status()['counts'],{'expired':1,'needs_reconcile':1})
        with q.session._native_occurrence_atomic() as db:
            rows=db.execute('SELECT body FROM p5_occurrence_recheck').fetchall()
            self.assertEqual(len(rows),1)
            receipt=json.loads(rows[0][0])
            self.assertEqual((receipt['observation'],receipt['state'],receipt['reason']),
                             (first['observation'],'expired','unstarted_reconciled'))
        with self.assertRaises(StateError):
            finish_unstarted(q,second,'test_no_release',authorize=True)

    def test_ambiguous_current_overlay_blocks_without_model(self):
        f=fixture.P2Postgres('test_actual_lexical_material_prepares_real_domain_and_pg_admission')
        f.setUp();self.addCleanup(f.doCleanups)
        configure(f.root,f.store,**{**f.kw,'max_jobs':8,'max_parallel':2})
        provision(f.root,f.store,h.FAKE_KEY.encode(),timeout=5,expires_at_epoch=f.f.policy['expires_at_epoch'],max_provider_handoffs=16,authorize=True)
        def app_factory():return PostgreSQLStateStore(fixture.DSN,schema=f.schema)
        def sample(kind,i):return canonical_json({'kind':kind,'sensor':h.MARKER+'-'+str(i),'reading':i})
        budget={'model_calls':8,'tool_calls':16,'max_steps':16,'max_input_tokens':65536,'max_output_tokens':2048,
                'context_results':16,'context_evidence':32,'max_corrections':1,'lease_seconds':45}
        def work(provider):
            with mock.patch('ares_core.provider_https_transport.http.client.HTTPSConnection',side_effect=provider.connect),mock.patch('socket.socket',side_effect=AssertionError('no external socket')),private_pg_dns(fixture.DSN):
                return h.run(f.root,app_factory,budget,parallel=2,poll_seconds=1,stop=threading.Event(),authorize=True,authorize_publication=True,once=True)
        # Each candidate independently admits its own real occurrence; their
        # selectors overlap only on a third already queued occurrence.
        original=h._script_rule
        def overlapping(rule,ctx):
            if rule['discriminators']=={'kind':h.ALPHA}:
                rule={**rule,'discriminators':{'sensor':h.MARKER+'-1'},'captures':[{'name':k,'key':k,'required':True} for k in ('kind','reading')]}
            return original(rule,ctx)
        f.send(sample(h.ALPHA,1),sample(h.BETA,2),sample(h.BETA,1))
        self.assertEqual(scan_once(f.root,f.store)['processed'],3)
        provider=h.TLSFixture('work')
        with mock.patch.object(h,'_script_rule',side_effect=overlapping):
            result=work(provider)
        self.assertEqual(result['staged_this_run'],2)
        self.assertEqual(result['publication_receipts_this_run'],2)
        self.assertEqual(len(provider.posts),10)
        quiet=h.TLSFixture('quiet');result=work(quiet)
        self.assertEqual(result['reused_lexical_this_run'],0)
        self.assertEqual(result['blocked_before_attempt_this_run'],1)
        self.assertEqual(quiet.posts,[])
        with app_factory() as fresh:
            _,_,q=verify_binding(f.root,fresh)
            self.assertEqual(q.status()['counts'],{'staged':2,'blocked':1})
            with q.session._native_occurrence_atomic() as db:
                receipt=json.loads(db.execute('SELECT body FROM p5_occurrence_recheck').fetchone()[0])
                self.assertEqual(receipt['reason'],'native_recheck_ambiguous_or_unproven')
                self.assertEqual(receipt['native_outcome'],'ambiguous_parser')
                self.assertIsNone(receipt['parser'])
                self.assertIsNone(receipt['proof_digest'])
                self.assertIsNone(receipt['proof'])
                self.assertEqual(db.execute('SELECT count(*) FROM p2_claim_task').fetchone()[0],2)

    def test_historical_recheck_receipt_exact_readback(self):
        from ares_core.postgres_occurrence_recheck import recheck,FORMAT
        from ares_core.contracts import content_digest
        f=fixture.P2Postgres('test_actual_lexical_material_prepares_real_domain_and_pg_admission')
        f.setUp();self.addCleanup(f.doCleanups)
        configure(f.root,f.store,**f.kw)
        f.send(b'unknown historical')
        self.assertEqual(scan_once(f.root,f.store)['processed'],1)
        _,_,q=verify_binding(f.root,f.store)
        claim=q.claim(fixture.uid(),lease_seconds=45,authorize=True)
        old={'format':FORMAT,'scope':q.scope,'stream':q.stream,'source':q.source,'operator_id':q.operator,
             'observation':claim['observation'],'attempt':claim['attempt'],'claim_id':claim['claim_id'],
             'claim_revision':claim['revision'],'manifest_digest':claim['manifest_digest'],'feedback_id':claim['feedback_id'],
             'state':'blocked','reason':'insufficient_material_lifetime','overlay_generation':None,
             'overlay_id':None,'overlay_digest':None,'parser':None,'input_digest':None,'proof_digest':None,
             'capture_semantics_verified':False,'independent_semantic_evidence':False,
             'normalization_authority':False,'provider_handoffs':0}
        # Simulates historical v1 row written before safe proof fields existed,
        # without modifying an immutable receipt or reopening source material.
        with q.session._native_occurrence_atomic() as db:
            db.execute('INSERT INTO p5_occurrence_recheck VALUES (%s,%s,%s,%s,%s,%s,%s,%s)',(*q.key,claim['observation'],claim['attempt'],canonical_json(old).decode(),content_digest(old)))
            q._update(db,claim,state='blocked',reason=old['reason'])
        with mock.patch('ares_core.postgres_occurrence_recheck._read_material',side_effect=AssertionError('historical material reopened')):
            self.assertEqual(recheck(f.root,f.store,claim,authorize=True),old)
