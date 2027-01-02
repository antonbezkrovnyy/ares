"""Actual PostgreSQL F02/F04 and provider metadata; fake HTTPS only."""
import os,unittest,io,ssl
from uuid import uuid4
from unittest import mock
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from ares_core.postgres import PostgreSQLStateStore,migrate_postgres
from ares_core.state import StateError
from ares_core.provider_egress_gate import EgressError
from ares_core.contracts import canonical_json,content_digest,load_json
import test_provider_egress_gate as gate_fixture
import test_provider_https_transport as https_fixture
import test_live_raw_category as raw_fixture
import test_stand_downstream_https as derived_fixture
DSN=os.environ.get('ARES_TEST_POSTGRES_DSN')

@unittest.skipUnless(DSN,'requires actual isolated PostgreSQL')
class PostgreSQLProviderTests(unittest.TestCase):
    def setUp(self):
        import psycopg
        from psycopg import sql
        self.schema='test_provider_'+uuid4().hex;self.psycopg=psycopg
        migrate_postgres(DSN,schema=self.schema)
        self.admin=psycopg.connect(DSN,autocommit=True)
        self.admin.execute(sql.SQL('SET search_path TO {}').format(sql.Identifier(self.schema)))
        def cleanup():
            try:self.admin.execute(sql.SQL('DROP SCHEMA {} CASCADE').format(sql.Identifier(self.schema)))
            finally:self.admin.close()
        self.addCleanup(cleanup)
        def factory(*args,**kwargs):return PostgreSQLStateStore(DSN,schema=self.schema)
        self.enterContext(mock.patch.object(gate_fixture,'SQLiteStateStore',factory))
        self.enterContext(mock.patch.object(derived_fixture,'SQLiteStateStore',factory))
    def fixture(self,cls,name):
        f=cls(name);self.addCleanup(f.doCleanups);f.setUp();return f
    def run_fixture(self,cls,name):
        f=self.fixture(cls,name);getattr(f,name)()
    def test_restart_unknown_and_account_shared_rate(self):
        self.run_fixture(gate_fixture.EgressTests,'test_shared_rate_across_cases_restart_and_unknown_receipt')
    def test_one_slot_two_connections(self):
        self.run_fixture(gate_fixture.EgressTests,'test_two_independent_sqlite_sessions_compete_for_one_rate_slot')
    def test_unknown_f04_blocks_concurrency(self):
        self.run_fixture(gate_fixture.EgressTests,'test_unknown_f04_slot_blocks_concurrent_preflight_and_f04_reserve')
    def test_https_sse_actual_f04(self):
        self.run_fixture(https_fixture.HTTPSGateTests,'test_sse_actual_f04_gate_and_no_retry')
    def test_https_sse_unknown(self):
        self.run_fixture(https_fixture.HTTPSGateTests,'test_sse_incomplete_unknown_without_retry')
    def test_revocation_after_receipt(self):
        self.run_fixture(https_fixture.HTTPSGateTests,'test_revocation_after_receipt_no_post')
    def test_derived_domain(self):
        self.run_fixture(derived_fixture.DerivedTests,'test_actual_derived_taxonomy_grant_wire_and_shared_rate')
    def test_unapproved_domain(self):
        self.run_fixture(derived_fixture.DerivedTests,'test_cross_domain_and_unapproved_transport_denied')
    def test_rollback_and_immutable_sql(self):
        f=self.fixture(gate_fixture.EgressTests,'test_receipt_write_rollback_no_mock_effect');f.install();a,r,_=f.task();f.dispatch(a,r)
        self.admin.execute("CREATE FUNCTION fail_egress() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture fault'; END; $$")
        self.admin.execute('CREATE TRIGGER fail_egress BEFORE UPDATE ON provider_egress_account FOR EACH ROW EXECUTE FUNCTION fail_egress()')
        with self.assertRaisesRegex(EgressError,'store_unavailable'):f.mock(r)
        self.assertEqual(f.sends,[]);self.assertEqual(f.gate.status()['possible_handoffs'],0);self.assertEqual(f.gw.get(r.call_id)['state'],'dispatched')
        self.assertEqual(self.admin.execute('SELECT highwater_ms FROM provider_egress_account').fetchone()[0],0)
        self.admin.execute('DROP TRIGGER fail_egress ON provider_egress_account')
        with self.assertRaisesRegex(StateError,'unsupported_statement'):
            with f.session.atomic() as db:db.execute('SELECT * FROM provider_egress_handoff')
        with self.assertRaises(self.psycopg.Error):self.admin.execute('DELETE FROM provider_egress_binding')
        f.gate.revoke(authorize=True)
        with self.assertRaises(self.psycopg.Error):self.admin.execute('UPDATE provider_egress_policy SET revoked=0')
    def test_live_raw_fake_https_no_persisted_material(self):
        x=self.fixture(raw_fixture.LiveRawCategoryTests,'test_exact_live_raw_grant_fake_post_accounting_and_no_relabel');f=x.f;a,r,b,env,raw=x.task()
        self.assertTrue(f.provider.before_intent(r)['allowed']);c=mock.Mock();c.sock=mock.Mock();c.sock.fileno.return_value=1;response=mock.Mock();response.status=200;response.length=0;response.getheader.side_effect=lambda n,default=None:{'content-type':'text/event-stream; charset=utf-8'}.get(n.lower(),default);response.read1.side_effect=io.BytesIO(https_fixture.wire(https_fixture.events(f.policy['model']))).read;c.getresponse.return_value=response
        def post(method,path,body,headers):
            self.assertEqual((method,path),('POST','/v1/chat/completions'));self.assertEqual(f.gate.status()['possible_handoffs'],1);self.assertIn(raw.encode(),body);self.assertFalse(load_json(body)['store'])
        c.request.side_effect=post
        with mock.patch('ares_core.provider_https_transport.http.client.HTTPSConnection',return_value=c),mock.patch('socket.socket',side_effect=AssertionError('no network')),mock.patch('socket.getaddrinfo',side_effect=AssertionError('no DNS')):
            result=f.gw.invoke(r,admission_id=a['admission_id']);self.assertEqual(result['state'],'settled');self.assertEqual(f.gw.invoke(r,admission_id=a['admission_id']),result)
        c.request.assert_called_once();self.assertEqual(f.gate.status()['possible_handoffs'],1)
        from psycopg import sql
        for table in ('provider_egress_account','provider_egress_policy','provider_egress_binding','provider_egress_handoff','provider_egress_rate_permit','provider_https_approval','f04_call'):
            rows=self.admin.execute(sql.SQL('SELECT to_jsonb(t) FROM {} t').format(sql.Identifier(table))).fetchall()
            self.assertNotIn(raw,str(rows));self.assertNotIn('fixture-only-test-key',str(rows))
        f.material.revoke_task(r.task_ref['id']);self.assertFalse(f.provider.access(r).allowed)
    def test_raw_119_receipts_two_workers_only_one_permit(self):
        x=self.fixture(raw_fixture.LiveRawCategoryTests,'test_119_account_receipts_two_workers_reserve_only_one_then_convert');f=x.f;a,r,_,_,_=x.task();a2,r2,_,_,_=x.task()
        # Explicit synthetic history; direct admin fixture only, not a production insertion path.
        scope={**f.scope,'tenant_id':gate_fixture.uid()}
        for i in range(119):
            stamp=f.ms()-59000 if i==0 else f.ms()
            h={'format':'ares.provider.egress.possible-handoff/1','installation':f.scope['installation_id'],'account_id':f.account,'scope':scope,'source':'synthetic.history','case_id':gate_fixture.uid(),'task_id':gate_fixture.uid(),'call_id':gate_fixture.uid(),'operation_id':gate_fixture.uid(),'policy_digest':'1'*64,'binding_digest':'2'*64,'payload_digest':'3'*64,'recorded_at_ms':stamp,'estimated_input_tokens':1,'estimated_output_tokens':1,'estimated_max_cost':gate_fixture.money()}
            self.admin.execute('INSERT INTO provider_egress_handoff VALUES(%s,%s,%s,%s,%s,%s,%s,%s)',(h['installation'],h['account_id'],canonical_json(scope).decode(),h['call_id'],h['policy_digest'],stamp,canonical_json(h).decode(),content_digest(h)))
        self.admin.execute('UPDATE provider_egress_account SET highwater_ms=%s WHERE installation=%s AND account_id=%s',(f.ms(),f.scope['installation_id'],f.account))
        barrier=Barrier(2)
        def reserve(req):
            with PostgreSQLStateStore(DSN,schema=self.schema) as db:
                g=f.open_gate(db.session(f.scope,f.operator,roles=('owner',)));g.context_reader=f.gate.context_reader
                barrier.wait(timeout=5);return g.before_intent(req)
        with ThreadPoolExecutor(2) as pool:out=list(pool.map(reserve,(r,r2)))
        self.assertEqual(sum(d['allowed'] for d in out),1);win=0 if out[0]['allowed'] else 1;winner,loser=(r,r2) if win==0 else (r2,r);wa,la=(a,a2) if win==0 else (a2,a)
        self.assertEqual(out[1-win]['reason'],'egress.rate_deferred');self.assertEqual(out[1-win]['retry_after_ms'],1000)
        self.assertIsNone(f.gw.get(loser.call_id));self.assertTrue(f.gate.before_intent(winner)['allowed']);f.dispatch(wa,winner);f.gate.record_handoff(winner,'a'*64);f.complete(winner)
        self.assertFalse(f.gate.before_intent(loser)['allowed']);f.clock.tick(1);self.assertTrue(f.gate.before_intent(loser)['allowed']);f.dispatch(la,loser);f.gate.record_handoff(loser,'b'*64);f.complete(loser)
        self.assertEqual(self.admin.execute('SELECT count(*) FROM provider_egress_rate_permit').fetchone()[0],0);self.assertEqual(f.gate.status()['possible_handoffs'],121)
        with self.assertRaisesRegex(EgressError,'duplicate_handoff'):f.gate.record_handoff(winner,'a'*64)
