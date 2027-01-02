"""Actual PostgreSQL, native F07, real F03/F04 with offline fake TLS only."""
import io,os,ssl,unittest
from unittest import mock
from ares_core.contracts import canonical_json,load_json
from ares_core.f07_pilot import runtime_binary
from ares_core.postgres_control_binding import configure,verify_binding
from ares_core.postgres_f07_bridge import scan_once
from ares_core.postgres_live_https import provision,run_claim
from ares_core.postgres_agent_trace import read_trace
from test_provider_https_transport import chunk,wire as sse
import test_postgres_occurrence_control as fixture
import test_postgres_live_https as live
DSN=os.environ.get('ARES_TEST_POSTGRES_DSN')

@unittest.skipUnless(DSN and runtime_binary(),'actual PostgreSQL and Rust required')
class TraceTests(unittest.TestCase):
    def run_trace(self,mode):
        f=fixture.P2Postgres('test_actual_lexical_material_prepares_real_domain_and_pg_admission');self.addCleanup(f.doCleanups);f.setUp();configure(f.root,f.store,**f.kw)
        raw=canonical_json({'kind':'pg-live-trace','sensor':'isolated-private-sample','reading':17}).decode();model='qwen4-unlim-xl';posts=[];f.send(raw.encode());scan_once(f.root,f.store)
        provision(f.root,f.store,b'pg-fixture-key',timeout=5,expires_at_epoch=f.f.policy['expires_at_epoch'],max_provider_handoffs=16,authorize=True)
        _,_,q=verify_binding(f.root,f.store);claim=q.claim(fixture.uid(),lease_seconds=55,authorize=True)
        budget={'model_calls':8,'tool_calls':16,'max_steps':16,'max_input_tokens':65536,'max_output_tokens':2048,'context_results':16,'context_evidence':32,'max_corrections':1,'lease_seconds':55}
        peer=live.PGLiveHTTPSTests().peer(raw,model,f.f.policy['source'],posts,max_output=2048)
        def factory(host,port,**kw):
            c=peer(host,port,**kw)
            if mode!='success' and len(posts)>=2:
                def send(method,path,body,headers):
                    v=load_json(load_json(body)['messages'][1]['content']);posts.append(v['task_id']);r=c.getresponse.return_value
                    if mode=='unknown':r.status=503;return
                    decision={'action':'defer','reason':'insufficient_information'}
                    r.read1.side_effect=io.BytesIO(sse([chunk(model,delta={'role':'assistant','content':canonical_json({'decision':decision}).decode()}),chunk(model,finish='stop'),chunk(model,usage={'prompt_tokens':200,'completion_tokens':20,'total_tokens':220},empty=True)])).read
                c.request.side_effect=send
            return c
        with mock.patch('ares_core.provider_https_transport.http.client.HTTPSConnection',side_effect=factory),mock.patch('socket.socket',side_effect=AssertionError('no external socket')),mock.patch('socket.getaddrinfo',side_effect=AssertionError('no DNS')):
            receipt=run_claim(f.root,f.store,claim,budget,authorize=True)
        tid=receipt['task_id'];v=read_trace(q,tid,limit=500);self.assertEqual(v,read_trace(q,tid,limit=500));self.assertFalse(v['raw_trace_persisted']);self.assertFalse(v['partial']);self.assertEqual(len(v['current_calls']),len(posts));self.assertEqual(len({e['sequence'] for e in v['events']}),len(v['events']))
        feedback=[e for e in v['events'] if 'feedback' in e];self.assertEqual(len(feedback),1);self.assertEqual(feedback[0]['feedback']['problem'],'insufficient_evidence');self.assertEqual(feedback[0]['feedback']['remedy'],'supply_examples');self.assertEqual(feedback[0]['status'],'success')
        for secret in (raw,'isolated-private-sample','pg-fixture-key','Only one occurrence is available.','Independent structural generalization remains unverified.'):
            self.assertNotIn(secret,str(v))
        with q.session._native_occurrence_atomic() as db:
            before=db.execute('SELECT count(*) FROM p5_agent_trace').fetchone()[0]
            self.assertNotIn('isolated-private-sample',str(db.execute('SELECT body FROM p5_agent_trace').fetchall()))
        page=read_trace(q,tid,limit=2);self.assertTrue(page['more']);self.assertEqual(len(page['events']),2);self.assertEqual(read_trace(q,tid,after=page['next_after'],limit=500)['events'],v['events'][2:])
        with q.session._native_occurrence_atomic() as db:self.assertEqual(db.execute('SELECT count(*) FROM p5_agent_trace').fetchone()[0],before)
        return q,v,posts
    def test_success_and_feedback(self):
        q,v,posts=self.run_trace('success');self.assertEqual(len(posts),5);self.assertEqual(v['state'],'SUCCEEDED');self.assertEqual(q.status()['counts'],{'staged':1});self.assertTrue(any('proposal' in e for e in v['events']));self.assertTrue(all(c['state']=='settled' for c in v['current_calls']))
    def test_blocked_feedback_survives(self):
        q,v,posts=self.run_trace('blocked');self.assertEqual(len(posts),3);self.assertEqual(v['state'],'WAIT_INPUT');self.assertEqual(q.status()['counts'],{'blocked':1});self.assertTrue(any(e.get('action')=='defer' for e in v['events']))
    def test_unknown_feedback_survives_no_retry(self):
        q,v,posts=self.run_trace('unknown');self.assertEqual(len(posts),3);self.assertEqual(q.status()['counts'],{'needs_reconcile':1});unknown=[c for c in v['current_calls'] if c['state']=='unknown'];self.assertEqual(len(unknown),1);self.assertTrue(unknown[0]['possible_handoff']);self.assertIn('transport_provenance',unknown[0]);self.assertEqual(len([e for e in v['events'] if e.get('action')]),2)

    def test_hard_loss_before_projection_reads_durable_f02_f04_without_retry(self):
        from ares_core.postgres import PostgreSQLStateStore
        f=fixture.P2Postgres('test_actual_lexical_material_prepares_real_domain_and_pg_admission');self.addCleanup(f.doCleanups);f.setUp();configure(f.root,f.store,**f.kw)
        raw=canonical_json({'kind':'pg-live-trace-crash','sensor':'isolated-private-sample','reading':17}).decode();posts=[]
        f.send(raw.encode());scan_once(f.root,f.store);provision(f.root,f.store,b'pg-fixture-key',timeout=5,expires_at_epoch=f.f.policy['expires_at_epoch'],max_provider_handoffs=16,authorize=True)
        _,_,q=verify_binding(f.root,f.store);claim=q.claim(fixture.uid(),lease_seconds=55,authorize=True)
        budget={'model_calls':8,'tool_calls':16,'max_steps':16,'max_input_tokens':65536,'max_output_tokens':2048,'context_results':16,'context_evidence':32,'max_corrections':1,'lease_seconds':55}
        peer=live.PGLiveHTTPSTests().peer(raw,'qwen4-unlim-xl',f.f.policy['source'],posts,max_output=2048)
        with mock.patch('ares_core.provider_https_transport.http.client.HTTPSConnection',side_effect=peer),mock.patch('socket.socket',side_effect=AssertionError('no external socket')),mock.patch('socket.getaddrinfo',side_effect=AssertionError('no DNS')),mock.patch('ares_core.postgres_live_https.capture_trace',side_effect=SystemExit('simulated process loss')):
            with self.assertRaises(SystemExit):run_claim(f.root,f.store,claim,budget,authorize=True)
        self.assertEqual(len(posts),1)
        with PostgreSQLStateStore(DSN,schema=f.schema) as reopened:
            _,_,q2=verify_binding(f.root,reopened);v=read_trace(q2,posts[0]);self.assertEqual(v['events'],[]);self.assertTrue(v['partial']);self.assertEqual(v['current_calls'][0]['state'],'settled');self.assertEqual(v['current_tools'][0]['tool_id'],'parser.probe');self.assertEqual(v['current_tools'][0]['status'],'success');self.assertEqual(v,read_trace(q2,posts[0]));self.assertNotIn('isolated-private-sample',str(v))
        self.assertEqual(len(posts),1)
