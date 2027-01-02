"""Actual live service loop and owner provision, fake provider only."""
from threading import Event,Thread
from unittest import TestCase,skipUnless,mock
import io,time,json,ssl
from ares_core.contracts import canonical_json,content_digest,digest_bytes,load_json
from ares_core.f07_pilot import runtime_binary
from ares_core.runtime_stand import RuntimeStand,StandError
from ares_core.runtime_ingress_stand import RuntimeIngressStand
from ares_core import runtime_live_origin as origin
from ares_core.stand_live_service import provision,run,read_config,campaign_limits
from ares_core.contracts import MAX_INT
from ares_core.stand_live_provisional import ProvisionalPublisher
from ares_core.stand_live_raw_runner import LiveRawCandidateRunner
from ares_core.research_gateway import _script_rule
from test_provider_https_transport import chunk,wire as sse
from test_stand_live_origin import event,now
import test_stand_live_origin as fixture
class CampaignLimitTests(TestCase):
    def test_explicit_and_unlimited_default(self):
        self.assertEqual(campaign_limits(),{'max_handoffs':MAX_INT,'max_input_total':MAX_INT,'max_output_total':MAX_INT})
        self.assertEqual(campaign_limits(1440),{'max_handoffs':1440,'max_input_total':1440*121616,'max_output_total':1440*16384})
        for bad in (0,-1,True,MAX_INT+1):
            with self.assertRaises(ValueError):campaign_limits(bad)

@skipUnless(runtime_binary(),'actual native Rust required')
class LiveServiceTest(TestCase):
    def setUp(self):
        f=fixture.LiveOriginTests('test_native_http_origin_duplicate_revocation_never_fixture_relabel');f.setUp();self.addCleanup(f.doCleanups);self.f=f
        f.policy['max_raw_ttl_seconds']=60;f.path.write_bytes(canonical_json(f.policy));f.sha=digest_bytes(f.path.read_bytes());f.pd=content_digest(f.policy);f.approve()
        self.raw=canonical_json({'kind':'service-wire','sensor':'isolated-service-sample','reading':17}).decode();self.key=b'fixture-only-live-service-key'
        self.kw={'authorize':True,'deadline':55,'timeout':5,'model_calls':8,'tool_calls':16,'poll_seconds':1,'parallel':2,'expires_at_epoch':int(time.time())+500,'max_jobs':4,'max_provider_handoffs':16}
        with self.owner() as s:
            s.reconciler.configure_live_occurrence_mode(s.source,s.operator_id,f.pd,authorize=True)
            out=provision(s,self.key,**self.kw)
            self.assertEqual(out['max_parallel_jobs'],2);self.assertEqual(out['provider_calls_added_by_command'],0);self.assertEqual(out['max_provider_handoffs'],16)
            with s.session.atomic() as db:
                gate=load_json(db.execute('SELECT body FROM provider_egress_policy WHERE scope=? AND source=?',(s.session.scope_key,s.source)).fetchone()[0]);self.assertEqual({k:gate[k] for k in campaign_limits(16)},campaign_limits(16))
            with self.assertRaises(Exception):provision(s,self.key,**{**self.kw,'max_provider_handoffs':17})
            self.assertEqual(provision(s,self.key,**self.kw),out);self.assertNotIn(self.key.decode(),str(read_config(s)))
            with self.assertRaises(Exception):provision(s,b'other-fixture-key',**self.kw)
    def owner(self):return RuntimeStand.open(self.f.root,runtime_binary=runtime_binary())
    def ingest(self):
        with RuntimeIngressStand.open(self.f.root,runtime_binary=runtime_binary(),busy_timeout_seconds=1) as i:
            bound=origin.bind(i.flow,i.scope,i.source,i.operator_id,self.f.pd,'a'*64)
            a=event(now(),self.raw.encode());return i.ingest_bytes(a['id'],0,self.raw.encode(),delivery_time_ms=a['received_at_ms'],live_context=bound)
    def test_service_loop_stages_publishes_and_recognizes(self):
        a,b=self.ingest(),self.ingest();posts=[];model='qwen4-unlim-xl';source=self.f.policy['source'];stop=Event();errors=[]
        def factory(host,port,**kw):
            self.assertEqual(host,'api.neuraldeep.ru');self.assertEqual(kw['context'].verify_mode,ssl.CERT_REQUIRED)
            c=mock.Mock();c.sock=mock.Mock();c.sock.fileno.return_value=1;r=mock.Mock();r.status=200;r.length=0;r.getheader.side_effect=lambda n,default=None:{'content-type':'text/event-stream; charset=utf-8'}.get(n.lower(),default);c.getresponse.return_value=r
            def send(method,path,body,headers):
                self.assertEqual(headers['Authorization'],'Bearer '+self.key.decode());p=load_json(body);v=load_json(p['messages'][1]['content']);h=v['history'];posts.append(v['task_id'])
                if not h:d={'action':'tool','tool_id':'parser.probe','args':{'sample':0}}
                elif h[-1]['tool_id']=='parser.probe':
                    native={'format':'ares.parser/1.0.0','id':'ignored','source':source,'version':'1.0.0','capture_schema':'1.0.0','codec':'json-object','max_bytes':4096,'discriminators':{'kind':'service-wire'},'captures':[{'name':k,'key':k,'required':True} for k in ('sensor','reading')]};d={'action':'propose','tool_id':'parser.draft','args':{'slot':0},'rule':_script_rule(native,{'view':{'domain':'parser'}})}
                elif h[-1]['tool_id']=='parser.draft':d={'action':'tool','tool_id':'parser.run','args':{'target':'draft','slot':0,'sample':0}}
                else:d={'action':'finish','slot':0}
                r.read1.side_effect=io.BytesIO(sse([chunk(model,delta={'role':'assistant','content':canonical_json({'decision':d}).decode()}),chunk(model,finish='stop'),chunk(model,usage={'prompt_tokens':200,'completion_tokens':20,'total_tokens':220},empty=True)])).read
            c.request.side_effect=send;return c
        def daemon():
            try:run(self.f.root,runtime_binary(),stop=stop,authorize=True)
            except Exception as e:errors.append(str(e))
        with mock.patch('ares_core.provider_https_transport.http.client.HTTPSConnection',side_effect=factory),mock.patch('socket.getaddrinfo',side_effect=AssertionError('no DNS')):
            t=Thread(target=daemon);t.start()
            try:
                until=time.monotonic()+35
                while time.monotonic()<until:
                    if errors:break
                    try:
                        with self.owner() as s:
                            pub=ProvisionalPublisher(s)
                            with s.session.atomic() as db:results=[pub._row(db,x['observation_id'],1) for x in (a,b)]
                            if all(results):
                                self.assertEqual({x['state'] for x in results},{'provisional_published','reused_existing_lexical'});break
                    except StandError:pass
                    time.sleep(.2)
                else:self.fail('service publication timeout')
                self.assertFalse(errors,errors)
                self.assertEqual(len(set(posts)),2);self.assertEqual(len(posts),8)
                c=self.ingest();self.assertEqual(c['parser_stage']['state'],'unique_match')
            finally:stop.set();t.join(15)
            self.assertFalse(t.is_alive());self.assertFalse(errors,errors)
