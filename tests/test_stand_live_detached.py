"""Actual detached F03/F04 workers share one account; fake TLS only."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict,replace
import io,time,ssl,json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier,Lock
from unittest import TestCase,skipUnless,mock
from ares_core.contracts import canonical_json,content_digest,digest_bytes,load_json
from ares_core.f07_pilot import runtime_binary
from ares_core.runtime_stand import RuntimeStand,_DEFAULT,HORIZON_FORMAT
from ares_core.runtime_ingress_stand import RuntimeIngressStand
from ares_core.runtime_delivery_horizon import HorizonPolicy,configure as configure_horizon
from ares_core.runtime_retention import RetirementPolicy
from ares_core.stand_retention import _upgrade
from ares_core import runtime_live_origin as origin
from ares_core.stand_live_raw import LiveRawJournal,POLICY as RAW
from ares_core.stand_live_parser_queue import OccurrenceQueue,POLICY as QUEUE
from ares_core.stand_live_raw_runner import LiveRawCandidateRunner,execute_prepared
from ares_core.stand_parser_round import ParserRound
from ares_core.stand_parser_round_https import _gate,_denied
from ares_core.live_raw_contract import CATEGORY
from ares_core.provider_egress_gate import FORMAT as EGRESS
from ares_core.provider_https_transport import FORMAT as HTTPS,approve_https
from ares_core.experiment_admission import CONFIRMED_CHAT_PLAN
from ares_core.research_gateway import _script_rule
from test_stand_ingress import provision,uid
from test_stand_delivery_horizon import event,now
from test_provider_https_transport import chunk,wire as sse

def wire(v):
    body=canonical_json(v);return body,digest_bytes(body)

@skipUnless(runtime_binary(),'actual native Rust required')
class DetachedCandidateTests(TestCase):
    def setUp(self):
        td=TemporaryDirectory();self.addCleanup(td.cleanup);self.base=Path(td.name);self.root=self.base/'stand';self.runtime=runtime_binary();provision(self.root,replace(_DEFAULT,ttl_seconds=180,max_observations=30));self.raw=canonical_json({'kind':'live-detached-test','sensor':'private-detached-training','reading':17}).decode();self.keys=self.base/'keys';self.keys.mkdir(mode=0o700);version=uid();key=self.keys/(version+'.key');key.write_bytes(b'fake-detached-key\n');key.chmod(0o600);self.budget={'model_calls':4,'tool_calls':8,'max_steps':8,'max_input_tokens':65536,'max_output_tokens':2048,'context_results':16,'context_evidence':32,'max_corrections':1,'lease_seconds':120}
        with self.owner() as s:
            _upgrade(s,HORIZON_FORMAT);configure_horizon(s.flow,HorizonPolicy(RetirementPolicy(s.scope,s.source,s.operator_id,10,20),30,2))
            p={'format':origin.POLICY,'scope':s.scope,'source':s.source,'operator_id':s.operator_id,'runtime_stream_id':s.flow.research_stream_id,'generation_id':uid(),'classification':'synthetic_live_test','collector_config_sha256':'a'*64,'expires_at_epoch':int(time.time())+600,'max_raw_ttl_seconds':180,'local_capture_authorized':True};self.pd=origin.configure(s.flow,p,file_sha=wire(p)[1],scope=s.scope,source=s.source,operator_id=s.operator_id,authorize=True);mode=s.reconciler.configure_live_occurrence_mode(s.source,s.operator_id,self.pd,authorize=True);r=ParserRound(s);cost={'currency':'USD','amount':'0'};exp=int(time.time())+500
            raw_source={**{k:p[k] for k in ('scope','source','operator_id','runtime_stream_id','generation_id','classification','collector_config_sha256','expires_at_epoch','max_raw_ttl_seconds')},'origin_policy_digest':self.pd}
            self.ep={'format':EGRESS,**r.identity,'account_id':uid(),'endpoint':'https://api.neuraldeep.ru/v1/chat/completions','model':'qwen4-unlim-xl','payer':'customer','route_kind':'customer_provider','classification':CATEGORY,'raw_source':raw_source,'raw_teaching_authorized':True,'secret_version':version,'expires_at_ms':exp*1000,'plan':asdict(CONFIRMED_CHAT_PLAN),'max_handoffs':48,'max_input_total':48*65536,'max_output_total':48*2048,'max_cost':cost,'max_call_cost':cost,'input_rate':'0','output_rate':'0','included_plan_authorized':True}
            ha={**{k:self.ep[k] for k in ('scope','source','operator_id','account_id','endpoint','model','payer','route_kind','classification','secret_version','expires_at_ms')},'format':HTTPS,'policy_digest':content_digest(self.ep),'streaming':True,'temperature':0,'completion_token_field':'max_tokens','timeout_seconds':30,'max_response_wire_bytes':262144,'max_key_bytes':128,'supported_rule_formats':['ares.parser/1.0.0'],'domain':'parser'}
            gate=_gate(r,_denied,_denied,_denied);gate.install(*wire(self.ep),authorize=True);approve_https(gate,*wire(ha),authorize=True)
            rp={'format':RAW,**r.identity,'runtime_stream_id':s.flow.research_stream_id,'origin_policy_digest':self.pd,'provider_policy_digest':content_digest(self.ep),'expires_at_epoch':exp,'max_decisions':20,'max_manifests':20,'max_sample_bytes':4096,'raw_teaching_authorized':True};LiveRawJournal(s).install(*wire(rp),authorize=True)
            qp={'format':QUEUE,**r.identity,'runtime_stream_id':s.flow.research_stream_id,'source_mode_digest':content_digest(mode),'origin_policy_digest':self.pd,'raw_policy_digest':content_digest(rp),'provider_policy_digest':content_digest(self.ep),'max_jobs':20,'max_parallel_jobs':12,'expires_at_epoch':exp};OccurrenceQueue(s).install(*wire(qp),authorize=True)
    def owner(self):return RuntimeStand.open(self.root,runtime_binary=self.runtime)
    def ingest(self,n):
        with RuntimeIngressStand.open(self.root,runtime_binary=self.runtime,busy_timeout_seconds=10) as ingress:
            binding=origin.bind(ingress.flow,ingress.scope,ingress.source,ingress.operator_id,self.pd,'a'*64)
            for i in range(n):
                x=event(now(),self.raw.encode());got=ingress.ingest_bytes(x['id'],0,self.raw.encode(),delivery_time_ms=x['received_at_ms'],live_context=binding);self.assertEqual(got['outcome'],'unknown_format')
    def prepare(self,n):
        self.ingest(n);out=[]
        with self.owner() as s:
            LiveRawJournal(s).tick(limit=20);q=OccurrenceQueue(s);q.scan(limit=20);runner=LiveRawCandidateRunner(s)
            for _ in range(n):
                c=q.claim(authorize=True);v=runner.prepare(c,self.budget,authorize=True)['receipt'];self.assertEqual(v['state'],'prepared',v);out.append((c,v['previous_pin']))
            with s.session.atomic() as db:
                self.assertEqual(db.execute("SELECT count(*) FROM f02_history WHERE kind='task'").fetchone()[0],n)
                table=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='f04_call'").fetchone();self.assertTrue(table is None or db.execute('SELECT count(*) FROM f04_call').fetchone()[0]==0)
        return out
    def test_twelve_detached_raw_posts_barrier_owner_ingress_live(self):
        prepared=self.prepare(12);barrier=Barrier(13);lock=Lock();posts=[];model=self.ep['model'];raw=self.raw
        def factory(host,port,**kw):
            self.assertEqual(host,'api.neuraldeep.ru');self.assertEqual(kw['context'].verify_mode,ssl.CERT_REQUIRED);c=mock.Mock();c.sock=mock.Mock();c.sock.fileno.return_value=1;response=mock.Mock();response.status=200;response.length=0;response.getheader.side_effect=lambda n,default=None:{'content-type':'text/event-stream; charset=utf-8'}.get(n.lower(),default);c.getresponse.return_value=response
            def send(method,path,body,headers):
                payload=load_json(body);view=load_json(payload['messages'][1]['content']);h=view['history']
                with lock:posts.append((view['task_id'],len(h)))
                if not h:decision={'action':'tool','tool_id':'parser.probe','args':{'sample':0}}
                else:
                    self.assertEqual(h[-1]['observation']['material']['sample'],raw);barrier.wait(timeout=55);decision={'action':'defer','reason':'insufficient_information'}
                response.read1.side_effect=io.BytesIO(sse([chunk(model,delta={'role':'assistant','content':canonical_json({'decision':decision}).decode()}),chunk(model,finish='stop'),chunk(model,usage={'prompt_tokens':200,'completion_tokens':20,'total_tokens':220},empty=True)])).read
            c.request.side_effect=send;return c
        def work(pair):return execute_prepared(self.root,self.runtime,pair[0],self.budget,self.keys,pair[1],authorize=True)
        with mock.patch('ares_core.provider_https_transport.http.client.HTTPSConnection',side_effect=factory),mock.patch('socket.socket',side_effect=AssertionError('no external socket')),mock.patch('socket.getaddrinfo',side_effect=AssertionError('no DNS')):
            with ThreadPoolExecutor(max_workers=12) as pool:
                futures=[pool.submit(work,p) for p in prepared]
                end=time.monotonic()+50
                while barrier.n_waiting<12 and time.monotonic()<end:
                    bad=[f for f in futures if f.done()]
                    if bad:
                        barrier.abort();self.fail('worker completed before barrier: '+str([f.exception() or f.result()['receipt']['state'] for f in bad]))
                    time.sleep(.025)
                try:
                    self.assertEqual(barrier.n_waiting,12)
                    with self.owner() as s: # must succeed while all actual raw HTTPS calls are in flight
                        with s.session.atomic() as db:
                            self.assertEqual(db.execute("SELECT count(*) FROM f04_call WHERE state='dispatched'").fetchone()[0],12)
                            self.assertEqual(db.execute('SELECT count(*) FROM provider_egress_handoff').fetchone()[0],24)
                        self.assertEqual(OccurrenceQueue(s).status()['counts']['claimed'],12)
                    self.ingest(1) # live ingress also remains available while workers are waiting
                    duplicate=work(prepared[0]);self.assertEqual(duplicate['receipt']['state'],'started')
                finally:
                    if barrier.n_waiting==12:barrier.wait(timeout=5)
                    else:barrier.abort()
                results=[f.result(timeout=60)['receipt'] for f in futures]
        self.assertEqual(len(posts),24);self.assertEqual(len({t for t,_ in posts}),12);self.assertTrue(all(x['state']=='blocked' and x['trace']['settled_calls']==2 and x['trace']['possible_handoffs']==2 for x in results),[(x['state'],x['trace']) for x in results])
        with self.owner() as s:
            self.assertEqual(OccurrenceQueue(s).status()['counts']['blocked'],12)
            with s.session.atomic() as db:self.assertEqual(db.execute("SELECT count(*) FROM f04_call WHERE state='settled'").fetchone()[0],24)
        for path in self.root.glob('**/state.db*'):self.assertNotIn(b'private-detached-training',path.read_bytes())
    def test_revocation_between_calls_stops_detached_material(self):
        prepared=self.prepare(1)[0];model=self.ep['model'];posts=[]
        def factory(host,port,**kw):
            c=mock.Mock();c.sock=mock.Mock();c.sock.fileno.return_value=1;response=mock.Mock();response.status=200;response.length=0;response.getheader.side_effect=lambda n,default=None:{'content-type':'text/event-stream; charset=utf-8'}.get(n.lower(),default);response.read1.side_effect=io.BytesIO(sse([chunk(model,delta={'role':'assistant','content':canonical_json({'decision':{'action':'tool','tool_id':'parser.probe','args':{'sample':0}}}).decode()}),chunk(model,finish='stop'),chunk(model,usage={'prompt_tokens':200,'completion_tokens':20,'total_tokens':220},empty=True)])).read;c.getresponse.return_value=response
            def send(*a,**kw):
                posts.append(1)
                with self.owner() as s:origin.revoke(s.flow,s.scope,s.source,operator_id=s.operator_id,authorize=True)
            c.request.side_effect=send;return c
        with mock.patch('ares_core.provider_https_transport.http.client.HTTPSConnection',side_effect=factory),mock.patch('socket.socket',side_effect=AssertionError('no external socket')),mock.patch('socket.getaddrinfo',side_effect=AssertionError('no DNS')):
            v=execute_prepared(self.root,self.runtime,prepared[0],self.budget,self.keys,prepared[1],authorize=True)['receipt']
        self.assertEqual(len(posts),1);self.assertIn(v['state'],('blocked','needs_reconcile'));self.assertEqual(v['trace']['possible_handoffs'],1)

    def test_detached_worker_stages_actual_native_candidate(self):
        prepared=self.prepare(1)[0];model=self.ep['model'];posts=[];raw=self.raw
        def factory(host,port,**kw):
            c=mock.Mock();c.sock=mock.Mock();c.sock.fileno.return_value=1;response=mock.Mock();response.status=200;response.length=0;response.getheader.side_effect=lambda n,default=None:{'content-type':'text/event-stream; charset=utf-8'}.get(n.lower(),default);c.getresponse.return_value=response
            def send(method,path,body,headers):
                view=load_json(load_json(body)['messages'][1]['content']);h=view['history'];posts.append(1)
                if not h:decision={'action':'tool','tool_id':'parser.probe','args':{'sample':0}}
                elif h[-1]['tool_id']=='parser.probe':
                    sample=h[-1]['observation']['material']['sample'];self.assertEqual(sample,raw);x=json.loads(sample);rule={'format':'ares.parser/1.0.0','id':'ignored','source':self.ep['source'],'version':'1.0.0','capture_schema':'1.0.0','codec':'json-object','max_bytes':4096,'discriminators':{'kind':x['kind']},'captures':[{'name':k,'key':k,'required':True} for k in ('sensor','reading')]};decision={'action':'propose','tool_id':'parser.draft','args':{'slot':0},'rule':_script_rule(rule,{'view':{'domain':'parser'}})}
                elif h[-1]['tool_id']=='parser.draft':decision={'action':'tool','tool_id':'parser.run','args':{'target':'draft','slot':0,'sample':0}}
                else:self.assertEqual(h[-1]['tool_id'],'parser.run');self.assertEqual(h[-1]['observation']['data']['outcome'],'unique_match');decision={'action':'finish','slot':0}
                response.read1.side_effect=io.BytesIO(sse([chunk(model,delta={'role':'assistant','content':canonical_json({'decision':decision}).decode()}),chunk(model,finish='stop'),chunk(model,usage={'prompt_tokens':200,'completion_tokens':20,'total_tokens':220},empty=True)])).read
            c.request.side_effect=send;return c
        with mock.patch('ares_core.provider_https_transport.http.client.HTTPSConnection',side_effect=factory),mock.patch('socket.socket',side_effect=AssertionError('no external socket')),mock.patch('socket.getaddrinfo',side_effect=AssertionError('no DNS')):
            v=execute_prepared(self.root,self.runtime,prepared[0],self.budget,self.keys,prepared[1],authorize=True)['receipt'];self.assertEqual(v['state'],'staged',v);self.assertEqual(execute_prepared(self.root,self.runtime,prepared[0],self.budget,self.keys,prepared[1],authorize=True)['receipt'],v)
        self.assertEqual(len(posts),4);self.assertTrue(v['proof']['provisional_eligible']);self.assertFalse(v['proof']['capture_semantics_verified']);self.assertEqual(v['trace']['settled_calls'],4)
        with self.owner() as s:
            q=OccurrenceQueue(s);self.assertEqual(q.status()['counts']['staged'],1);self.assertEqual(LiveRawCandidateRunner(s).artifact(prepared[0]['observation_id'],authorize=True)['receipt'],v);self.assertEqual(ParserRound(s).active_parser_pin(),prepared[1])
