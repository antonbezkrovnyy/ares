"""Actual V2+K06+queue+F03/F04+native lexical candidate; fake HTTPS only."""
from dataclasses import asdict
import io,ssl,time,json
from unittest import TestCase,skipUnless,mock
from ares_core.contracts import canonical_json,content_digest,digest_bytes,load_json
from ares_core.f07_pilot import runtime_binary
from ares_core.runtime_stand import RuntimeStand
from ares_core.runtime_ingress_stand import RuntimeIngressStand
from ares_core import runtime_live_origin as origin
from ares_core.stand_live_raw import LiveRawJournal,POLICY as RAW
from ares_core.stand_live_parser_queue import OccurrenceQueue,POLICY as QUEUE
from ares_core.stand_live_raw_runner import LiveRawCandidateRunner
from ares_core.stand_live_lexical import TASK
from ares_core.stand_parser_round import ParserRound
from ares_core.stand_parser_round_https import _gate,_denied
from ares_core.live_raw_contract import CATEGORY
from ares_core.provider_egress_gate import FORMAT as EGRESS
from ares_core.provider_https_transport import FORMAT as HTTPS,approve_https
from ares_core.experiment_admission import CONFIRMED_CHAT_PLAN
from ares_core.research_gateway import _script_rule
from test_provider_https_transport import chunk,wire as sse
from test_stand_live_origin import uid,event,now
import test_stand_live_origin as fixture

def wire(v):
    body=canonical_json(v);return body,digest_bytes(body)

@skipUnless(runtime_binary(),'actual native Rust required')
class RawCandidateTests(TestCase):
    def setUp(self):
        f=fixture.LiveOriginTests('test_native_http_origin_duplicate_revocation_never_fixture_relabel');f.setUp();self.addCleanup(f.doCleanups);self.f=f
        f.policy['max_raw_ttl_seconds']=60;f.path.write_bytes(canonical_json(f.policy));f.sha=digest_bytes(f.path.read_bytes());f.pd=content_digest(f.policy);f.approve()
        self.raw=canonical_json({'kind':'live-wire','sensor':'isolated-private-sample','reading':17}).decode();self.keys=f.base/'raw-keys';self.keys.mkdir(mode=0o700);self.version=uid();path=self.keys/(self.version+'.key');path.write_bytes(b'fake-raw-candidate-key\n');path.chmod(0o600)
        self.budget={'model_calls':8,'tool_calls':16,'max_steps':16,'max_input_tokens':65536,'max_output_tokens':2048,'context_results':16,'context_evidence':32,'max_corrections':1,'lease_seconds':55}
        with self.owner() as s:
            mode=s.reconciler.configure_live_occurrence_mode(s.source,s.operator_id,f.pd,authorize=True);r=ParserRound(s);cost={'currency':'USD','amount':'0'};exp=int(time.time())+500
            raw_source={**{k:f.policy[k] for k in ('scope','source','operator_id','runtime_stream_id','generation_id','classification','collector_config_sha256','expires_at_epoch','max_raw_ttl_seconds')},'origin_policy_digest':f.pd}
            self.ep={'format':EGRESS,**r.identity,'account_id':uid(),'endpoint':'https://api.neuraldeep.ru/v1/chat/completions','model':'qwen4-unlim-xl','payer':'customer','route_kind':'customer_provider','classification':CATEGORY,'raw_source':raw_source,'raw_teaching_authorized':True,'secret_version':self.version,'expires_at_ms':exp*1000,'plan':asdict(CONFIRMED_CHAT_PLAN),'max_handoffs':16,'max_input_total':16*65536,'max_output_total':16*2048,'max_cost':cost,'max_call_cost':cost,'input_rate':'0','output_rate':'0','included_plan_authorized':True}
            ha={**{k:self.ep[k] for k in ('scope','source','operator_id','account_id','endpoint','model','payer','route_kind','classification','secret_version','expires_at_ms')},'format':HTTPS,'policy_digest':content_digest(self.ep),'streaming':True,'temperature':0,'completion_token_field':'max_tokens','timeout_seconds':5,'max_response_wire_bytes':262144,'max_key_bytes':128,'supported_rule_formats':['ares.parser/1.0.0'],'domain':'parser'}
            gate=_gate(r,_denied,_denied,_denied);gate.install(*wire(self.ep),authorize=True);approve_https(gate,*wire(ha),authorize=True)
            self.raw_policy={'format':RAW,**r.identity,'runtime_stream_id':s.flow.research_stream_id,'origin_policy_digest':f.pd,'provider_policy_digest':content_digest(self.ep),'expires_at_epoch':exp,'max_decisions':4,'max_manifests':4,'max_sample_bytes':4096,'raw_teaching_authorized':True};LiveRawJournal(s).install(*wire(self.raw_policy),authorize=True)
            self.queue_policy={'format':QUEUE,**r.identity,'runtime_stream_id':s.flow.research_stream_id,'source_mode_digest':content_digest(mode),'origin_policy_digest':f.pd,'raw_policy_digest':content_digest(self.raw_policy),'provider_policy_digest':content_digest(self.ep),'max_jobs':4,'max_parallel_jobs':4,'expires_at_epoch':exp};OccurrenceQueue(s).install(*wire(self.queue_policy),authorize=True)
        with RuntimeIngressStand.open(f.root,runtime_binary=runtime_binary(),busy_timeout_seconds=1) as ingress:
            binding=origin.bind(ingress.flow,ingress.scope,ingress.source,ingress.operator_id,f.pd,'a'*64)
            for i in range(2):
                x=event(now(),self.raw.encode());got=ingress.ingest_bytes(x['id'],0,self.raw.encode(),delivery_time_ms=x['received_at_ms'],live_context=binding);self.assertEqual(got['outcome'],'unknown_format')
                if i==0:self.assertTrue(ingress.ingest_bytes(x['id'],0,self.raw.encode(),delivery_time_ms=x['received_at_ms'],live_context=binding)['duplicate'])
    def owner(self):return RuntimeStand.open(self.f.root,runtime_binary=runtime_binary())
    def test_two_occurrences_distinct_lexical_candidates_no_promotion(self):
        posts=[];raw=self.raw;model=self.ep['model'];src=self.f.policy['source']
        def factory(host,port,**kw):
            self.assertEqual(host,'api.neuraldeep.ru');self.assertEqual(kw['context'].verify_mode,ssl.CERT_REQUIRED);c=mock.Mock();c.sock=mock.Mock();c.sock.fileno.return_value=1;response=mock.Mock();response.status=200;response.length=0;response.getheader.side_effect=lambda n,default=None:{'content-type':'text/event-stream; charset=utf-8'}.get(n.lower(),default);c.getresponse.return_value=response
            def send(method,path,body,headers):
                self.assertEqual((method,path),('POST','/v1/chat/completions'));payload=load_json(body);self.assertEqual(headers['Authorization'],'Bearer fake-raw-candidate-key');self.assertEqual(payload['max_tokens'],2048);self.assertIn('LIVE LEXICAL CANDIDATE ONLY',payload['messages'][0]['content']);v=load_json(payload['messages'][1]['content']);h=v['history'];posts.append(v['task_id'])
                if not h:self.assertNotIn(raw.encode(),body);decision={'action':'tool','tool_id':'parser.probe','args':{'sample':0}}
                elif h[-1]['tool_id']=='parser.probe':
                    sample=h[-1]['observation']['material']['sample'];self.assertEqual(sample,raw);decision={'action':'report_feedback','tool_id':'parser.report_feedback','args':{'slot':0,'category':'evidence','problem':'insufficient_evidence','remedy':'supply_examples','blocking':False,'evidence':'observation'},'feedback':{'problem':'Only one occurrence is available.','requested':'Independent structural generalization remains unverified.'}}
                elif h[-1]['tool_id']=='parser.report_feedback':
                    observed=json.loads(next(a['observation']['material']['sample'] for a in h if a['tool_id']=='parser.probe'));native={'format':'ares.parser/1.0.0','id':'ignored','source':src,'version':'1.0.0','capture_schema':'1.0.0','codec':'json-object','max_bytes':4096,'discriminators':{'kind':observed['kind']},'captures':[{'name':k,'key':k,'required':True} for k in ('sensor','reading')]};decision={'action':'propose','tool_id':'parser.draft','args':{'slot':0},'rule':_script_rule(native,{'view':{'domain':'parser'}})}
                elif h[-1]['tool_id']=='parser.draft':decision={'action':'tool','tool_id':'parser.run','args':{'target':'draft','slot':0,'sample':0}}
                else:self.assertEqual(h[-1]['tool_id'],'parser.run');self.assertEqual(h[-1]['observation']['data']['outcome'],'unique_match');decision={'action':'finish','slot':0}
                response.read1.side_effect=io.BytesIO(sse([chunk(model,delta={'role':'assistant','content':canonical_json({'decision':decision}).decode()}),chunk(model,finish='stop'),chunk(model,usage={'prompt_tokens':200,'completion_tokens':20,'total_tokens':220},empty=True)])).read
            c.request.side_effect=send;return c
        with self.owner() as s:
            LiveRawJournal(s).tick(limit=4);q=OccurrenceQueue(s);q.scan(limit=4);a=q.claim(authorize=True);b=q.claim(authorize=True);self.assertNotEqual(a['observation_id'],b['observation_id']);before=ParserRound(s).active_parser_pin();runner=LiveRawCandidateRunner(s)
            with mock.patch('ares_core.provider_https_transport.http.client.HTTPSConnection',side_effect=factory),mock.patch('socket.socket',side_effect=AssertionError('no external socket')),mock.patch('socket.getaddrinfo',side_effect=AssertionError('no DNS')):
                x=runner.run(a,self.budget,self.keys,authorize=True)['receipt'];self.assertEqual(x['state'],'staged',x)
                y=runner.run(b,self.budget,self.keys,authorize=True)['receipt'];self.assertEqual(y['state'],'staged',y)
                self.assertEqual(runner.run(a,self.budget,self.keys,authorize=True)['receipt'],x)
            self.assertNotEqual(x['task_id'],y['task_id']);self.assertEqual(len(posts),10);self.assertEqual(set(posts),{x['task_id'],y['task_id']})
            for p in (x,y):
                self.assertEqual(s.session.get_task(p['task_id'])['kind'],TASK);self.assertTrue(p['proof']['passed']);self.assertTrue(p['proof']['provisional_eligible']);self.assertFalse(p['proof']['capture_semantics_verified']);self.assertFalse(p['proof']['independent_controls_passed']);self.assertEqual(p['trace']['feedback_count'],1);self.assertEqual(p['trace']['settled_calls'],5)
            self.assertEqual(q.status()['counts']['staged'],2);self.assertEqual(ParserRound(s).active_parser_pin(),before);self.assertEqual(s.active_pin(),before['baseline_pin']);self.assertNotIn('isolated-private-sample',str(runner.artifact(a['observation_id'],authorize=True)));self.assertFalse((s.root/'fixture-uploads.db').exists())
            from ares_core.stand_live_provisional import ProvisionalPublisher
            pub=ProvisionalPublisher(s)
            first=pub.publish(a['observation_id'],authorize=True);self.assertEqual(first['state'],'provisional_published',first);self.assertTrue(first['runtime_exported']);self.assertFalse(first['capture_semantics_verified'])
            second=pub.publish(b['observation_id'],authorize=True);self.assertEqual(second['state'],'reused_existing_lexical',second);self.assertEqual(second['parser'],first['parser'])
            self.assertEqual(pub.publish(a['observation_id'],authorize=True),first);self.assertEqual(ParserRound(s).active_parser_pin(),first['pin'])
            self.assertEqual(s.active_pin(),before['baseline_pin'])
            self.assertFalse((s.root/'research'/'knowledge.db').exists())
        with RuntimeIngressStand.open(self.f.root,runtime_binary=runtime_binary(),busy_timeout_seconds=1) as ingress:
            binding=origin.bind(ingress.flow,ingress.scope,ingress.source,ingress.operator_id,self.f.pd,'a'*64)
            delivery=event(now(),self.raw.encode());got=ingress.ingest_bytes(delivery['id'],0,self.raw.encode(),delivery_time_ms=delivery['received_at_ms'],live_context=binding)
            self.assertEqual(got['outcome'],'unknown_format');self.assertEqual(got['parser_stage']['state'],'unique_match');self.assertEqual(got['parser_stage']['overlay_id'],first['pin']['overlay_id'])
        with self.owner() as s:
            j=LiveRawJournal(s);self.assertEqual(j.tick(limit=4)['manifests'],2)
            self.assertEqual(OccurrenceQueue(s).scan(limit=4)['counts']['staged'],2)

        for path in self.f.root.glob('**/state.db*'):self.assertNotIn(b'isolated-private-sample',path.read_bytes())

    def test_incomplete_stream_unknown_keeps_claim_and_durable_accounting(self):
        posts=[];model=self.ep['model']
        def factory(host,port,**kw):
            c=mock.Mock();c.sock=mock.Mock();c.sock.fileno.return_value=1;response=mock.Mock();response.status=200;response.length=0;response.getheader.side_effect=lambda n,default=None:{'content-type':'text/event-stream; charset=utf-8'}.get(n.lower(),default);response.read1.side_effect=io.BytesIO(sse([chunk(model,delta={'role':'assistant','content':'incomplete'})],done=False)).read;c.getresponse.return_value=response;c.request.side_effect=lambda *a,**k:posts.append(1);return c
        with mock.patch('ares_core.provider_https_transport.http.client.HTTPSConnection',side_effect=factory),mock.patch('socket.socket',side_effect=AssertionError('no external socket')),mock.patch('socket.getaddrinfo',side_effect=AssertionError('no DNS')):
            with self.owner() as s:
                LiveRawJournal(s).tick(limit=4);q=OccurrenceQueue(s);q.scan(limit=4);a=q.claim(authorize=True);runner=LiveRawCandidateRunner(s);r=runner.run(a,self.budget,self.keys,authorize=True)['receipt'];self.assertEqual(r['state'],'needs_reconcile',r);self.assertEqual(r['trace']['possible_handoffs'],1);self.assertEqual(r['trace']['unsettled_calls'],1);self.assertEqual(q.status()['counts']['needs_reconcile'],1)
            with self.owner() as s:
                runner=LiveRawCandidateRunner(s);self.assertEqual(runner.run(a,self.budget,self.keys,authorize=True)['receipt'],r)
        self.assertEqual(len(posts),1)
