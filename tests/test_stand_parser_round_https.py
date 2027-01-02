"""Actual reviewed round, F03 tools, K05/F04 and approved HTTPS adapter;
synthetic projection source and fake HTTP object only, DNS/socket prohibited.
"""
from dataclasses import asdict
import io,re,time,ssl
from unittest import TestCase,skipUnless,mock
from ares_core.contracts import canonical_json,content_digest,digest_bytes,load_json
from ares_core.experiment_admission import CONFIRMED_CHAT_PLAN
from ares_core.f07_pilot import runtime_binary
from ares_core.provider_egress_gate import ProviderEgressGate,FORMAT as EGRESS,resource
from ares_core.provider_https_transport import approve_https,FORMAT as HTTPS
from ares_core.stand_parser_round import ParserRound,POLICY
from ares_core.stand_parser_round_https import ReviewedHTTPSRound,FORMAT as MATERIAL
from ares_core.stand_learning import LearningError
from ares_core.cisco_teaching_projection import project,shape,write_output,FORMAT as PROJECTION
import ares_core.stand_parser_round_https as module
import test_cisco_teaching_projection as synthetic
import test_stand_family_evidence as fixture
from test_stand_family_evidence import uid,wire
from test_provider_https_transport import chunk,wire as sse

@skipUnless(runtime_binary(),'actual native Rust required')
class ReviewedHTTPSRoundTests(TestCase):
    setUp=fixture.FamilyEvidenceTests.setUp;open=fixture.FamilyEvidenceTests.open;upload=fixture.FamilyEvidenceTests.upload
    def row(self,i,category):
        raw=synthetic.raw(body=synthetic.PORTS.replace('original-acl_22','private-control-'+str(i)).replace('12345',str(12340+i))+synthetic.HASH)
        _,_,_,h,b=shape(raw)
        vals={'pri':h['pri'],'month':h['month'],'day':h['day'],'year':h['year'],'time':h['time'],'src_zone':b['src_zone'],'src_ip':b['src_ip'],'src_port':b['src_port'],'dst_zone':b['dst_zone'],'dst_ip':b['dst_ip'],'dst_port':b['dst_port'],'acl':b['acl'],'hash1':b['h1'],'hash2':b['h2']}
        return {'id':'row.'+str(i),'category':category,'raw':raw.decode(),'expected':{'outcome':'unique_match','captures':{k:{'state':'present','path':'template:'+k,'value':v} for k,v in vals.items()},'residual':''}}
    def negative(self,i):
        raw=self.row(i,'positive')['raw']+' garbage';return {'id':'negative.'+str(i),'category':'negative','raw':raw,'expected':{'outcome':'unknown_format','captures':None,'residual':raw}}
    def setup_round(self):
        # Authored synthetic source; fixture source identity patched ONLY in
        # this no-network test, never mislabeled as the pinned real corpus.
        original=synthetic.raw();family,generated=project(original,synthetic.SEED,1);self.family=family
        self.source_fixture=('synthetic-cisco-test.log','1'*40,digest_bytes(original));self.commit='2'*40
        self.enterContext(mock.patch.object(module,'CORPUS_COMMIT',self.commit));self.enterContext(mock.patch.object(module,'CISCO',self.source_fixture[0]));self.enterContext(mock.patch.object(module,'CORPUS',(self.source_fixture,)))
        self.projection=self.folder/'projection';self.manifest=write_output(self.projection,{family:[generated]},{'format':PROJECTION,'corpus_commit':self.commit,'source':self.source_fixture[0],'source_blob':self.source_fixture[1],'source_sha256':self.source_fixture[2],'split':{'mode':'synthetic_test_only'},'classification':'generated_synthetic_fixture_candidates','owner_egress_approval':False,'original_values_or_row_mapping_emitted':False,'report':{'control_or_holdout_projected':0}})
        self.secret=self.folder/'secret';self.secret.mkdir(mode=0o700);self.post=[];self.fake_key='fixture-only-parser-round-test'
        self.local_controls=[self.row(1,'positive'),self.row(2,'boundary'),self.negative(3)];self.blind=[self.row(4,'positive'),self.row(5,'boundary'),self.negative(6)]
        expiry=self.policy['expires_at_epoch'];this=generated.decode()
        with self.open() as stand:
            rounds=ParserRound(stand);up=self.upload(stand,[this]);oid=up['rows'][0]['observation_id'];stand.collect();f=stand.feedback(oid,1)
            self.p={'format':POLICY,'scope':stand.scope,'source':stand.source,'operator_id':stand.operator_id,'classification':'synthetic_fixture','previous_pin':rounds.active_parser_pin(),'representative':{'observation_id':oid,'attempt':1,'input_sha256':digest_bytes(generated),'feedback_ref':f['feedback_ref']},'rule_id':'synthetic.projected.asa.106023','training':[this],'controls':self.local_controls,'blind_controls':self.blind,'owner_contract':{'capture_meanings':['pri','month','day','year','time','src_zone','src_ip','src_port','dst_zone','dst_ip','dst_port','acl','hash1','hash2'],'goal':'full record consumption'},'budget':{'model_calls':8,'tool_calls':16,'max_steps':20,'max_input_tokens':65536,'max_output_tokens':16384,'context_results':16,'context_evidence':32,'max_corrections':1,'lease_seconds':300},'shared_quota':{'max_concurrent':12,'max_calls':20,'max_input_tokens':20*138000,'max_output_tokens':20*16384,'max_cost':{'currency':'USD','amount':'0'}},'expires_at_epoch':expiry,'transport':'approved_https_projection'}
            self.rid=rounds.approve(*wire(self.p),authorize=True)['receipt']['round_id'];v=rounds.prepare(self.rid,authorize=True)['receipt']
            gate=ProviderEgressGate(stand.session,source=stand.source,operator_id=stand.operator_id,origin_reader=lambda *_:None,grant_reader=lambda *_:None,context_reader=lambda *_:None)
            self.egress={'format':EGRESS,**rounds.identity,'account_id':uid(),'endpoint':'https://example.invalid/v1/chat/completions','model':'synthetic-model','payer':'customer','route_kind':'customer_provider','classification':'synthetic_fixture','secret_version':uid(),'expires_at_ms':expiry*1000,'plan':asdict(CONFIRMED_CHAT_PLAN),'max_handoffs':20,'max_input_total':20*138000,'max_output_total':20*16384,'max_cost':{'currency':'USD','amount':'0'},'max_call_cost':{'currency':'USD','amount':'0'},'input_rate':'0','output_rate':'0','included_plan_authorized':True}
            gate.install(*wire(self.egress),authorize=True)
            a={**{k:self.egress[k] for k in ('scope','source','operator_id','account_id','endpoint','model','payer','route_kind','classification','secret_version','expires_at_ms')},'format':HTTPS,'policy_digest':content_digest(self.egress),'streaming':True,'timeout_seconds':5,'max_response_wire_bytes':262144,'max_key_bytes':128,'supported_rule_formats':['ares.parser/1.0.0'],'domain':'parser'}
            approved=approve_https(gate,*wire(a),authorize=True);key=self.secret/(self.egress['secret_version']+'.key');key.write_text(self.fake_key+'\n');key.chmod(0o600)
            self.approval={'format':MATERIAL,**rounds.identity,'round_id':self.rid,'task_id':v['task_id'],'projection_manifest_sha256':digest_bytes((self.projection/'manifest.json').read_bytes()),'family':family,'projection_file_sha256':self.manifest['files'][family]['sha256'],'teaching_digests':[digest_bytes(generated)],'owner_contract_digest':content_digest(self.p['owner_contract']),'local_controls_digest':content_digest({'controls':self.local_controls,'blind_controls':self.blind}),'egress_policy_digest':content_digest(self.egress),'https_approval_digest':approved['approval_digest'],'expires_at_ms':expiry*1000,'classification':'synthetic_projected_teaching','original_or_holdout_egress':False}
    def decision(self,view):
        h=view['history'];self.assertEqual(view['domain'],'parser')
        if not h:return {'action':'tool','tool_id':'parser.probe','args':{'sample':0}}
        last=h[-1]['tool_id']
        if last=='parser.probe':
            self.assertEqual(h[-1]['observation']['material']['sample'],self.p['training'][0]);return {'action':'report_feedback','tool_id':'parser.report_feedback','args':{'slot':0,'category':'evidence','problem':'insufficient_evidence','remedy':'supply_examples','blocking':False,'evidence':'observation'},'feedback':{'problem':'The field boundary needs an independent check.','requested':'Please retain an independent boundary example.'}}
        if last=='parser.report_feedback':
            raw=next(x for x in h if x['tool_id']=='parser.probe')['observation']['material']['sample'];_,_,_,head,body=shape(raw.encode());self.assertEqual(head['id'],'106023')
            parts=[('<','pri','uint',1),('>','month','token',1),(head['space'],'day','uint',1),(' ','year','uint',1),(' ','time','token',1),(': %ASA-4-106023: Deny '+body['protocol']+' src ','src_zone','token',1),(':','src_ip','ipv4',1),('/','src_port','uint',1),(' dst ','dst_zone','token',1),(':','dst_ip','ipv4',1),('/','dst_port','uint',1),(' by access-group "','acl','token',1),('" [','hash1','hex',1),(', ','hash2','hex',1)]
            rule={'codec':'literal-template','max_bytes':4096,'discriminators':[],'captures':[{'name':k,'key':k,'required':True} for _,k,_,_ in parts],'template':{'parts':[{'literal':l,'key':k,'mode':m,'words':w} for l,k,m,w in parts],'suffix':']'}}
            return {'action':'propose','tool_id':'parser.draft','args':{'slot':0},'rule':rule}
        if last=='parser.draft':return {'action':'tool','tool_id':'parser.evaluate','args':{'target':'draft','slot':0}}
        self.assertEqual(last,'parser.evaluate');self.assertTrue(h[-1]['observation']['data']['passed']);return {'action':'finish','slot':0}
    def connection(self,stand,*,lost=False):
        def factory(host,port,**kw):
            self.assertEqual(host,'example.invalid');self.assertTrue(kw['context'].check_hostname);self.assertEqual(kw['context'].verify_mode,ssl.CERT_REQUIRED)
            c=mock.Mock();c.sock=mock.Mock();c.sock.fileno.return_value=1;response=mock.Mock();response.status=200;response.length=0;response.getheader.side_effect=lambda n,default=None:{'content-type':'text/event-stream; charset=utf-8'}.get(n.lower(),default);c.getresponse.return_value=response
            def post(method,path,body,headers):
                self.assertEqual(method,'POST');self.assertEqual(path,'/v1/chat/completions');self.assertEqual(headers['Authorization'],'Bearer '+self.fake_key)
                with stand.session.atomic() as db:self.assertEqual(db.execute('SELECT count(*) FROM provider_egress_handoff').fetchone()[0],len(self.post)+1)
                payload=load_json(body);self.assertTrue(payload['stream']);self.assertFalse(payload['store']);self.assertEqual(payload['max_completion_tokens'],16384)
                view=load_json(payload['messages'][1]['content']);self.assertNotIn(b'private-control',body);self.assertNotIn(b'original-zone',body)
                for x in self.local_controls+self.blind:self.assertNotIn(canonical_json(x['raw']),body)
                self.post.append(digest_bytes(body))
                if lost:raise RuntimeError('fake transport loss')
                decision=self.decision(view);text=canonical_json({'decision':decision}).decode();model=self.egress['model'];events=[chunk(model,delta={'role':'assistant','content':text}),chunk(model,finish='stop'),chunk(model,usage={'prompt_tokens':200,'completion_tokens':20,'total_tokens':220},empty=True)]
                response.read1.side_effect=io.BytesIO(sse(events)).read
            c.request.side_effect=post;return c
        return factory
    def test_exact_projected_material_fake_https_f03_feedback_and_overlay(self):
        self.setup_round()
        with self.open() as s:
            rounds=ParserRound(s);review=ReviewedHTTPSRound(rounds,self.projection)
            with self.assertRaises(LearningError):review.run(self.rid,self.secret,authorize_https=True)
            with self.assertRaises(LearningError):review.approve_material(self.rid,*wire(self.approval),authorize=False)
            with self.assertRaises(LearningError):review.approve_material(self.rid,*wire({**self.approval,'original_or_holdout_egress':True}),authorize=True)
            review.approve_material(self.rid,*wire(self.approval),authorize=True)
            self.assertFalse(load_json((self.projection/'manifest.json').read_bytes())['owner_egress_approval'])
            with mock.patch('ares_core.provider_https_transport.http.client.HTTPSConnection',side_effect=self.connection(s)),mock.patch('socket.socket',side_effect=AssertionError('no network')),mock.patch('socket.getaddrinfo',side_effect=AssertionError('no DNS')):
                final=review.run(self.rid,self.secret,authorize_https=True);r=final['receipt'];self.assertEqual(r['state'],'staged',r)
                self.assertIsNone(final['external_model_calls']);self.assertEqual(len(self.post),5)
                self.assertEqual(r['transport_trace']['provider_calls_recorded'],5);self.assertEqual(len(r['transport_trace']['feedback']),1)
                self.assertEqual(review.run(self.rid,self.secret,authorize_https=True)['receipt'],r)
            with s.session.atomic() as db:
                self.assertEqual(db.execute("SELECT count(*) FROM f04_call WHERE state='settled'").fetchone()[0],5)
                self.assertEqual(db.execute('SELECT count(*) FROM provider_egress_handoff').fetchone()[0],5)
                self.assertEqual(load_json(db.execute("SELECT body FROM f04_limit WHERE dimension='provider'").fetchone()[0])['max_concurrent'],12)
                self.assertEqual([load_json(x[0])['payload_digest'] for x in db.execute('SELECT body FROM provider_egress_handoff ORDER BY rowid')],self.post)
            self.assertEqual(rounds.publish(self.rid,authorize=True)['receipt']['state'],'assembled');self.assertEqual(rounds.activate(self.rid,authorize=True)['receipt']['state'],'active');self.assertEqual(s.active_pin(),self.pin)
            preview=rounds.parse_active([{'scope':s.scope,'source':s.source,'raw':self.blind[0]['raw'],'observation_id':uid()}]);self.assertEqual(preview['rows'][0]['captures'],self.blind[0]['expected']['captures'])
    def test_unknown_fake_post_no_redispatch_or_source_release(self):
        self.setup_round()
        with self.open() as s:
            rounds=ParserRound(s);review=ReviewedHTTPSRound(rounds,self.projection);review.approve_material(self.rid,*wire(self.approval),authorize=True)
            with mock.patch('ares_core.provider_https_transport.http.client.HTTPSConnection',side_effect=self.connection(s,lost=True)),mock.patch('socket.socket',side_effect=AssertionError('no network')),mock.patch('socket.getaddrinfo',side_effect=AssertionError('no DNS')):
                r=review.run(self.rid,self.secret,authorize_https=True)['receipt'];self.assertEqual(r['state'],'needs_reconcile',r);self.assertEqual(review.run(self.rid,self.secret,authorize_https=True)['receipt'],r)
            self.assertEqual(len(self.post),1);self.assertFalse((s.root/'research'/'knowledge.db').exists());self.assertEqual(s.active_pin(),self.pin)
            with s.session.atomic() as db:self.assertEqual(db.execute("SELECT count(*) FROM f04_call WHERE state='unknown'").fetchone()[0],1)
    def test_selected_file_tamper_and_script_route_refused_before_any_handoff(self):
        self.setup_round()
        with self.open() as s:
            rounds=ParserRound(s);review=ReviewedHTTPSRound(rounds,self.projection)
            with self.assertRaises(LearningError):rounds.run(self.rid,lambda _:self.fail('script must not run'),authorize=True)
            review.approve_material(self.rid,*wire(self.approval),authorize=True)
            path=self.projection/self.manifest['files'][self.family]['file'];path.write_bytes(path.read_bytes()+b'\n')
            with mock.patch('ares_core.provider_https_transport.http.client.HTTPSConnection',side_effect=AssertionError('no HTTP')):
                with self.assertRaises(LearningError):review.run(self.rid,self.secret,authorize_https=True)
            self.assertEqual(rounds.status(self.rid)['receipt']['state'],'prepared')
            with s.session.atomic() as db:self.assertEqual(db.execute('SELECT count(*) FROM provider_egress_handoff').fetchone()[0],0)
            self.assertFalse((s.root/'research'/'knowledge.db').exists());self.assertEqual(s.active_pin(),self.pin)
