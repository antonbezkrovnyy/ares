"""Distinct source-bound raw teaching K05/F04 path. Unrelated network disabled.
Tests use an authored synthetic live-test value, not any real customer data.
"""
from copy import deepcopy
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from ares_core.state import SQLiteStateStore
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
import io,ssl
from unittest import TestCase,mock
from ares_core.contracts import canonical_json,content_digest,digest_bytes,load_json
from ares_core._f04 import timestamp,ControlError
from ares_core.gateway import ModelRequest,RoutePolicy
from ares_core.provider_egress_gate import EgressError,BINDING,resource
from ares_core.provider_https_transport import approve_https,ApprovedHTTPSProvider
from ares_core.research_material import ResearchMaterial
from ares_core.research_gateway import ResearchScriptProvider,OpenAIResearchProvider
from ares_core.live_raw_contract import CATEGORY
from ares_core.parser_research import ParserResearchDomain
from ares_core.cisco_independent_teaching import material
import test_provider_egress_gate as fixture
from test_provider_egress_gate import uid,wire,money
from test_provider_https_transport import wire as sse,events

class LiveRawCategoryTests(TestCase):
    def setUp(self):
        f=fixture.EgressTests('test_default_and_classification_scope_context_denial');f.setUp();self.addCleanup(f.doCleanups);self.f=f
        raw={'scope':f.scope,'source':f.source,'operator_id':f.operator,'runtime_stream_id':uid(),'generation_id':uid(),'classification':'synthetic_live_test','collector_config_sha256':'a'*64,'origin_policy_digest':'b'*64,'expires_at_epoch':int(f.clock().timestamp())+600,'max_raw_ttl_seconds':300}
        self.source=raw;self.material_source={**raw,'material_manifest_digest':'c'*64,'material_expires_at_epoch':int(f.clock().timestamp())+240}
        with self.assertRaises(Exception):ResearchMaterial(f.path.parent/'raw-should-not-exist.db',f.scope,clock=f.clock,live_source=self.material_source)
        self.assertFalse((f.path.parent/'raw-should-not-exist.db').exists())
        f.material=self.enterContext(ResearchMaterial(':memory:',f.scope,clock=f.clock,live_source=self.material_source))
        f.policy['plan']['requests_per_minute']=120
        f.policy.update(endpoint='https://api.neuraldeep.ru/v1/chat/completions',model='qwen4-unlim-xl',classification=CATEGORY,raw_source=raw,raw_teaching_authorized=True)
        with self.assertRaises(EgressError):f.gate.install(*wire({**f.policy,'raw_teaching_authorized':False}),authorize=True)
        with self.assertRaises(EgressError):f.gate.install(*wire({**f.policy,'endpoint':'https://example.invalid/v1/chat/completions'}),authorize=True)
        f.route=f.gw.install_route(RoutePolicy(uid(),'parser',resource(f.account),f.policy['model'],'customer_provider','customer',(CATEGORY,),f.limits,require_redaction=False,customer_authorized=True));f.install()
        p=f.policy;https={**{k:p[k] for k in ('scope','source','operator_id','account_id','endpoint','model','payer','route_kind','classification','secret_version','expires_at_ms')},'format':'ares.provider.https-approval/1','policy_digest':content_digest(p),'streaming':True,'temperature':0,'completion_token_field':'max_tokens','timeout_seconds':5,'max_response_wire_bytes':262144,'max_key_bytes':128,'supported_rule_formats':['ares.parser/1.0.0'],'domain':'parser'}
        a=approve_https(f.gate,*wire(https),authorize=True);root=f.path.parent/'raw-keys';root.mkdir(mode=0o700);path=root/(p['secret_version']+'.key');path.write_bytes(b'fixture-only-test-key\n');path.chmod(0o600)
        provider=ApprovedHTTPSProvider(f.gate,f.material,approval_digest=a['approval_digest'],secret_directory=root,authorize_https=True)
        f.provider=provider;f.gw.providers[resource(f.account)]=provider;f.gw.context_access=provider.access
        with self.assertRaises(Exception):OpenAIResearchProvider(provider.config,f.material,allowed_endpoints=(p['endpoint'],),clock=f.clock)
        with self.assertRaises(Exception):ResearchScriptProvider(f.material,lambda _:{})
    def task(self):
        f=self.f;t=f.session.create_task(uid(),owner_domain='parser',kind='test',operation_id=uid());t=f.session.transition_task(t['task_id'],'READY',expected_revision=t['revision'],operation_id=uid());a=f.scheduler.start(t['task_id'],uid(),expected_revision=t['revision'],operation_id=uid(),ttl_seconds=300)
        b={'format':BINDING,'scope':f.scope,'source':f.source,'operator_id':f.operator,'policy_digest':content_digest(f.policy),'case_id':uid(),'task_ref':a['task_ref'],'route_ref':f.route,'domain':'parser','classification':CATEGORY,'origin_manifest_digest':'d'*64,'plan_sha256':'e'*64,'suite_sha256':'f'*64,'expires_at_ms':f.ms()+240000,'raw_source':self.source,'raw_manifest_digest':self.material_source['material_manifest_digest'],'raw_material_expires_at_epoch':self.material_source['material_expires_at_epoch']}
        f.origins[b['case_id']]={k:b[k] for k in ('scope','source','operator_id','case_id','classification','origin_manifest_digest','plan_sha256','suite_sha256','raw_source','raw_manifest_digest','raw_material_expires_at_epoch')}
        with self.assertRaises(Exception):f.material.authorize_task(a['task_ref'],f.route,'parser',synthetic_authorized=True)
        with self.assertRaises(Exception):f.material.authorize_live_task(a['task_ref'],f.route,'parser',live_source=self.material_source,authorize=True,available_until=timestamp(f.clock()+timedelta(seconds=241)))
        f.material.authorize_live_task(a['task_ref'],f.route,'parser',live_source=self.material_source,authorize=True,available_until=timestamp(f.clock()+timedelta(seconds=240)))
        fake_raw='fixture-live-raw-unique-identifier';env={'view':{'domain':'parser','tools':[],'live_sample':fake_raw},'authoring':None}
        call,step=uid(),uid();bind={'call':call,'step':step,'task':a['task_ref'],'attempt':a['attempt_id'],'epoch':a['epoch'],'route':f.route};ref=f.material._open(bind,env)
        r=ModelRequest(call,uid(),f.scope,a['task_ref'],a['attempt_id'],a['epoch'],step,f.route,f.policy['model'],'customer','customer_provider',ref,16384,1024,money(),timestamp(f.clock()+timedelta(seconds=180)),(CATEGORY,))
        f.material._register_guard(r.task_ref['id'],lambda req,actual:self.assertEqual((req,actual),(r,env)))
        f.contexts[r.call_id]={'task_ref':r.task_ref,'route_ref':r.route_policy_ref,'context_ref_digest':content_digest(r.context_ref),'category':CATEGORY}
        f.gate.context_reader=lambda req,_:(f.material.context(req),deepcopy(f.contexts[req.call_id]))[1]
        # Classification and origin policy mismatch never create a binding.
        with self.assertRaises(EgressError):f.gate.bind({**b,'raw_source':{**self.source,'generation_id':uid()}},authorize=True)
        f.gate.bind(b,authorize=True)
        return a,r,b,env,fake_raw
    def test_exact_live_raw_grant_fake_post_accounting_and_no_relabel(self):
        f=self.f;a,r,b,env,raw=self.task();self.assertEqual(r.context_ref['category'],CATEGORY);access=f.provider.access(r);self.assertTrue(access.allowed);self.assertFalse(access.redacted);self.assertEqual(access.categories,(CATEGORY,));self.assertTrue(f.provider.before_intent(r)['allowed'])
        with self.assertRaises(EgressError):f.gate.before_intent(replace(r,data_categories=('synthetic',)))
        c=mock.Mock();c.sock=mock.Mock();c.sock.fileno.return_value=1;response=mock.Mock();response.status=200;response.length=0;response.getheader.side_effect=lambda n,default=None:{'content-type':'text/event-stream; charset=utf-8'}.get(n.lower(),default);response.read1.side_effect=io.BytesIO(sse(events(f.policy['model']))).read;c.getresponse.return_value=response
        def post(method,path,body,headers):
            self.assertEqual((method,path),('POST','/v1/chat/completions'));self.assertEqual(f.gate.status()['possible_handoffs'],1);self.assertIn(raw.encode(),body);self.assertEqual(headers['Authorization'],'Bearer fixture-only-test-key');self.assertFalse(load_json(body)['store'])
        c.request.side_effect=post
        def factory(host,port,**kw):self.assertEqual(host,'api.neuraldeep.ru');self.assertEqual(kw['context'].verify_mode,ssl.CERT_REQUIRED);return c
        with mock.patch('ares_core.provider_https_transport.http.client.HTTPSConnection',side_effect=factory),mock.patch('socket.socket',side_effect=AssertionError('no network')),mock.patch('socket.getaddrinfo',side_effect=AssertionError('no DNS')):
            result=f.gw.invoke(r,admission_id=a['admission_id']);self.assertEqual(result['state'],'settled');self.assertEqual(f.gw.invoke(r,admission_id=a['admission_id']),result)
        c.request.assert_called_once();self.assertEqual(f.gate.status()['possible_handoffs'],1);self.assertNotIn(raw,str(result));self.assertNotIn(raw.encode(),f.path.read_bytes());self.assertNotIn(raw.encode(),(Path(str(f.path)+'-wal')).read_bytes() if Path(str(f.path)+'-wal').exists() else b'')
        f.material.revoke_task(r.task_ref['id']);self.assertFalse(f.provider.access(r).allowed)
    def test_119_account_receipts_two_workers_reserve_only_one_then_convert(self):
        f=self.f;a,r,b,_,_=self.task();a2,r2,b2,_,_=self.task()
        # Seed explicitly authored historical account receipts (different scope),
        # not actual provider traffic. Every row passes existing receipt integrity.
        scope={**f.scope,'tenant_id':uid()}
        with f.session.atomic() as db:
            for i in range(119):
                stamp=f.ms()-59000 if i==0 else f.ms()
                h={'format':'ares.provider.egress.possible-handoff/1','installation':f.scope['installation_id'],'account_id':f.account,'scope':scope,'source':'synthetic.history','case_id':uid(),'task_id':uid(),'call_id':uid(),'operation_id':uid(),'policy_digest':'1'*64,'binding_digest':'2'*64,'payload_digest':'3'*64,'recorded_at_ms':stamp,'estimated_input_tokens':1,'estimated_output_tokens':1,'estimated_max_cost':money()}
                db.execute('INSERT INTO provider_egress_handoff VALUES(?,?,?,?,?,?,?,?)',(h['installation'],h['account_id'],canonical_json(scope).decode(),h['call_id'],h['policy_digest'],stamp,canonical_json(h).decode(),content_digest(h)))
            db.execute('UPDATE provider_egress_account SET highwater_ms=?',(f.ms(),))
        barrier=Barrier(2)
        def reserve(req):
            with SQLiteStateStore(f.path,existing=True) as db:
                g=f.open_gate(db.session(f.scope,f.operator,roles=('owner',)));g.context_reader=f.gate.context_reader
                barrier.wait(timeout=5);return g.before_intent(req)
        with ThreadPoolExecutor(2) as pool:out=list(pool.map(reserve,(r,r2)))
        self.assertEqual(sum(d['allowed'] for d in out),1)
        win=0 if out[0]['allowed'] else 1;winner,loser=(r,r2) if win==0 else (r2,r);wa,la=(a,a2) if win==0 else (a2,a)
        self.assertEqual(out[1-win]['reason'],'egress.rate_deferred');self.assertEqual(out[1-win]['retry_after_ms'],1000)
        self.assertIsNone(f.gw.get(loser.call_id));self.assertTrue(f.gate.before_intent(winner)['allowed'])
        f.dispatch(wa,winner);receipt=f.gate.record_handoff(winner,'a'*64);self.assertTrue(receipt['possible_handoff']);f.complete(winner)
        self.assertFalse(f.gate.before_intent(loser)['allowed']);self.assertIsNone(f.gw.get(loser.call_id))
        f.clock.tick(1);self.assertTrue(f.gate.before_intent(loser)['allowed']);f.dispatch(la,loser);f.gate.record_handoff(loser,'b'*64);f.complete(loser)
        with f.session.atomic() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM provider_egress_rate_permit').fetchone()[0],0)
            self.assertEqual(db.execute("SELECT count(*) FROM f04_call WHERE state='settled'").fetchone()[0],2)
            self.assertEqual(db.execute('SELECT count(*) FROM provider_egress_handoff WHERE recorded_at_ms>?',(f.ms()-60000,)).fetchone()[0],120)
        self.assertEqual(f.gate.status()['possible_handoffs'],121)
        with self.assertRaisesRegex(EgressError,'duplicate_handoff'):f.gate.record_handoff(winner,'a'*64)

    def test_memory_only_domain_explicit_raw_material(self):
        f=self.f;d=material(b'fixture-private-domain-seed')['asa-106023-numbered-hostless']
        with self.assertRaises(Exception):ParserResearchDomain(f.scope,source=f.source,rule_id='test.live',training=d['training'],controls=d['controls'],store_path=f.path.parent/'raw-domain.db',live_raw_source=self.material_source)
        self.assertFalse((f.path.parent/'raw-domain.db').exists())
        with self.assertRaises(Exception):ParserResearchDomain(f.scope,source=f.source,rule_id='test.live',training=d['training'],controls=d['controls'],synthetic_authorized=True,live_raw_source=self.material_source)
        p=ParserResearchDomain(f.scope,source=f.source,rule_id='test.live',training=d['training'],controls=d['controls'],live_raw_source=self.material_source)
        try:self.assertFalse(p._allow_synthetic);self.assertTrue(p._allow_material);self.assertNotIn(d['training'][0],str(p.task_inputs))
        finally:p.close()
