"""Real shared F04/K05 gate, derived owner domain, fake TLS only."""
from unittest import TestCase,mock
from tempfile import TemporaryDirectory
from pathlib import Path
from types import SimpleNamespace
from datetime import datetime,timezone,timedelta
from dataclasses import replace
from uuid import uuid4
import time,io
from ares_core.contracts import canonical_json,content_digest,digest_bytes,load_json
from ares_core._f04 import timestamp,ControlError
from ares_core.state import SQLiteStateStore
from ares_core.scheduler import Scheduler
from ares_core.gateway import ModelGateway,Limits,ModelRequest
from ares_core.provider_egress_gate import ProviderEgressGate,FORMAT as EGRESS,resource,EgressError
from ares_core.provider_https_transport import approve_https,FORMAT as HTTPS
from ares_core.stand_downstream_https import DerivedHTTPSHost,approve_domain,FORMAT
from ares_core.live_derived_contract import FORMAT as DERIVED,CATEGORY
from ares_core.live_raw_contract import CATEGORY as RAW
from test_provider_https_transport import wire,events

def uid():return str(uuid4())
def money():return {'currency':'USD','amount':'0'}
class DerivedTests(TestCase):
    def setUp(self):
        root=Path(self.enterContext(TemporaryDirectory()));store=self.enterContext(SQLiteStateStore(root/'state.db'))
        scope={k:uid() for k in ('installation_id','tenant_id','environment_id')};operator=uid();session=store.session(scope,operator,roles=('owner',));self.s=session
        self.stand=SimpleNamespace(session=session,scope=scope,source='synthetic.source',operator_id=operator)
        expiry=int(time.time())+600;account=uid();version=uid();self.keys=root/'keys';self.keys.mkdir(mode=0o700);f=self.keys/(version+'.key');f.write_bytes(b'fixture-derived-key\n');f.chmod(0o600)
        ident={'scope':scope,'source':self.stand.source,'operator_id':operator};self.ident=ident
        raw={**ident,'runtime_stream_id':uid(),'generation_id':uid(),'classification':'synthetic_live_test','collector_config_sha256':'a'*64,'origin_policy_digest':'b'*64,'expires_at_epoch':expiry,'max_raw_ttl_seconds':60}
        p={**ident,'format':EGRESS,'account_id':account,'endpoint':'https://api.neuraldeep.ru/v1/chat/completions','model':'qwen4-unlim-xl','payer':'customer','route_kind':'customer_provider','classification':RAW,'raw_source':raw,'raw_teaching_authorized':True,'secret_version':version,'expires_at_ms':expiry*1000,'plan':{'max_concurrent':2,'requests_per_minute':1,'context_tokens':138000,'max_completion_tokens':16384},'max_handoffs':8,'max_input_total':100000,'max_output_total':100000,'max_cost':money(),'max_call_cost':money(),'input_rate':'0','output_rate':'0','included_plan_authorized':True};self.p=p
        gate=ProviderEgressGate(session,source=ident['source'],operator_id=operator,origin_reader=lambda *_:None,grant_reader=lambda *_:None,context_reader=lambda *_:None);self.gate=gate
        b=canonical_json(p);gate.install(b,digest_bytes(b),authorize=True)
        a={**{k:p[k] for k in ('scope','source','operator_id','account_id','endpoint','model','payer','route_kind','classification','secret_version','expires_at_ms')},'format':HTTPS,'policy_digest':content_digest(p),'streaming':True,'temperature':0,'completion_token_field':'max_tokens','timeout_seconds':5,'max_response_wire_bytes':262144,'max_key_bytes':128,'supported_rule_formats':['ares.parser/1.0.0'],'domain':'parser'}
        b=canonical_json(a);ha=approve_https(gate,b,digest_bytes(b),authorize=True)
        self.ap={**ident,'format':FORMAT,'domain':'taxonomy','parent_policy_digest':content_digest(p),'parent_https_digest':ha['approval_digest'],'expires_at_ms':expiry*1000,'supported_rule_formats':['ares.taxonomy/1.0.0']}
        b=canonical_json(self.ap);self.approval=approve_domain(gate,b,digest_bytes(b),authorize=True)
        self.source={**ident,'format':DERIVED,'domain':'taxonomy','parent_policy_digest':content_digest(p),'case_id':uid(),'upstream_ref':{'scope':scope,'domain':'normalization','kind':'rule','id':'norm.one','version':'1.0.0','digest':'c'*64},'material_digest':'d'*64,'expires_at_ms':expiry*1000}
    def test_actual_derived_taxonomy_grant_wire_and_shared_rate(self):
        with DerivedHTTPSHost(self.stand,domain='taxonomy',approval_digest=self.approval['approval_digest'],secret_directory=self.keys,source=self.source,current=lambda:True,plan_sha256='e'*64,suite_sha256='f'*64,authorize=True) as host:
            sch=Scheduler(self.s,{'research':2});g=ModelGateway(self.s,sch,providers={resource(self.p['account_id']):host.provider},context_access=host.provider.access,platform_admin=True)
            lim=Limits(2,8,100000,100000,money())
            for d,k in (('provider',resource(self.p['account_id'])),('tenant',self.s.scope['tenant_id']),('payer','customer')):g.set_limits(d,k,lim)
            t=self.s.create_task(uid(),owner_domain='taxonomy',kind='research_rule',operation_id=uid());t=self.s.transition_task(t['task_id'],'READY',expected_revision=t['revision'],operation_id=uid());a=sch.start(t['task_id'],uid(),expected_revision=t['revision'],operation_id=uid(),ttl_seconds=120)
            route=g.install_route(host.route_policy(uid(),lim));until=timestamp(datetime.now(timezone.utc)+timedelta(seconds=100));host.bind(a['task_ref'],route,available_until=until)
            deadline=timestamp(datetime.now(timezone.utc)+timedelta(seconds=30));r=ModelRequest(uid(),uid(),self.s.scope,a['task_ref'],a['attempt_id'],a['epoch'],uid(),route,self.p['model'],'customer','customer_provider',{},16384,256,money(),deadline,(CATEGORY,))
            env={'view':{'domain':'taxonomy','tools':[]},'authoring':None};r=replace(r,context_ref=host.material._open(host.material._binding(r),env));host.material._register_guard(t['task_id'],lambda *_:None)
            self.assertTrue(host.provider.before_intent(r)['allowed']);c=mock.Mock();c.sock=mock.Mock();c.sock.fileno.return_value=1;response=mock.Mock();response.status=200;response.length=0;response.getheader.side_effect=lambda n,default=None:{'content-type':'text/event-stream; charset=utf-8'}.get(n.lower(),default);response.read1.side_effect=io.BytesIO(wire(events(self.p['model']))).read;c.getresponse.return_value=response
            def send(method,path,body,headers):
                self.assertEqual(headers['Authorization'],'Bearer fixture-derived-key');self.assertEqual(host.gate.status()['possible_handoffs'],1);self.assertEqual(load_json(load_json(body)['messages'][1]['content'])['domain'],'taxonomy')
            c.request.side_effect=send
            with mock.patch('ares_core.provider_https_transport.http.client.HTTPSConnection',return_value=c),mock.patch('socket.socket',side_effect=AssertionError('no network')):
                x=g.invoke(r,admission_id=a['admission_id']);self.assertEqual(x['state'],'settled');self.assertEqual(g.invoke(r,admission_id=a['admission_id']),x)
            c.request.assert_called_once()
            with self.s.atomic() as db:
                p,plan,_,_,_=host.gate._current(db);account=host.gate._account(db,p);self.assertGreater(host.gate._rate(db,p,plan,account,host.gate._now()),0)
    def test_cross_domain_and_unapproved_transport_denied(self):
        with self.assertRaises((EgressError,ValueError)):
            DerivedHTTPSHost(self.stand,domain='normalization',approval_digest=self.approval['approval_digest'],secret_directory=self.keys,source=self.source,current=lambda:True,plan_sha256='e'*64,suite_sha256='f'*64,authorize=True)
        self.assertEqual(self.gate.status()['possible_handoffs'],0)
