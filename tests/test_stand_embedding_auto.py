"""Owner bootstrap and empty catalog: no external transport or synthetic case."""
import io,time
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch
from contextlib import nullcontext
from uuid import uuid4
from ares_core.contracts import canonical_json,digest_bytes
from ares_core.provider_egress_gate import ProviderEgressGate,FORMAT,resource
from ares_core.gateway import Limits
from datetime import datetime,timezone,timedelta
from ares_core._f04 import timestamp
import json,sqlite3
from dataclasses import asdict
from threading import Event
from ares_core.runtime_stand import CONFIG as STAND_CONFIG,FORMAT as STAND_FORMAT,_DEFAULT
from ares_core.stand_live_semantic_auto import index_tick,AutoCatalog
from ares_core.stand_embedding_auto import bootstrap,read_policy,DIMENSIONS
from ares_core.stand_live_semantic_auto import plan
from ares_core.stand_live_semantic import for_task,configured_digest
from test_embedding_gateway import Lab
class AutoBootstrapTests(TestCase):
    def setUp(self):
        h=self.h=Lab(self);s=self.s=SimpleNamespace(session=h.state,scope=h.scope,source='synthetic.audit',operator_id=h.principal,root=h.folder)
        version=str(uuid4());p={'format':FORMAT,'scope':h.scope,'source':s.source,'operator_id':h.principal,'account_id':str(uuid4()),'endpoint':'https://api.neuraldeep.ru/v1/chat/completions','model':'qwen4-unlim-xl','payer':'customer','route_kind':'customer_provider','classification':'synthetic_fixture','secret_version':version,'expires_at_ms':int(time.time()*1000)+600000,'plan':{'max_concurrent':2,'requests_per_minute':120,'context_tokens':138000,'max_completion_tokens':16384},'max_handoffs':8,'max_input_total':100000,'max_output_total':100000,'max_cost':{'currency':'USD','amount':'0'},'max_call_cost':{'currency':'USD','amount':'0'},'input_rate':'0','output_rate':'0','included_plan_authorized':True}
        gate=ProviderEgressGate(h.state,source=s.source,operator_id=h.principal,origin_reader=lambda *_:None,grant_reader=lambda *_:None,context_reader=lambda *_:None)
        body=canonical_json(p);gate.install(body,digest_bytes(body),authorize=True)
        h.s.gateway.set_limits('provider',resource(p['account_id']),Limits(2,20,100000,100000,{'currency':'USD','amount':'1'}))
        keys=h.folder/'live-provider-keys';keys.mkdir(mode=0o700);f=keys/(version+'.key');f.write_text('fixture-chat-key\n');f.chmod(0o600)
        self.enterContext(patch('ares_core.stand_embedding_auto.StandResearch',side_effect=lambda *_a,**_k:nullcontext(SimpleNamespace(reader=h.reader))))
        self.enterContext(patch('ares_core.stand_live_semantic_auto.catalog_for',side_effect=lambda *_a:(SimpleNamespace(close=lambda:None),h.reader)))
        self.http=self.enterContext(patch('ares_core.knowledge_search.http.client.HTTPSConnection'))
        self.kw={'authorize':True,'expires_at_epoch':int(time.time())+300,'timeout_seconds':3,'lease_seconds':60}
    def test_empty_bootstrap_and_new_publication_snapshot(self):
        got=bootstrap(self.s,b'fixture-embedding-key',**self.kw)
        self.assertEqual(got['dimensions'],2560);self.assertEqual(got['provider_calls_added_by_command'],0)
        self.assertEqual(got['catalog_through'],0);self.assertFalse(self.http.called)
        self.assertTrue(configured_digest(self.s));empty=plan(self.s);self.assertEqual(empty,{'through':0,'documents':[]})
        self.assertIsNone(for_task(self.s,'PRIVATE_RAW',{'claim_id':str(uuid4())},empty))
        self.h.record();new=plan(self.s);self.assertEqual(len(new['documents']),1)
        self.assertIsNone(for_task(self.s,'PRIVATE_RAW',{'claim_id':str(uuid4())},empty))
        self.assertEqual(bootstrap(self.s,b'fixture-embedding-key',**self.kw)['provider_calls_added_by_command'],0);self.assertFalse(self.http.called)
    def test_same_chat_secret_rejected(self):
        with self.assertRaises(ValueError):bootstrap(self.s,b'fixture-chat-key',**self.kw)
        self.assertFalse((self.s.root/'embedding'/'auto-policy.json').exists());self.assertFalse(self.http.called)

    def test_actual_fake_https_index_and_query_reuse(self):
        bootstrap(self.s,b'fixture-embedding-key',**self.kw)
        self.h.record();p=plan(self.s);self.assertEqual(len(p['documents']),1)
        wire=[];response={'model':'qwen3-embedding-4b','usage':{'prompt_tokens':5,'total_tokens':5},'data':[{'index':0,'embedding':[3,4]+[0]*2558}]}
        class Reply:
            status,length=200,None
            def __init__(self):self.read1=io.BytesIO(json.dumps(response).encode()).read
            def close(self):pass
        self.http.return_value.sock.fileno.return_value=7
        def post(method,path,body,headers):
            self.assertEqual(headers['Authorization'],'Bearer fixture-embedding-key');wire.append(json.loads(body))
        self.http.return_value.request.side_effect=post
        self.http.return_value.getresponse.side_effect=Reply
        until=timestamp(datetime.now(timezone.utc)+timedelta(seconds=30))
        for _ in range(2):
            v=for_task(self.s,'name=PRIVATE_RAW',{'claim_id':str(uuid4())},p)
            try:self.assertTrue(v.dispatch(str(uuid4()),current=lambda:True,until=until))
            finally:v.close()
        self.assertEqual(len(wire),3);self.assertTrue(all(x['dimensions']==2560 for x in wire))
        self.assertNotIn('PRIVATE_RAW',json.dumps(wire));self.assertNotIn('BODY_ONLY_NEVER_SEND',json.dumps(wire))

    def test_metadata_poll_no_event_indexes_new_publication(self):
        bootstrap(self.s,b'fixture-embedding-key',**self.kw)
        root=self.s.root
        cfg={'format':STAND_FORMAT,'scope':self.s.scope,'source':self.s.source,'operator_id':self.s.operator_id,'policy':asdict(_DEFAULT),'runtime_sha256':'0'*64}
        (root/STAND_CONFIG).write_bytes(canonical_json(cfg));(root/STAND_CONFIG).chmod(0o600)
        with sqlite3.connect(root/'state') as src,sqlite3.connect(root/'state.db') as dst:src.backup(dst)
        (root/'state.db').chmod(0o600)
        stop=Event();index_tick(root,stop);self.assertFalse(self.http.called)
        self.h.record();wire=[]
        response={'model':'qwen3-embedding-4b','usage':{'prompt_tokens':5,'total_tokens':5},'data':[{'index':0,'embedding':[3,4]+[0]*2558}]}
        class Reply:
            status,length=200,None
            def __init__(self):self.read1=io.BytesIO(json.dumps(response).encode()).read
            def close(self):pass
        self.http.return_value.sock.fileno.return_value=7
        self.http.return_value.request.side_effect=lambda method,path,body,headers:wire.append(json.loads(body))
        self.http.return_value.getresponse.side_effect=Reply
        index_tick(root,stop);index_tick(root,stop)
        self.assertEqual(len(wire),1);self.assertIn('ares.search-metadata/1',wire[0]['input'][0]);self.assertNotIn('BODY_ONLY_NEVER_SEND',json.dumps(wire))

    def test_paged_catalog_over_existing_scan_limit_and_frozen_head(self):
        bootstrap(self.s,b'fixture-embedding-key',**self.kw)
        h=self.h
        for i in range(260):
            candidate=h.owner.stage(kind='component',id='fixture-'+str(i),version='1.0.0',title='Synthetic metadata',description='Fixture',tags=('fixture',),content={'type':'timestamp'},operation_id=str(uuid4()))
            h.owner.publish(candidate,operation_id=str(uuid4()))
        pinned=plan(self.s);self.assertEqual(len(pinned['documents']),1)
        catalog=AutoCatalog(h.reader,pinned);self.assertEqual(len(list(catalog.rows())),260)
        self.h.record();self.assertEqual(len(list(catalog.rows())),260);self.assertEqual(len(list(AutoCatalog(h.reader,plan(self.s)).rows())),261)
        self.assertFalse(self.http.called)
