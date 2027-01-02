"""Actual metered per-occurrence structural query; fake TLS only."""
import time,os
from datetime import datetime,timezone,timedelta
from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4
from ares_core.contracts import canonical_json,content_digest,digest_bytes
from ares_core.provider_egress_gate import ProviderEgressGate,FORMAT,resource
from ares_core.stand_live_semantic import LiveSemantic,FORMAT as LIVE,structural_query,SharedPermit
from ares_core._f04 import timestamp
from ares_core.gateway import Limits
import test_stand_embedding as support
import test_parser_research as parser
from ares_core.stand_live_lexical import LiveLexicalResearchDomain,TASK

class LiveSemanticTests(TestCase):
    def setUp(self):
        f=support.StandEmbeddingTests('test_owner_cli_second_credential_actual_index_and_offline_query');f.setUp();self.addCleanup(f.doCleanups);self.f=f
        h=f.h;self.h=h
        evidence=h.owner.record_evidence('fixture-parser-controls',kind='controls',content={'target':parser.RID,'cases':parser.cases()},operation_id=str(uuid4()));h.trusted_controls.append(evidence)
        r=h.owner.stage(kind='rule',id=parser.RID,version='1.0.0',title='Synthetic meter',description='Flat numeric sample.',tags=('meter',),content=parser.rule(),evidence=[evidence],operation_id=str(uuid4()));ref=h.owner.publish(r,operation_id=str(uuid4()))
        from ares_core.knowledge_search import _metadata_text
        f.p['through']=h.reader.snapshot();f.p['documents']=[{'ref':ref,'metadata_digest':digest_bytes(_metadata_text(h.reader.get_metadata(ref)).encode())}]
        f.approve();f.run_case()
        account=str(uuid4());p={'format':FORMAT,'scope':h.scope,'source':'synthetic.audit','operator_id':h.principal,'account_id':account,'endpoint':'https://api.neuraldeep.ru/v1/chat/completions','model':'qwen4-unlim-xl','payer':'customer','route_kind':'customer_provider','classification':'synthetic_fixture','secret_version':str(uuid4()),'expires_at_ms':int(time.time()*1000)+600000,'plan':{'max_concurrent':2,'requests_per_minute':1,'context_tokens':138000,'max_completion_tokens':16384},'max_handoffs':8,'max_input_total':100000,'max_output_total':100000,'max_cost':{'currency':'USD','amount':'0'},'max_call_cost':{'currency':'USD','amount':'0'},'input_rate':'0','output_rate':'0','included_plan_authorized':True}
        self.gate=ProviderEgressGate(h.state,source='synthetic.audit',operator_id=h.principal,origin_reader=lambda *_:None,grant_reader=lambda *_:None,context_reader=lambda *_:None)
        b=canonical_json(p);self.gate.install(b,digest_bytes(b),authorize=True)
        h.s.gateway.set_limits('provider',resource(account),Limits(2,20,100000,100000,{'currency':'USD','amount':'1'}))
        root=h.folder/'embedding';keys=root/'secrets';keys.mkdir(mode=0o700);k=keys/(f.version+'.key');k.write_text('fixture-embedding-key\n');k.chmod(0o600)
        doc={'format':LIVE,'scope':h.scope,'source':'synthetic.audit','operator_id':h.principal,'case_id':f.p['case_id'],'case_digest':content_digest(f.p),'chat_policy_digest':content_digest(p),'group_account_id':account}
        x=root/'live-policy.json';x.write_bytes(canonical_json(doc));x.chmod(0o600)
        self.enterContext(patch('ares_core.stand_live_semantic.open_registry',return_value=h.registry))
    def test_dynamic_query_and_shared_chat_permit(self):
        raw='%ASA-6-302013: src=PRIVATE_VALUE dst=OTHER_PRIVATE';claim={'claim_id':str(uuid4())};v=LiveSemantic(self.f.stand,raw,claim)
        try:
            fixture=parser.ParserResearchTests('test_real_k01_k02_exact_reuse_not_search_score');fixture.setUp();self.addCleanup(fixture.doCleanups)
            expiry=int(time.time())+60;source={'scope':self.h.scope,'source':'synthetic.audit','operator_id':self.h.principal,'runtime_stream_id':str(uuid4()),'generation_id':str(uuid4()),'classification':'synthetic_live_test','collector_config_sha256':'a'*64,'origin_policy_digest':'b'*64,'expires_at_epoch':expiry,'max_raw_ttl_seconds':60,'material_manifest_digest':'c'*64,'material_expires_at_epoch':expiry}
            domain=LiveLexicalResearchDomain(self.h.scope,source='synthetic.audit',rule_id='live.test',training=[raw],competing_rules=[],live_raw_source=source,runtime=None,prior_rows=[],catalog=v.catalog,semantic_query=v.semantic);self.addCleanup(domain.close);fixture.policy.permissions|=domain.tool_permissions
            t=fixture.control.create_task(str(uuid4()),owner_domain='parser',kind=TASK,operation_id=str(uuid4()),goal_criteria=domain.goal_criteria,input_refs=domain.task_inputs);fixture.tid=t['task_id'];fixture.aid=str(uuid4());t=fixture.control.transition_task(fixture.tid,'READY',expected_revision=t['revision'],operation_id=str(uuid4()));t=fixture.control.start_attempt(fixture.tid,fixture.aid,expected_revision=t['revision'],operation_id=str(uuid4()));fixture.epoch=t['current_epoch']
            task=fixture.tid;until=timestamp(datetime.now(timezone.utc)+timedelta(seconds=30));self.assertTrue(v.dispatch(task,current=lambda:True,until=until))
            g=parser.ScriptedGateway([fixture.action('search',mode='semantic'),fixture.action('get',slot=6)]);fixture.drive(domain,g);self.assertEqual(domain.model_summary(task,g.contexts[1].results[0]['result_ref'])['slots'],[6])
            self.assertEqual(v.readback(task,v.pin),(.6,.8,0.));self.assertEqual(len(self.f.wire),3)
            query=self.f.wire[-1]['input'][0];self.assertIn('%ASA-6-302013',query);self.assertIn('field src',query);self.assertNotIn('PRIVATE_VALUE',query);self.assertNotIn('OTHER_PRIVATE',query)
            with self.h.state.atomic() as db:
                p,plan,_,_,_=self.gate._current(db);a=self.gate._account(db,p);self.assertGreater(self.gate._rate(db,p,plan,a,self.gate._now()),0)
                row=db.execute('SELECT request FROM f04_call ORDER BY rowid DESC LIMIT 1').fetchone();self.assertIn('live_raw_teaching',row[0])
        finally:v.close()
    def test_json_shape_does_not_send_values(self):
        q=structural_query('synthetic.audit','{"name":"PRIVATE","bytes":123}');self.assertIn('field name',q);self.assertIn('field bytes',q);self.assertNotIn('PRIVATE',q);self.assertNotIn('123',q)
