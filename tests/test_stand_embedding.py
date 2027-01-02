"""Actual K01 + K02/K08/F04 via owner CLI composition, mocked HTTPS only."""
import io,json,os,time
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch
from contextlib import nullcontext, redirect_stdout
from uuid import uuid4
from ares_core.contracts import canonical_json,digest_bytes
from ares_core.knowledge_search import _metadata_text
from ares_core.stand_embedding import StandEmbedding,main,FORMAT,ENDPOINT,MODEL
from ares_core.embedding_gateway import EmbeddingDeployment
from ares_core.knowledge_search import EmbeddingProfile,SearchError
from test_embedding_gateway import Lab

class StandEmbeddingTests(TestCase):
    def setUp(self):
        h=self.h=Lab(self)
        self.stand=SimpleNamespace(session=h.state,scope=h.scope,source='synthetic.audit',operator_id=h.principal,root=h.folder)
        self.enterContext(patch('ares_core.stand_embedding.StandResearch',side_effect=lambda *_a,**_k:nullcontext(SimpleNamespace(reader=h.reader,_actor=lambda owner,role:h.registry.session(h.scope,'parser-fixture-researcher',roles=('researcher',),domain=owner)))))
        self.enterContext(patch('ares_core.stand_embedding.RuntimeStand.open',side_effect=lambda *_a,**_k:nullcontext(self.stand)))
        self.ref=h.record();self.secret_dir=h.folder/'embedding-keys';self.secret_dir.mkdir(mode=0o700)
        self.version=str(uuid4());self.key_file=self.secret_dir/(self.version+'.key');self.key_file.write_text('fixture-embedding-key\n');self.key_file.chmod(0o600)
        self.enterContext(patch.dict(os.environ,{'ARES_UNUSED_EMBEDDING_KEY':'wrong-chat-key','PARSER_AI_API_KEY':'wrong-chat-key'},clear=False))
        self.p={'format':FORMAT,'scope':h.scope,'source':'synthetic.audit','operator_id':h.principal,'case_id':str(uuid4()),
                'account_id':str(uuid4()),'secret_version':self.version,'endpoint':ENDPOINT,'model':MODEL,'model_revision':'owner-revision-1',
                'dimensions':3,'timeout_seconds':3,'reserve_input_tokens':2048,'included_plan_authorized':True,'input_price_per_million':'0',
                'currency':'USD','limits':{'max_concurrent':1,'max_calls':2,'max_input_tokens':4096,'max_output_tokens':0,'max_cost':{'currency':'USD','amount':'0'}},
                'lease_seconds':60,'expires_at_ms':int(time.time()*1000)+600000,'query':'Synthetic clock lookup',
                'through':h.reader.snapshot(),'documents':[{'ref':self.ref,'metadata_digest':digest_bytes(_metadata_text(h.reader.get_metadata(self.ref)).encode())}]}
        self.file=h.folder/'embedding-policy.json';self.wire=[]
        self.http=self.enterContext(patch('ares_core.knowledge_search.http.client.HTTPSConnection'))
        self.http.return_value.sock.fileno.return_value=7
        def post(method,path,body,headers):
            self.assertEqual((method,path,headers['Authorization']),('POST','/v1/embeddings','Bearer fixture-embedding-key'))
            self.wire.append(json.loads(body))
        self.http.return_value.request.side_effect=post
        self.response={'model':MODEL,'usage':{'prompt_tokens':5,'total_tokens':5},'data':[{'index':0,'embedding':[3,4,0]}]}
        class Reply:
            status,length=200,None
            def __init__(self,x):self.read1=io.BytesIO(json.dumps(x).encode()).read
            def close(self):pass
        self.http.return_value.getresponse.side_effect=lambda:Reply(self.response)
    def cli(self,*args,code=0):
        out=io.StringIO()
        with redirect_stdout(out):self.assertEqual(main(['--root',str(self.h.folder),*args]),code,out.getvalue())
        text=out.getvalue();self.assertNotIn('fixture-embedding-key',text);self.assertNotIn('wrong-chat-key',text)
        return json.loads(text) if text.startswith('{') else text
    def approve(self,p=None,code=0):
        body=canonical_json(self.p if p is None else p);self.file.write_bytes(body);self.file.chmod(0o600)
        return self.cli('approve','--policy',str(self.file),'--sha256',digest_bytes(body),'--approve-synthetic-metadata-and-query-egress',code=code)
    def run_case(self,code=0):
        return self.cli('run',self.p['case_id'],'--secret-directory',str(self.secret_dir),'--approve-embedding-dispatch',code=code)
    def test_owner_cli_second_credential_actual_index_and_offline_query(self):
        self.assertEqual(self.approve()['state'],'approved');self.assertEqual(self.wire,[])
        x=self.run_case();self.assertEqual(x['state'],'complete');self.assertEqual(x['written'],1);self.assertEqual(x['hits'][0]['ref'],self.ref)
        self.assertEqual(len(self.wire),2);self.assertEqual(self.wire[1]['input'],[self.p['query']])
        self.assertNotIn('BODY_ONLY_NEVER_SEND',json.dumps(self.wire))
        with StandEmbedding(self.stand).frozen(self.p['case_id']) as (catalog,q):
            self.assertEqual(q.vector,(.6,.8,0.));self.assertEqual(catalog.get_metadata(self.ref)['ref'],self.ref)
        self.assertEqual(self.run_case(),x);self.assertEqual(len(self.wire),2)
        with self.h.state.atomic() as db:
            rows=db.execute("SELECT state,request FROM f04_call").fetchall()
            self.assertEqual(len(rows),2);self.assertEqual({r['state'] for r in rows},{'settled'})
            self.assertNotIn('fixture-embedding-key',str([tuple(r) for r in rows]))
        self.cli('revoke',self.p['case_id'],'--approve-revoke')
        self.assertEqual(self.run_case()['state'],'revoked');self.assertEqual(len(self.wire),2)
    def test_unknown_no_retry_and_no_ambient_fallback(self):
        self.approve();self.response['model']='wrong-model'
        result=self.run_case(code=1);self.assertEqual(result['state'],'needs_reconcile');self.assertEqual(len(self.wire),1)
        self.assertEqual(self.run_case(code=1),result);self.assertEqual(len(self.wire),1)
    def test_missing_secret_no_fallback_and_exact_metadata_approval(self):
        bad={**self.p,'documents':[{'ref':self.ref,'metadata_digest':'a'*64}]}
        self.approve(bad,code=1);self.assertEqual(self.wire,[])
        self.approve();self.key_file.unlink()
        self.run_case(code=1);self.assertEqual(self.wire,[])
        self.assertEqual(self.cli('status',self.p['case_id'])['state'],'approved')
    def test_zero_rate_requires_explicit_owner_authority(self):
        bad={**self.p,'included_plan_authorized':False}
        self.approve(bad,code=1);self.assertEqual(self.wire,[])

    def test_completed_embedding_case_drives_real_parser_semantic_tool(self):
        import test_parser_research as parser
        Decision=parser.Decision
        h=self.h
        evidence=h.owner.record_evidence('fixture-parser-controls',kind='controls',content={'target':parser.RID,'cases':parser.cases()},operation_id=str(uuid4()))
        h.trusted_controls.append(evidence)
        candidate=h.owner.stage(kind='rule',id=parser.RID,version='1.0.0',title='Synthetic meter',
                                 description='Flat numeric sample.',tags=('meter',),content=parser.rule(),
                                 evidence=[evidence],operation_id=str(uuid4()))
        ref=h.owner.publish(candidate,operation_id=str(uuid4()))
        self.p['through']=h.reader.snapshot();self.p['documents']=[{'ref':ref,'metadata_digest':digest_bytes(_metadata_text(h.reader.get_metadata(ref)).encode())}]
        self.approve();self.run_case()
        fixture=parser.ParserResearchTests('test_real_k01_k02_exact_reuse_not_search_score')
        fixture.setUp();self.addCleanup(fixture.doCleanups)
        with StandEmbedding(self.stand).frozen(self.p['case_id']) as (catalog,q):
            domain=fixture.domain(catalog=catalog,semantic_query=q,rule_id='meter.new.hypothesis')
            fixture.start(domain)
            gateway=parser.ScriptedGateway([fixture.action('search',mode='semantic'),
                        lambda c: Decision.finish(domain.candidate_for_slot(c.task_id,6,target='catalog'))])
            self.assertEqual(fixture.drive(domain,gateway).state,'SUCCEEDED')
            summary=domain.model_summary(fixture.tid,gateway.contexts[1].results[0]['result_ref'])
            self.assertEqual(summary['slots'],[6])
        self.assertEqual(len(self.wire),2)
