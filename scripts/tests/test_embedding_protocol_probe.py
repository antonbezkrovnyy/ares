"""Synthetic local peer only. No actual provider/key."""
import importlib.util,io,json,math,os,unittest
from pathlib import Path
from unittest import mock
SPEC=importlib.util.spec_from_file_location('embedding_protocol_probe',Path(__file__).parents[1]/'embedding-protocol-probe.py');P=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(P)
class Reply:
    def __init__(self,status,body,window=None):self.status=status;self.length=0;self.read1=io.BytesIO(body).read;self.window=window
    def getheader(self,name):return self.window if name=='X-Window' else None
    def close(self):pass
class ProtocolTests(unittest.TestCase):
    def run_probe(self,status,doc=None,body=None,window=None,request_shape=P.EMBEDDING_REQUEST_EXPLICIT):
        c=mock.Mock();c.sock.fileno.return_value=1;r=Reply(status,body if body is not None else json.dumps(doc).encode(),window);c.getresponse.return_value=r
        def sent(method,path,wire,headers):
            self.assertEqual((method,path),('POST','/v1/embeddings'));self.assertEqual(headers['Authorization'],'Bearer fixture-private-key');expected={'model':P.MODEL,'input':[P.TEXT]}
            if request_shape==P.EMBEDDING_REQUEST_EXPLICIT:expected.update(dimensions=2560,encoding_format='float')
            self.assertEqual(json.loads(wire),expected)
        c.request.side_effect=sent
        with mock.patch('ares_core.knowledge_search.http.client.HTTPSConnection',return_value=c),mock.patch('socket.socket',side_effect=AssertionError('no external socket')),mock.patch('socket.getaddrinfo',side_effect=AssertionError('no DNS')):
            got=P.probe('fixture-private-key',request_shape=request_shape)
        c.request.assert_called_once();self.assertEqual(got['http_status'],status);self.assertEqual(got['gateway_invocations'],1);self.assertFalse(got['retry']);self.assertEqual(got['request_shape'],request_shape);self.assertTrue(got['request_started']);self.assertNotIn('fixture-private-key',json.dumps(got))
        return got
    def test_strict_valid_closed_projection(self):
        v={'object':'list','model':P.MODEL,'data':[{'index':0,'embedding':[3,4]+[0]*2558}],'usage':{'prompt_tokens':5,'total_tokens':5},'PRIVATE_FIELD_NAME':'private-body'};g=self.run_probe(200,v)
        self.assertTrue(g['adapter_success']);self.assertTrue(g['strict_decode']);self.assertEqual(g['returned_count'],1);self.assertEqual(g['returned_dimension'],2560);self.assertTrue(g['finite_numeric']);self.assertEqual(g['top_level_unknown_count'],1);self.assertNotIn('PRIVATE_FIELD_NAME',json.dumps(g));self.assertNotIn('private-body',json.dumps(g));self.assertEqual(g['usage_fields'],['prompt_tokens','total_tokens'])
    def test_alternate_usage_and_wrong_dimension_remain_denied(self):
        g=self.run_probe(200,{'model':P.MODEL,'data':[{'index':0,'embedding':[1,2]}],'usage':{'input_tokens':2,'output_tokens':0,'PRIVATE_USAGE_KEY':7}})
        self.assertFalse(g['adapter_success']);self.assertFalse(g['strict_usage_decode']);self.assertFalse(g['strict_vector_decode']);self.assertEqual(g['returned_dimension'],2);self.assertTrue(g['finite_numeric']);self.assertNotIn('PRIVATE_USAGE_KEY',json.dumps(g));self.assertEqual(g['usage_unknown_count'],1)
    def test_http_error_and_malformed_do_not_leak(self):
        g=self.run_probe(400,{'error':{'message':'PRIVATE_PROVIDER_BODY'}},window='vector-payload');self.assertFalse(g['adapter_success']);self.assertEqual(g['window_code'],'vector-payload');self.assertEqual(g['top_level_fields'],['error']);self.assertNotIn('PRIVATE_PROVIDER_BODY',json.dumps(g))
        g=self.run_probe(200,body=b'{"model":"private-A","model":"private-B"}');self.assertFalse(g['json_decode_valid']);self.assertFalse(g['adapter_success']);self.assertNotIn('private-A',json.dumps(g))
    def test_nonfinite_and_zero_not_vector(self):
        for vector in ([float('nan')]*2560,[0]*2560):
            g=self.run_probe(200,{'model':P.MODEL,'data':[{'index':0,'embedding':vector}],'usage':{'prompt_tokens':1,'total_tokens':1}});self.assertFalse(g['strict_vector_decode']);self.assertTrue(g['strict_receipt_decode']);self.assertFalse(g['adapter_success']);self.assertFalse(g['nonzero_vector'])
    def test_exact_owner_gate_and_no_rerun(self):
        env={'GITHUB_REPOSITORY':'antonbezkrovnyy/ares','GITHUB_REF':'refs/heads/integration/next-acceptance','GITHUB_EVENT_NAME':'workflow_dispatch','GITHUB_ACTOR':'antonbezkrovnyy','GITHUB_TRIGGERING_ACTOR':'antonbezkrovnyy','GITHUB_RUN_ATTEMPT':'1','RUNNER_ENVIRONMENT':'github-hosted','EMBED_PROTOCOL_OWNER_APPROVAL':'true','EMBED_PROTOCOL_BUDGET_APPROVAL':'true','EMBED_PROTOCOL_REQUEST_SHAPE':P.EMBEDDING_REQUEST_NEURALDEEP_MINIMAL,'GITHUB_SHA':'a'*40,'APPROVED_SHA':'a'*40,'GITHUB_RUN_ID':'123'}
        with mock.patch.dict(os.environ,env,clear=True):P.gate()
        with mock.patch.dict(os.environ,{**env,'GITHUB_RUN_ATTEMPT':'2'},clear=True):
            with self.assertRaises(ValueError):P.gate()
        with mock.patch.dict(os.environ,{**env,'APPROVED_SHA':'b'*40},clear=True):
            with self.assertRaises(ValueError):P.gate()

    def test_documented_minimum_exact_body_and_2560_still_required(self):
        doc={'model':P.MODEL,'usage':{'prompt_tokens':5,'total_tokens':5},'data':[{'index':0,'embedding':[3,4]+[0]*2558}]}
        g=self.run_probe(200,doc,request_shape=P.EMBEDDING_REQUEST_NEURALDEEP_MINIMAL);self.assertTrue(g['adapter_success']);self.assertTrue(g['strict_decode']);self.assertEqual(g['returned_dimension'],2560)
        doc['data'][0]['embedding']=[1,2];g=self.run_probe(200,doc,request_shape=P.EMBEDDING_REQUEST_NEURALDEEP_MINIMAL);self.assertFalse(g['adapter_success']);self.assertTrue(g['strict_receipt_decode']);self.assertFalse(g['strict_vector_decode'])
    def test_minimal_shape_not_available_to_unreviewed_production_config(self):
        from ares_core.knowledge_search import EmbeddingProfile,ProtectedHTTPEmbeddings,SearchError
        profile=EmbeddingProfile('neuraldeep',P.MODEL,'neuraldeep-advertised-2560-v1',2560)
        options={'endpoint':P.ENDPOINT,'api_key_env':'NO_KEY','credential_reader':lambda:'fixture','global_only':True,'request_shape':P.EMBEDDING_REQUEST_NEURALDEEP_MINIMAL}
        with self.assertRaises(SearchError):ProtectedHTTPEmbeddings(profile,**options)
        for changed in ({'endpoint':'https://example.invalid/v1/embeddings'},{'global_only':False}):
            with self.assertRaises(SearchError):ProtectedHTTPEmbeddings(profile,**{**options,**changed,'protocol_observer':lambda report:None})
