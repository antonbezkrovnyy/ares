import importlib.util,io,json,ssl,unittest
from pathlib import Path
from unittest import mock
p=Path(__file__).resolve().parents[1]/'neuraldeep-protocol-probe.py';spec=importlib.util.spec_from_file_location('probe',p);C=importlib.util.module_from_spec(spec);spec.loader.exec_module(C)

def chunk(delta=None,*,finish=None,usage=None,model=C.MODEL,ident='PRIVATE_ID',unknown=False,empty=False):
    x={'id':ident,'object':'chat.completion.chunk','created':1,'model':model,'choices':[] if empty else [{'index':0,'delta':delta or {},'finish_reason':finish}]}
    if usage is not None:x['usage']=usage
    if unknown:x['PRIVATE_TOP_FIELD']='PRIVATE_VALUE'
    return x

def sse(rows,done=True):return b''.join(b'data: '+json.dumps(x).encode()+b'\n\n' for x in rows)+(b'data: [DONE]\n\n' if done else b'')

class Tests(unittest.TestCase):
    def run_probe(self,raw,*,status=200,content_type='text/event-stream; charset=utf-8'):
        peer=mock.Mock();r=peer.getresponse.return_value;r.status=status;r.length=0;peer.sock.fileno.return_value=1;r.getheader.side_effect=lambda n,d=None:{'Content-Type':content_type,'Content-Encoding':'identity'}.get(n,d);r.read1.side_effect=io.BytesIO(raw).read
        with mock.patch.object(C.http.client,'HTTPSConnection',return_value=peer) as factory,mock.patch('socket.socket',side_effect=AssertionError('no external socket')),mock.patch('socket.getaddrinfo',side_effect=AssertionError('no DNS')):
            out=C.ProbeTransport().run('synthetic-key')
        self.assertEqual(factory.call_count,1);kw=factory.call_args.kwargs;self.assertEqual(kw['context'].verify_mode,ssl.CERT_REQUIRED);self.assertTrue(kw['context'].check_hostname)
        peer.request.assert_called_once();args=peer.request.call_args;self.assertEqual(args.args,('POST','/v1/chat/completions'));payload=json.loads(args.kwargs['body']);self.assertEqual(payload,C.payload());self.assertEqual(payload['max_tokens'],1024);self.assertTrue(payload['stream_options']['include_usage']);self.assertEqual(out['possible_handoffs'],1);self.assertFalse(out['retry_authorized']);self.assertNotIn('PRIVATE',json.dumps(out));self.assertNotIn('synthetic-key',json.dumps(out));return out,r
    def test_exact_strict_current_transport(self):
        raw=sse([chunk({'role':'assistant','reasoning_content':'PRIVATE_REASONING'}),chunk({'content':'{"ok":true}'}),chunk(finish='stop'),chunk(usage={'prompt_tokens':11,'completion_tokens':5,'total_tokens':16},empty=True)])
        out,r=self.run_probe(raw);self.assertEqual(out['http_status'],200);self.assertTrue(out['tls_connected']);self.assertTrue(out['strict_sse_decoder_passed']);self.assertTrue(out['strict_usage_passed']);self.assertTrue(out['synthetic_target_matched']);self.assertEqual(out['stream']['done_count'],1);self.assertEqual(out['stream']['reasoning_events'],1);self.assertEqual(out['stream']['content_events'],1);self.assertEqual(out['stream']['usage_events'],1);self.assertEqual(out['stream']['model_exact_events'],4)
    def test_alias_and_unknown_wire_fields_closed(self):
        raw=sse([chunk({'content':'PRIVATE_CONTENT','PRIVATE_DELTA_FIELD':'PRIVATE_VALUE'},model='PRIVATE_ALIAS',unknown=True),chunk(finish='stop',model='PRIVATE_ALIAS'),chunk(usage={'prompt_tokens':1,'completion_tokens':2,'total_tokens':3,'PRIVATE_USAGE':'PRIVATE_VALUE'},empty=True,model='PRIVATE_ALIAS')]);out,_=self.run_probe(raw)
        self.assertFalse(out['strict_sse_decoder_passed']);self.assertEqual(out['stream']['model_mismatch_events'],3);self.assertEqual(out['stream']['unknown_top_fields'],1);self.assertEqual(out['stream']['unknown_delta_fields'],1);self.assertEqual(out['stream']['unknown_usage_fields'],1);self.assertEqual(out['transport_provenance']['category'],'response_invalid');self.assertEqual(out['strict_sse_decoder_rule'],'model_mismatch')
    def test_missing_usage_and_done_separately_visible(self):
        raw=sse([chunk({'content':'{"ok":true}'}),chunk(finish='stop')],done=False);out,_=self.run_probe(raw);self.assertEqual(out['stream']['usage_events'],0);self.assertEqual(out['stream']['done_count'],0);self.assertEqual(out['stream']['finish'],{'stop':1});self.assertFalse(out['strict_sse_decoder_passed'])
    def test_observed_usage_only_single_choice_after_finish(self):
        rows=[chunk({'role':'assistant' if i==0 else '','reasoning_content':'PRIVATE_REASONING'}) for i in range(26)]+[chunk({'content':'{"ok":'}),chunk({'content':'true}'}),chunk(finish='stop'),chunk({'role':'','content':None,'reasoning_content':None},usage={'prompt_tokens':11,'completion_tokens':5,'total_tokens':16,'prompt_tokens_details':{'cached_tokens':0},'completion_tokens_details':{'reasoning_tokens':2}})]
        out,_=self.run_probe(sse(rows));self.assertTrue(out['strict_sse_decoder_passed']);self.assertTrue(out['strict_usage_passed']);self.assertTrue(out['synthetic_target_matched']);self.assertEqual(out['stream']['json_events'],30);self.assertEqual(out['stream']['empty_choices_events'],0);self.assertEqual(out['stream']['usage_frame_shapes'],{'one_choice:no_finish:neutral':1});self.assertIsNone(out['strict_sse_decoder_rule'])
    def test_http_status_and_content_type_no_error_body(self):
        for status,typ in ((403,'application/json'),(429,'application/json'),(200,'application/json')):
            out,r=self.run_probe(b'PRIVATE_ERROR_BODY',status=status,content_type=typ);self.assertEqual(out['http_status'],status);self.assertIsNone(out['stream']);r.read1.assert_not_called()
            self.assertFalse(out['strict_sse_decoder_passed'])
