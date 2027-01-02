"""Actual Rust and HTTPS bridge using fake SSE only, never a provider request."""
import io,ssl, tempfile,os
from pathlib import Path
from unittest import TestCase,skipUnless,mock
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from ares_core.contracts import canonical_json,digest_bytes,load_json
from ares_core.f07_pilot import runtime_binary
from ares_core.cisco_independent_live import run,verify_runner,MODEL
from ares_core.research_gateway import _script_rule
from ares_core.research_trace import SCALABLE_VERSION,decrypt_owner
from test_cisco_independent_teaching import rule
from test_provider_https_transport import chunk,wire as sse

@skipUnless(runtime_binary(),'actual native Rust required')
class IndependentLiveTests(TestCase):
    def test_runner_identity_denied_before_git(self):
        with mock.patch.dict(os.environ,{},clear=True),mock.patch('subprocess.run') as child:
            with self.assertRaises(Exception):verify_runner('a'*40)
            child.assert_not_called()
    def test_fake_sse_encrypted_only(self):
        family='asa-106100-interval-host';posts=[];key='fixture-ci-key'
        with tempfile.TemporaryDirectory() as td:
            parent=Path(td);workspace=parent/'state';workspace.mkdir(mode=0o700);private=rsa.generate_private_key(public_exponent=65537,key_size=3072);public=private.public_key();pem=parent/'public.pem';pem.write_bytes(public.public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo));pem.chmod(0o600);fp=digest_bytes(public.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo));encrypted=parent/'encrypted.json'
            def factory(host,port,**kw):
                self.assertEqual(host,'api.neuraldeep.ru');self.assertEqual(kw['context'].verify_mode,ssl.CERT_REQUIRED)
                c=mock.Mock();c.sock=mock.Mock();c.sock.fileno.return_value=1;r=mock.Mock();r.status=200;r.length=0;r.getheader.side_effect=lambda n,default=None:{'content-type':'text/event-stream; charset=utf-8'}.get(n.lower(),default);c.getresponse.return_value=r
                def send(method,path,body,headers):
                    self.assertEqual(headers['Authorization'],'Bearer '+key);payload=load_json(body);self.assertEqual(payload['max_tokens'],16384);self.assertEqual(payload['temperature'],0);self.assertTrue(payload['stream'])
                    v=load_json(payload['messages'][1]['content']);h=v['history'];posts.append(1)
                    if not h:decision={'action':'tool','tool_id':'parser.probe','args':{'sample':0}}
                    elif h[-1]['tool_id']=='parser.probe':decision={'action':'propose','tool_id':'parser.draft','args':{'slot':0},'rule':_script_rule(rule(family),{'view':{'domain':'parser'}})}
                    elif h[-1]['tool_id']=='parser.draft':decision={'action':'tool','tool_id':'parser.evaluate','args':{'target':'draft','slot':0}}
                    else:self.assertEqual(h[-1]['tool_id'],'parser.evaluate');self.assertTrue(h[-1]['observation']['data']['passed']);decision={'action':'finish','slot':0}
                    text=canonical_json({'decision':decision}).decode();r.read1.side_effect=io.BytesIO(sse([chunk(MODEL,delta={'role':'assistant','content':text}),chunk(MODEL,finish='stop'),chunk(MODEL,usage={'prompt_tokens':200,'completion_tokens':20,'total_tokens':220},empty=True)])).read
                c.request.side_effect=send;return c
            with mock.patch('ares_core.provider_https_transport.http.client.HTTPSConnection',side_effect=factory),mock.patch('socket.socket',side_effect=AssertionError('no network')),mock.patch('socket.getaddrinfo',side_effect=AssertionError('no DNS')):
                result=run(workspace,runtime_binary(),family,key,pem,fp,encrypted,authorize=True)
            self.assertEqual(result['state'],'staged',result);self.assertEqual(len(posts),4);self.assertEqual(result['possible_handoffs'],4);self.assertTrue(result['validation_passed']);self.assertTrue(result['blind_passed']);self.assertFalse(result['activation']);self.assertTrue(result['encrypted_owner_trace']);self.assertEqual(list((workspace/'secret').iterdir()),[])
            outer=load_json(encrypted.read_bytes());owner=decrypt_owner(outer,{'version':SCALABLE_VERSION,'profile':'ares.cisco.owner-only/1'},private,fp);self.assertEqual(owner['format'],'ares.cisco.owner-trace/1');decrypt_owner(owner['trace_owner'],owner['trace_public'],private,fp)
