"""Actual K05/F04 with fake HTTP/TLS only. No DNS/remote calls."""
from unittest import TestCase, mock
import io,ssl,socket,time
from ares_core.contracts import canonical_json,content_digest,digest_bytes,load_json
from ares_core._f04 import ControlError
from ares_core.provider_egress_gate import resource,EgressError
from ares_core.provider_https_transport import approve_https,ApprovedHTTPSProvider,_sse_reply,_global_connect
from ares_core.transport_provenance import TransportUnknown
import test_provider_egress_transport as support

def chunk(model='synthetic-model',rid='request-1',delta=None,finish=None,usage=None,empty=False):
    return {'model':model,'id':rid,'choices':[] if empty else [{'index':0,'delta':delta or {},'finish_reason':finish}],'usage':usage}
def wire(rows,done=True):
    return b''.join(b'data: '+canonical_json(x)+b'\r\n\r\n' for x in rows)+(b'data: [DONE]\r\n\r\n' if done else b'')
USAGE={'prompt_tokens':5,'completion_tokens':2,'total_tokens':7}
def events(model='synthetic-model'):
    return [chunk(model,delta={'role':'assistant','reasoning_content':'NEVER-EXPOSE'}),
            chunk(model,delta={'content':'{"decision":'}),
            chunk(model,delta={'content':'{"action":"defer","reason":"insufficient_information"}}'}),
            chunk(model,finish='stop'),chunk(model,usage=USAGE,empty=True)]

class HTTPSDecoderTests(TestCase):
    def test_strict_stream(self):
        rows=events();r=_sse_reply(wire(rows),'synthetic-model')
        self.assertEqual(r['usage'],USAGE);self.assertEqual(r['choices'][0]['message']['content'],'{"decision":{"action":"defer","reason":"insufficient_information"}}')
        self.assertNotIn('NEVER-EXPOSE',str(r))
        bad=[wire(rows,False),wire(rows[:-1]),wire(rows+[rows[-1]]),wire(rows[:1]+[chunk('wrong')]+rows[2:]),
             wire(rows[:1]+[chunk(rid='wrong')]+rows[2:]),wire(rows[:4]+[chunk()]+rows[4:]),
             wire(rows)+b'data: [DONE]\n\n',wire(rows)[:-2],wire(rows[:1]+[chunk(delta={'role':'user'})]+rows[2:]),b'event: x\n'+wire(rows)]
        for i,b in enumerate(bad):
            with self.subTest(i=i),self.assertRaises(TransportUnknown):_sse_reply(b,'synthetic-model')
    def test_observed_single_choice_terminal_usage_variants(self):
        from ares_core.transport_provenance import checked_usage
        usage={**USAGE,'completion_tokens_details':{'reasoning_tokens':1},'prompt_tokens_details':{'cached_tokens':0}}
        # Closed observed live shape: 30 JSON events, 26 reasoning, 2 content,
        # one finish, one usage, no empty choice. No actual provider body used.
        prefix=[chunk(delta={'role':'assistant' if i==0 else '', 'reasoning_content':'PRIVATE_REASONING'}) for i in range(26)]+[chunk(delta={'content':'{"ok":'}),chunk(delta={'content':'true}'})]
        variants=[prefix+[chunk(finish='stop'),chunk(usage=usage,delta={'role':'','content':None,'reasoning_content':None})],
                  prefix+[chunk(finish='stop'),{**chunk(usage=usage),'choices':[{'index':0,'delta':None,'finish_reason':None}]}],
                  prefix+[{**chunk(usage=usage),'choices':[{'index':0,'delta':None,'finish_reason':None}]},chunk(finish='stop')],
                  prefix[:-1]+[chunk(delta={'content':'true}'},usage=usage),chunk(finish='stop')],
                  prefix+[{**chunk(usage=usage,finish='stop'),'choices':[{'index':0,'delta':None,'finish_reason':'stop'}]}]]
        for rows in variants:
            with self.subTest(count=len(rows)):
                r=_sse_reply(wire(rows),'synthetic-model');self.assertEqual(r['choices'][0]['message']['content'],'{"ok":true}');self.assertNotIn('PRIVATE_REASONING',str(r));self.assertEqual(checked_usage(r,'synthetic-model',check_total=True),(5,2));self.assertEqual(r['usage'],usage)
    def test_terminal_compatibility_still_rejects_output_or_duplicate_after_accounting(self):
        from ares_core.transport_provenance import checked_usage
        base=events()[:3];u=chunk(usage=USAGE);finish=chunk(finish='stop')
        bad=[base+[u,chunk(delta={'content':'extra'}),finish],base+[u,chunk(delta={'reasoning_content':'extra'}),finish],base+[u,chunk(),finish],base+[finish,chunk(usage=USAGE,delta={'content':'extra'})],base+[finish,chunk(usage=USAGE,delta={'reasoning_content':'extra'})],base+[finish,chunk(usage=USAGE,finish='stop')],base+[u,chunk(usage=USAGE,finish='stop')],base+[u],base+[finish,u,u],base+[finish,chunk(delta={'role':'assistant'})],base+[chunk(delta={'role':'user'}),finish,u]]
        for rows in bad:
            diagnostic=[]
            with self.subTest(rows=len(rows)),self.assertRaises(TransportUnknown):_sse_reply(wire(rows),'synthetic-model',diagnostic=diagnostic.append)
            self.assertEqual(len(diagnostic),1);self.assertRegex(diagnostic[0],r'^[a-z_]+$')
        r=_sse_reply(wire(base+[finish,chunk(usage={**USAGE,'total_tokens':99})]),'synthetic-model')
        with self.assertRaises(TransportUnknown):checked_usage(r,'synthetic-model',check_total=True)
    def test_numeric_global_only(self):
        global_=(socket.AF_INET,socket.SOCK_STREAM,socket.IPPROTO_TCP,'',('8.8.8.8',443))
        private=(socket.AF_INET,socket.SOCK_STREAM,socket.IPPROTO_TCP,'',('127.0.0.1',443))
        with mock.patch('socket.getaddrinfo',return_value=[global_,private]),mock.patch('socket.socket',side_effect=AssertionError('no socket')):
            with self.assertRaises(EgressError):_global_connect('example.invalid',443,time.monotonic()+2)
        s=mock.Mock()
        with mock.patch('socket.getaddrinfo',return_value=[global_]) as dns,mock.patch('socket.socket',return_value=s) as sock:
            self.assertIs(_global_connect('example.invalid',443,time.monotonic()+2),s)
            dns.assert_called_once();sock.assert_called_once();s.connect.assert_called_once_with(('8.8.8.8',443))

class HTTPSGateTests(TestCase):
    def setUp(self):
        f=support.TransportTests('test_exact_payload_durable_before_mock_and_actual_f04_settlement')
        f.setUp();self.addCleanup(f.doCleanups);self.f=f
    def configure(self,streaming=True):
        f=self.f;g=f.f;p=g.policy
        self.approval={**{k:p[k] for k in ('scope','source','operator_id','account_id','endpoint','model','payer','route_kind','classification','secret_version','expires_at_ms')},
             'format':'ares.provider.https-approval/1','policy_digest':content_digest(p),'streaming':streaming,
             'timeout_seconds':5,'max_response_wire_bytes':262144 if streaming else 65536,
             'max_key_bytes':128,'supported_rule_formats':['ares.parser/1.0.0'],'domain':'parser'}
        raw=canonical_json(self.approval);approved=approve_https(g.gate,raw,digest_bytes(raw),authorize=True)
        self.assertEqual(approve_https(g.gate,raw,digest_bytes(raw),authorize=True),approved)
        f.provider=ApprovedHTTPSProvider(g.gate,g.material,approval_digest=approved['approval_digest'],secret_directory=f.root,authorize_https=True)
        g.gw.providers[resource(g.account)]=f.provider;g.gw.context_access=f.provider.access
        return g
    def connection(self,body,media='text/event-stream; charset=utf-8',status=200):
        c=mock.Mock();c.sock=mock.Mock();c.sock.fileno.return_value=1
        response=mock.Mock();response.status=status;response.length=0
        response.getheader.side_effect=lambda n,default=None:{'content-type':media}.get(n.lower(),default)
        response.read1.side_effect=io.BytesIO(body).read;c.getresponse.return_value=response
        def factory(host,port,**kw):
            self.assertEqual(host,'example.invalid');self.assertTrue(kw['context'].check_hostname)
            self.assertEqual(kw['context'].verify_mode,ssl.CERT_REQUIRED);return c
        return c,factory
    def test_sse_actual_f04_gate_and_no_retry(self):
        g=self.configure();a,r,b,env=self.f.task()
        self.assertTrue(self.f.provider.before_intent(r)['allowed'])
        c,factory=self.connection(wire(events(g.policy['model'])))
        def post(method,path,body,headers):
            self.assertEqual(g.gate.status()['possible_handoffs'],1);self.assertIsNone(g.gate.status()['actual_provider_calls']);self.assertEqual(method,'POST')
            self.assertEqual(path,'/v1/chat/completions');self.assertEqual(headers['Authorization'],'Bearer fixture-only-test-key')
            p=load_json(body);self.assertTrue(p['stream']);self.assertTrue(p['stream_options']['include_usage']);self.assertFalse(p['store'])
        c.request.side_effect=post
        with mock.patch('ares_core.provider_https_transport.http.client.HTTPSConnection',side_effect=factory),mock.patch('socket.socket',side_effect=AssertionError('no network')):
            result=g.gw.invoke(r,admission_id=a['admission_id'])
            self.assertEqual(result['state'],'settled');self.assertEqual(result,g.gw.invoke(r,admission_id=a['admission_id']))
        c.request.assert_called_once();self.assertNotIn('NEVER-EXPOSE',str(result))
    def test_sse_incomplete_unknown_without_retry(self):
        g=self.configure();a,r,b,env=self.f.task();c,factory=self.connection(wire(events(g.policy['model']),False))
        with mock.patch('ares_core.provider_https_transport.http.client.HTTPSConnection',side_effect=factory),mock.patch('socket.socket',side_effect=AssertionError('no network')):
            with self.assertRaises(ControlError):g.gw.invoke(r,admission_id=a['admission_id'])
            with self.assertRaises(ControlError):g.gw.invoke(r,admission_id=a['admission_id'])
        c.request.assert_called_once();self.assertEqual(g.gw.get(r.call_id)['state'],'unknown')
    def test_revocation_after_receipt_no_post(self):
        g=self.configure();a,r,b,env=self.f.task();c,factory=self.connection(wire(events(g.policy['model'])))
        orig=g.gate.record_handoff
        def revoke(*args,**kwargs):
            receipt=orig(*args,**kwargs);g.gate.revoke(authorize=True);return receipt
        with mock.patch.object(g.gate,'record_handoff',side_effect=revoke),mock.patch('ares_core.provider_https_transport.http.client.HTTPSConnection',side_effect=factory),mock.patch('socket.socket',side_effect=AssertionError('no network')):
            with self.assertRaises(ControlError):g.gw.invoke(r,admission_id=a['admission_id'])
        c.request.assert_not_called();self.assertEqual(g.gate.status()['possible_handoffs'],1)
