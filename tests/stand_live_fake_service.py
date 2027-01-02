"""Hosted-CI only: actual live-service loop with an in-process fake HTTPS peer.

Use only a fresh synthetic attested stand and the exact noncredential key.
The host fixture also runs this process with Docker --network none. No
production endpoint, TLS verification, service or egress policy is changed.
"""
import io
import json
import signal
import ssl
import time
from pathlib import Path
from threading import Event
from unittest import mock

from ares_core import runtime_live_origin as origin
from ares_core.contracts import canonical_json,load_json
from ares_core.f07_pilot import runtime_binary
from ares_core.provider_https_transport import _key
from ares_core.research_gateway import _script_rule
from ares_core.runtime_stand import RuntimeStand,StandError
from ares_core.stand_live_service import run,read_config,SECRET
from test_provider_https_transport import chunk,wire as sse

KEY=b'ci-fixture-no-real-provider-key'
SOURCE='synthetic.audit'
ROOT=Path('/var/lib/ares')
MODEL='qwen4-unlim-xl'
KIND='ci-unified-live-opaque-synthetic'


def fixture_binding(root,binary):
    deadline=time.monotonic()+30
    while time.monotonic()<deadline:
        try:
            with RuntimeStand.open(root,runtime_binary=binary) as stand:
                if stand.source!=SOURCE:raise RuntimeError('ci.fake_source')
                cfg=read_config(stand)
                # Refuse even a hypothetical accidental mount of a real capture
                # or a real provider credential. Never print the actual key.
                with stand.flow._tx():
                    p=origin.policy_for(stand.flow.db,canonical_json(stand.scope),stand.source)
                if p is None or p[3] or p[0]['classification']!='synthetic_live_test':
                    raise RuntimeError('ci.fake_origin')
                secret=_key(root/SECRET,cfg['secret_version'],4096)
                if isinstance(secret,str):secret=secret.encode('ascii')
                if secret.rstrip(b'\n')!=KEY:raise RuntimeError('ci.fake_credential')
                return
        except StandError as e:
            if str(e)!='stand.busy':raise
            time.sleep(.1)
    raise RuntimeError('ci.fake_binding_timeout')


def factory(posts):
    def make(host,port,**kw):
        assert host=='api.neuraldeep.ru' and kw['context'].verify_mode==ssl.CERT_REQUIRED
        c=mock.Mock();c.sock=mock.Mock();c.sock.fileno.return_value=1
        response=mock.Mock();response.status=200;response.length=0
        response.getheader.side_effect=lambda n,default=None:{'content-type':'text/event-stream; charset=utf-8'}.get(n.lower(),default)
        c.getresponse.return_value=response
        def send(method,path,body,headers):
            assert method=='POST' and path=='/v1/chat/completions'
            assert headers['Authorization']=='Bearer '+KEY.decode('ascii')
            v=load_json(load_json(body)['messages'][1]['content'])
            assert v['domain']=='parser'
            h=v['history'];posts.append(v['task_id'])
            # A bounded, synthetic in-flight interval exercises ingress/control
            # while the detached worker holds its actual F04 provider receipt.
            time.sleep(1)
            if not h:
                decision={'action':'tool','tool_id':'parser.probe','args':{'sample':0}}
            elif h[-1]['tool_id']=='parser.probe':
                sample=load_json(h[-1]['observation']['material']['sample'])
                assert sample['kind']==KIND and sample['sensor']=='private-ci-fake-sample' and sample['reading']==17
                rule={'format':'ares.parser/1.0.0','id':'ignored','source':SOURCE,'version':'1.0.0','capture_schema':'1.0.0','codec':'json-object','max_bytes':4096,'discriminators':{'kind':KIND},'captures':[{'name':k,'key':k,'required':True} for k in ('sensor','reading')]}
                decision={'action':'propose','tool_id':'parser.draft','args':{'slot':0},'rule':_script_rule(rule,{'view':{'domain':'parser'}})}
            elif h[-1]['tool_id']=='parser.draft':
                decision={'action':'tool','tool_id':'parser.run','args':{'target':'draft','slot':0,'sample':0}}
            else:
                assert h[-1]['tool_id']=='parser.run' and h[-1]['observation']['data']['outcome']=='unique_match'
                decision={'action':'finish','slot':0}
            response.read1.side_effect=io.BytesIO(sse([chunk(MODEL,delta={'role':'assistant','content':canonical_json({'decision':decision}).decode()}),chunk(MODEL,finish='stop'),chunk(MODEL,usage={'prompt_tokens':200,'completion_tokens':20,'total_tokens':220},empty=True)])).read
        c.request.side_effect=send
        return c
    return make


def main():
    posts=[];done=Event()
    for sig in (signal.SIGTERM,signal.SIGINT):signal.signal(sig,lambda *_:done.set())
    try:
        binary=runtime_binary()
        if binary is None:return 1
        with mock.patch('ares_core.provider_https_transport.http.client.HTTPSConnection',side_effect=factory(posts)),mock.patch('socket.socket',side_effect=AssertionError('ci.fake_no_socket')),mock.patch('socket.getaddrinfo',side_effect=AssertionError('ci.fake_no_dns')):
            fixture_binding(ROOT,binary)
            print(json.dumps({'format':'ares.live-fake-ci/1','event':'fixture_ready'}),flush=True)
            run(ROOT,binary,stop=done,authorize=True)
        print(json.dumps({'format':'ares.live-fake-ci/1','event':'fixture_stopped','fake_posts':len(posts),'fake_tasks':len(set(posts))}),flush=True)
        return 0
    except Exception:
        # Fixed test failure marker. Never serialize credential, source material,
        # provider body or exception text.
        print('{"format":"ares.live-fake-ci/1","event":"fixture_failed_closed"}',flush=True)
        return 1


if __name__=='__main__':raise SystemExit(main())
