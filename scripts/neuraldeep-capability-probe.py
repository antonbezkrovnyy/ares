#!/usr/bin/env python3
"""Explicit owner-only read-only NeuralDeep capability probe. No inference."""
import argparse,http.client,ipaddress,json,os,re,runpy,socket,ssl,subprocess,time
from pathlib import Path
HOST='api.neuraldeep.ru';MODEL='qwen4-unlim-xl';PATHS=('/v1/models','/v1/limits');MAX_BODY=2*1024*1024


def _remaining(deadline):
    n=deadline-time.monotonic()
    if n<=0:raise TimeoutError()
    return n


def _connect(deadline):
    # Direct verified HTTPS, no redirect, proxy, fallback or re-resolution.
    infos=socket.getaddrinfo(HOST,443,socket.AF_UNSPEC,socket.SOCK_STREAM,socket.IPPROTO_TCP);_remaining(deadline)
    if not infos:raise ValueError('dns')
    for family,kind,proto,_,addr in infos:
        if family not in (socket.AF_INET,socket.AF_INET6) or kind!=socket.SOCK_STREAM or proto!=socket.IPPROTO_TCP or addr[1]!=443 or '%' in addr[0] or (family==socket.AF_INET6 and addr[3]!=0):raise ValueError('dns')
        ip=ipaddress.ip_address(addr[0]);ip=getattr(ip,'ipv4_mapped',None) or ip
        if not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_private or ip.is_unspecified or ip.is_loopback or ip.is_link_local:raise ValueError('dns')
    family,kind,proto,_,addr=infos[0];sock=socket.socket(family,kind,proto)
    try:sock.settimeout(_remaining(deadline));sock.connect(addr);sock.settimeout(_remaining(deadline));return sock
    except BaseException:sock.close();raise


def _get(path,key):
    if path not in PATHS:raise ValueError('path')
    deadline=time.monotonic()+30;conn=http.client.HTTPSConnection(HOST,443,timeout=_remaining(deadline),context=ssl.create_default_context())
    conn._create_connection=lambda *_a,**_k:_connect(deadline)
    status=None
    try:
        conn.request('GET',path,headers={'Authorization':'Bearer '+key,'Accept':'application/json','Accept-Encoding':'identity'})
        r=conn.getresponse();status=r.status
        if type(status) is not int or not 100<=status<=599:return None,None
        if status!=200:return status,None  # never read provider error body or redirect
        if r.getheader('Content-Type','').split(';',1)[0].strip().lower()!='application/json' or r.getheader('Content-Encoding','identity').strip().lower()!='identity':return status,None
        data=bytearray()
        while True:
            if conn.sock is not None:conn.sock.settimeout(_remaining(deadline))
            _remaining(deadline);b=r.read1(min(65536,MAX_BODY+1-len(data)))
            if not b:break
            data.extend(b)
            if len(data)>MAX_BODY:return status,None
        def no_duplicate(pairs):
            out={}
            for k,v in pairs:
                if k in out:raise ValueError('duplicate')
                out[k]=v
            return out
        x=json.loads(bytes(data),object_pairs_hook=no_duplicate)
        return status,x if type(x) is dict else None
    except Exception:return status,None
    finally:conn.close()


def _bool(value):return value if type(value) is bool else None


def probe(key,*,get=_get):
    """Only fixed GET model list and limits; return no account/model response body."""
    ms,models=get(PATHS[0],key);ls,limits=get(PATHS[1],key)
    present=None
    if ms==200 and type(models) is dict and type(models.get('data')) is list and all(type(x) is dict and type(x.get('id')) is str for x in models['data']):present=any(x['id']==MODEL for x in models['data'])
    d=limits.get('decision') if type(limits) is dict else None;k=limits.get('key') if type(limits) is dict else None;c=limits.get('chat') if type(limits) is dict else None
    cooldown=c.get('cooldown_sec') if type(c) is dict else None;session=c.get('session') if type(c) is dict else None;remaining=session.get('remaining') if type(session) is dict else None
    return {'models_status':ms,'limits_status':ls,'model_listed':present,'key_ok':k['status']=='ok' if type(k) is dict and type(k.get('status')) is str else None,
            'chat_can_request':_bool(d.get('can_request')) if type(d) is dict else None,'chat_cooldown_active':cooldown>0 if type(cooldown) is int and cooldown>=0 else None,
            'chat_session_remaining_positive':remaining>0 if type(remaining) is int and remaining>=0 else None,
            'specific_model_entitlement_verified':False,'chat_requests':0,'embedding_requests':0,'retry_authorized':False}


def main(argv=None):
    p=argparse.ArgumentParser(allow_abbrev=False);p.add_argument('--expected-sha',required=True);p.add_argument('--approve-read-only-provider-capability',action='store_true',required=True);a=p.parse_args(argv)
    try:
        owner=runpy.run_path(str(Path(__file__).with_name('stand-live-neuraldeep-ci.py')))['owner_context'];owner(a.expected_sha)
        key=os.environ.pop('PARSER_AI_API_KEY','');base=os.environ.pop('PARSER_AI_BASE_URL','');model=os.environ.pop('PARSER_AI_MODEL','')
        env={k:v for k,v in os.environ.items() if k in ('PATH','HOME','USER','LANG','LC_ALL')}
        p=subprocess.run(('git','rev-parse','HEAD'),cwd=Path(__file__).resolve().parents[1],env=env,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=10,check=True)
        if p.stdout.decode().strip()!=a.expected_sha or base.rstrip('/')!='https://'+HOST+'/v1' or model!=MODEL or re.fullmatch(r'[!-~]{1,4095}',key) is None:raise ValueError('binding')
        out=probe(key);del key
        print(json.dumps(out,sort_keys=True));return 0 if out['models_status']==200 and out['limits_status']==200 else 1
    except Exception:print('{"result":"provider_capability_failed_closed","retry_authorized":false}');return 1

if __name__=='__main__':raise SystemExit(main())
