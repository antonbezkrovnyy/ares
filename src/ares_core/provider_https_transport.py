"""Owner-approved synthetic parser HTTPS route, never registered by default."""
import os,re,stat,time,ipaddress,socket,ssl,http.client
from pathlib import Path
from copy import deepcopy
from .contracts import canonical_json,content_digest,digest_bytes,load_json,MAX_WIRE_BYTES
from .llm_provider import MAX_WIRE,PARSER_ASSET_FORMATS
from .research_gateway import ResearchProviderConfig,OpenAIResearchProvider
from .research_material import ResearchMaterial,CATEGORY
from .live_raw_contract import CATEGORY as LIVE_RAW
from .llm_provider import OpenAIProposalProvider
from .gateway import ContextAccess
from .provider_egress_gate import EGRESS_CLASSES,ProviderEgressGate,EgressError,need,is_digest,_deadline_ms,HTTPS_APPROVAL_SCHEMA
from .provider_egress_transport import LocalFixtureProvider
from .transport_provenance import TransportUnknown,provenance
FORMAT='ares.provider.https-approval/1'
FIELDS=set('format scope source operator_id policy_digest account_id endpoint model payer route_kind classification secret_version expires_at_ms streaming timeout_seconds max_response_wire_bytes max_key_bytes supported_rule_formats domain'.split())
ROUTE_FIELDS=('scope','source','operator_id','account_id','endpoint','model','payer','route_kind','classification','secret_version')
SCHEMA=HTTPS_APPROVAL_SCHEMA
def _config(p,a):
    return ResearchProviderConfig(p['endpoint'],p['model'],'ARES_UNUSED_HTTPS_KEY',p['route_kind'],p['payer'],p['max_cost']['currency'],p['input_rate'],p['output_rate'],timeout_seconds=a['timeout_seconds'],supported_rule_formats=tuple(a['supported_rule_formats']))
def _check(gate,p,d,a):
    need(type(a) is dict and FIELDS<=set(a)<=FIELDS|{'temperature','completion_token_field'} and ('temperature' not in a or (type(a['temperature']) is int and a['temperature']==0)) and ('completion_token_field' not in a or (a['completion_token_field']=='max_tokens' and a['endpoint']=='https://api.neuraldeep.ru/v1/chat/completions')) and a['format']==FORMAT and a['policy_digest']==d and all(a[k]==p[k] for k in ROUTE_FIELDS) and a['domain']=='parser' and a['classification'] in EGRESS_CLASSES,'https_approval_binding')
    need(type(a['expires_at_ms']) is int and gate._now()<a['expires_at_ms']<=p['expires_at_ms'] and type(a['streaming']) is bool and type(a['timeout_seconds']) is int and 0<a['timeout_seconds']<=ResearchProviderConfig.timeout_ceiling,'https_approval_deadline')
    need(type(a['max_response_wire_bytes']) is int and 0<a['max_response_wire_bytes']<=(MAX_WIRE_BYTES if a['streaming'] else MAX_WIRE) and type(a['max_key_bytes']) is int and 0<a['max_key_bytes']<=MAX_WIRE,'https_approval_bounds')
    f=a['supported_rule_formats'];need(type(f) is list and bool(f) and all(type(x) is str and x in ('ares.parser/1.0.0',*PARSER_ASSET_FORMATS) for x in f) and len(f)==len(set(f)),'https_approval_formats')
    _config(p,a)
def approve_https(gate,body,sha256,*,authorize):
    need(type(gate) is ProviderEgressGate and authorize is True and type(body) is bytes and is_digest(sha256) and digest_bytes(body)==sha256,'https_approval_required');gate.session.require_role('owner');gate.session.authorize('egress.https.approve')
    try:
        a=load_json(body);digest=content_digest(a)
        with gate.session.atomic() as db:
            p,_,d,_,_=gate._current(db);_check(gate,p,d,a)
            db.execute(SCHEMA);old=db.execute('SELECT body,digest,file_sha FROM provider_https_approval WHERE scope=? AND source=? AND operator_id=?',gate.key).fetchone()
            if old:need(load_json(old[0])==a and old[1]==digest and old[2]==sha256,'https_approval_conflict')
            else:db.execute('INSERT INTO provider_https_approval VALUES(?,?,?,?,?,?)',(*gate.key,canonical_json(a).decode(),digest,sha256))
        return {'approval_digest':digest,'classification':a['classification'],'transport':'approved_https_parser'}
    except EgressError:raise
    except Exception:raise EgressError('egress.https_approval_invalid') from None
def _load_approval(gate,expected):
    try:
        with gate.session.atomic() as db:
            p,_,d,_,_=gate._current(db);row=db.execute('SELECT body,digest,file_sha FROM provider_https_approval WHERE scope=? AND source=? AND operator_id=?',gate.key).fetchone();need(row is not None,'https_approval_missing')
            a=load_json(row[0]);need(is_digest(expected) and row[1]==expected==content_digest(a) and is_digest(row[2]),'https_approval_integrity');_check(gate,p,d,a)
            return p,a
    except EgressError:raise
    except Exception:raise EgressError('egress.https_approval_unavailable') from None

def _key(directory,version,limit):
    fd=dirfd=None
    try:
        dirfd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);ds=os.fstat(dirfd)
        need(ds.st_uid==os.getuid() and stat.S_IMODE(ds.st_mode)==0o700,'https_secret_directory')
        fd=os.open(version+'.key',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=dirfd);before=os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_uid==os.getuid() and before.st_nlink==1 and stat.S_IMODE(before.st_mode)==0o600 and 0<before.st_size<=limit,'https_secret_file')
        with os.fdopen(fd,'rb') as f:
            fd=None;data=f.read(limit+1);after=os.fstat(f.fileno())
        need((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns) and len(data)==before.st_size,'https_secret_changed')
        need(re.fullmatch(rb'[!-~]+\n?',data) is not None,'https_secret_shape');return data.rstrip(b'\n').decode('ascii')
    except EgressError:raise
    except Exception:raise EgressError('egress.https_secret_unavailable') from None
    finally:
        if fd is not None:os.close(fd)
        if dirfd is not None:os.close(dirfd)

def _remaining(deadline):
    remain=deadline-time.monotonic()
    if remain<=0:raise TimeoutError()
    return remain

def _global_connect(host,port,deadline):
    # OS DNS may outlive deadline, but no socket/POST is authorized afterward.
    infos=socket.getaddrinfo(host,port,socket.AF_UNSPEC,socket.SOCK_STREAM,socket.IPPROTO_TCP);_remaining(deadline)
    need(bool(infos),'https_dns_denied')
    for family,kind,proto,_,addr in infos:
        need(family in (socket.AF_INET,socket.AF_INET6) and kind==socket.SOCK_STREAM and
             proto==socket.IPPROTO_TCP and type(addr) is tuple and len(addr)==(2 if family==socket.AF_INET else 4) and
             addr[1]==port and '%' not in addr[0] and (family!=socket.AF_INET6 or addr[3]==0),'https_dns_denied')
        ip=ipaddress.ip_address(addr[0]);need(ip.version==(4 if family==socket.AF_INET else 6),'https_dns_denied');ip=getattr(ip,'ipv4_mapped',None) or ip
        need(ip.is_global and not (ip.is_multicast or ip.is_reserved or ip.is_private or ip.is_unspecified or ip.is_loopback or ip.is_link_local),'https_dns_denied')
    family,kind,proto,_,addr=infos[0];sock=socket.socket(family,kind,proto)
    try:
        sock.settimeout(_remaining(deadline));sock.connect(addr);sock.settimeout(_remaining(deadline));return sock
    except BaseException:sock.close();raise

class ApprovedHTTPSProvider(LocalFixtureProvider):
    """Explicit parser-only synthetic route; actual verified TLS, no registration/default."""
    def __init__(self,gate,material,*,approval_digest,secret_directory,authorize_https):
        need(authorize_https is True and type(gate) is ProviderEgressGate and type(material) is ResearchMaterial and material.scope==gate.scope,'https_approval_required')
        self.gate=gate;self.approval_digest=approval_digest;self.secret_directory=Path(secret_directory)
        p,a=_load_approval(gate,approval_digest);self._settings=deepcopy(a);self.policy_digest=a['policy_digest'];self.secret_version=a['secret_version'];self.account_id=a['account_id']
        if p['classification']==LIVE_RAW:
            need(material.category==LIVE_RAW and material.live_source is not None and all(material.live_source[k]==v for k,v in p['raw_source'].items()),'https_live_source')
            OpenAIProposalProvider.__init__(self,_config(p,a),material,clock=material.clock)
        else:OpenAIResearchProvider.__init__(self,_config(p,a),material,allowed_endpoints=(p['endpoint'],),clock=material.clock)
    def access(self,request):
        if self.store.category!=LIVE_RAW:return super().access(request)
        try:self._preflight(request);return ContextAccess(True,(LIVE_RAW,),False)
        except Exception:return ContextAccess(False,(LIVE_RAW,),False)
    def _pinned(self):
        p,a=_load_approval(self.gate,self.approval_digest)
        if p['classification']==LIVE_RAW:need(self.store.category==LIVE_RAW and all(self.store.live_source[k]==v for k,v in p['raw_source'].items()),'https_live_source')
        need(a==self._settings and self.policy_digest==a['policy_digest'] and self.account_id==a['account_id'] and self.secret_version==a['secret_version'] and self.config==_config(p,a),'https_approval_changed');return p
    def _credential(self):
        return _key(self.secret_directory,self.secret_version,self._settings['max_key_bytes'])
    def _preflight(self,r):
        p=self._pinned();g=self.store.grant(r.task_ref,r.route_policy_ref,'parser');need(g['category']==(LIVE_RAW if p['classification']==LIVE_RAW else CATEGORY),'https_live_source');need(_deadline_ms(r.deadline)<=self._settings['expires_at_ms'],'https_approval_deadline')
        env,key,timeout=OpenAIResearchProvider._preflight(self,r);need(env['view']['domain']=='parser','https_approval_domain');return env,key,timeout
    def before_intent(self,r):
        try:self._preflight(r)
        except Exception:raise EgressError('egress.https_preflight_denied') from None
        return self.gate.before_intent(r)
    def _payload(self,context,max_output):
        p=OpenAIResearchProvider._payload(self,context,max_output)
        if 'temperature' in self._settings:p['temperature']=self._settings['temperature']
        if self._settings.get('completion_token_field')=='max_tokens':p['max_tokens']=p.pop('max_completion_tokens')
        if self._settings['streaming']:p.update(stream=True,stream_options={'include_usage':True})
        return p
    def _connection(self,url,timeout,deadline):
        need(url.scheme=='https','https_approval_binding')
        c=http.client.HTTPSConnection(url.hostname,url.port,timeout=timeout,context=ssl.create_default_context())
        # Standard HTTPSConnection wraps this exact connected socket using original
        # hostname SNI and certificate verification, no proxy.
        c._create_connection=lambda *_a,**_k:_global_connect(url.hostname,url.port or 443,deadline)
        return c
    def _send(self,payload,key,timeout,*,before_send=None):
        need(callable(before_send),'https_approval_binding')
        return OpenAIResearchProvider._send(self,payload,key,timeout,before_send=before_send)
    def _response_wire_limit(self):return self._settings['max_response_wire_bytes']
    def _response_accept(self):return 'text/event-stream' if self._settings['streaming'] else 'application/json'
    def _check_response_headers(self,response):
        type_=response.getheader('Content-Type','').split(';',1)[0].strip().lower();enc=response.getheader('Content-Encoding','identity').strip().lower()
        if type_!=self._response_accept() or enc!='identity':raise TransportUnknown(provenance('response_decode','response_invalid'))
    def _decode_response(self,raw):
        return _sse_reply(raw,self.config.model) if self._settings['streaming'] else super()._decode_response(raw)

def _sse_reply(raw,model,*,diagnostic=None):
    """Strict complete SSE, including metered terminal single-choice frames.

    Compatible with providers which attach usage to the terminal choice (or a
    neutral adjacent frame) rather than an OpenAI-style empty-choices trailer.
    No generated material after usage, duplicate finish/usage or missing DONE
    is accepted. Reasoning is discarded; only content becomes a decision.
    `diagnostic` is an optional trusted local protocol-probe sink for fixed
    labels, never provider text or a new transport/accounting disposition.
    """
    def fail(code):
        if diagnostic is not None:
            try:diagnostic(code)
            except Exception:pass
        raise TransportUnknown(provenance('response_decode','response_invalid')) from None
    if type(raw) is not bytes:fail('wire_type')
    chunks=[];data=[];finish=None;usage=None;rid=None;done=False;refusal=False;tool=False;content_bytes=0
    def event(value):
        nonlocal finish,usage,rid,done,refusal,tool,content_bytes
        if done:fail('data_after_done')
        if value==b'[DONE]':
            if finish is None:fail('finish_missing')
            if usage is None:fail('usage_missing')
            done=True;return
        try:x=load_json(value)
        except Exception:fail('invalid_event_json')
        if type(x) is not dict:fail('event_not_object')
        if x.get('model')!=model:fail('model_mismatch')
        if type(x.get('id')) is not str or not x['id']:fail('id_missing')
        if rid is None:rid=x['id']
        if x['id']!=rid:fail('id_changed')
        choices=x.get('choices');u=x.get('usage')
        if type(choices) is not list:fail('choices_type')
        if u is not None:
            if usage is not None:fail('usage_duplicate')
            if type(u) is not dict:fail('usage_type')
        if not choices:
            if u is None or finish is None:fail('empty_choices_not_terminal_usage')
            usage=u;return
        if len(choices)!=1:fail('choices_count')
        c=choices[0]
        if type(c) is not dict or type(c.get('index')) is not int or c['index']!=0:fail('choice_index')
        fr=c.get('finish_reason')
        if fr is not None and (type(fr) is not str or not fr):fail('finish_type')
        d=c.get('delta')
        # A null delta carries no material, but is allowed only on an explicit
        # terminal marker or its usage trailer. Ordinary content chunks still
        # require a typed object. Missing delta on a terminal frame is neutral.
        if d is None and (fr is not None or u is not None):d={}
        if type(d) is not dict:fail('delta_type')
        if not set(d)<= {'role','content','reasoning_content','refusal','tool_calls','function_call'}:fail('delta_fields')
        if 'role' in d and d['role'] not in (None,'','assistant'):fail('role_invalid')
        for k in ('content','reasoning_content','refusal'):
            if d.get(k) is not None and type(d[k]) is not str:fail('delta_text_type')
        if d.get('tool_calls') is not None and type(d['tool_calls']) is not list:fail('delta_tool_type')
        if d.get('function_call') is not None and type(d['function_call']) is not dict:fail('delta_function_type')
        active=any(bool(d.get(k)) for k in ('content','reasoning_content','refusal','tool_calls','function_call'))
        if finish is not None:
            # Some OpenAI-compatible servers emit final usage with a neutral
            # single choice rather than choices:[]. It is strictly metadata.
            if u is None or fr is not None or active:fail('data_after_finish')
            usage=u;return
        if usage is not None:
            # A usage-bearing final content chunk can be followed by exactly
            # one explicit neutral finish marker. Never accept further output.
            if fr is None or active:fail('data_after_usage')
        text=d.get('content') or '';content_bytes+=len(text.encode('utf-8'))
        if content_bytes>MAX_WIRE:raise TransportUnknown(provenance('response_body','response_too_large'))
        chunks.append(text);refusal=refusal or bool(d.get('refusal'));tool=tool or bool(d.get('tool_calls') or d.get('function_call'))
        if fr is not None:finish=fr if fr in ('stop','length','content_filter','tool_calls','function_call') else 'unknown'
        if u is not None:usage=u
    for line in raw.split(b'\n')[:-1]:
        if line.endswith(b'\r'):line=line[:-1]
        if b'\r' in line:fail('embedded_cr')
        if not line:
            if data:event(b'\n'.join(data));data=[]
        elif line.startswith(b':'):continue
        elif line.startswith(b'data:'):
            part=line[5:];data.append(part[1:] if part.startswith(b' ') else part)
        else:fail('line_type')
    if not raw.endswith(b'\n') or data:fail('unterminated_event')
    if not done:fail('done_missing')
    msg={'content':''.join(chunks)}
    if refusal:msg['refusal']=True
    if tool:msg['tool_calls']=[{}]
    result={'model':model,'usage':usage,'choices':[{'finish_reason':finish,'message':msg}]}
    if len(canonical_json(result))>MAX_WIRE:raise TransportUnknown(provenance('response_body','response_too_large'))
    return result
