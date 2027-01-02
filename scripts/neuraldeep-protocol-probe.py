#!/usr/bin/env python3
"""One separately authorized synthetic chat POST: metadata-only SSE diagnosis.

Never replays a business task, records content, or supplies a provider response
as owner proof. The actual existing HTTPS transport/strict decoder are reused.
"""
import argparse,http.client,json,os,re,runpy,ssl,subprocess,time
from pathlib import Path
from types import SimpleNamespace
from ares_core.contracts import canonical_json,load_json,MAX_WIRE_BYTES
from ares_core.llm_provider import OpenAIProposalProvider
from ares_core.provider_https_transport import _global_connect,_sse_reply,ApprovedHTTPSProvider
from ares_core.transport_provenance import TransportUnknown,checked_provenance,checked_usage

HOST='api.neuraldeep.ru';MODEL='qwen4-unlim-xl';ENDPOINT='https://'+HOST+'/v1/chat/completions'
OUTPUT=1024;TIMEOUT=120
TOP=frozenset(('id','object','created','model','choices','usage','system_fingerprint','service_tier','error','prompt_token_ids','prompt_logprobs','kv_transfer_params'))
CHOICE=frozenset(('index','delta','finish_reason','logprobs','stop_reason','token_ids','message'))
DELTA=frozenset(('role','content','reasoning_content','reasoning','refusal','tool_calls','function_call','annotations','token_ids'))
USAGE=frozenset(('prompt_tokens','completion_tokens','total_tokens','prompt_tokens_details','completion_tokens_details','cached_tokens'))
FINISH=frozenset(('stop','length','content_filter','tool_calls','function_call'))


def payload():
    # Identical approved transport fields to current live research route, tiny
    # independent synthetic instruction/schema and deliberately bounded output.
    return {'model':MODEL,'n':1,'store':False,'max_tokens':OUTPUT,'temperature':0,'stream':True,'stream_options':{'include_usage':True},
            'messages':[{'role':'system','content':'Return exactly the JSON object specified by the schema.'},{'role':'user','content':'Return ok=true.'}],
            'response_format':{'type':'json_schema','json_schema':{'name':'ares_protocol_probe','strict':True,'schema':{'type':'object','properties':{'ok':{'type':'boolean','const':True}},'required':['ok'],'additionalProperties':False}}}}


def framing(raw):
    """Independent diagnostic of complete wire bytes; no model/ID values or text.

    This is not a forgiving decoder. Current production decoder remains the
    separately reported acceptance gate. Arbitrary names only increase counts.
    """
    out={k:0 for k in ('events','json_events','invalid_json_events','other_line_count','comments','crlf_lines','done_count','data_after_done_count','content_events','reasoning_events','refusal_events','tool_events','empty_choices_events','usage_events','model_exact_events','model_mismatch_events','model_missing_events','id_missing_events','unknown_top_fields','unknown_choice_fields','unknown_delta_fields','unknown_usage_fields')}
    out.update(final_newline=raw.endswith(b'\n'),unterminated_data=False,usage_frame_shapes={},choice_shapes={},model_labels_consistent=None,id_labels_consistent=None,fields={'top':[],'choice':[],'delta':[],'usage':[]},finish={})
    sets={k:set() for k in out['fields']};models=set();ids=set();data=[];done=False
    def observe(layer,value,allowed):
        if type(value) is not dict:return
        keys=set(value);sets[layer].update(keys&allowed);out['unknown_'+layer+'_fields']+=len(keys-allowed)
    def event(value):
        nonlocal done
        out['events']+=1
        if done:out['data_after_done_count']+=1
        if value==b'[DONE]':out['done_count']+=1;done=True;return
        try:x=load_json(value)
        except Exception:out['invalid_json_events']+=1;return
        if type(x) is not dict:out['invalid_json_events']+=1;return
        out['json_events']+=1;observe('top',x,TOP)
        label=x.get('model')
        if type(label) is str and label:
            models.add(label);out['model_exact_events' if label==MODEL else 'model_mismatch_events']+=1
        else:out['model_missing_events']+=1
        ident=x.get('id')
        if type(ident) is str and ident:ids.add(ident)
        else:out['id_missing_events']+=1
        usage=x.get('usage')
        if usage is not None:out['usage_events']+=1;observe('usage',usage,USAGE)
        choices=x.get('choices')
        if type(choices) is not list:return
        if not choices:out['empty_choices_events']+=1
        if usage is not None:
            c=choices[0] if len(choices)==1 and type(choices[0]) is dict else {}
            d=c.get('delta');fr=c.get('finish_reason')
            shape='empty_choices' if not choices else ('one_choice' if len(choices)==1 else 'multiple_choices')
            shape+=':finish' if fr is not None else ':no_finish'
            shape+=':material' if type(d) is dict and any(bool(d.get(k)) for k in ('content','reasoning_content','refusal','tool_calls','function_call')) else ':neutral'
            out['usage_frame_shapes'][shape]=out['usage_frame_shapes'].get(shape,0)+1
        for c in choices:
            if type(c) is not dict:continue
            observe('choice',c,CHOICE);finish=c.get('finish_reason')
            if finish is not None:
                code=finish if type(finish) is str and finish in FINISH else 'unknown';out['finish'][code]=out['finish'].get(code,0)+1
            d=c.get('delta')
            role=d.get('role') if type(d) is dict else None
            shape=('index0' if type(c.get('index')) is int and c['index']==0 else 'index_other')+':'+('finish_missing' if 'finish_reason' not in c else 'finish_null' if finish is None else 'finish_set')+':'+('delta_object' if type(d) is dict else 'delta_null' if d is None else 'delta_other')+':'+('role_assistant' if role=='assistant' else 'role_empty' if role=='' else 'role_null' if role is None else 'role_other')
            out['choice_shapes'][shape]=out['choice_shapes'].get(shape,0)+1
            if type(d) is not dict:continue
            observe('delta',d,DELTA)
            if type(d.get('content')) is str and d['content']:out['content_events']+=1
            if any(type(d.get(k)) is str and d[k] for k in ('reasoning','reasoning_content')):out['reasoning_events']+=1
            if type(d.get('refusal')) is str and d['refusal']:out['refusal_events']+=1
            if d.get('tool_calls') or d.get('function_call'):out['tool_events']+=1
    for line in raw.split(b'\n')[:-1]:
        if line.endswith(b'\r'):out['crlf_lines']+=1;line=line[:-1]
        if not line:
            if data:event(b'\n'.join(data));data=[]
        elif line.startswith(b':'):out['comments']+=1
        elif line.startswith(b'data:'):
            val=line[5:];data.append(val[1:] if val.startswith(b' ') else val)
        else:out['other_line_count']+=1
    out['unterminated_data']=bool(data) or not out['final_newline']
    out['model_labels_consistent']=len(models)==1 if models else None;out['id_labels_consistent']=len(ids)==1 if ids else None
    out['fields']={k:sorted(v) for k,v in sets.items()}
    return out


class ProbeTransport(OpenAIProposalProvider):
    def __init__(self):
        super().__init__(SimpleNamespace(endpoint=ENDPOINT),None)
        self.out={'http_status':None,'tls_connected':False,'possible_handoffs':0,'content_type':'unobserved','content_encoding':'unobserved','stream':None,'strict_sse_decoder_passed':False,'strict_sse_decoder_rule':None,'strict_usage_passed':False,'synthetic_target_matched':False,'transport_provenance':None,'retry_authorized':False}
    def _connection(self,url,timeout,deadline):
        if url.scheme!='https' or url.hostname!=HOST or url.path!='/v1/chat/completions':raise ValueError('route')
        conn=http.client.HTTPSConnection(HOST,url.port,timeout=timeout,context=ssl.create_default_context())
        conn._create_connection=lambda *_a,**_k:_global_connect(HOST,url.port or 443,deadline)
        connect=conn.connect;getresponse=conn.getresponse
        def connected():connect();self.out['tls_connected']=True
        def response():
            r=getresponse();v=r.status
            if type(v) is int and 100<=v<=599:self.out['http_status']=v
            return r
        conn.connect=connected;conn.getresponse=response;return conn
    def _response_accept(self):return 'text/event-stream'
    def _response_wire_limit(self):return MAX_WIRE_BYTES
    def _check_response_headers(self,response):
        typ=response.getheader('Content-Type','').split(';',1)[0].strip().lower();enc=response.getheader('Content-Encoding','identity').strip().lower()
        self.out['content_type']=typ if typ in ('text/event-stream','application/json') else 'other'
        self.out['content_encoding']=enc if enc in ('identity','gzip','deflate','br') else 'other'
        # Reuse actual production strict header acceptance; no permissive retry.
        ApprovedHTTPSProvider._check_response_headers(self,response)
    def _decode_response(self,raw):
        self.out['stream']=framing(raw)
        reply=_sse_reply(raw,MODEL,diagnostic=lambda rule:self.out.__setitem__('strict_sse_decoder_rule',rule));self.out['strict_sse_decoder_passed']=True
        checked_usage(reply,MODEL,check_total=True);self.out['strict_usage_passed']=True
        try:self.out['synthetic_target_matched']=load_json(reply['choices'][0]['message']['content'])=={'ok':True}
        except Exception:pass
        return None  # never hand the decoded private reply to caller/output
    def run(self,key):
        def guard():
            if self.out['possible_handoffs']!=0:raise ValueError('one shot')
            self.out['possible_handoffs']=1
        try:self._send(canonical_json(payload()),key,TIMEOUT,before_send=guard)
        except TransportUnknown as e:self.out['transport_provenance']=checked_provenance(e.observation)
        return self.out


def main(argv=None):
    p=argparse.ArgumentParser(allow_abbrev=False);p.add_argument('--expected-sha',required=True);p.add_argument('--approve-one-synthetic-stream-probe',required=True,action='store_true');a=p.parse_args(argv)
    try:
        owner=runpy.run_path(str(Path(__file__).with_name('stand-live-neuraldeep-ci.py')))['owner_context'];owner(a.expected_sha)
        key=os.environ.pop('PARSER_AI_API_KEY','');base=os.environ.pop('PARSER_AI_BASE_URL','');model=os.environ.pop('PARSER_AI_MODEL','')
        env={k:v for k,v in os.environ.items() if k in ('PATH','HOME','USER','LANG','LC_ALL')}
        p=subprocess.run(('git','rev-parse','HEAD'),cwd=Path(__file__).resolve().parents[1],env=env,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=10,check=True)
        if p.stdout.decode().strip()!=a.expected_sha or base.rstrip('/')!='https://'+HOST+'/v1' or model!=MODEL or re.fullmatch(r'[!-~]{1,4095}',key) is None:raise ValueError('binding')
        # Exclusive one-shot intent, independent of previous campaign tasks.
        run=os.environ['GITHUB_RUN_ID'];runner=Path(os.environ['RUNNER_TEMP']).resolve(strict=True)
        if re.fullmatch(r'[0-9]+',run) is None:raise ValueError('run')
        fd=os.open(runner/('ares-neuraldeep-protocol-'+run+'-1.intent'),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as f:f.write(canonical_json({'commit':a.expected_sha,'max_possible_handoffs':1,'output_token_limit':OUTPUT}));f.flush();os.fsync(f.fileno())
        out=ProbeTransport().run(key);del key
        print(json.dumps(out,sort_keys=True));return 0 if out['strict_sse_decoder_passed'] and out['strict_usage_passed'] and out['synthetic_target_matched'] else 1
    except Exception:print('{"result":"protocol_probe_failed_closed","retry_authorized":false}');return 1

if __name__=='__main__':raise SystemExit(main())
