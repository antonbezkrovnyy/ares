#!/usr/bin/env python3
"""One separately authorized synthetic embedding POST; closed wire diagnostics.
No PG/real corpus, chat inference, output vector, token values, or retry.
"""
import json,os,re
from ares_core.contracts import digest_bytes
from ares_core.knowledge_search import EmbeddingProfile,EmbeddingPin,ProtectedHTTPEmbeddings,_embedding_protocol_report,EMBEDDING_REQUEST_EXPLICIT,EMBEDDING_REQUEST_NEURALDEEP_MINIMAL
SECRETS=('PARSER_AI_API_KEY','EMBED_API_KEY','EMBED_API_BASE_URL','EMBED_API_MODEL')
MODEL='qwen3-embedding-4b'
ENDPOINT='https://api.neuraldeep.ru/v1/embeddings'
DIMENSIONS=2560
TEXT='Synthetic embedding protocol probe.'


def gate():
    expected={'GITHUB_REPOSITORY':'antonbezkrovnyy/ares','GITHUB_REF':'refs/heads/integration/next-acceptance','GITHUB_EVENT_NAME':'workflow_dispatch','GITHUB_ACTOR':'antonbezkrovnyy','GITHUB_TRIGGERING_ACTOR':'antonbezkrovnyy','GITHUB_RUN_ATTEMPT':'1','RUNNER_ENVIRONMENT':'github-hosted','EMBED_PROTOCOL_OWNER_APPROVAL':'true','EMBED_PROTOCOL_BUDGET_APPROVAL':'true','EMBED_PROTOCOL_REQUEST_SHAPE':EMBEDDING_REQUEST_NEURALDEEP_MINIMAL}
    if any(os.getenv(k)!=v for k,v in expected.items()):raise ValueError('owner_gate')
    sha=os.getenv('GITHUB_SHA','');run=os.getenv('GITHUB_RUN_ID','')
    if re.fullmatch('[a-f0-9]{40}',sha) is None or os.getenv('APPROVED_SHA')!=sha or not run.isdigit():raise ValueError('owner_gate')


def probe(key,*,request_shape=EMBEDDING_REQUEST_EXPLICIT):
    if type(key) is not str or re.fullmatch(r'[!-~]{1,4095}',key) is None:raise ValueError('credential')
    profile=EmbeddingProfile('neuraldeep',MODEL,'neuraldeep-advertised-2560-v1',DIMENSIONS)
    pin=EmbeddingPin('a'*64,'query',None,digest_bytes(TEXT.encode('utf-8')),profile)
    reports=[];calls=0
    def one(candidate,send):
        nonlocal calls
        if candidate!=pin or calls!=0:raise ValueError('one_call')
        calls+=1;return send()
    transport=ProtectedHTTPEmbeddings(profile,endpoint=ENDPOINT,api_key_env='ARES_PROTOCOL_UNUSED',gateway=one,timeout_seconds=30,credential_reader=lambda:key,global_only=True,protocol_observer=reports.append,request_shape=request_shape)
    transport.approve_synthetic(pin,confirmed_synthetic=True)
    success=False
    try:transport.encode_checked(pin,TEXT,lambda:True);success=True
    except Exception:pass  # Only closed protocol observation is retained, no response/exception text.
    finally:transport.revoke(pin)
    if len(reports)>1 or calls>1:raise ValueError('one_call')
    report=reports[0] if reports else _embedding_protocol_report(profile,request_shape)
    return {'format':'ares.embedding.protocol-probe/1','status':'observed' if report['http_status'] is not None else 'no_http_response','model':MODEL,'expected_dimensions':DIMENSIONS,'adapter_success':success,'gateway_invocations':calls,'max_requests':1,'chat_requests':0,'raw_egress':False,'retry':False,**report}


def main():
    values={k:os.environ.pop(k,'') for k in SECRETS}
    try:
        gate()
        if values['EMBED_API_BASE_URL'].rstrip('/')!='https://api.neuraldeep.ru/v1' or values['EMBED_API_MODEL']!=MODEL:raise ValueError('route_mismatch')
        chat,embed=(values[k] for k in ('PARSER_AI_API_KEY','EMBED_API_KEY'))
        if chat==embed or not all(re.fullmatch(r'[!-~]{1,4095}',x) for x in (chat,embed)):raise ValueError('separate_keys_required')
        del chat;values.clear()
        result=probe(embed,request_shape=EMBEDDING_REQUEST_NEURALDEEP_MINIMAL)
        print(json.dumps(result,sort_keys=True,separators=(',',':')),flush=True)
        return 0 if result['status']=='observed' else 1
    except BaseException:
        print('{"status":"failed_closed","retry":false}',flush=True);return 1
if __name__=='__main__':raise SystemExit(main())
