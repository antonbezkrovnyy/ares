#!/usr/bin/env python3
"""Owner-gated two-call synthetic PG embedding campaign; no retry or customer data."""
import argparse,json,os,re,sys,unittest
from pathlib import Path

SECRETS=('PARSER_AI_API_KEY','EMBED_API_KEY','EMBED_API_BASE_URL','EMBED_API_MODEL')

def gate():
    expected={'GITHUB_REPOSITORY':'antonbezkrovnyy/ares','GITHUB_REF':'refs/heads/integration/next-acceptance',
              'GITHUB_EVENT_NAME':'workflow_dispatch','GITHUB_ACTOR':'antonbezkrovnyy',
              'GITHUB_TRIGGERING_ACTOR':'antonbezkrovnyy','GITHUB_RUN_ATTEMPT':'1',
              'RUNNER_ENVIRONMENT':'github-hosted','EMBED_OWNER_APPROVAL':'true','EMBED_BUDGET_APPROVAL':'true'}
    if any(os.getenv(k)!=v for k,v in expected.items()):raise ValueError('owner_gate')
    sha=os.getenv('GITHUB_SHA','');run=os.getenv('GITHUB_RUN_ID','')
    if not re.fullmatch('[a-f0-9]{40}',sha) or os.getenv('APPROVED_SHA')!=sha or not run.isdigit():raise ValueError('owner_gate')
    return sha,run

def main():
    cli=argparse.ArgumentParser();cli.add_argument('mode',choices=('preflight','execute'));cli.add_argument('--receipt',type=Path,required=True);a=cli.parse_args()
    values={k:os.environ.pop(k,'') for k in SECRETS}
    try:
        sha,run=gate()
        from psycopg.conninfo import conninfo_to_dict
        info=conninfo_to_dict(os.environ['ARES_TEST_POSTGRES_DSN'])
        if info.get('host')!='127.0.0.1' or info.get('dbname')!='postgres' or info.get('user')!='postgres':raise ValueError('local_pg_required')
        from ares_core.f07_pilot import runtime_binary
        if not runtime_binary():raise ValueError('native_required')
        from test_postgres_live_embedding import PGEmbeddingTests
        expected={'format':'ares.pg.embedding.ci.preflight/2','sha':sha,'run':run,'requests':2,'dimensions':2560,'request_shape':'neuraldeep-documented-minimal-v1','model_revision':'neuraldeep-minimal-2560-v2'}
        if a.mode=='preflight':
            if any(values.values()):raise ValueError('preflight_secret_present')
            t=PGEmbeddingTests('test_scoped_app_role_empty_and_index_query_actual_pg_receipts')
        else:
            if json.loads(a.receipt.read_text())!=expected:raise ValueError('preflight_required')
            if values['EMBED_API_BASE_URL'].rstrip('/')!='https://api.neuraldeep.ru/v1' or values['EMBED_API_MODEL']!='qwen3-embedding-4b':raise ValueError('route_mismatch')
            chat,embed=(values[k].encode('ascii') for k in ('PARSER_AI_API_KEY','EMBED_API_KEY'))
            if chat==embed or not all(re.fullmatch(rb'[!-~]{1,4095}',x) for x in (chat,embed)):raise ValueError('separate_keys_required')
            # Consume preflight receipt BEFORE any possible external request. The workflow
            # also rejects retries and re-runs, even when a response was uncertain.
            a.receipt.unlink()
            t=PGEmbeddingTests('runTest');t.runTest=lambda:t.run_fixture(chat,embed,real=True)
        result=unittest.TestResult();t.run(result)
        if not result.wasSuccessful() or result.testsRun!=1 or result.skipped:raise ValueError('fixture_failed_closed')
        if a.mode=='preflight':
            fd=os.open(a.receipt,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
            with os.fdopen(fd,'w') as f:json.dump(expected,f)
        print(json.dumps({'status':'success','authority':'postgresql','phase':a.mode,'model':'qwen3-embedding-4b','dimensions':2560,'request_shape':'neuraldeep-documented-minimal-v1','model_revision':'neuraldeep-minimal-2560-v2','settled':2,'chat_requests':0,'raw_egress':False}))
        return 0
    except BaseException:
        # Never print a test traceback, wire body, credential, provider response,
        # or uncertain external state as a success. No retry on this path.
        print('{"status":"failed_closed","retry":false}')
        return 1
if __name__=='__main__':raise SystemExit(main())
