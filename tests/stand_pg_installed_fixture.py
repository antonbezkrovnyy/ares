"""CI-only actual installed PG parser worker harness; fake TLS, no external route.

Run inside the private pg-live-admin service with its restricted PG app role.
No production service code is patched or changed. The actual worker loop,
PostgreSQL admission/gates, F03 engine and Rust proof/publication run unchanged.
"""
import argparse
import io
import json
from pathlib import Path
import ssl
import threading
from unittest import mock
from private_pg_dns import private_pg_dns

from ares_core.contracts import canonical_json,load_json
from ares_core.postgres import PostgreSQLStateStore
from ares_core.postgres_control_binding import verify_binding,local_read
from ares_core.postgres_overlay_registry import active_overlay
from ares_core.research_gateway import _script_rule
from ares_core.stand_pg_occurrence_compose import ROOT,SCHEMA,dsn,verify_app
from ares_core.stand_pg_live_compose import run
from ares_core.postgres_live_https import current_route,SECRET
from ares_core.provider_https_transport import _key
from ares_core.stand_learning import now
from test_provider_https_transport import chunk,wire as sse

# Synthetic-only. No real credential accepted by this test fixture.
FAKE_KEY='PG-CI-FAKE-KEY-NEVER-EXTERNAL'
MARKER='PRIVATE_SYNTHETIC_PG_INSTALLED'
ALPHA='pg-ci-alpha'
BETA='pg-ci-beta'
GAMMA='pg-ci-fault'
MODEL='qwen4-unlim-xl'
FIXTURE_REASONS=frozenset(('concurrent_handoffs', 'fake_key_required', 'fake_request', 'fake_source', 'fault_unexpected_retry', 'fixture_source', 'legacy_sqlite_business_write', 'lexical_prompt', 'native_candidate', 'outcome', 'postgres_raw_exposed', 'publication', 'queue_counts', 'quiet_retried', 'source', 'tls_identity', 'uncertain_effect', 'unexpected_handoff', 'unexpected_initial_material', 'wrong_queued'))


def factory():
    return PostgreSQLStateStore(dsn('app'),schema=SCHEMA)


class FixtureError(RuntimeError):
    def __init__(self,reason):
        self.reason=reason
        super().__init__('pg_installed_ci.'+reason)

def _assert(ok,reason):
    if not ok:raise FixtureError(reason)


def snapshot():
    verify_app()
    with factory() as store:
        d,origin,q=verify_binding(ROOT,store)
        _assert(d['source']=='synthetic.audit' and origin['classification']=='synthetic_live_test','source')
        counts=q.status()['counts']
        overlay=active_overlay(q)
        with q.session._native_occurrence_atomic() as db:
            scope=q.session.scope_key
            sql=lambda statement,args=(scope,):db.execute(statement,args).fetchall()
            def grouped(table,col):
                # Internal fixed test table/column strings only.
                return dict(sql('SELECT '+col+',count(*) FROM '+table+' WHERE scope=%s GROUP BY '+col))
            stage=grouped('p1_job','state')
            cursor=sql('SELECT sequence FROM p2_ingress_cursor WHERE scope=%s AND stream=%s AND source=%s AND operator_id=%s',q.key)[0][0]
            dispositions=grouped('p2_ingress_disposition','outcome')
            f04=grouped('f04_call','state')
            handoffs=sql('SELECT count(*) FROM provider_egress_handoff WHERE scope=%s')[0][0]
            candidates=sql('SELECT count(*) FROM p3_candidate WHERE scope=%s')[0][0]
            tasks=sql('SELECT count(*) FROM p2_claim_task WHERE scope=%s')[0][0]
            publications=sql('SELECT count(*) FROM p3_publication WHERE scope=%s')[0][0]
            exports=grouped('p3_export','state')
            history_counts={name:sql('SELECT count(*) FROM '+name+' WHERE scope=%s')[0][0]
                            for name in ('f02_history','f02_operations','f02_outbox','f04_operations',
                                         'p1_receipt','p2_ingress_disposition','p3_publication')}
            _assert(counts==stage,'queue_counts')
            # Only synthetic marker is checked. Never print raw or private body.
            for table,field in (('p3_candidate','body'),('p3_candidate','rule'),('f04_call','request'),
                                ('provider_egress_handoff','body'),('provider_egress_binding','body')):
                leaked=sql('SELECT 1 FROM '+table+' WHERE scope=%s AND position(%s in '+field+')>0 LIMIT 1',(scope,MARKER))
                _assert(not leaked,'postgres_raw_exposed')
        sb=canonical_json(d['scope'])
        with local_read(ROOT,'runtime.db') as db:
            args=(sb,d['source'])
            accepted=db.execute('SELECT count(*) FROM obs WHERE scope=? AND source=?',args).fetchone()[0]
            roll=db.execute('SELECT retired FROM retirement_rollup WHERE scope=? AND source=?',args).fetchone()
            outcomes=dict(db.execute('SELECT outcome,count(*) FROM obs WHERE scope=? AND source=? GROUP BY outcome',args).fetchall())
            has_preview=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='parser_preview_attempt'").fetchone()
            previews=dict(db.execute('SELECT p.state,count(*) FROM parser_preview_attempt p JOIN obs o ON o.id=p.observation WHERE o.scope=? AND o.source=? GROUP BY p.state',args).fetchall()) if has_preview else {}
            has_generation=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='pg_parser_cache_generation'").fetchone()
            local_generation=db.execute('SELECT generation FROM pg_parser_cache_generation WHERE scope=? AND source=?',args).fetchone() if has_generation else None
        with local_read(ROOT,'state.db') as db:
            tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            business=('f02_history','f02_operations','f02_inbox','f02_outbox','k06_feedback','k06_occurrences','k06_work',
                      'k06_cursors','stand_live_parser_job','stand_live_raw_candidate','provider_egress_handoff','f04_call','f04_admission')
            local={t:db.execute('SELECT count(*) FROM '+t).fetchone()[0] for t in business if t in tables}
        _assert(all(v==0 for v in local.values()),'legacy_sqlite_business_write')
        return {'authority':'postgresql','accepted_lifetime':accepted+(roll[0] if roll else 0),
                'runtime_outcomes':outcomes,'runtime_preview':previews,
                'runtime_cache_generation':local_generation[0] if local_generation else 0,
                'pg_overlay_generation':overlay['generation'] if overlay else 0,
                'queue':counts,'cursor':cursor,'dispositions':dispositions,
                'f04_states':f04,'provider_possible_handoffs':handoffs,'tasks':tasks,
                'candidates':candidates,'publications':publications,'exports':exports,
                'legacy_sqlite_business_rows':sum(local.values()),'business_history_counts':history_counts}


class TLSFixture:
    """Private fake TLS peer. No real socket or DNS allowed in worker process."""
    def __init__(self,mode):
        self.mode=mode;self.posts=[];self._lock=threading.Lock()
        self._seen=set()

    def connect(self,host,port,**kw):
        _assert(host=='api.neuraldeep.ru' and port in (None,443) and kw['context'].verify_mode==ssl.CERT_REQUIRED,'tls_identity')
        _assert(self.mode!='quiet','unexpected_handoff')
        c=mock.Mock();c.sock=mock.Mock();c.sock.fileno.return_value=1
        response=mock.Mock();response.status=200;response.length=0
        response.getheader.side_effect=lambda n,default=None:{'content-type':'text/event-stream; charset=utf-8'}.get(n.lower(),default)
        c.getresponse.return_value=response
        def send(method,path,body,headers):
            _assert((method,path)==('POST','/v1/chat/completions') and headers['Authorization']=='Bearer '+FAKE_KEY,'fake_request')
            p=load_json(body);v=load_json(p['messages'][1]['content']);h=v['history'];tid=v['task_id']
            with self._lock:
                first=tid not in self._seen;self._seen.add(tid);self.posts.append(tid)
            if self.mode=='fault':
                _assert(first and not h,'fault_unexpected_retry')
                response.read1.side_effect=io.BytesIO(sse([chunk(MODEL,delta={'role':'assistant','content':'incomplete'})],done=False)).read
                return
            _assert('LIVE LEXICAL CANDIDATE ONLY' in p['messages'][0]['content'],'lexical_prompt')
            if not h:
                _assert(MARKER.encode() not in body,'unexpected_initial_material')
                decision={'action':'tool','tool_id':'parser.probe','args':{'sample':0}}
            elif h[-1]['tool_id']=='parser.probe':
                observed=json.loads(h[-1]['observation']['material']['sample'])
                _assert(observed['kind'] in (ALPHA,BETA) and observed['sensor'].startswith(MARKER),'fixture_source')
                decision={'action':'report_feedback','tool_id':'parser.report_feedback',
                          'args':{'slot':0,'category':'evidence','problem':'insufficient_evidence','remedy':'supply_examples','blocking':False,'evidence':'observation'},
                          'feedback':{'problem':'Only one occurrence is available.','requested':'Independent structural generalization remains unverified.'}}
            elif h[-1]['tool_id']=='parser.report_feedback':
                observed=json.loads(next(a['observation']['material']['sample'] for a in h if a['tool_id']=='parser.probe'))
                native={'format':'ares.parser/1.0.0','id':'ignored','source':'synthetic.audit','version':'1.0.0',
                        'capture_schema':'1.0.0','codec':'json-object','max_bytes':4096,'discriminators':{'kind':observed['kind']},
                        'captures':[{'name':k,'key':k,'required':True} for k in ('sensor','reading')]}
                decision={'action':'propose','tool_id':'parser.draft','args':{'slot':0},'rule':_script_rule(native,{'view':{'domain':'parser'}})}
            elif h[-1]['tool_id']=='parser.draft':
                decision={'action':'tool','tool_id':'parser.run','args':{'target':'draft','slot':0,'sample':0}}
            else:
                _assert(h[-1]['tool_id']=='parser.run' and h[-1]['observation']['data']['outcome']=='unique_match','native_candidate')
                decision={'action':'finish','slot':0}
            response.read1.side_effect=io.BytesIO(sse([chunk(MODEL,delta={'role':'assistant','content':canonical_json({'decision':decision}).decode()}),
                                                       chunk(MODEL,finish='stop'),chunk(MODEL,usage={'prompt_tokens':200,'completion_tokens':20,'total_tokens':220},empty=True)])).read
        c.request.side_effect=send
        return c


def work(mode,deadline,*,database_dsn=None):
    verify_app()
    before=snapshot()
    with factory() as store:
        d,q,gate,p,h,_=current_route(ROOT,store)
        _assert(p['raw_source']['classification']=='synthetic_live_test' and q.source=='synthetic.audit','fake_source')
        _assert(_key(Path(ROOT)/SECRET,h['secret_version'],h['max_key_bytes'])==FAKE_KEY,'fake_key_required')
    expected=2 if mode=='work' else 1 if mode=='fault' else 0
    _assert(before['queue'].get('queued',0)==expected,'wrong_queued')
    provider=TLSFixture(mode)
    budget={'model_calls':8,'tool_calls':16,'max_steps':16,'max_input_tokens':65536,'max_output_tokens':2048,
            'context_results':16,'context_evidence':32,'max_corrections':1,'lease_seconds':deadline}
    with mock.patch('ares_core.provider_https_transport.http.client.HTTPSConnection',side_effect=provider.connect),         mock.patch('socket.socket',side_effect=AssertionError('no external socket')),         private_pg_dns(database_dsn if database_dsn is not None else dsn('app')):
        result=run(ROOT,factory,budget,parallel=2,poll_seconds=1,stop=threading.Event(),
                   authorize=True,authorize_publication=True,once=True)
    after=snapshot()
    delta=after['provider_possible_handoffs']-before['provider_possible_handoffs']
    if mode=='work':
        _assert(len(provider.posts)==10 and len(set(provider.posts))==2 and all(provider.posts.count(x)==5 for x in set(provider.posts)),
                'concurrent_handoffs')
        _assert(delta==10 and result['staged_this_run']==2 and result['publication_receipts_this_run']==2 and
                after['candidates']==2 and after['publications']==2 and after['pg_overlay_generation']==2 and
                after['queue']=={'staged':2} and after['exports']=={'exported':2},'publication')
    elif mode=='fault':
        _assert(len(provider.posts)==1 and delta==1 and result['needs_review_this_run']==1 and
                after['queue'].get('needs_reconcile')==1 and after['f04_states'].get('unknown')==1,'uncertain_effect')
    else:
        _assert(not provider.posts and delta==0 and result['staged_this_run']==0 and
                after['queue']==before['queue'] and after['candidates']==before['candidates'],'quiet_retried')
    return {'operation':mode,'work':result,'snapshot':after,'fake_handoffs_this_run':delta}


def main():
    cli=argparse.ArgumentParser(allow_abbrev=False);cli.add_argument('action',choices=('snapshot','work','fault','quiet'))
    cli.add_argument('--deadline',type=int,default=300)
    a=cli.parse_args()
    try:
        result=snapshot() if a.action=='snapshot' else work(a.action,a.deadline)
        print(canonical_json(result).decode(),flush=True);return 0
    except Exception as exc:
        # Only closed fixture reason/type, never traceback, DSN, raw, API key,
        # provider body or arbitrary exception text in Docker diagnostics.
        from ares_core.state import StateError
        reason='failed_closed'
        if isinstance(exc,FixtureError) and exc.reason in FIXTURE_REASONS:reason=exc.reason
        elif isinstance(exc,AssertionError):reason='network_or_fixture_guard'
        elif isinstance(exc,StateError):reason='state_error'
        elif isinstance(exc,TimeoutError):reason='deadline'
        print('pg_installed_ci.fixture_'+a.action+'_'+reason,flush=True);return 1

if __name__=='__main__':raise SystemExit(main())
