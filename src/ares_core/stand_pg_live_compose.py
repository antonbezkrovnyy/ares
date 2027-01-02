"""Explicit PG live worker, with only the restricted PG app credential.
The old SQLite owner launcher remains fenced by the PG marker. Publication
is separately authorized; batches share a stable peer set until they settle.
"""
import argparse,os,signal,sys,time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event
from .contracts import canonical_json,content_digest,MAX_INT
from .postgres import PostgreSQLStateStore
from .postgres_control_binding import verify_binding
from .postgres_occurrence_queue import require,_KEYS
from .postgres_occurrence_control import op
from .postgres_live_https import current_route,provision,run_claim,SECRET,uid,_gate
from .provider_https_transport import _key
from .stand_pg_occurrence_compose import ROOT,SCHEMA,dsn,verify_app
from .stand_live_service import _lock,CONFIRMED_CHAT_PLAN,CONTEXT_RESULT_LIMIT,TASK_CORRECTION_LIMIT
from .stand_family_parser import budget_check
from .stand_downstream_https import approve_domain,FORMAT as DERIVED
from .llm_provider import RULE_FORMATS
from .stand_learning import now

def _status(root,store):
    _,_,q=verify_binding(root,store);gate=_gate(q)
    return {'queue':q.status(),'provider':gate.status(),'provider_authority':'postgresql','sqlite_control_authority':False,'normalization_authority':False}

def _approve_derived(root,store,domain,expires,*,authorize):
    require(authorize is True and domain in ('normalization','taxonomy'),'provider_approval')
    _,q,gate,p,h,digest=current_route(root,store)
    require(type(expires) is int and now()<expires<=min(p['expires_at_ms'],h['expires_at_ms'])//1000,'provider_expiry')
    prefix='ares.'+domain
    doc={'format':DERIVED,**gate.identity,'domain':domain,'parent_policy_digest':content_digest(p),'parent_https_digest':digest,'expires_at_ms':expires*1000,'supported_rule_formats':sorted(x for x in RULE_FORMATS if x.startswith(prefix+'/') or x.startswith(prefix+'.'))}
    body=canonical_json(doc)
    from .contracts import digest_bytes
    return approve_domain(gate,body,digest_bytes(body),authorize=True)

def _block_unstarted(q,claim):
    q._authorized('close')
    with q.session._native_occurrence_atomic() as db:
        q._cfg(db)
        row=db.execute('SELECT * FROM p1_job WHERE '+_KEYS+' AND observation=%s AND attempt=%s',(*q.key,claim['observation'],claim['attempt'])).fetchone()
        require(row is not None and q._job(row)==claim,'claim_conflict')
        require(db.execute('SELECT 1 FROM p2_claim_task WHERE '+_KEYS+' AND observation=%s AND attempt=%s',(*q.key,claim['observation'],claim['attempt'])).fetchone() is None,'claim_conflict')
        q._update(db,claim,state='blocked',reason='insufficient_material_lifetime')

def _close_claim(root,store,claim):
    _,_,q=verify_binding(root,store)
    with q.session._native_occurrence_atomic() as db:
        row=db.execute('SELECT * FROM p1_job WHERE '+_KEYS+' AND observation=%s AND attempt=%s',(*q.key,claim['observation'],claim['attempt'])).fetchone()
        if row is None or q._job(row)!=claim:return
    q.close(op([claim['claim_id'],'worker-closed']),observation=claim['observation'],claim_id=claim['claim_id'],revision=claim['revision'],authorize=True)

def _publish(root,store,q,runtime):
    """Only called after all local parallel workers finish; no model egress."""
    from .postgres_overlay_registry import PostgreSQLProvisionalPublisher,active_overlay
    q._authorized('overlay_publish');pub=PostgreSQLProvisionalPublisher(q)
    if active_overlay(q) is not None:pub.export(root,authorize=True)
    clauses=' AND '.join('c.'+x for x in _KEYS.split(' AND '))
    with q.session._native_occurrence_atomic() as db:
        rows=db.execute('SELECT c.observation,c.operation FROM p3_candidate c WHERE '+clauses+' AND NOT EXISTS(SELECT 1 FROM p3_publication p WHERE (p.scope,p.stream,p.source,p.operator_id,p.observation,p.attempt)=(c.scope,c.stream,c.source,c.operator_id,c.observation,c.attempt)) ORDER BY c.observation LIMIT 128',q.key).fetchall()
    count=0
    for oid,operation in rows:
        try:
            receipt=pub.publish(root,store,oid,op([operation,'provisional-publication']),runtime=runtime,authorize=True)
            if receipt['state']=='provisional_published':pub.export(root,authorize=True)
            count+=1
        except Exception:
            # Missing/expired material and CAS conflicts stay unpublished. No
            # fallback to legacy SQLite, no provider retry, no false activation.
            continue
    return count

def run(root,store_factory,budget,*,parallel,poll_seconds,stop,runtime=None,authorize,authorize_publication=False,once=False):
    require(authorize is True and type(authorize_publication) is bool and type(once) is bool and type(parallel) is int and 1<=parallel<=CONFIRMED_CHAT_PLAN.max_concurrent and type(poll_seconds) is int and 1<=poll_seconds<=60,'provider_approval')
    b=budget_check(budget,scripted=False);root=Path(root);fd=_lock(root)
    try:
        with store_factory() as store,ThreadPoolExecutor(max_workers=parallel) as pool:
            d,q,gate,p,h,_=current_route(root,store)
            require(parallel<=d['max_parallel'] and b['lease_seconds']<=p['raw_source']['max_raw_ttl_seconds'] and b['lease_seconds']>h['timeout_seconds']+25,'provider_capacity')
            _key(root/SECRET,h['secret_version'],h['max_key_bytes'])
            def worker(claim):
                with store_factory() as private:
                    try:return run_claim(root,private,claim,b,runtime=runtime,authorize=True)
                    except Exception:
                        _close_claim(root,private,claim);return None
            staged=review=published=blocked=0
            print(canonical_json({'event':'ready','provider_authority':'postgresql','parallel':parallel,'publication_authorized':authorize_publication}).decode(),flush=True)
            last=time.monotonic()
            while not stop.is_set():
                # Explicit same-route revalidation before every batch. No claim
                # occurs if provisioning or source authority is missing/revoked.
                _,_,_,p,h,_=current_route(root,store)
                if authorize_publication:published+=_publish(root,store,q,runtime)
                futures=[]
                for _ in range(parallel):
                    if stop.is_set():break
                    claim=q.claim(uid(),lease_seconds=b['lease_seconds'],authorize=True)
                    if claim is None:break
                    if now()+h['timeout_seconds']+25>=min(claim['expires'],claim['lease_until'],p['expires_at_ms']//1000,h['expires_at_ms']//1000):
                        _block_unstarted(q,claim);blocked+=1;continue
                    futures.append(pool.submit(worker,claim))
                for f in futures:
                    result=f.result()
                    if result is None:review+=1
                    elif result.get('known_no_candidate') is True:blocked+=1
                    elif result.get('known_no_candidate') is False:review+=1
                    else:staged+=1
                if authorize_publication:published+=_publish(root,store,q,runtime)
                if time.monotonic()-last>=30:
                    print(canonical_json({'event':'heartbeat','staged':staged,'needs_review':review,'blocked':blocked,'publication_receipts':published}).decode(),flush=True);last=time.monotonic()
                if once:break
                stop.wait(poll_seconds)
            return {'staged_this_run':staged,'needs_review_this_run':review,'blocked_before_attempt_this_run':blocked,'publication_receipts_this_run':published,'provider_authority':'postgresql','runtime_applied':None}
    finally:os.close(fd)

def main(argv=None):
    cli=argparse.ArgumentParser(allow_abbrev=False);cli.add_argument('--root',type=Path,default=ROOT);cli.add_argument('--runtime',type=Path)
    sub=cli.add_subparsers(dest='command',required=True)
    p=sub.add_parser('provision');p.add_argument('--approve-live-neuraldeep',action='store_true',required=True)
    for k in ('timeout','expires-at-epoch','max-provider-handoffs'):p.add_argument('--'+k,type=int,required=True)
    p=sub.add_parser('approve-derived');p.add_argument('--domain',choices=('normalization','taxonomy'),required=True);p.add_argument('--expires-at-epoch',type=int,required=True);p.add_argument('--approve-derived-egress',action='store_true',required=True)
    p=sub.add_parser('run');p.add_argument('--approve-live-neuraldeep',action='store_true',required=True);p.add_argument('--approve-provisional-publication',action='store_true');p.add_argument('--once',action='store_true')
    for k in ('deadline','model-calls','tool-calls','parallel','poll-seconds'):p.add_argument('--'+k,type=int,required=True)
    sub.add_parser('status');a=cli.parse_args(argv)
    try:
        verify_app()
        def factory():return PostgreSQLStateStore(dsn('app'),schema=SCHEMA)
        if a.command=='run':
            stop=Event()
            for sig in (signal.SIGINT,signal.SIGTERM):signal.signal(sig,lambda *_:stop.set())
            p=CONFIRMED_CHAT_PLAN;b={'model_calls':a.model_calls,'tool_calls':a.tool_calls,'max_steps':a.model_calls+a.tool_calls,'max_input_tokens':p.context_tokens-p.max_completion_tokens,'max_output_tokens':p.max_completion_tokens,'context_results':CONTEXT_RESULT_LIMIT,'context_evidence':64,'max_corrections':TASK_CORRECTION_LIMIT,'lease_seconds':a.deadline}
            result=run(a.root,factory,b,parallel=a.parallel,poll_seconds=a.poll_seconds,stop=stop,runtime=a.runtime,authorize=a.approve_live_neuraldeep,authorize_publication=a.approve_provisional_publication,once=a.once)
        else:
            with factory() as store:
                if a.command=='provision':result=provision(a.root,store,sys.stdin.buffer.read(4097),timeout=a.timeout,expires_at_epoch=a.expires_at_epoch,max_provider_handoffs=a.max_provider_handoffs,authorize=a.approve_live_neuraldeep)
                elif a.command=='approve-derived':result=_approve_derived(a.root,store,a.domain,a.expires_at_epoch,authorize=a.approve_derived_egress)
                else:result=_status(a.root,store)
        print(canonical_json(result).decode(),flush=True);return 0
    except Exception:
        print('{"error":"postgres_live_service.failed_closed"}',flush=True);return 1
if __name__=='__main__':raise SystemExit(main())
