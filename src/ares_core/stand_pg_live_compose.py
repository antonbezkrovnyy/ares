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
from .postgres_occurrence_recheck import recheck,finish_unstarted,release_unstarted
from .state import StateError

def _status(root,store):
    _,_,q=verify_binding(root,store);gate=_gate(q)
    from .postgres_independent_evidence import PostgreSQLIndependentEvidence
    return {'semantic_evidence':PostgreSQLIndependentEvidence(q).status(),'queue':q.status(),'provider':gate.status(),'provider_authority':'postgresql','sqlite_control_authority':False,'normalization_authority':False}

def _approve_derived(root,store,domain,expires,*,authorize):
    require(authorize is True and domain in ('normalization','taxonomy'),'provider_approval')
    _,q,gate,p,h,digest=current_route(root,store)
    require(type(expires) is int and now()<expires<=min(p['expires_at_ms'],h['expires_at_ms'])//1000,'provider_expiry')
    prefix='ares.'+domain
    doc={'format':DERIVED,**gate.identity,'domain':domain,'parent_policy_digest':content_digest(p),'parent_https_digest':digest,'expires_at_ms':expires*1000,'supported_rule_formats':sorted(x for x in RULE_FORMATS if x.startswith(prefix+'/') or x.startswith(prefix+'.'))}
    body=canonical_json(doc)
    from .contracts import digest_bytes
    return approve_domain(gate,body,digest_bytes(body),authorize=True)

def _approve_review(root,store,expires,*,authorize):
    from .postgres_independent_review import approve_route,POLICY
    from .contracts import digest_bytes
    _,q,_,p,h,digest=current_route(root,store)
    doc={'format':POLICY,'scope':q.scope,'stream':q.stream,'source':q.source,'operator_id':q.operator,'parent_policy_digest':content_digest(p),'parent_https_digest':digest,'expires_at_epoch':expires,'independent_raw_review_authorized':True}
    body=canonical_json(doc);return approve_route(root,store,body,digest_bytes(body),authorize=authorize)

def _approve_neutral_norm(root,store,expires,*,authorize):
    # Source-independent optional core fields from the actual native manifest;
    # no claimed semantic mapping, required class, or per-event owner plan.
    from .postgres_provisional_normalization import approve_route,POLICY
    from .provisional_catalog import neutral_normalization_catalog
    from .contracts import digest_bytes
    _,q,gate,p,_,_=current_route(root,store)
    with q.session._native_occurrence_atomic() as db:
        row=db.execute('SELECT digest FROM provider_downstream_https_approval WHERE scope=%s AND source=%s AND operator_id=%s AND domain=%s',(*gate.key,'normalization')).fetchone()
    require(row is not None,'norm_draft_derived_approval')
    doc={'format':POLICY,'scope':q.scope,'stream':q.stream,'source':q.source,'operator_id':q.operator,
         'parent_policy_digest':content_digest(p),'parent_derived_approval_digest':row[0],
         'expires_at_epoch':expires,'catalog':neutral_normalization_catalog(allow_observed_action_enum_proposal=True),'provisional_derived_draft_authorized':True}
    body=canonical_json(doc);return approve_route(root,store,body,digest_bytes(body),authorize=authorize)

def _approve_neutral_tax(root,store,expires,*,authorize):
    from .postgres_provisional_taxonomy import approve_route,POLICY
    from .provisional_catalog import neutral_taxonomy_catalog
    from .contracts import digest_bytes
    _,q,gate,p,_,_=current_route(root,store)
    with q.session._native_occurrence_atomic() as db:
        row=db.execute('SELECT digest FROM provider_downstream_https_approval WHERE scope=%s AND source=%s AND operator_id=%s AND domain=%s',(*gate.key,'taxonomy')).fetchone()
    require(row is not None,'tax_draft_derived_approval')
    doc={'format':POLICY,'scope':q.scope,'stream':q.stream,'source':q.source,'operator_id':q.operator,
         'parent_policy_digest':content_digest(p),'parent_derived_approval_digest':row[0],
         'expires_at_epoch':expires,'catalog':neutral_taxonomy_catalog(),'provisional_derived_draft_authorized':True}
    body=canonical_json(doc);return approve_route(root,store,body,digest_bytes(body),authorize=authorize)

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

def run(root,store_factory,budget,*,parallel,poll_seconds,stop,runtime=None,authorize,authorize_publication=False,once=False,semantic_factory=None,search_factory=None,index_tick=None,authorize_review=False,authorize_norm_draft=False,authorize_tax_draft=False,authorize_chain_preview=False):
    require(authorize is True and type(authorize_publication) is bool and type(authorize_review) is bool and type(authorize_norm_draft) is bool and type(authorize_tax_draft) is bool and type(authorize_chain_preview) is bool and type(once) is bool and type(parallel) is int and 1<=parallel<=CONFIRMED_CHAT_PLAN.max_concurrent and type(poll_seconds) is int and 1<=poll_seconds<=60,'provider_approval')
    b=budget_check(budget,scripted=False);root=Path(root);fd=_lock(root)
    try:
        with store_factory() as store,ThreadPoolExecutor(max_workers=parallel) as pool,ThreadPoolExecutor(max_workers=1) as index_pool:
            d,q,gate,p,h,_=current_route(root,store)
            require(parallel<=d['max_parallel'] and b['lease_seconds']<=p['raw_source']['max_raw_ttl_seconds'] and b['lease_seconds']>h['timeout_seconds']+25,'provider_capacity')
            _key(root/SECRET,h['secret_version'],h['max_key_bytes'])
            def worker(claim):
                with store_factory() as private:
                    try:
                        result=recheck(root,private,claim,runtime=runtime,authorize=True)
                        if result['state']!='continue':return result
                        if now()+h['timeout_seconds']+25>=min(claim['expires'],claim['lease_until'],p['expires_at_ms']//1000,h['expires_at_ms']//1000):
                            _,_,private_q=verify_binding(root,private)
                            return finish_unstarted(private_q,claim,'insufficient_material_lifetime',authorize=True)
                        return run_claim(root,private,claim,b,runtime=runtime,authorize=True,semantic_factory=semantic_factory,search_factory=search_factory)
                    except StateError as exc:
                        if exc.code=='occurrence.already_recognized':
                            try:
                                result=recheck(root,private,claim,runtime=runtime,authorize=True)
                                if result['state']!='continue':return result
                            except Exception:pass
                        _close_claim(root,private,claim);return None
                    except Exception:
                        _close_claim(root,private,claim);return None
            staged=review=published=blocked=reused=index_failures=reviewed=review_uncertain=norm_drafted=norm_uncertain=tax_drafted=tax_proposed=tax_uncertain=chain_export_failures=0
            def reviewer(proposer,digest):
                from .postgres_independent_review import run_review
                with store_factory() as private:
                    try:return run_review(root,private,proposer,b,review_policy_digest=digest,runtime=runtime,authorize=True)
                    except Exception:return None
            def draft_normalization(proposer,digest):
                from .postgres_provisional_normalization import run_draft
                with store_factory() as private:
                    try:return run_draft(root,private,proposer,b,draft_policy_digest=digest,runtime=runtime,authorize=True)
                    except Exception:return None
            def draft_taxonomy(proposer,digest):
                from .postgres_provisional_taxonomy import run_draft
                with store_factory() as private:
                    try:return run_draft(root,private,proposer,b,draft_policy_digest=digest,runtime=runtime,authorize=True)
                    except Exception:return None
            index_future=None;index_cursor=None
            def background_index(cursor):
                with store_factory() as private:return index_tick(root,private,stop,completed_through=cursor)
            print(canonical_json({'event':'ready','provider_authority':'postgresql','parallel':parallel,'publication_authorized':authorize_publication,'independent_review_authorized':authorize_review,'provisional_normalization_draft_authorized':authorize_norm_draft,'provisional_taxonomy_draft_authorized':authorize_tax_draft,'provisional_chain_preview_authorized':authorize_chain_preview,'semantic_tool_requested':semantic_factory is not None,'public_search_requested':search_factory is not None}).decode(),flush=True)
            last=time.monotonic()
            while not stop.is_set():
                # Explicit same-route revalidation before every batch. No claim
                # occurs if provisioning or source authority is missing/revoked.
                _,_,_,p,h,_=current_route(root,store)
                if authorize_publication:published+=_publish(root,store,q,runtime)
                if index_tick is not None:
                    if index_future is not None and index_future.done():
                        try:index_cursor=index_future.result()
                        except Exception:index_failures+=1
                        index_future=None
                    if index_future is None:index_future=index_pool.submit(background_index,index_cursor)
                release_unstarted(q,authorize=True)
                futures=[]
                for _ in range(parallel):
                    if stop.is_set():break
                    claim=q.claim(uid(),lease_seconds=b['lease_seconds'],authorize=True)
                    if claim is None:break
                    futures.append(pool.submit(worker,claim))
                for f in futures:
                    result=f.result()
                    if result is None:review+=1
                    elif result.get('state')=='reused_lexical':reused+=1
                    elif result.get('format')=='ares.pg.occurrence-recheck/1':blocked+=1
                    elif result.get('known_no_candidate') is True:blocked+=1
                    elif result.get('known_no_candidate') is False:review+=1
                    else:staged+=1
                if authorize_publication:published+=_publish(root,store,q,runtime)
                if authorize_review and not stop.is_set():
                    # No competing model pool: parser batch is already settled,
                    # and reviewer calls share the existing PG provider ledger.
                    from .postgres_independent_review import pending_reviews
                    digest,items=pending_reviews(root,store,limit=parallel)
                    reviews=[pool.submit(reviewer,proposer,digest) for proposer in items if not stop.is_set()]
                    for future in reviews:
                        result=future.result()
                        if result is not None and result['state']=='reviewed':reviewed+=1
                        else:review_uncertain+=1
                if authorize_norm_draft and not stop.is_set():
                    from .postgres_provisional_normalization import pending_drafts
                    digest,items=pending_drafts(root,store,limit=parallel)
                    for future in [pool.submit(draft_normalization,proposer,digest) for proposer in items if not stop.is_set()]:
                        result=future.result()
                        if result is not None and result['state']=='drafted':norm_drafted+=1
                        else:norm_uncertain+=1
                if authorize_tax_draft and not stop.is_set():
                    from .postgres_provisional_taxonomy import pending_drafts
                    digest,items=pending_drafts(root,store,limit=parallel)
                    for future in [pool.submit(draft_taxonomy,proposer,digest) for proposer in items if not stop.is_set()]:
                        result=future.result()
                        if result is not None and result['state']=='drafted':tax_drafted+=1
                        elif result is not None and result['state']=='proposed_unverified':tax_proposed+=1
                        else:tax_uncertain+=1
                if authorize_chain_preview:
                    from .postgres_provisional_chain_cache import export_chain
                    try:export_chain(root,store,authorize=True)
                    except Exception:chain_export_failures+=1
                if time.monotonic()-last>=30:
                    print(canonical_json({'event':'heartbeat','staged':staged,'reused_lexical':reused,'needs_review':review,'blocked':blocked,'publication_receipts':published,'independent_reviews':reviewed,'independent_review_uncertain':review_uncertain,'normalization_drafts':norm_drafted,'normalization_draft_uncertain':norm_uncertain,'taxonomy_drafts':tax_drafted,'taxonomy_proposed_unverified':tax_proposed,'taxonomy_draft_uncertain':tax_uncertain,'chain_export_failures':chain_export_failures,'index_failures':index_failures}).decode(),flush=True);last=time.monotonic()
                if once:break
                stop.wait(poll_seconds)
            if index_future is not None:
                try:index_future.result()
                except Exception:index_failures+=1
            return {'staged_this_run':staged,'reused_lexical_this_run':reused,'needs_review_this_run':review,'blocked_before_attempt_this_run':blocked,'publication_receipts_this_run':published,'independent_reviews_this_run':reviewed,'independent_review_uncertain_this_run':review_uncertain,'normalization_drafts_this_run':norm_drafted,'normalization_draft_uncertain_this_run':norm_uncertain,'taxonomy_drafts_this_run':tax_drafted,'taxonomy_proposed_unverified_this_run':tax_proposed,'taxonomy_draft_uncertain_this_run':tax_uncertain,'chain_export_failures_this_run':chain_export_failures,'provider_authority':'postgresql','index_failures_this_run':index_failures,'runtime_applied':None}
    finally:os.close(fd)

def main(argv=None):
    cli=argparse.ArgumentParser(allow_abbrev=False);cli.add_argument('--root',type=Path,default=ROOT);cli.add_argument('--runtime',type=Path)
    sub=cli.add_subparsers(dest='command',required=True)
    p=sub.add_parser('provision');p.add_argument('--approve-live-neuraldeep',action='store_true',required=True)
    for k in ('timeout','expires-at-epoch','max-provider-handoffs'):p.add_argument('--'+k,type=int,required=True)
    p=sub.add_parser('approve-derived');p.add_argument('--domain',choices=('normalization','taxonomy'),required=True);p.add_argument('--expires-at-epoch',type=int,required=True);p.add_argument('--approve-derived-egress',action='store_true',required=True)
    p=sub.add_parser('run');p.add_argument('--approve-live-neuraldeep',action='store_true',required=True);p.add_argument('--approve-provisional-publication',action='store_true');p.add_argument('--once',action='store_true')
    for k in ('deadline','model-calls','tool-calls','parallel','poll-seconds'):p.add_argument('--'+k,type=int,required=True)
    p.add_argument('--enable-live-embedding',action='store_true');p.add_argument('--enable-public-search',action='store_true');p.add_argument('--approve-independent-review',action='store_true');p.add_argument('--approve-provisional-normalization-draft',action='store_true');p.add_argument('--approve-provisional-taxonomy-draft',action='store_true');p.add_argument('--approve-provisional-chain-preview',action='store_true')
    p=sub.add_parser('approve-neutral-provisional-taxonomy-draft-route');p.add_argument('--expires-at-epoch',type=int,required=True);p.add_argument('--approve-provisional-derived-draft',action='store_true',required=True)
    p=sub.add_parser('approve-provisional-taxonomy-draft-route');p.add_argument('--sha256',required=True);p.add_argument('--approve-provisional-derived-draft',action='store_true',required=True)
    p=sub.add_parser('revoke-provisional-taxonomy-draft-route');p.add_argument('--approve',action='store_true',required=True)
    p=sub.add_parser('approve-neutral-provisional-normalization-draft-route');p.add_argument('--expires-at-epoch',type=int,required=True);p.add_argument('--approve-provisional-derived-draft',action='store_true',required=True)
    p=sub.add_parser('approve-provisional-normalization-draft-route');p.add_argument('--sha256',required=True);p.add_argument('--approve-provisional-derived-draft',action='store_true',required=True)
    p=sub.add_parser('revoke-provisional-normalization-draft-route');p.add_argument('--approve',action='store_true',required=True)
    p=sub.add_parser('approve-independent-review-route');p.add_argument('--expires-at-epoch',type=int,required=True);p.add_argument('--approve-independent-raw-review',action='store_true',required=True)
    p=sub.add_parser('revoke-independent-review-route');p.add_argument('--approve',action='store_true',required=True)
    p=sub.add_parser('approve-search');p.add_argument('--sha256',required=True);p.add_argument('--approve-public-query-egress',action='store_true',required=True)
    p=sub.add_parser('provision-search');p.add_argument('--catalog-sha256',required=True);p.add_argument('--expires-at-epoch',type=int,required=True);p.add_argument('--approve-public-query-egress',action='store_true',required=True)
    p=sub.add_parser('provision-embedding');p.add_argument('--approve-live-embedding',action='store_true',required=True)
    for k in ('expires-at-epoch','timeout-seconds','lease-seconds'):p.add_argument('--'+k,type=int,required=True)
    p=sub.add_parser('revoke-search');p.add_argument('--approve',action='store_true',required=True)
    sub.add_parser('search-status')
    sub.add_parser('status');a=cli.parse_args(argv)
    try:
        verify_app()
        def factory():return PostgreSQLStateStore(dsn('app'),schema=SCHEMA)
        if a.command=='run':
            stop=Event()
            for sig in (signal.SIGINT,signal.SIGTERM):signal.signal(sig,lambda *_:stop.set())
            p=CONFIRMED_CHAT_PLAN;b={'model_calls':a.model_calls,'tool_calls':a.tool_calls,'max_steps':a.model_calls+a.tool_calls,'max_input_tokens':p.context_tokens-p.max_completion_tokens,'max_output_tokens':p.max_completion_tokens,'context_results':CONTEXT_RESULT_LIMIT,'context_evidence':64,'max_corrections':TASK_CORRECTION_LIMIT,'lease_seconds':a.deadline}
            semantic_factory=search_factory=index_tick=None
            if a.enable_live_embedding:
                from .postgres_live_embedding import for_claim as semantic_factory,index_tick,active_policy as embedding_policy
                with factory() as store:
                    d,_,q=verify_binding(a.root,store);ep=embedding_policy(q,d)
                    require(ep is not None and now()*1000<ep['expires_at_ms'],'embedding_policy_inactive')
            if a.enable_public_search:
                from .postgres_live_search import for_claim as search_factory,status as search_status
                with factory() as store:require(search_status(a.root,store)['enabled'],'search_policy_inactive')
            result=run(a.root,factory,b,semantic_factory=semantic_factory,search_factory=search_factory,index_tick=index_tick,parallel=a.parallel,poll_seconds=a.poll_seconds,stop=stop,runtime=a.runtime,authorize=a.approve_live_neuraldeep,authorize_publication=a.approve_provisional_publication,once=a.once,authorize_review=a.approve_independent_review,authorize_norm_draft=a.approve_provisional_normalization_draft,authorize_tax_draft=a.approve_provisional_taxonomy_draft,authorize_chain_preview=a.approve_provisional_chain_preview)
        else:
            with factory() as store:
                if a.command=='provision':result=provision(a.root,store,sys.stdin.buffer.read(4097),timeout=a.timeout,expires_at_epoch=a.expires_at_epoch,max_provider_handoffs=a.max_provider_handoffs,authorize=a.approve_live_neuraldeep)
                elif a.command=='approve-derived':result=_approve_derived(a.root,store,a.domain,a.expires_at_epoch,authorize=a.approve_derived_egress)
                elif a.command=='approve-neutral-provisional-taxonomy-draft-route':result=_approve_neutral_tax(a.root,store,a.expires_at_epoch,authorize=a.approve_provisional_derived_draft)
                elif a.command=='approve-provisional-taxonomy-draft-route':
                    from .postgres_provisional_taxonomy import approve_route
                    result=approve_route(a.root,store,sys.stdin.buffer.read(65537),a.sha256,authorize=a.approve_provisional_derived_draft)
                elif a.command=='revoke-provisional-taxonomy-draft-route':
                    from .postgres_provisional_taxonomy import revoke_route
                    result=revoke_route(a.root,store,authorize=a.approve)
                elif a.command=='approve-neutral-provisional-normalization-draft-route':result=_approve_neutral_norm(a.root,store,a.expires_at_epoch,authorize=a.approve_provisional_derived_draft)
                elif a.command=='approve-provisional-normalization-draft-route':
                    from .postgres_provisional_normalization import approve_route
                    result=approve_route(a.root,store,sys.stdin.buffer.read(65537),a.sha256,authorize=a.approve_provisional_derived_draft)
                elif a.command=='revoke-provisional-normalization-draft-route':
                    from .postgres_provisional_normalization import revoke_route
                    result=revoke_route(a.root,store,authorize=a.approve)
                elif a.command=='approve-independent-review-route':result=_approve_review(a.root,store,a.expires_at_epoch,authorize=a.approve_independent_raw_review)
                elif a.command=='revoke-independent-review-route':
                    from .postgres_independent_review import revoke_route
                    result=revoke_route(a.root,store,authorize=a.approve)
                elif a.command=='provision-embedding':
                    from .postgres_live_embedding import provision as embedding_provision
                    result=embedding_provision(a.root,store,sys.stdin.buffer.read(4097),expires_at_epoch=a.expires_at_epoch,timeout_seconds=a.timeout_seconds,lease_seconds=a.lease_seconds,authorize=a.approve_live_embedding)
                elif a.command in ('approve-search','provision-search','revoke-search','search-status'):
                    from . import postgres_live_search as search
                    if a.command=='approve-search':result=search.install(a.root,store,sys.stdin.buffer.read(65537),a.sha256,authorize=a.approve_public_query_egress)
                    elif a.command=='provision-search':result=search.install_catalog(a.root,store,sys.stdin.buffer.read(65537),a.catalog_sha256,expires_at_epoch=a.expires_at_epoch,authorize=a.approve_public_query_egress)
                    elif a.command=='revoke-search':result=search.revoke(a.root,store,authorize=a.approve)
                    else:result=search.status(a.root,store)
                else:result=_status(a.root,store)
        print(canonical_json(result).decode(),flush=True);return 0
    except Exception:
        print('{"error":"postgres_live_service.failed_closed"}',flush=True);return 1
if __name__=='__main__':raise SystemExit(main())
