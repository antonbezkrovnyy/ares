"""Closed read-only metadata for the exact synthetic hosted PG campaign."""
from dataclasses import asdict
from ares_core.postgres_control_binding import verify_binding,local_read
from ares_core.stand_live_service import CONFIRMED_CHAT_PLAN
from ares_core.stand_pg_occurrence_compose import ROOT,verify_app
from ares_core.postgres_live_https import current_route
from ares_core.contracts import canonical_json,load_json
from ares_core.postgres_occurrence_queue import _KEYS
from stand_pg_installed_fixture import factory,snapshot

MARKER='PRIVATE_SYNTHETIC_PG_CAMPAIGN_'
MAX_HANDOFFS=1440

def need(ok,reason):
    if not ok:raise RuntimeError('pg_real_campaign.'+reason)

def report():
    verify_app();out=snapshot()
    with factory() as store:
        d,o,q=verify_binding(ROOT,store)
        _,_,_,p,h,_=current_route(ROOT,store)
        need(d['source']=='synthetic.audit' and o['classification']=='synthetic_live_test' and d['max_parallel']==12 and p['max_handoffs']==MAX_HANDOFFS,'owner_binding')
        need(p['model']=='qwen4-unlim-xl' and p['endpoint']=='https://api.neuraldeep.ru/v1/chat/completions' and h['timeout_seconds']==900 and p['plan']==asdict(CONFIRMED_CHAT_PLAN) and p['included_plan_authorized'] is True and p['input_rate']==p['output_rate']=='0','provider_binding')
        with q.session._native_occurrence_atomic() as db:
            tables={r[0] for r in db.execute('SELECT table_name FROM information_schema.tables WHERE table_schema=current_schema()').fetchall()}
            def count(table):
                return db.execute('SELECT count(*) FROM '+table+' WHERE '+_KEYS,q.key).fetchone()[0] if table in tables else None
            def grouped(table):
                return dict(db.execute('SELECT state,count(*) FROM '+table+' WHERE '+_KEYS+' GROUP BY state',q.key).fetchall()) if table in tables else None
            def by_body(table,key,choices):
                if table not in tables:return None
                rows=db.execute('SELECT body::jsonb->>%s,count(*) FROM '+table+' WHERE '+_KEYS+' GROUP BY 1',(key,*q.key)).fetchall()
                return {k if k in choices else 'other':sum(n for v,n in rows if (v if v in choices else 'other')==(k if k in choices else 'other')) for k,_ in rows}
            evidence=db.execute('SELECT count(*),count(DISTINCT proposer_task) FROM p4_observed_evidence WHERE '+_KEYS+' AND distinct_from_teaching',q.key).fetchone()
            out.update(publication_states=by_body('p3_publication','state',{'provisional_published','reused_existing_lexical','blocked'}),
                       independent_observations=int(evidence[0]),independent_proposers=int(evidence[1]),
                       review_requests=count('p4_review_request'),review_states=grouped('p4_review_execution'),review_verdicts=by_body('p4_review_execution','verdict',{'agree','disagree','unknown','insufficient'}),
                       normalization_requests=count('p5_norm_draft_request'),normalization_states=grouped('p5_norm_draft_execution'),
                       taxonomy_requests=count('p6_tax_draft_request'),taxonomy_states=grouped('p6_tax_draft_execution'),
                       chain_generations=count('p7_chain_cache'),
                       trace_records=count('p5_agent_trace'))
            # Never return a raw/model/proposal value. Verify exact changing synthetic
            # value marker is absent even from retained safe trace/egress metadata.
            for table,field in (('p3_candidate','body'),('p3_candidate','rule'),('f04_call','request'),
                                ('provider_egress_handoff','body'),('p5_agent_trace','body')):
                need(not db.execute('SELECT 1 FROM '+table+' WHERE scope=%s AND position(%s in '+field+')>0 LIMIT 1',(q.key[0],MARKER)).fetchone(),'safe_metadata')
            if 'p5_agent_trace' in tables:
                trace=db.execute("SELECT body::jsonb->>'kind',count(*) FROM p5_agent_trace WHERE "+_KEYS+' GROUP BY 1',q.key).fetchall()
                out['trace_kinds']={k:n for k,n in trace if k in ('call','decision','tool','task')}
    # Local native chain projection only; it is necessarily provisional.
    from ares_core.runtime_pg_chain_cache import projection
    with local_read(ROOT,'runtime.db') as db:
        local=projection(db,canonical_json(d['scope']),d['source'])
    if local is not None:
        need(local['semantic_ground_truth_verified'] is False and local['normalization_authority'] is False and local['taxonomy_authority'] is False,'chain_authority')
        out.update(chain_generation=local['generation'],chain_count=local['chain_count'],chain_preview=local['hot_attempts_by_state'])
    need(out['authority']=='postgresql' and out['legacy_sqlite_business_rows']==0 and out['provider_possible_handoffs']<=MAX_HANDOFFS,'authority_or_budget')
    return out

if __name__=='__main__':print(canonical_json(report()).decode(),flush=True)
