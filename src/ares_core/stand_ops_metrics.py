"""Finite, owner-local scrape metrics. Backend projection separate from exposition."""
from pathlib import Path
import time,sqlite3,os
from .contracts import canonical_json,MAX_INT
from .runtime_stand import _private_dir,_read_json,_decode_config,CONFIG
from .stand_observability import _readonly,_runtime,_accounting,_feedback,_OUTCOMES,_AVAIL,_CALL
from .stand_live_inspect import view,JOB_STATES,CANDIDATE_STATES,PUB_STATES

class MetricsError(ValueError):pass
def identity(root):
    root=_private_dir(Path(root));cfg=_read_json(root/CONFIG,32768,private=True)
    scope,source,operator,_,_=_decode_config(cfg)
    return root,cfg,{'scope':scope,'source':source,'operator_id':operator}

def observe(root,*,expected_identity=None):
    root,cfg,ident=identity(root)
    if expected_identity is not None and ident!=expected_identity:raise MetricsError('metrics.scope_changed')
    scope,source,operator=(ident[k] for k in ('scope','source','operator_id'));at=int(time.time())
    result={'observed_at':at,'runtime':None,'live':None,'accounting':None,'preview':None,'feedback':None}
    pg_bound=os.path.lexists(root/'postgres-control.json')
    # Independent read-only transactions; no writer lock and no cross-DB atomic claim.
    try:
        with _readonly(root,'runtime.db') as db:
            result['runtime']=_runtime(db,canonical_json(scope),source,at,cfg.get('runtime_stream'))
            try:
                from .runtime_parser_overlay import projection
                result['preview']=projection(db,canonical_json(scope),source)
            except (ValueError,TypeError,KeyError,AttributeError,sqlite3.Error):pass
    except (ValueError,OSError,TypeError,KeyError,AttributeError,sqlite3.Error):pass
    if pg_bound:
        if identity(root)[2]!=ident:raise MetricsError('metrics.scope_changed')
        return result
    try:
        with _readonly(root,'state.db') as db:
            try:result['live']=view(db,scope,source,operator,limit=1,now=at)
            except (ValueError,TypeError,KeyError,AttributeError,sqlite3.Error):pass
            try:result['accounting']=_accounting(db,canonical_json(scope).decode())
            except (ValueError,TypeError,KeyError,AttributeError,sqlite3.Error,ArithmeticError):pass
    except (ValueError,OSError,TypeError,KeyError,AttributeError,sqlite3.Error):pass
    try:
        with _readonly(root,'runtime.db') as runtime,_readonly(root,'state.db') as state:
            result['feedback']=_feedback(runtime,state,canonical_json(scope),canonical_json(scope).decode(),source)
    except (ValueError,OSError,TypeError,KeyError,AttributeError,sqlite3.Error):pass
    if identity(root)[2]!=ident:raise MetricsError('metrics.scope_changed')
    if os.path.lexists(root/'postgres-control.json'):
        result.update(live=None,accounting=None,feedback=None)
    return result

def render(report):
    """Fixed metric names and fixed finite labels only; unknown values omitted."""
    lines=[]
    def series(name,pairs):
        rows=[]
        for tags,v in pairs:
            if v is None:continue
            if type(v) is bool:v=int(v)
            if type(v) is not int or v<0 or v>MAX_INT:raise MetricsError('metrics.invalid_value')
            rows.append('ares_ops_'+name+tags+' '+str(v))
        if rows:lines.extend(['# TYPE ares_ops_'+name+' gauge',*rows])
    def num(name,v):series(name,[('',v)])
    def fields(prefix,doc,keys):
        for k in keys:num(prefix+k,doc.get(k))
    def states(name,doc,allowed):
        if doc is None:return
        series(name,[('{state="'+k+'"}',doc.get(k,0)) for k in allowed])
    num('observed_unixtime_seconds',report['observed_at'])
    r,live,accounting,preview=(report.get(k) for k in ('runtime','live','accounting','preview'))
    num('runtime_available',r is not None)
    if r is not None:
        fields('runtime_',r,('accepted_observations','accepted_duplicate_deliveries','accepted_deliveries','attempts','replay_attempts','last_received_age_seconds','last_completed_age_seconds'))
        if 'retirement' in r:fields('runtime_retirement_',r['retirement'],('accepted_lifetime','retired_complete','duplicate_deliveries_lifetime','tombstones'))
        if 'delivery_horizon' in r:fields('runtime_horizon_',r['delivery_horizon'],('stale_delivery_attempts','expired_v2_tombstones'))
        fields('runtime_buffer_',r['buffer'],('physically_retained_count','physically_retained_bytes','expired_unswept_count','recoverable_by_retention_count','oldest_recoverable_age_seconds'))
        fields('runtime_backlog_',r['backlog'],('recorded_received_pending','processable_by_retention','oldest_processable_age_seconds'))
        states('runtime_outcomes',r['latest_outcomes'],(*_OUTCOMES,'other'));states('runtime_input_availability',r['availability'],(*_AVAIL,'other'))
    num('live_metadata_available',live is not None)
    if live is not None:
        num('live_configured',live['configured'])
        if live['configured']:
            fields('live_policy_',live,('queue_policy_revoked','queue_policy_expires_at_epoch'))
            fields('live_capacity_',live['capacity'],('jobs','parallel'))
            fields('live_queue_',live['counters'],('expired_skipped','enqueued','capacity_blocked'))
            states('live_jobs',live['job_states'],JOB_STATES)
            states('live_candidates',live['candidate_states'],CANDIDATE_STATES)
            states('live_publications',live['publication_states'],PUB_STATES)
    num('accounting_available',bool(accounting and accounting.get('available')))
    if accounting and accounting.get('available'):
        fields('model_',accounting,('calls','unsettled_calls','known_settled_input_tokens','known_settled_output_tokens','accounting_complete'))
        states('model_calls_by_state',accounting['call_states'],(*_CALL,'other'))
    feedback=report.get('feedback');num('feedback_available',bool(feedback and feedback.get('available')))
    if feedback and feedback.get('available'):
        fields('feedback_',feedback,('failure_journal_entries','unconsumed_failure_journal_entries'))
        states('feedback_occurrences',feedback['occurrences'],('resolved','blocked','awaiting_plan','open','other'))
    num('parser_preview_available',preview is not None)
    if preview is not None:
        states('parser_preview_attempts',preview['hot_attempts_by_state'],('pending','baseline_mismatch','not_retained','unique_match','unknown_format','ambiguous_parser','parser_error','preview_failed','not_evaluated'))
    return '\n'.join(lines)+'\n'

def main(argv=None):
    import argparse
    p=argparse.ArgumentParser(allow_abbrev=False);p.add_argument('--root',required=True,type=Path);a=p.parse_args(argv)
    try:print(render(observe(a.root)),end='');return 0
    except Exception:print('ares_ops_snapshot_available 0');return 1
if __name__=='__main__':raise SystemExit(main())
