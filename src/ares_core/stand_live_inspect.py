
import argparse,time,os
from pathlib import Path
from .runtime_stand import _private_dir,_read_json,_decode_config,CONFIG
from .stand_observability import _readonly
from .contracts import canonical_json,content_digest,load_json,validate_id,MAX_INT
JOB_STATES=('queued','claimed','expired','revoked','blocked','needs_reconcile','staged')
CANDIDATE_STATES=('intent','prepared','started','staged','blocked','needs_reconcile')
PUB_STATES=('provisional_published','reused_existing_lexical','blocked_conflict','blocked_not_eligible')
TRACE_COUNTS=('provider_calls_recorded','settled_calls','unsettled_calls','possible_handoffs','model_calls_recorded','tool_calls_recorded','feedback_count')
PROOF_FLAGS=('passed','prior_regression_passed','structural_negative_passed','provisional_eligible','capture_semantics_verified','independent_controls_passed')
REASONS=('manifest_expired','manifest_stale','claim_blocked','claim_requires_review','lexical_candidate_only','candidate_unconfirmed','lost_ephemeral_attempt','lexical_candidate_not_proved')
class InspectError(ValueError):pass
def need(ok):
    if not ok:raise InspectError('inspect.inconsistent_metadata')
def integer(v):
    need(type(v) is int and 0<=v<=MAX_INT);return v
def checked(body,digest,identity):
    v=load_json(body);need(type(v) is dict and content_digest(v)==digest and all(v.get(k)==x for k,x in identity.items()));return v
def state(v,allowed):
    need(v in allowed);return v
def _table(db,name):return bool(db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",(name,)).fetchone())
def count_states(db,table,column,key,allowed):
    if not _table(db,table):return None
    result=dict.fromkeys(allowed,0)
    for k,n in db.execute(f'SELECT {column},count(*) FROM {table} WHERE scope=? AND stream=? AND source=? AND operator_id=? GROUP BY 1',key):result[state(k,allowed)]=integer(n)
    return result
def view(db,scope,source,operator,*,limit,now):
    need(type(limit) is int and 1<=limit<=100)
    if not _table(db,'stand_live_parser_queue'):return {'configured':False,'available':True,'recent':[]}
    scope_key=canonical_json(scope).decode();rows=db.execute('SELECT stream,body,digest,revoked,cursor,counters FROM stand_live_parser_queue WHERE scope=? AND source=? AND operator_id=? LIMIT 2',(scope_key,source,operator)).fetchall()
    if not rows:return {'configured':False,'available':True,'recent':[]}
    need(len(rows)==1);r=rows[0];stream=validate_id(r['stream']);identity={'scope':scope,'source':source,'operator_id':operator,'runtime_stream_id':stream};key=(scope_key,stream,source,operator)
    p=checked(r['body'],r['digest'],identity);need(r['revoked'] in (0,1));counter=load_json(r['counters']);need(set(counter)=={'expired_skipped','enqueued','capacity_blocked'});counter={k:integer(v) for k,v in counter.items()}
    job=count_states(db,'stand_live_parser_job','state',key,JOB_STATES);candidate=count_states(db,'stand_live_raw_candidate',"json_extract(receipt,'$.state')",key,CANDIDATE_STATES);publication=count_states(db,'stand_live_provisional',"json_extract(body,'$.state')",key,PUB_STATES)
    need(job is not None);recent=[]
    for row in db.execute('SELECT observation,attempt,state,first_seq,expires,body,digest FROM stand_live_parser_job WHERE scope=? AND stream=? AND source=? AND operator_id=? ORDER BY first_seq DESC LIMIT ?',(*key,limit)):
        oid=validate_id(row['observation']);attempt=integer(row['attempt']);need(attempt==1);binding={**identity,'observation_id':oid,'attempt':attempt};j=checked(row['body'],row['digest'],binding);need(j['state']==row['state'] and j['first_seq']==row['first_seq'] and j['expires_at_epoch']==row['expires'])
        item={'observation_id':oid,'attempt':attempt,'sequence':integer(row['first_seq']),'state':state(j['state'],JOB_STATES),'expires_at_epoch':integer(row['expires']),'expired_now':row['expires']<=now,'reason':j['reason'] if j['reason'] in REASONS else None if j['reason'] is None else 'other','candidate':None,'publication':None}
        if candidate is not None:
            c=db.execute('SELECT receipt,digest FROM stand_live_raw_candidate WHERE scope=? AND stream=? AND source=? AND operator_id=? AND observation=? AND attempt=?',(*key,oid,attempt)).fetchone()
            if c:
                c=checked(c[0],c[1],binding);t=c.get('trace') or {};proof=c.get('proof') or {};task=c.get('task_id');item['candidate']={'state':state(c['state'],CANDIDATE_STATES),'task_id':validate_id(task) if task is not None else None,'reason':c.get('reason') if c.get('reason') in REASONS else None if c.get('reason') is None else 'other','trace':{k:integer(t[k]) for k in TRACE_COUNTS if k in t and type(t[k]) is int},'witness_verified':t.get('witness_verified') is True,'raw_trace_persisted':False,'proof':{k:proof[k] for k in PROOF_FLAGS if type(proof.get(k)) is bool}}
        if publication is not None:
            x=db.execute('SELECT body,digest FROM stand_live_provisional WHERE scope=? AND stream=? AND source=? AND operator_id=? AND observation=? AND attempt=?',(*key,oid,attempt)).fetchone()
            if x:
                x=checked(x[0],x[1],binding);item['publication']={'state':state(x['state'],PUB_STATES),'capture_semantics_verified':False,'independent_controls_passed':False,'runtime_export_verified_by_this_command':False}
        recent.append(item)
    return {'configured':True,'available':True,'authority':'metadata_only_not_health','queue_policy_revoked':bool(r['revoked']),'queue_policy_expires_at_epoch':integer(p['expires_at_epoch']),'cursor':integer(r['cursor']),'capacity':{'jobs':integer(p['max_jobs']),'parallel':integer(p['max_parallel_jobs'])},'counters':counter,'job_states':job,'candidate_states':candidate,'publication_states':publication,'recent':recent,'parser_only':True,'semantic_validation_claim':False,'raw_or_rule_exported':False}

def inspect(root,*,limit=20):
    root=_private_dir(Path(root))
    if os.path.lexists(root/'postgres-control.json'):return {'available':False,'reason':'postgres_control_results_required'}
    scope,source,operator,_,_=_decode_config(_read_json(root/CONFIG,32*1024,private=True))
    with _readonly(root,'state.db') as db:return view(db,scope,source,operator,limit=limit,now=int(time.time()))

def main(argv=None):
    p=argparse.ArgumentParser(allow_abbrev=False);p.add_argument('--root',required=True,type=Path);p.add_argument('--limit',type=int,default=20);a=p.parse_args(argv)
    try:print(canonical_json(inspect(a.root,limit=a.limit)).decode());return 0
    except Exception:print('{"available":false,"reason":"inspect.metadata_unavailable"}');return 1
if __name__=='__main__':raise SystemExit(main())
