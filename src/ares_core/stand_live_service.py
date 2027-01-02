"""Owner-configured live parser learning service; no default provider authority."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from pathlib import Path
import fcntl,os,re,signal,sqlite3,sys,time
from threading import Event
from uuid import uuid4
from .contracts import canonical_json,content_digest,digest_bytes,load_json,MAX_INT,MAX_WIRE_BYTES
from .runtime_stand import RuntimeStand,StandError,_owned_file,_private_dir
from .runtime_flow import sqlite_busy
from . import runtime_live_origin as origin
from .live_raw_contract import CATEGORY
from .provider_egress_gate import FORMAT as EGRESS
from .provider_https_transport import FORMAT as HTTPS,approve_https,_key
from .stand_parser_round import ParserRound
from .stand_parser_round_https import _gate,_denied
from .stand_live_raw import LiveRawJournal,POLICY as RAW
from .stand_live_parser_queue import OccurrenceQueue,POLICY as QUEUE
from .experiment_admission import CONFIRMED_CHAT_PLAN,CONTEXT_RESULT_LIMIT,TASK_CORRECTION_LIMIT
from .control_capacity import MAX_TASK_MODEL_CALLS,MAX_TASK_TOOL_CALLS
from .stand_family_parser import budget_check
from .stand_learning import need,now

FORMAT='ares.local.live-service/1'
CONFIG='live-service.json'
SECRET='live-provider-keys'

OPS_FORMAT='ares.live-parser.ops/1'
OPS_PHASES=('startup','open','candidate_read','publish','future_readback','queue_scan','prepare','idle')
OPS_ERRORS=('sqlite_busy','sqlite_operational','private_file','private_directory','invalid_config','lock_busy','filesystem','failed_closed')
OPS_FIELDS={'ready':('parallel',),'heartbeat':('active_futures','publication_failures','worker_failures','prepare_failures','busy_polls'),'failed_closed':('phase','category'),'stopped':()}
def _failure_category(exc):
    if sqlite_busy(exc):return 'sqlite_busy'
    if isinstance(exc,sqlite3.OperationalError):return 'sqlite_operational'
    if isinstance(exc,StandError):
        return {'stand.private_file_required':'private_file','stand.private_directory_required':'private_directory','stand.config_invalid':'invalid_config','stand.busy':'lock_busy'}.get(str(exc),'failed_closed')
    if isinstance(exc,OSError):return 'filesystem'
    return 'failed_closed'
def _event(event,**fields):
    need(event in OPS_FIELDS and set(fields)==set(OPS_FIELDS[event]),'live_service_log_shape')
    for k,v in fields.items():
        need(v in OPS_PHASES if k=='phase' else v in OPS_ERRORS if k=='category' else type(v) is int and 0<=v<=MAX_INT,'live_service_log_value')
    print(canonical_json({'format':OPS_FORMAT,'event':event,'at_epoch':now(),**fields}).decode(),flush=True)
def _busy(exc):return isinstance(exc,StandError) and str(exc)=='stand.busy' or sqlite_busy(exc)
def wire(doc):
    b=canonical_json(doc);return b,digest_bytes(b)
def write_once(path,data):
    if path.exists() or path.is_symlink():
        fd=_owned_file(path,writable=False)
        with os.fdopen(fd,'rb') as f:need(f.read(len(data)+1)==data,'live_service_existing_conflict')
        return
    fd=_owned_file(path,create=True)
    with os.fdopen(fd,'wb') as f:f.write(data);f.flush();os.fsync(f.fileno())
def read_config(stand):
    fd=_owned_file(stand.root/CONFIG,writable=False)
    with os.fdopen(fd,'rb') as f:doc=load_json(f.read(65536))
    need(type(doc) is dict and set(doc)=={'format','scope','source','operator_id','budget','parallel','poll_seconds','provider_policy_digest','secret_version'} and doc['format']==FORMAT and all(doc[k]==getattr(stand,k) for k in ('scope','source','operator_id')),'live_service_config')
    budget_check(doc['budget'],scripted=False)
    need(type(doc['parallel']) is int and 1<=doc['parallel']<=CONFIRMED_CHAT_PLAN.max_concurrent and type(doc['poll_seconds']) is int and doc['poll_seconds']>0,'live_service_config')
    return doc
def campaign_limits(max_provider_handoffs=MAX_INT):
    need(type(max_provider_handoffs) is int and 0<max_provider_handoffs<=MAX_INT,'live_service_campaign_budget')
    plan=CONFIRMED_CHAT_PLAN
    return {'max_handoffs':max_provider_handoffs,'max_input_total':min(MAX_INT,max_provider_handoffs*(plan.context_tokens-plan.max_completion_tokens)),'max_output_total':min(MAX_INT,max_provider_handoffs*plan.max_completion_tokens)}

def provision(stand,key,*,authorize,deadline,timeout,model_calls,tool_calls,poll_seconds,parallel,expires_at_epoch,max_jobs,max_provider_handoffs=MAX_INT):
    need(authorize is True and type(key) is bytes and 0<len(key)<=4096 and re.fullmatch(rb'[!-~]+\n?',key) is not None,'live_service_approval')
    mode=stand.reconciler.occurrence_mode(stand.source);need(mode is not None and mode['identity_mode']=='per_occurrence_v1','live_service_occurrence_mode')
    with stand.flow._tx():source=origin.policy_for(stand.flow.db,canonical_json(stand.scope),stand.source)
    need(source is not None and not source[3] and source[1]==mode['origin_policy_digest'] and source[0]['max_raw_ttl_seconds']>=deadline and now()<expires_at_epoch<=source[0]['expires_at_epoch'] and expires_at_epoch*1000<=MAX_INT,'live_service_source')
    need(type(parallel) is int and 1<=parallel<=CONFIRMED_CHAT_PLAN.max_concurrent and type(max_jobs) is int and parallel<=max_jobs<=MAX_INT and type(poll_seconds) is int and poll_seconds>0 and type(timeout) is int and 0<timeout+25<deadline,'live_service_capacity')
    plan=CONFIRMED_CHAT_PLAN;campaign=campaign_limits(max_provider_handoffs)
    budget=budget_check({'model_calls':model_calls,'tool_calls':tool_calls,'max_steps':model_calls+tool_calls,'max_input_tokens':plan.context_tokens-plan.max_completion_tokens,'max_output_tokens':plan.max_completion_tokens,'context_results':CONTEXT_RESULT_LIMIT,'context_evidence':64,'max_corrections':TASK_CORRECTION_LIMIT,'lease_seconds':deadline},scripted=False)
    rounds=ParserRound(stand);gate=_gate(rounds,_denied,_denied,_denied)
    with stand.session.atomic() as db:old=gate._row(db)
    version=old[0]['secret_version'] if old else str(uuid4());account=old[0]['account_id'] if old else str(uuid4())
    raw_source={**{k:source[0][k] for k in ('scope','source','operator_id','runtime_stream_id','generation_id','classification','collector_config_sha256','expires_at_epoch','max_raw_ttl_seconds')},'origin_policy_digest':source[1]}
    cost={'currency':'USD','amount':'0'}
    e={'format':EGRESS,**rounds.identity,'account_id':account,'endpoint':'https://api.neuraldeep.ru/v1/chat/completions','model':'qwen4-unlim-xl','payer':'customer','route_kind':'customer_provider','classification':CATEGORY,'raw_source':raw_source,'raw_teaching_authorized':True,'secret_version':version,'expires_at_ms':expires_at_epoch*1000,'plan':asdict(plan),**campaign,'max_cost':cost,'max_call_cost':cost,'input_rate':'0','output_rate':'0','included_plan_authorized':True}
    h={**{k:e[k] for k in ('scope','source','operator_id','account_id','endpoint','model','payer','route_kind','classification','secret_version','expires_at_ms')},'format':HTTPS,'policy_digest':content_digest(e),'streaming':True,'temperature':0,'completion_token_field':'max_tokens','timeout_seconds':timeout,'max_response_wire_bytes':MAX_WIRE_BYTES,'max_key_bytes':4096,'supported_rule_formats':['ares.parser/1.0.0'],'domain':'parser'}
    # Exact same source generation/account on retry. Do not rotate or print credentials.
    directory=stand.root/SECRET
    directory.mkdir(mode=0o700,exist_ok=True);_private_dir(directory)
    write_once(directory/(version+'.key'),key.rstrip(b'\n')+b'\n')
    _key(directory,version,4096)
    gate.install(*wire(e),authorize=True);approve_https(gate,*wire(h),authorize=True)
    raw={'format':RAW,**rounds.identity,'runtime_stream_id':stand.flow.research_stream_id,'origin_policy_digest':source[1],'provider_policy_digest':content_digest(e),'expires_at_epoch':expires_at_epoch,'max_decisions':MAX_INT,'max_manifests':stand.policy.source.count,'max_sample_bytes':stand.policy.max_input_bytes,'raw_teaching_authorized':True}
    LiveRawJournal(stand).install(*wire(raw),authorize=True)
    q={'format':QUEUE,**rounds.identity,'runtime_stream_id':stand.flow.research_stream_id,'origin_policy_digest':source[1],'provider_policy_digest':content_digest(e),'raw_policy_digest':content_digest(raw),'source_mode_digest':content_digest(mode),'max_jobs':max_jobs,'max_parallel_jobs':parallel,'expires_at_epoch':expires_at_epoch}
    OccurrenceQueue(stand).install(*wire(q),authorize=True)
    config={'format':FORMAT,**rounds.identity,'budget':budget,'parallel':parallel,'poll_seconds':poll_seconds,'provider_policy_digest':content_digest(e),'secret_version':version}
    write_once(stand.root/CONFIG,canonical_json(config))
    return {'configured':True,'provider':e['model'],'max_parallel_jobs':parallel,'requests_per_minute':plan.requests_per_minute,'task_budget':budget,'raw_retention_seconds':source[0]['max_raw_ttl_seconds'],'queue_capacity':max_jobs,'max_provider_handoffs':campaign['max_handoffs'],'provider_calls_added_by_command':0}
def _lock(root):
    path=root/'.live-service.lock'
    try:fd=_owned_file(path,create=True)
    except FileExistsError:fd=_owned_file(path)
    try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);return fd
    except Exception:os.close(fd);raise
def run(root,runtime,*,stop,authorize):
    fd=None;phase='startup';busy_polls=0;last=0.0
    publication_failures=worker_failures=prepare_failures=0
    try:
        need(authorize is True,'live_service_approval')
        from .stand_live_raw_runner import LiveRawCandidateRunner,execute_prepared
        from .stand_live_provisional import ProvisionalPublisher
        fd=_lock(root)
        if (root/'embedding'/'auto-policy.json').exists():
            from .stand_embedding_auto import bind_pg
            bind_pg()
        while not stop.is_set():
            try:
                with RuntimeStand.open(root,runtime_binary=runtime) as s:cfg=read_config(s);_key(s.root/SECRET,cfg['secret_version'],4096)
                break
            except (StandError,sqlite3.OperationalError) as e:
                if not _busy(e):raise
                busy_polls+=1
                if time.monotonic()-last>=30:
                    _event('heartbeat',active_futures=0,publication_failures=publication_failures,worker_failures=worker_failures,prepare_failures=prepare_failures,busy_polls=busy_polls);last=time.monotonic()
                stop.wait(.2)
        else:_event('stopped');return
        _event('ready',parallel=cfg['parallel'])
        futures={};index_future=None;index_completed_through=None
        with ThreadPoolExecutor(max_workers=cfg['parallel']) as pool:
            while not stop.is_set():
                if index_future is not None and index_future.done():
                    try:index_completed_through=index_future.result()
                    except Exception:worker_failures+=1
                    index_future=None
                phase='open'
                try:
                    with RuntimeStand.open(root,runtime_binary=runtime) as s:
                        phase='candidate_read'
                        runner=LiveRawCandidateRunner(s);q=runner.queue;publisher=ProvisionalPublisher(s)
                        with s.session.atomic() as db:
                            rows=db.execute("SELECT c.observation,c.attempt FROM stand_live_raw_candidate c LEFT JOIN stand_live_provisional p ON p.scope=c.scope AND p.stream=c.stream AND p.source=c.source AND p.operator_id=c.operator_id AND p.observation=c.observation AND p.attempt=c.attempt WHERE c.scope=? AND c.stream=? AND c.source=? AND c.operator_id=? AND (json_extract(c.receipt,'$.state')='prepared' OR (json_extract(c.receipt,'$.state')='staged' AND (p.body IS NULL OR (json_extract(p.body,'$.state')='provisional_published' AND json_extract(p.body,'$.pin.overlay_id')=?))))",(*runner.key,publisher.rounds.active_parser_pin()['overlay_id'])).fetchall()
                            candidates=[runner._row(db,r[0],r[1])[0] for r in rows]
                        for r in candidates:
                            k=(r['observation_id'],r['attempt'])
                            if k in futures:continue
                            if r['state']=='staged':
                                phase='publish'
                                try:publisher.publish(*k,authorize=True)
                                except Exception:
                                    # Retry local publication only; never repeat an external call.
                                    # Candidate and proof remain queryable. No output asserted.
                                    publication_failures+=1
                            elif r['state']=='prepared' and len(futures)+(index_future is not None)<cfg['parallel']:
                                with s.session.atomic() as db:claim=q._job(db,*k)
                                if claim and claim['state']=='claimed':
                                    futures[k]=pool.submit(execute_prepared,root,runtime,claim,r['budget'],root/SECRET,r['previous_pin'],authorize=True)
                            # A started receipt without our own running future is
                            # uncertain; never redispatch or assume termination.
                        phase='future_readback'
                        for k,fut in list(futures.items()):
                            if not fut.done():continue
                            try:fut.result()
                            except Exception:
                                worker_failures+=1
                                # This process has observed its own worker finish.
                                # Preserve uncertain F04 calls rather than retry.
                                with s.session.atomic() as db:
                                    candidate=runner._row(db,*k);job=q._job(db,*k)
                                if candidate and candidate[0]['state']=='started' and job and job['state']=='claimed':
                                    runner.mark_detached_lost(job,candidate[0]['task_id'],worker_terminated=True,authorize=True)
                            del futures[k]
                        phase='queue_scan'
                        if q.status()['enabled']:
                            q.raw.tick(limit=min(128,s.policy.max_batch));q.scan(limit=min(128,s.policy.max_batch))
                            while len(futures)+(index_future is not None)<cfg['parallel']:
                                claim=q.claim(authorize=True)
                                if claim is None:break
                                phase='prepare'
                                try:
                                    prepared=runner.prepare(claim,cfg['budget'],authorize=True)['receipt']
                                    if prepared['state']=='prepared':
                                        k=(claim['observation_id'],claim['attempt']);futures[k]=pool.submit(execute_prepared,root,runtime,claim,cfg['budget'],root/SECRET,prepared['previous_pin'],authorize=True)
                                    else:break
                                except Exception:
                                    prepare_failures+=1
                                    with s.session.atomic() as db:job=q._job(db,claim['observation_id'],claim['attempt'])
                                    if job==claim:q.close_claim(claim['observation_id'],claim['attempt'],claim['claim_id'],claim['revision'],state='needs_reconcile',authorize=True)
                                    break
                except (StandError,sqlite3.OperationalError) as e:
                    if not _busy(e):raise
                    busy_polls+=1
                phase='idle'
                if index_future is None and len(futures)<cfg['parallel'] and (root/'embedding'/'auto-policy.json').exists() and not stop.is_set():
                    from .stand_live_semantic_auto import index_tick
                    index_future=pool.submit(index_tick,root,stop,index_completed_through)
                if time.monotonic()-last>=30:
                    _event('heartbeat',active_futures=len(futures)+(index_future is not None),publication_failures=publication_failures,worker_failures=worker_failures,prepare_failures=prepare_failures,busy_polls=busy_polls);last=time.monotonic()
                stop.wait(cfg['poll_seconds'])
        _event('stopped')
    except Exception as exc:
        _event('failed_closed',phase=phase,category=_failure_category(exc));raise
    finally:
        if fd is not None:os.close(fd)
def main(argv=None):
    cli=argparse.ArgumentParser(allow_abbrev=False);cli.add_argument('--root',required=True,type=Path);cli.add_argument('--runtime',type=Path)
    sub=cli.add_subparsers(dest='command',required=True)
    p=sub.add_parser('provision');p.add_argument('--approve-live-neuraldeep',action='store_true',required=True)
    for k in ('deadline','timeout','model-calls','tool-calls','poll-seconds','parallel','expires-at-epoch','max-jobs'):p.add_argument('--'+k,type=int,required=True)
    p.add_argument('--max-provider-handoffs',type=int,default=MAX_INT)
    p=sub.add_parser('run');p.add_argument('--approve-live-neuraldeep',action='store_true',required=True)
    sub.add_parser('status');a=cli.parse_args(argv)
    try:
        if a.command=='run':
            stop=Event()
            for sig in (signal.SIGINT,signal.SIGTERM):signal.signal(sig,lambda *_:stop.set())
            run(a.root,a.runtime,stop=stop,authorize=a.approve_live_neuraldeep);return 0
        with RuntimeStand.open(a.root,runtime_binary=a.runtime) as s:
            if a.command=='provision':
                key=sys.stdin.buffer.read(4097);result=provision(s,key,authorize=a.approve_live_neuraldeep,deadline=a.deadline,timeout=a.timeout,model_calls=a.model_calls,tool_calls=a.tool_calls,poll_seconds=a.poll_seconds,parallel=a.parallel,expires_at_epoch=a.expires_at_epoch,max_jobs=a.max_jobs,max_provider_handoffs=a.max_provider_handoffs)
            else:
                cfg=read_config(s);result={'configured':True,'parallel':cfg['parallel'],'queue':OccurrenceQueue(s).status(),'provider_calls_added_by_command':0}
            print(canonical_json(result).decode(),flush=True)
        return 0
    except Exception as exc:
        if a.command=='run':return 1  # run emitted only a closed structured diagnostic.
        # Closed stable reasons only; never raw, provider body or key.
        code=str(exc)
        safe=code if re.fullmatch(r'(?:learning[.]live_service_[a-z_]+|egress[.][a-z_]+|feedback[.][a-z_]+|live_raw[.][a-z_]+|live_parser_queue[.][a-z_]+|stand[.][a-z_]+|learning[.]family_parser_[a-z_]+)',code) else 'live_service.failed_closed'
        print(canonical_json({'error':safe,'error_class':type(exc).__name__}).decode(),flush=True);return 1
if __name__=='__main__':raise SystemExit(main())
