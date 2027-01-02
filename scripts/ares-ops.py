#!/usr/bin/env python3
"""Read-only local VPS operations; no Compose lifecycle commands or credentials."""
import argparse,json,os,re,stat,subprocess,sys
from pathlib import Path

SERVICES=('nats','vector','ingress','dashboard','snapshot-anchor','worker','k01-db','k01-setup','k01-research','temporal-db','temporal-bootstrap','temporal-schema','temporal','temporal-namespace','stand-control','live-parser')
STATES=('created','restarting','running','removing','paused','exited','dead')
ID=re.compile(r'[0-9a-f]{12,64}')
EVENT_FIELDS={'ready':('parallel',),'heartbeat':('active_futures','publication_failures','worker_failures','prepare_failures','busy_polls'),'failed_closed':('phase','category'),'stopped':()}
FORMAT='ares.live-parser.ops/1'
PHASES=('startup','open','candidate_read','publish','future_readback','queue_scan','prepare','idle')
ERRORS=('sqlite_busy','sqlite_operational','private_file','private_directory','invalid_config','lock_busy','filesystem','failed_closed')

METRICS={
    'observed_unixtime_seconds','runtime_available','runtime_accepted_observations','runtime_accepted_duplicate_deliveries','runtime_accepted_deliveries','runtime_attempts','runtime_replay_attempts','runtime_last_received_age_seconds','runtime_last_completed_age_seconds',
    'runtime_retirement_accepted_lifetime','runtime_retirement_retired_complete','runtime_retirement_duplicate_deliveries_lifetime','runtime_retirement_tombstones','runtime_horizon_stale_delivery_attempts','runtime_horizon_expired_v2_tombstones',
    'runtime_buffer_physically_retained_count','runtime_buffer_physically_retained_bytes','runtime_buffer_expired_unswept_count','runtime_buffer_recoverable_by_retention_count','runtime_buffer_oldest_recoverable_age_seconds',
    'runtime_backlog_recorded_received_pending','runtime_backlog_processable_by_retention','runtime_backlog_oldest_processable_age_seconds','live_metadata_available','live_configured','live_policy_queue_policy_revoked','live_policy_queue_policy_expires_at_epoch','live_capacity_jobs','live_capacity_parallel','live_queue_expired_skipped','live_queue_enqueued','live_queue_capacity_blocked','accounting_available','feedback_available','feedback_failure_journal_entries','feedback_unconsumed_failure_journal_entries','model_calls','model_unsettled_calls','model_known_settled_input_tokens','model_known_settled_output_tokens','model_accounting_complete','parser_preview_available'
}
# "model_calls" scalar and labelled series must have distinct names in Prometheus.
LABEL_STATES={
    'runtime_outcomes':('received','complete','unknown_format','ambiguous_parser','parser_error','normalization_error','taxonomy_error','missing_capability','invalid','incomplete','runtime_failure','lost','other'),
    'runtime_input_availability':('retained','released_complete','expired','evicted','rejected_size','rejected_encoding','other'),
    'live_jobs':('queued','claimed','expired','revoked','blocked','needs_reconcile','staged'),
    'live_candidates':('intent','prepared','started','staged','blocked','needs_reconcile'),
    'live_publications':('provisional_published','reused_existing_lexical','blocked_conflict','blocked_not_eligible'),
    'feedback_occurrences':('resolved','blocked','awaiting_plan','open','other'),
    'model_calls_by_state':('reserved','dispatched','unknown','settled','released','other'),
    'parser_preview_attempts':('pending','baseline_mismatch','not_retained','unique_match','unknown_format','ambiguous_parser','parser_error','preview_failed','not_evaluated')
}
def metric_samples(raw):
    # Reject anything outside the exact finite exporter vocabulary; never echo
    # a failed command, arbitrary text, labels, or stderr.
    out=[];seen=set();types=set()
    for line in raw.splitlines():
        if line.startswith('# TYPE '):
            match=re.fullmatch(r'# TYPE ares_ops_([a-z0-9_]+) gauge',line)
            need(match is not None and (match[1] in METRICS or match[1] in LABEL_STATES) and match[1] not in types);types.add(match[1]);out.append(line);continue
        match=re.fullmatch(r'ares_ops_([a-z0-9_]+)(?:\{state="([a-z_]+)"\})? ([0-9]{1,16})',line)
        need(match is not None and int(match[3])<2**53)
        name,label=match[1],match[2]
        need((label is None and name in METRICS) or (label is not None and label in LABEL_STATES.get(name,())))
        key=(name,label);need(key not in seen);seen.add(key);out.append(line)
    need(('observed_unixtime_seconds',None) in seen)
    return out
def container_metrics(report):
    rows=['# TYPE ares_ops_service_state gauge','# TYPE ares_ops_service_running gauge','# TYPE ares_ops_service_restart_count gauge','# TYPE ares_ops_service_exit_code gauge']
    for service,v in report.items():
        need(service in SERVICES)
        st=v['state'];need(st in (*STATES,'absent','ambiguous','unavailable'))
        rows.append(f'ares_ops_service_state{{service="{service}",state="{st}"}} 1')
        if type(v.get('running')) is bool:rows.append(f'ares_ops_service_running{{service="{service}"}} {int(v["running"])}')
        for k in ('restart_count','exit_code'):
            value=v.get(k)
            if type(value) is int and 0<=value<2**53:rows.append(f'ares_ops_service_{k}{{service="{service}"}} {value}')
    return rows

class OpsError(ValueError):pass
def need(ok):
    if not ok:raise OpsError('ops.unavailable')
def project(root):
    root=Path(root);need(root.is_absolute());st=root.lstat()
    need(stat.S_ISDIR(st.st_mode) and not st.st_mode&0o077 and st.st_uid==os.geteuid())
    fd=os.open(root/'stand.env',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno());need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_size<=512 and not st.st_mode&0o077 and st.st_uid==os.geteuid())
        first=f.readline(80)
    match=re.fullmatch(rb'ARES_STAND_PROJECT=(ares-stand-[0-9a-f]{16})\n',first);need(match is not None)
    return match.group(1).decode('ascii')
def docker(*args,timeout=30,logs=False):
    allow={'PATH','HOME','USER','LOGNAME','LANG','LC_ALL','DOCKER_CONFIG','XDG_RUNTIME_DIR'}
    env={k:v for k,v in os.environ.items() if k in allow}
    result=subprocess.run(['docker','--host','unix:///var/run/docker.sock',*args],env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT if logs else subprocess.DEVNULL,timeout=timeout,check=False)
    need(result.returncode==0 and len(result.stdout)<=8*1024*1024)
    return result.stdout.decode('utf-8','strict')
def containers(proj):
    out=docker('ps','-a','--filter','label=com.docker.compose.project='+proj,'--format','{{.ID}}\t{{.Label "com.docker.compose.service"}}')
    result={k:[] for k in SERVICES}
    for line in out.splitlines():
        bits=line.split('\t');need(len(bits)==2 and ID.fullmatch(bits[0]))
        if bits[1] in result:result[bits[1]].append(bits[0])
    return result
def inspect_state(cid):
    need(ID.fullmatch(cid));parts=docker('inspect','--format','{{.State.Status}} {{.State.Running}} {{.State.Restarting}} {{.State.ExitCode}} {{.RestartCount}}',cid).strip().split()
    need(len(parts)==5 and parts[0] in STATES and parts[1] in ('true','false') and parts[2] in ('true','false') and all(re.fullmatch(r'[0-9]{1,12}',x) for x in parts[3:]))
    return {'state':parts[0],'running':parts[0]=='running' and parts[1]=='true' and parts[2]=='false','exit_code':int(parts[3]),'restart_count':int(parts[4])}
def statuses(ids):
    result={}
    for service,rows in ids.items():
        if not rows:result[service]={'state':'absent','running':False}
        elif len(rows)!=1:result[service]={'state':'ambiguous','running':False}
        else:
            try:result[service]=inspect_state(rows[0])
            except (OpsError,OSError,ValueError,subprocess.SubprocessError):result[service]={'state':'unavailable','running':None}
    return result
def safe_logs(raw):
    result=[]
    for line in raw.splitlines():
        if len(line)>2048:continue
        try:v=json.loads(line)
        except (ValueError,TypeError):continue
        if type(v) is not dict or v.get('format')!=FORMAT or type(v.get('event')) is not str or v.get('event') not in EVENT_FIELDS:continue
        keys=EVENT_FIELDS[v['event']]
        if set(v)!={'format','event','at_epoch',*keys} or not all(v[k] in PHASES if k=='phase' else v[k] in ERRORS if k=='category' else type(v[k]) is int and 0<=v[k]<2**53 for k in ('at_epoch',*keys)):continue
        result.append(v)
    return result
def main(argv=None):
    p=argparse.ArgumentParser(allow_abbrev=False);p.add_argument('action',choices=('status','results','logs','metrics'));p.add_argument('root',type=Path);p.add_argument('--limit',type=int,default=20);a=p.parse_args(argv)
    try:
        need(1<=a.limit<=100);ids=containers(project(a.root))
        if a.action=='status':out={'services':statuses(ids),'service_status_not_health_proof':True}
        elif a.action=='metrics':
            lines=container_metrics(statuses(ids));reachable=False
            try:
                need(len(ids['dashboard'])==1 and inspect_state(ids['dashboard'][0])['running'])
                raw=docker('exec',ids['dashboard'][0],'python','-m','ares_core.stand_ops_metrics','--root','/var/lib/ares',timeout=30)
                lines.extend(metric_samples(raw));reachable=True
            except (OpsError,OSError,ValueError,TypeError,subprocess.SubprocessError):pass
            lines.extend(['# TYPE ares_ops_exporter_reachable gauge','ares_ops_exporter_reachable '+str(int(reachable))])
            print('\n'.join(lines));return 0
        elif a.action=='logs':
            need(len(ids['live-parser'])==1)
            raw=docker('logs','--tail',str(a.limit),ids['live-parser'][0],logs=True)
            out={'service':'live-parser','events':safe_logs(raw),'unsanitized_lines_omitted':True}
        else:
            need(len(ids['dashboard'])==1 and inspect_state(ids['dashboard'][0])['running'])
            # Existing dashboard service has the already mounted read-only runtime-state.
            raw=docker('exec',ids['dashboard'][0],'python','-m','ares_core.stand_live_inspect','--root','/var/lib/ares','--limit',str(a.limit),timeout=30)
            out=json.loads(raw);need(type(out) is dict and type(out.get('available')) is bool)
        print(json.dumps(out,sort_keys=True));return 0
    except (OpsError,OSError,ValueError,TypeError,subprocess.SubprocessError):print('{"available":false,"reason":"ops.unavailable"}');return 1
if __name__=='__main__':raise SystemExit(main())
