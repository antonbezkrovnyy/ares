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
    p=argparse.ArgumentParser(allow_abbrev=False);p.add_argument('action',choices=('status','results','logs'));p.add_argument('root',type=Path);p.add_argument('--limit',type=int,default=20);a=p.parse_args(argv)
    try:
        need(1<=a.limit<=100);ids=containers(project(a.root))
        if a.action=='status':out={'services':statuses(ids),'service_status_not_health_proof':True}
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
