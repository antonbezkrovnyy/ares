#!/usr/bin/env python3
"""Runner-local allowlist for one synthetic parser CI result, never raw state."""
from __future__ import annotations
import argparse,os,stat
from pathlib import Path
from ares_core.contracts import canonical_json,load_json,MAX_WIRE_BYTES
from ares_core.research_trace import _decoded

FINGERPRINT='54de12756cef3e165c9370800ecd7a2178965953abd7baa2ef75fc5bddb0fc36'
AAD={'version':'ares.synthetic.research.trace/3','profile':'ares.cisco.owner-only/1'}
FIELDS={'state','possible_handoffs','model_calls_recorded','tool_calls_recorded','validation_passed',
        'blind_passed','encrypted_owner_trace','publication','activation','provider_calls_recorded',
        'settled_calls','unsettled_calls','feedback_count','peer_regression_passed'}
FALSE_FIELDS={'publication','activation'}
BOOL_FIELDS={'validation_passed','blind_passed','encrypted_owner_trace','peer_regression_passed'}
CAPS={'possible_handoffs':120,'provider_calls_recorded':120,'settled_calls':120,'unsettled_calls':120}
NULLABLE={'model_calls_recorded':120,'tool_calls_recorded':240,'feedback_count':240}

def need(ok):
    if not ok:raise ValueError('cisco_ci.artifact_invalid')

def checked_aggregate(value):
    if value=={'state':'failed_closed'}:return value
    need(type(value) is dict and set(value)==FIELDS and value['state'] in {'staged','blocked','needs_reconcile'})
    for k in FALSE_FIELDS:need(value[k] is False)
    for k in BOOL_FIELDS:need(type(value[k]) is bool)
    for k,cap in CAPS.items():need(type(value[k]) is int and 0<=value[k]<=cap)
    for k,cap in NULLABLE.items():need(value[k] is None or type(value[k]) is int and 0<=value[k]<=cap)
    need(value['possible_handoffs']<=value['provider_calls_recorded']
         and value['settled_calls']+value['unsettled_calls']<=value['provider_calls_recorded'])
    if value['state']=='staged':
        need(all(value[k] for k in ('validation_passed','blind_passed','peer_regression_passed','encrypted_owner_trace'))
             and value['unsettled_calls']==0)
    return value

def _read_private(path,maximum):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and st.st_nlink==1 and not st.st_mode&0o077
             and 0<st.st_size<=maximum)
        data=f.read(maximum+1);need(len(data)==st.st_size)
        return load_json(data)

def checked_encrypted(path,fingerprint=FINGERPRINT):
    # Static AAD and recipient; validates only the envelope, never decrypts
    # or exposes its payload. Owner decryption authenticates encrypted data.
    data=_read_private(path,MAX_WIRE_BYTES)
    _decoded(data,AAD,fingerprint)
    return data

def prepare(aggregate,encrypted,destination,*,fingerprint=FINGERPRINT):
    destination=Path(destination);st=destination.parent.lstat()
    need(stat.S_ISDIR(st.st_mode) and st.st_uid==os.getuid()
         and not destination.parent.is_symlink())
    # New export directory contains only two exact allowlisted files.
    destination.mkdir(mode=0o700)
    def write(name,data):
        fd=os.open(destination/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as f:f.write(canonical_json(data));f.flush();os.fsync(f.fileno())
    valid=True
    try:summary=checked_aggregate(_read_private(aggregate,65536))
    except Exception:summary=None;valid=False
    trace=None
    path=Path(encrypted)
    if path.exists() or path.is_symlink():
        try:trace=checked_encrypted(path,fingerprint)
        except Exception:valid=False
    if summary is None or bool(summary.get('encrypted_owner_trace'))!=(trace is not None):valid=False
    if not valid:
        # Fail closed but retain an independently shape-validated encrypted
        # envelope for owner reconciliation if available. Never invent zero
        # calls or the possibility of safely re-dispatching.
        summary={'state':'unverified','accounting':'unknown','encrypted_owner_trace':trace is not None,
                 're_dispatch':'owner_reconciliation_required'}
    if trace is not None:write('owner-only.enc.json',trace)
    write('aggregate.json',summary)
    return valid

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False);p.add_argument('--aggregate',type=Path,required=True)
    p.add_argument('--encrypted',type=Path,required=True);p.add_argument('--destination',type=Path,required=True);a=p.parse_args(argv)
    # No provider secret belongs in this separate artifact-only step.
    if any(k in os.environ for k in ('PARSER_AI_API_KEY','PARSER_AI_BASE_URL','PARSER_AI_MODEL','ARES_MODEL_API_KEY')):
        print('Artifact preparation unavailable.');return 1
    try:ok=prepare(a.aggregate,a.encrypted,a.destination)
    except Exception:
        print('Artifact preparation unavailable; accounting may be uncertain.');return 1
    print('Only closed aggregate and optional validated encrypted owner envelope prepared.')
    return 0 if ok else 1
if __name__=='__main__':raise SystemExit(main())
