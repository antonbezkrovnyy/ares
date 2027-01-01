#!/usr/bin/env python3
"""Offline analysis of the exact closed K20 public trace schema only.

Never opens the owner-encrypted shards, private manifest, raw events, prompts,
provider response or database. No performance/cap recommendations from N=1.
"""
import argparse,sys
from collections import Counter
from pathlib import Path
from ares_core.contracts import canonical_json,content_digest
from ares_core.coordinated_chain_trace import (INDEX_FILE,PUBLIC_FILE,MAX_INDEX,MAX_PUBLIC,
    validate_public_index,validate_public_shard,_usage,_directory)
from ares_core.research_trace import _read_file


def observed_latency(turns):
    ledger=[r for r in turns if r['state']!='intent']
    ms=sorted(r['provider_ms']for r in ledger if 'provider_ms'in r)
    twice=ms[(len(ms)-1)//2]+ms[len(ms)//2] if ms else None
    median=None if twice is None else str(twice//2)+('.5' if twice%2 else '')
    return {'observed':len(ms),'missing':len(ledger)-len(ms),
            'min_ms':min(ms)if ms else None,'median_ms':median,'max_ms':max(ms)if ms else None}


def observations(turns):
    settled=[r for r in turns if r['state']=='settled']
    actions=Counter(r.get('decision',{}).get('action','unverified')for r in settled)
    receipts=Counter(r.get('receipt','unverified')for r in settled)
    repairs=[r for r in settled if r.get('decision',{}).get('action')=='propose'and r['decision'].get('tool_id','').endswith('.repair')]
    validations=[r for r in settled if r.get('decision',{}).get('tool_id','').endswith(('.test','.evaluate','.profile_check')) and r.get('receipt')=='success']
    return {'settled_actions':dict(sorted(actions.items())),'settled_receipts':dict(sorted(receipts.items())),
            'feedback_actions':actions['report_feedback'],'requirement_proposals':actions['propose_requirement'],
            'deferrals':actions['defer'],'repair_attempts':len(repairs),
            'verified_repair_effects':sum(r.get('receipt')=='success'for r in repairs),
            'validation_observations':{'passed':sum(r.get('summary',{}).get('passed')is True for r in validations),
                'failed':sum(r.get('summary',{}).get('passed')is False for r in validations),
                'unclassified':sum(type(r.get('summary',{}).get('passed'))is not bool for r in validations)},
            'provider_latency':observed_latency(turns)}


def analyze(root):
    root=Path(root);_directory(root);index=_read_file(root/INDEX_FILE,MAX_INDEX);shards={}
    # Only files listed by the closed role/ordinal roster. Never walk a state
    # directory. validate_public_index cross-checks exact identities/digests.
    from ares_core.coordinated_chain_admission import ROLE_ORDER
    if type(index.get('roles'))is not list or len(index['roles'])!=len(ROLE_ORDER):raise ValueError('trace.analysis.index')
    for i,(name,row)in enumerate(zip(ROLE_ORDER,index['roles']),1):
        if row.get('role')!=name or row.get('ordinal')!=i:raise ValueError('trace.analysis.index')
        if row.get('status')=='not_run':continue
        folder=root/f'{i:02d}';_directory(folder)
        shards[name]=validate_public_shard(_read_file(folder/PUBLIC_FILE,MAX_PUBLIC))
    index=validate_public_index(index,shards);rows=[];all_turns=[]
    for r in index['roles']:
        if r['role']not in shards:
            rows.append({'role':r['role'],'status':'not_run','task_id':None,'usage':None,'observations':None});continue
        shard=shards[r['role']];task=shard['task'];turns=task['turns'];all_turns.extend(turns)
        rows.append({'role':r['role'],'status':r['status'],'task_id':shard['task_id'],'domain':shard['domain'],
                     'state':task['state'],'model_decisions':task.get('model_calls'),'tool_invocations':task.get('tool_calls'),
                     'owner_acceptance_digest':r.get('owner_acceptance_digest'),
                     'usage':_usage([shard],index['currency'],index['rows_reconciled']),
                     'observations':observations(turns)})
    return {'format':'ares.synthetic.coordinated-chain.analysis/1','profile':index['profile'],
            'run_id':index['run_id'],'case_id':index['case_id'],'manifest_digest':index['manifest_digest'],
            'trace_index_digest':content_digest(index),'transport':index['transport'],'status':index['status'],
            'planned_roles':len(rows),'accepted_roles':sum(r['status']=='owner_accepted'for r in rows),
            'not_run_roles':sum(r['status']=='not_run'for r in rows),'usage':index['usage'],'observations':observations(all_turns),
            'roles':rows,'inference':'single-preregistered-case-observation-not-model-capability-or-cap-estimate'}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('trace_dir');a=p.parse_args()
    sys.stdout.buffer.write(canonical_json(analyze(a.trace_dir))+b'\n')
