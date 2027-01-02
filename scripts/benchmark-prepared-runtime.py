#!/usr/bin/env python3
"""Local synthetic-only differential benchmark for exact cold/prepared binaries.

Run from the separately reviewed ASA106023 experiment checkout or specify its
absolute --candidate-repo. This reads ONLY its authored synthetic controls.
Never pass real corpus paths, salts, or examples. Does not publish or activate.
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time
from uuid import UUID


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--cold',type=Path,required=True)
    p.add_argument('--prepared',type=Path,required=True)
    p.add_argument('--candidate-repo',type=Path,required=True)
    p.add_argument('--runs',type=int,default=3)
    p.add_argument('--sizes',default='0,1,32,128,256')
    p.add_argument('--baseline-selfcheck',action='store_true',help='allow same binary only to validate harness, not to measure optimization')
    a=p.parse_args();sizes=[int(n) for n in a.sizes.split(',')]
    if not 1<=a.runs<=20 or not sizes or any(n not in (0,1,32,128,256) for n in sizes):p.error('invalid_runs_or_sizes')
    binaries=[a.cold.resolve(strict=True),a.prepared.resolve(strict=True)]
    sha=lambda b:hashlib.sha256(b).hexdigest()
    hashes=[sha(b.read_bytes()) for b in binaries]
    if hashes[0]==hashes[1] and not a.baseline_selfcheck:p.error('identical_binaries_are_not_optimization_proof')
    sys.path.insert(0,str(a.candidate_repo.resolve(strict=True)/'src'))
    from ares_core.asa106023_candidate import candidate_rules,synthetic_controls as new_controls
    from ares_core.corpus_benchmark import synthetic_controls as old_controls
    from ares_core.compiler import compile_bundle,compile_parser_preview
    from ares_core.contracts import canonical_json
    scope={k:str(UUID(int=i,version=4)) for i,k in enumerate(('installation_id','tenant_id','environment_id'),1)}
    old,new=old_controls(scope),new_controls(scope)
    rules=candidate_rules('+00:00',include_existing=True);rule_docs=rules.to_dict()
    bundle=compile_bundle(rules,old+new)
    preview=compile_parser_preview(rule_docs['parsers'],parser_components=rule_docs['parser_components'])
    inspect=compile_parser_preview([x for x in rule_docs['parsers'] if x['codec']=='component-graph'],parser_components=rule_docs['parser_components'])
    def row(control):return {k:control[k] for k in ('raw','source','scope','observation_id')}
    literal,graph=row(old[0]),row(new[0]);early={**graph,'raw':'not-a-frame'};wrong={**graph,'raw':graph['raw'].replace('106023','106999')}
    late={**graph,'raw':graph['raw']+' trailing'};foreign={**graph,'source':'synthetic.foreign'}
    tests={'literal-complete':[literal],'graph-complete':[graph],'graph-early-miss':[early],
           'graph-wrong-family':[wrong],'graph-late-miss':[late],'foreign-source':[foreign],
           'mixed':[literal,graph,early,wrong,late,foreign]}
    local_env={'PATH':os.defpath,'LC_ALL':'C.UTF-8','LANG':'C.UTF-8'}
    def invoke(binary,mode,artifact,values,extra=None):
        cmd=[str(binary),mode,str(artifact)] + ([str(extra)] if extra else [])
        t=time.perf_counter_ns();cp=subprocess.run(cmd,input=canonical_json(values),stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=local_env,timeout=60)
        duration=(time.perf_counter_ns()-t)/1e6
        if cp.returncode:raise RuntimeError('native_command_failed:'+mode)
        return cp.stdout,duration
    def stat(values):return {'median_ms':statistics.median(values),'p95_ms':sorted(values)[math.ceil(.95*len(values))-1]}
    results=[]
    with tempfile.TemporaryDirectory(prefix='ares-prepared-synthetic-') as td:
        d=Path(td);files={}
        for mode,artifact in [('evaluate',bundle),('parse-preview',preview),('inspect-graph',inspect),('controls',old+new)]:
            files[mode]=d/(mode+'.json');files[mode].write_bytes(canonical_json(artifact))
        gates=[]
        for bin in binaries:
            out,_=invoke(bin,'gate',files['evaluate'],[],files['controls']);val=json.loads(out)
            if val['passed'] is not True:raise RuntimeError('synthetic_gate_failed')
            gates.append(sha(out))
        if gates[0]!=gates[1]:raise RuntimeError('gate_output_difference')
        graph_cases={'graph-complete','graph-early-miss','graph-wrong-family','graph-late-miss'}
        for mode in ('parse-preview','evaluate','inspect-graph'):
            for label,pop in tests.items():
                if mode=='inspect-graph' and label not in graph_cases:continue
                for count in sizes:
                    values=[{**pop[i%len(pop)],'observation_id':str(UUID(int=100+i,version=4))} for i in range(count)]
                    timings=[[],[]];expected=None
                    for rep in range(a.runs):
                        # Alternate process order to reduce simple warm-up bias.
                        for b in (range(2) if rep%2==0 else (1,0)):
                            out,t=invoke(binaries[b],mode,files[mode],values)
                            if expected is None:expected=out
                            if out!=expected:raise RuntimeError(f'exact_output_difference:{mode}:{label}:{count}')
                            timings[b].append(t)
                    results.append({'mode':mode,'case':label,'rows':count,'output_bytes':len(expected),'output_sha256':sha(expected),
                        'cold':stat(timings[0]),'prepared':stat(timings[1]),'exact_parity':True})
    print(json.dumps({'format':'ares.prepared-runtime-synthetic-benchmark/1','cold_sha256':hashes[0],
        'prepared_sha256':hashes[1],'baseline_selfcheck':hashes[0]==hashes[1],'observations':'synthetic_controls_only',
        'runs':a.runs,'gate_exact':gates[0]==gates[1],'results':results},indent=2,sort_keys=True))

if __name__=='__main__':main()
