#!/usr/bin/env python3
"""One fixed local evaluation of the train-authored candidate; aggregate only.

Requires the independently reviewed corpus benchmark patch and exact local
verified Rust build. Does not tune, select, activate or edit a candidate.
"""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import time

from ares_core.asa106023_candidate import candidate_rules, synthetic_controls
from ares_core.corpus_benchmark import (
    CISCO, CorpusBenchmarkError, need, read_corpus, group_split, digest_id, input_record,
    sha, cisco_family, native_matches_reference, native_provenance, summary, timing,
    synthetic_controls as existing_controls,
)
from ares_core.asa106100_multimodule_fixture import owner_multimodule_rules
from ares_core.compiler import compile_bundle
from ares_core.domains.pipeline import evaluate
from ares_core.f07_pilot import RustRuntime


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--corpus-repo',type=Path,required=True)
    p.add_argument('--salt-file',type=Path,required=True)
    p.add_argument('--expected-salt-sha256',required=True)
    p.add_argument('--expected-candidate-sha256',required=True)
    p.add_argument('--runtime-bin',type=Path,required=True)
    p.add_argument('--runtime-manifest',type=Path,required=True)
    p.add_argument('--runtime-source-repo',type=Path,required=True)
    p.add_argument('--ares-repo',type=Path,default=Path.cwd())
    a=p.parse_args()
    try:
        from ares_core import asa106023_candidate as candidate
        cand_sha=sha(Path(candidate.__file__).read_bytes());salt=a.salt_file.read_bytes()
        need(cand_sha==a.expected_candidate_sha256,'candidate.source_mismatch')
        need(sha(salt)==a.expected_salt_sha256,'candidate.split_mismatch')
        prov=native_provenance(a.runtime_bin,a.runtime_manifest,a.runtime_source_repo,a.ares_repo)
        rt=RustRuntime(a.runtime_bin,isolated_environment=True)
        scope={k:digest_id(('benchmark-scope:'+k).encode()) for k in ('installation_id','tenant_id','environment_id')}
        controls=existing_controls(scope)+synthetic_controls(scope)
        rules=candidate_rules('+00:00',include_existing=True);bundle=compile_bundle(rules,controls)
        gate=rt.gate(bundle,controls);need(gate.get('passed') is True,'candidate.native_gate_failed')
        # Raw observations are read only *after* freezing SHA and independent native gate.
        rows,_=read_corpus(a.corpus_repo);split,groups=group_split(rows,salt)
        pairs=[(r,s) for r,s in zip(rows,split) if r.source==CISCO]
        inputs=[input_record(r,scope) for r,s in pairs];labels=[s for r,s in pairs]
        fam=[cisco_family(r.raw) for r,s in pairs]
        def py(r):
            start=time.perf_counter();out=[evaluate(r,x['raw'],x['scope'],x['source'],x['observation_id']) for x in inputs]
            return out,timing(time.perf_counter()-start,len(out))
        def native():
            start=time.perf_counter();out=[]
            for i in range(0,len(inputs),128):
                b=rt.evaluate(bundle,inputs[i:i+128]);need(len(b)==len(inputs[i:i+128]),'candidate.denominator');out.extend(b)
            return out,timing(time.perf_counter()-start,len(out))
        def stats(out,t):
            d=summary(out,labels);d['timing']=t;partitions=defaultdict(Counter)
            for r,f,s in zip(out,fam,labels):partitions[f+':'+s][r['outcome']]+=1
            d['family_split_outcomes']={k:dict(v) for k,v in sorted(partitions.items())}
            return d
        baseline,_=py(owner_multimodule_rules('+00:00'))
        unknown,t0=py(candidate_rules(None,include_existing=True))
        conditional,t1=py(rules);rust,t2=native();again,_=native()
        # A new bundle/rules pin must change. Existing semantic output and
        # old rule/lineage pins must not, for every previously complete row.
        def semantic(r):
            if r['event'] is None:return r
            return {**r,'event':{k:v for k,v in r['event'].items() if k!='rules_digest'}}
        baseline_complete=[(b,c) for b,c in zip(baseline,conditional) if b['outcome']=='complete']
        preserved=sum(semantic(b)==semantic(c) for b,c in baseline_complete)
        parity=sum(native_matches_reference(n,c,bundle['manifest']['bundle_id']) for n,c in zip(rust,conditional))
        replay=sum(n==r for n,r in zip(rust,again))
        report={'format':'ares.asa106023.candidate-benchmark/1','candidate_source_sha256':cand_sha,'split':groups,
                'profile':'observerless TCP/UDP; named ACL and opaque evidence; no invented observer/hit count',
                'timestamp_assumption':'+00:00 conditional; actual source offset unknown',
                'labels':'ungraded coverage, no independent real-input oracle; no tuning on holdout',
                'native_provenance':prov,'bundle_id':bundle['manifest']['bundle_id'],'synthetic_controls':len(controls),
                'native_gate_passed':True,'raw_output':False,'external_model_calls':0,
                'previous_complete_preserved':preserved,'previous_complete_total':len(baseline_complete),
                'native_reference_parity':parity,'native_exact_replay':replay,
                'unknown_offset_reference':stats(unknown,t0),'conditional_reference':stats(conditional,t1),
                'conditional_native':stats(rust,t2)}
        need(preserved==len(baseline_complete),'candidate.regression')
        need(parity==len(inputs) and replay==len(inputs),'candidate.native_parity_replay')
    except Exception as e:
        p.exit(2,'Candidate benchmark failed: '+(str(e) if isinstance(e,CorpusBenchmarkError) else type(e).__name__)+'\n')
    print(json.dumps(report,indent=2,sort_keys=True))


if __name__=='__main__':main()
