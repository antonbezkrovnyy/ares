"""Reproducible local A73 experiment; no production throughput claims.

Run PYTHONPATH=src:tests python scripts/benchmark-candidate-index.py.
The workload is synthetic and deterministic. No input text is written to output.
"""
from collections import Counter
from statistics import median
from time import perf_counter_ns, process_time_ns
import json
import platform

from ares_core.domains.candidate_index import IndexedParser,IndexLimits
from ares_core.domains.rules import RuleSet
from ares_core.domains.examples import SOURCE,baseline_rules
from test_candidate_index import fixture,workloads,template


def workload(name):
    if name=="overlap":
        d=baseline_rules().to_dict()
        for i in range(31):d["parsers"].append(template(f"dense.{i}","MATCH|",";"))
        rows=["MATCH|payload;" if i%2==0 else "MATCH|payload"+str(i)+";" for i in range(256)]
        return d,rows
    d,valid=fixture(graph=name=="mixed-graph")
    return d,workloads(valid,n=207)


def timed(host,rows,indexed):
    outcome=Counter();counts=Counter();start=perf_counter_ns();cpu=process_time_ns()
    results=[]
    for raw in rows:
        result,m=host.observe(raw,SOURCE,indexed=indexed);outcome[result["outcome"]]+=1
        counts["evaluated"]+=m["evaluated_count"];counts["source_total"]+=m["source_count"]
        counts["index_used"]+=int(m["used_index"]);results.append(result)
    return {"elapsed_ms":(perf_counter_ns()-start)/1e6,"cpu_ms":(process_time_ns()-cpu)/1e6,
            "counts":dict(counts),"outcomes":dict(outcome)},results


def main():
    limits=IndexLimits(16384,65536,4096,32)
    report={"format":"ares.experiment.candidate-index/1","scope":"synthetic-local-reference-only",
            "python":platform.python_version(),"rounds":3,"limits":vars(limits),"cases":{}}
    for name in ("legacy-varied","mixed-graph","overlap"):
        data,rows=workload(name);rules=RuleSet.from_dict(data);strategies={}
        for strategy in ("trie","aho","hybrid"):
            t=perf_counter_ns();host=IndexedParser(rules,limits=limits,strategy=strategy);build=(perf_counter_ns()-t)/1e6
            # One unmeasured full/index warmup verifies exact output before timing.
            _,expected=timed(host,rows,False);_,actual=timed(host,rows,True);assert actual==expected
            full=[];indexed=[]
            for i in range(3):
                if i%2:
                    o,v=timed(host,rows,True);b,w=timed(host,rows,False)
                else:
                    b,w=timed(host,rows,False);o,v=timed(host,rows,True)
                assert v==w==expected
                full.append(b);indexed.append(o)
            f=full[0]["counts"]["evaluated"];ix=indexed[0]["counts"]["evaluated"]
            strategies[strategy]={"build_ms":round(build,3),"index":host.statistics(),"full_calls":f,
                "indexed_calls":ix,"reduction_pct":round(100*(1-ix/f),2)if f else 0,
                "full_wall_ms":[round(x["elapsed_ms"],3)for x in full],
                "indexed_wall_ms":[round(x["elapsed_ms"],3)for x in indexed],
                "full_cpu_ms":[round(x["cpu_ms"],3)for x in full],
                "indexed_cpu_ms":[round(x["cpu_ms"],3)for x in indexed],
                "full_median_wall_ms":round(median(x["elapsed_ms"]for x in full),3),
                "indexed_median_wall_ms":round(median(x["elapsed_ms"]for x in indexed),3),
                "all_outcomes_equal":True,"outcomes":full[0]["outcomes"]}
        report["cases"][name]={"rows":len(rows),"rules":len(data["parsers"]),"strategies":strategies}
    print(json.dumps(report,indent=2,sort_keys=True))

if __name__=="__main__":main()
