"""A73 differential controls for explicitly opt-in source candidate selection."""
from copy import deepcopy
from random import Random
import json
import unittest

from ares_core.domains.candidate_index import CandidateIndex, IndexedParser, IndexLimits, _Automaton
from ares_core.domains.examples import baseline_rules,baseline_record,demo_rules,SOURCE
from ares_core.domains.pipeline import parse
from ares_core.domains.rules import RuleSet, ref
from test_parser_graph_kernel import fixture as graph_fixture

LIMITS=IndexLimits(max_states=16384,max_pattern_bytes=65536,max_scan_bytes=4096,max_json_pins=32)
STRATEGIES=("trie","aho","hybrid")


def cap(k,required=True):return {"name":k,"key":k,"required":required}
def parser(id,codec,captures,**data):
    return {"format":"ares.parser/1.0.0","id":id,"version":"1.0.0","source":SOURCE,"capture_schema":"1.0.0",
            "codec":codec,"max_bytes":4096,"discriminators":{},"captures":captures,**data}

def template(id,prefix,suffix):
    return parser(id,"literal-template",[cap("value")],template={"parts":[{"literal":prefix,"key":"value","mode":"token","words":1}],"suffix":suffix})


def fixture(*,graph=False,overlap=False,resource=False):
    data=baseline_rules().to_dict();valid=[baseline_record()];rules=data["parsers"]
    for i in range(14 if graph else 15):
        rules.append(template(f"prefix.{i}",f"F{i:02d}|",";"));valid.append(f"F{i:02d}|data;")
    for i in range(6):
        rules.append(template(f"suffix.{i}","",f"|TAIL{i:02d}"));valid.append(f"data|TAIL{i:02d}")
    for i in range(5):
        key=f"k{i}";rules.append(parser(f"ordered.{i}","ordered-kv",[cap("head"),cap(key)]));valid.append(f"head {key}=value")
    for i in range(5):
        rules.append(parser(f"json.{i}","json-object",[cap("value")],discriminators={"kind":f"j{i}"}))
        valid.append(json.dumps({"kind":f"j{i}","value":"☀"},separators=(",",":")))
    if graph:
        r,defs=graph_fixture();r["source"]=SOURCE;rules.append(r);data["parser_components"]=defs
        valid.append('IN:{"family":"invoice","data":"paper,07"}')
    if overlap:
        duplicate=deepcopy(rules[1]);duplicate["id"]="overlap";rules[-2 if graph else -1]=duplicate
    if resource:
        small=template("tiny","Z|","");small["max_bytes"]=3;rules[-2 if graph else -1]=small
    return data,valid

def workloads(valid,seed=1729,n=160):
    rng=Random(seed)
    records=list(valid)+["unknown-data","",'{ "kind":"\\u006a0","value":"x" }','{"kind":"j0","kind":"j0","value":"x"}',
                         '{"kind":"j0","value":{"nested":true}}',"F00|x;trailing","head k0=x extra",
                         "head\tk0=x","F00|a☀;","data|TAIL00tail","IN:{}",'IN:{"family":"invoice","data":"p,7,extra"}',
                         "x"*4097,"\ud800","head k0=", '{"kind":"j0","value":null}', '{"kind":"j0","value":1}']
    alphabet=" ab0=|;{}\n\t☀"
    for _ in range(n):
        r=rng.choice(valid);k=rng.randrange(len(r)+1);mode=rng.randrange(4)
        if mode==0:r=r[:k]
        elif mode==1:r=r[:k]+rng.choice(alphabet)+r[k:]
        elif mode==2:r=r[:k]+r[k+1:]
        else:r=r+rng.choice(alphabet)
        records.append(r)
    return records

class CandidateTests(unittest.TestCase):
    def test_full_differential_mixed_and_legacy_all_strategies(self):
        for graph in (False,True):
            data,valid=fixture(graph=graph);rs=RuleSet.from_dict(data)
            records=workloads(valid,n=80)
            expected=[parse(rs,raw,SOURCE)for raw in records]
            for strategy in STRATEGIES:
                indexed=IndexedParser(rs,limits=LIMITS,strategy=strategy)
                reductions=0
                for i,raw in enumerate(records):
                    with self.subTest(graph=graph,strategy=strategy,case=i):
                        actual,m=indexed.observe(raw,SOURCE)
                        self.assertEqual(actual,expected[i])
                        self.assertLessEqual(m["evaluated_count"],m["source_count"])
                        reductions+=m["source_count"]-m["evaluated_count"]
                self.assertGreater(reductions,0)
    def test_ambiguity_and_resource_candidates_not_pruned(self):
        for overlap,resource in ((True,False),(False,True)):
            data,valid=fixture(overlap=overlap,resource=resource)
            for reverse in (False,True):
                source=deepcopy(data);source["parsers"] = list(reversed(source["parsers"])) if reverse else source["parsers"]
                rs=RuleSet.from_dict(source)
                for strategy in STRATEGIES:
                    indexed=IndexedParser(rs,limits=LIMITS,strategy=strategy)
                    out,m=indexed.observe("F00|data;",SOURCE)
                    self.assertEqual(out,parse(rs,"F00|data;",SOURCE))
                    self.assertEqual(out["outcome"],"parser_error"if resource else "ambiguous_parser")
                    if resource:
                        self.assertEqual(out["diagnostics"],["parser.resource"])
                        self.assertGreaterEqual(m["evaluated_count"],2)
                    else:self.assertEqual([x["id"]for x in out["matched_parsers"]],["overlap","prefix.0"])
    def test_graph_error_retained_even_when_necessary_literal_absent(self):
        data,valid=fixture(graph=True)
        g=data["parsers"][-1];g["execution_limits"]["max_work"]=1
        rs=RuleSet.from_dict(data)
        for strategy in STRATEGIES:
            host=IndexedParser(rs,limits=LIMITS,strategy=strategy)
            actual,m=host.observe("F00|data;",SOURCE)
            self.assertEqual(actual,parse(rs,"F00|data;",SOURCE))
            self.assertEqual(actual["outcome"],"parser_error")
            self.assertEqual(actual["diagnostics"],["parser.graph.resource.work"])
            self.assertEqual(actual["matched_parsers"],[ref(data["parsers"][1])])
    def test_json_decoded_escaped_and_decode_diagnostic(self):
        rs=demo_rules();host=IndexedParser(rs,limits=LIMITS)
        for raw in ('{"kind":"document_\\u0061ccess","timestamp":"x","op":"read","object":"o","bytes":"1"}',
                    '{"kind":"document_access","kind":"document_access"}',"{not json}","[]","0",'{"kind":false}'):
            out,_=host.observe(raw,SOURCE);self.assertEqual(out,parse(rs,raw,SOURCE))
        self.assertEqual(host.observe("{not json}",SOURCE)[0]["diagnostics"],["parser.decode"])
    def test_source_scope_bounds_and_degraded_full_scan(self):
        data,valid=fixture(graph=True)
        other=deepcopy(data["parsers"][1]);other.update(id="other",source="other.source")
        data["parsers"][-2]=other;rs=RuleSet.from_dict(data)
        for limits in (IndexLimits(1,1,4096,1),IndexLimits(16384,65536,2,32)):
            host=IndexedParser(rs,limits=limits)
            for src,raw in ((SOURCE,"F00|data;"),("other.source","F00|data;"),("missing.source","F00|data;"),(SOURCE,"x"*4097),(SOURCE,"\ud800")):
                out,m=host.observe(raw,src)
                self.assertEqual(out,parse(rs,raw,src))
                self.assertFalse(m["used_index"])
                if len(raw)<4097 and raw!="\ud800":self.assertEqual(m["source_count"],m["evaluated_count"])
    def test_no_mandatory_literal_and_optional_captures_remain_candidates(self):
        data=baseline_rules().to_dict()
        data["parsers"].extend([template("no.literal","",""),parser("bare","ordered-kv",[cap("head")]),
            parser("optional.kv","ordered-kv",[cap("head"),cap("maybe",False)]),
            parser("json.multiple","json-object",[cap("value")],discriminators={"kind":"x","tenant":"a"})])
        rs=RuleSet.from_dict(data)
        for strategy in STRATEGIES:
            host=IndexedParser(rs,limits=LIMITS,strategy=strategy)
            for raw in ("single","single maybe=value",'{"kind":"x","tenant":"b","value":"x"}',
                        r'{"\u006bind":"x","tenant":"a","value":"x"}'):
                actual,m=host.observe(raw,SOURCE)
                self.assertEqual(actual,parse(rs,raw,SOURCE))
                self.assertGreaterEqual(m["evaluated_count"],3)
                if chr(92)+"u006b" in raw:self.assertIn("json.multiple",[p["id"] for p in actual["matched_parsers"]])
            actual,_=host.observe("single",SOURCE)
            self.assertEqual(actual["outcome"],"ambiguous_parser")
            self.assertEqual([p["id"]for p in actual["matched_parsers"]],["bare","no.literal","optional.kv"])

    def test_automaton_overlap_and_required_proof_property(self):
        ac=_Automaton([(b"aba",1),(b"ba",2),(b"ab",4),(b"baba",8)],100,aho=True)
        self.assertEqual(ac.find(b"xababax"),15)
        trie=_Automaton([(b"a",1),(b"ab",2),(b"x",4)],100,aho=False)
        self.assertEqual(trie.find(b"abc"),3);self.assertEqual(trie.find(b"xa"),4)
        data,valid=fixture();rs=RuleSet.from_dict(data);index=CandidateIndex(rs.to_dict()["parsers"],limits=LIMITS)
        raw="F00|data;|TAIL00"
        selected=index.select(raw.encode(),SOURCE,None)
        self.assertIn(1,selected.positions) # Extra suffix never erases a proven prefix candidate.
        self.assertIn(16,selected.positions)

if __name__=="__main__":unittest.main()
