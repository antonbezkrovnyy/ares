"""Synthetic independent graph controls; native test is opt-in exact executable."""
import json, os, unittest
from copy import deepcopy
from pathlib import Path

from ares_core.compiler import compile_bundle, compile_parser_preview, validate_bundle, validate_bundle_examples
from ares_core.contracts import canonical_json, content_digest
from ares_core.domains.examples import baseline_rules, baseline_examples, demo_rules, demo_scope
from ares_core.domains.rules import RuleSet, DomainError, ref
from ares_core.domains.pipeline import evaluate
from ares_core.domains.parser_graph import graph_program, GraphLimits
from dataclasses import asdict
from ares_core.f07_pilot import RustRuntime
from test_parser_graph_kernel import fixture as component_fixture, definition, LIMITS

ROOT=Path(__file__).resolve().parents[1]

def fixture():
    r,defs=component_fixture()
    data=baseline_rules().to_dict();examples=baseline_examples()
    d=demo_rules().to_dict();p,n,t=[d[k][0] for k in ("parsers","normalizers","taxonomies")]
    p.update({"id":"graph.document","source":"synthetic.graph","format":r["format"],"codec":r["codec"],"discriminators":{},
              "execution_limits":r["execution_limits"],"graph":r["graph"]})
    p["graph"]["layers"][2]["operation"]["columns"]=["user","object","bytes"]
    p["graph"]["exports"]=[{"key":k,"layer":layer,"pointer":"/"+k}
       for k,layer in (("bytes","csv"),("object","csv"),("op","json"),("timestamp","json"),("user","csv"))]
    n["id"]="graph.norm";n["parser"]=ref(p);t["id"]="graph.tax";t["normalization"]=ref(n)
    data["parsers"].append(p);data["normalizers"].append(n);data["taxonomies"].append(t);data["parser_components"]=defs
    def caps(bytes,op):
        vals={"timestamp":"2026-03-10T11:15:00+01:00","op":op,"user":"demo-7","object":"doc-12","bytes":bytes}
        return {k:{"state":"present","path":"graph:"+("json" if k in ("op","timestamp") else "csv")+"/"+k,"value":v} for k,v in vals.items()}
    lineage={}
    for dest,k,operation in (("core.class","op","enum"),("core.action","op","enum"),("core.event_time","timestamp","utc-timestamp"),
                              ("core.subject","user","nonempty-string"),("core.object","object","nonempty-string"),("module.size","bytes","uint-bytes")):
        lineage[dest]={"capture":k,"path":"graph:"+("json" if k in ("op","timestamp") else "csv")+"/"+k,"operation":operation}
    def good(size):
        return {"outcome":"complete","diagnostics":[],"core":{"class":"document.read","event_time":"2026-03-10T10:15:00Z","action":"read","subject":"demo-7","object":"doc-12"},
            "modules":[{"id":"document","version":"1.0.0","fields":{"size":int(size)}}],"lineage":lineage,"parser_captures":caps(size,"read")}
    rows=[("positive","2048","read","invoice",good("2048")),("boundary","0","read","invoice",good("0")),
          ("negative","2048","read",True,{"outcome":"unknown_format","diagnostics":["parser.no_match"]}),
          ("negative","bad","read","invoice",{"outcome":"normalization_error","diagnostics":["normalization.size_bytes.invalid"],"parser_captures":caps("bad","read")}),
          ("negative","2048","list","invoice",{"outcome":"taxonomy_error","diagnostics":["taxonomy.no_class"],"parser_captures":caps("2048","list")})]
    for i,(cat,size,op,family,expected) in enumerate(rows,1):
        raw="IN:"+json.dumps({"family":family,"timestamp":"2026-03-10T11:15:00+01:00","op":op,"data":"demo-7,doc-12,"+size},separators=(",",":"))
        examples.append({"id":"graph-"+str(i),"category":cat,"raw":raw,"source":p["source"],"scope":demo_scope(),
                         "observation_id":"00000000-0000-4000-8000-"+f"{i+900:012x}","expected":expected})
    return data,examples


class GraphIR(unittest.TestCase):
    def test_exact_graph_source_ir_gate_and_legacy(self):
        data,examples=fixture();rules=RuleSet.from_dict(data);bundle=compile_bundle(rules,examples)
        self.assertEqual(bundle["manifest"]["extensions"]["parser"],"1.2.0")
        self.assertTrue(validate_bundle_examples(bundle,examples)["passed"])
        self.assertEqual(bundle["manifest"]["validator_version"],"1.2.0")
        self.assertEqual(bundle["manifest"]["output_schema"],"1.0.0")
        self.assertEqual(compile_parser_preview([data["parsers"][-1]],parser_components=data["parser_components"])["parser_extension"],"1.2.0")
        changed=deepcopy(bundle);changed["artifact"]["parser_components"][0]["description"]="tampered"
        changed["manifest"]["artifact_digest"]=content_digest(changed["artifact"])
        changed["manifest"]["bundle_id"]=content_digest({k:v for k,v in changed["manifest"].items() if k!="bundle_id"})
        with self.assertRaises(DomainError):validate_bundle(changed)
        stripped=deepcopy(examples);stripped[-1]["expected"].pop("parser_captures")
        with self.assertRaises(DomainError):compile_bundle(rules,stripped)
        for ex in baseline_examples():self.assertEqual(evaluate(rules,ex["raw"],ex["scope"],ex["source"],ex["observation_id"])["outcome"],ex["expected"]["outcome"])
    def test_structural_serialization_and_frozen_fixtures(self):
        from jsonschema import Draft202012Validator
        data,examples=fixture();rules=RuleSet.from_dict(data);bundle=compile_bundle(rules,examples)
        for file,value in (("schemas/f05/rules.schema.json",data),("schemas/f07/ir.bundle.schema.json",bundle),
                           ("schemas/f07/ir.parser-preview.schema.json",compile_parser_preview([data["parsers"][-1]],parser_components=data["parser_components"]))):
            validator=Draft202012Validator(json.loads((ROOT/file).read_text()));validator.check_schema(validator.schema);validator.validate(value)
        self.assertEqual(bundle,json.loads((ROOT/"schemas/f07/fixtures/graph-bundle.json").read_text()))
    def test_native_graph_gate_after_exact_build(self):
        binary=os.environ.get("ARES_GRAPH_RUNTIME_BIN")
        if not binary:self.skipTest("new graph-compatible verified executable required")
        data,examples=fixture();bundle=compile_bundle(RuleSet.from_dict(data),examples)
        report=RustRuntime(Path(binary)).gate(bundle,examples)
        self.assertTrue(report["passed"],report)
    def test_native_five_layers_and_bounded_diagnostics_exact(self):
        binary=os.environ.get("ARES_GRAPH_RUNTIME_BIN")
        if not binary:self.skipTest("new graph-compatible verified executable required")
        r,defs=component_fixture()
        r["graph"]["layers"]=[
          {"id":"frame","source":{"kind":"raw"},"operation":{"kind":"component","component_ref":r["graph"]["layers"][0]["operation"]["component_ref"]}},
          {"id":"cef","source":{"kind":"layer","layer":"frame","pointer":"/payload"},"operation":{"kind":"cef"}},
          {"id":"kv","source":{"kind":"layer","layer":"cef","pointer":"/extensions/payload"},"operation":{"kind":"kv","separator":";","assignment":"=","quote":'"'}},
          {"id":"json","source":{"kind":"layer","layer":"kv","pointer":"/body"},"operation":{"kind":"json","root":"object"}},
          {"id":"csv","source":{"kind":"layer","layer":"json","pointer":"/data"},"operation":{"kind":"csv","delimiter":",","quote":'"',"columns":["item","count"]}}]
        r["captures"]=[{"name":k,"key":k,"required":k!="absent"} for k in ("absent","count","flag","item","nil","number","slash")]
        r["graph"]["exports"]=[{"key":k,"layer":layer,"pointer":ptr}for k,layer,ptr in (
            ("absent","json","/absent"),("count","csv","/count"),("flag","json","/flag"),("item","csv","/item"),
            ("nil","json","/nil"),("number","json","/number"),("slash","json","/a~1b"))]
        r["graph"]["selectors"]=[{"layer":"json","pointer":"/flag","value":True},{"layer":"kv","pointer":"/family","value":"invoice"}]
        data={"data":'"paper,folder",07',"flag":True,"nil":None,"number":0,"a/b":"exact"}
        def raw(body):
            # Quoted KV JSON string, then escaped CEF extension payload.
            q=json.dumps(body,separators=(",",":")).replace(chr(92),chr(92)*2).replace('"',chr(92)+'"')
            payload=('family=invoice;body="'+q+'"').replace(chr(92),chr(92)*2).replace("=",chr(92)+"=")
            return "IN:CEF:0|v|p|1|s|n|5|payload="+payload
        raws=[raw(data),raw({**data,"flag":1}),raw({**data,"data":"too,many,columns"})]
        program=graph_program(r,defs);preview=compile_parser_preview([r],parser_components=defs)
        inp=[{"raw":x,"source":r["source"],"scope":demo_scope(),"observation_id":f"00000000-0000-4000-8000-{i+500:012x}"}for i,x in enumerate(raws)]
        runtime=RustRuntime(Path(binary))
        actual=runtime._call("inspect-graph",preview,inp)
        expected=[program.run(x)for x in raws]
        self.assertEqual(actual,expected)
        self.assertEqual(actual[0]["captures"],{
            "absent":{"state":"missing","path":"graph:json/absent"},
            "count":{"state":"present","path":"graph:csv/count","value":"07"},
            "flag":{"state":"present","path":"graph:json/flag","value":True},
            "item":{"state":"present","path":"graph:csv/item","value":"paper,folder"},
            "nil":{"state":"present","path":"graph:json/nil","value":None},
            "number":{"state":"present","path":"graph:json/number","value":0},
            "slash":{"state":"present","path":"graph:json/a~1b","value":"exact"}})
        self.assertEqual([x["outcome"]for x in actual],["unique_match","unknown_format","unknown_format"])
        # Bound resource before any speculative graph success; compare stable
        # failure and complete public parse result through both runtimes.
        limited=deepcopy(r);limited["execution_limits"]["max_work"]=10
        preview=compile_parser_preview([limited],parser_components=defs)
        x=runtime._call("parse-preview",preview,inp[:1])[0]
        py=graph_program(limited,defs).run(raws[0])
        self.assertEqual(x["outcome"],"parser_error");self.assertEqual(x["diagnostics"],py["diagnostics"])

    def test_native_reusable_regular_repeat_optional_choice_exact(self):
        binary=os.environ.get("ARES_GRAPH_RUNTIME_BIN")
        if not binary:self.skipTest("new graph-compatible verified executable required")
        digits=definition("digits","atom",matcher={"kind":"regular","expression":{"op":"repeat","min":1,"max":3,"node":{"op":"class","ranges":[[48,57]]}}})
        sep=definition("separator","literal",values=[","])
        rep=definition("repeated","composite",expression={"kind":"repeat","component_ref":ref(digits),"separator_ref":ref(sep),"min":1,"max":3})
        opt=definition("optional","composite",expression={"kind":"optional","component_ref":ref(digits)})
        prefix=definition("prefix","literal",values=["OPT"])
        seq=definition("sequence","composite",expression={"kind":"sequence","parts":[{"id":"prefix","component_ref":ref(prefix),"take":{"kind":"literal"}},{"id":"tail","component_ref":ref(opt),"take":{"kind":"rest"}}]})
        choice=definition("choice","composite",expression={"kind":"choice","alternatives":[{"id":"a","component_ref":ref(digits)},{"id":"b","component_ref":ref(digits)}]})
        runtime=RustRuntime(Path(binary))
        for tag,root,defs,ptrs,raws,wanted in (
            ("repeat",rep,[digits,sep,rep],[("a","/0",True),("b","/1",False)],["007,9","007,9,03","007,9,0000","007,","007,9,3,4"],["unique_match","unique_match","unknown_format","unknown_format","unknown_format"]),
            ("optional",seq,[digits,opt,prefix,seq],[("a","/prefix",True),("b","/tail",False)],["OPT","OPT07","OPTno"],["unique_match","unique_match","unknown_format"]),
            ("choice",choice,[digits,choice],[("a","/a",False)],["007","no"],["parser_error","unknown_format"])):
            with self.subTest(kind=tag):
                defs=sorted(defs,key=lambda d:d["id"])
                r={"format":"ares.parser/1.1.0","codec":"component-graph","id":"test."+tag,"version":"1.0.0","source":"synthetic.graph.component",
                   "capture_schema":"1.0.0","max_bytes":4096,"discriminators":{},"execution_limits":asdict(LIMITS),
                   "captures":[{"name":k,"key":k,"required":required}for k,ptr,required in ptrs],
                   "graph":{"layers":[{"id":"root","source":{"kind":"raw"},"operation":{"kind":"component","component_ref":ref(root)}}],
                            "exports":[{"key":k,"layer":"root","pointer":ptr}for k,ptr,required in ptrs],"selectors":[],"unmapped":"allow"}}
                preview=compile_parser_preview([r],parser_components=defs)
                inp=[{"raw":x,"source":r["source"],"scope":demo_scope(),"observation_id":f"00000000-0000-4000-8000-{i+600:012x}"}for i,x in enumerate(raws)]
                native=runtime._call("inspect-graph",preview,inp)
                py=[graph_program(r,defs).run(x)for x in raws]
                self.assertEqual(native,py)
                self.assertEqual([x["outcome"]for x in native],wanted)


if __name__=="__main__":unittest.main()
