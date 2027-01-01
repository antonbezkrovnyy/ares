"""Synthetic independent graph controls; native test is opt-in exact executable."""
import json, os, unittest
from copy import deepcopy
from pathlib import Path

from ares_core.compiler import compile_bundle, compile_parser_preview, validate_bundle, validate_bundle_examples
from ares_core.contracts import canonical_json, content_digest
from ares_core.domains.examples import baseline_rules, baseline_examples, demo_rules, demo_scope
from ares_core.domains.rules import RuleSet, DomainError, ref
from ares_core.domains.pipeline import evaluate
from ares_core.f07_pilot import RustRuntime
from test_parser_graph_kernel import fixture as component_fixture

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

if __name__=="__main__":unittest.main()
