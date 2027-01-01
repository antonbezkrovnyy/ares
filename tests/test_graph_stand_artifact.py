"""Defence-in-depth verification of actual native graph event provenance."""
from copy import deepcopy
import unittest

from ares_core.compiler import compile_bundle
from ares_core.domains.rules import RuleSet, ref
from ares_core.f07_pilot import RustRuntime, runtime_binary
from ares_core.runtime_stand import StandError,_verify_event_artifact
from test_graph_native_ir import fixture


def graph_bundle(multi):
    data,examples=fixture()
    if multi:
        module={"format":"ares.taxonomy.module/1.0.0","id":"graph.size","version":"1.0.0",
                "description":"Independent count of document bytes","slots":[{"name":"size","type":"integer","unit":"bytes"}],
                "fields":[{"name":"size","slot":"size","required":True,"description":"Exact observed size in bytes"}],
                "applicability":{"all_of":[]}}
        t=data["taxonomies"][-1];t.pop("module")
        t.update(format="ares.taxonomy/1.1.0",modules=[{"module_ref":ref(module),"required":True,"bindings":[{"slot":"size","field":"size_bytes"}]}])
        data["module_definitions"]=[module]
        for ex in examples:
            if ex["source"]==data["parsers"][-1]["source"] and ex["expected"]["outcome"]=="complete":
                e=ex["expected"]=deepcopy(ex["expected"]);value=e["modules"][0]["fields"]["size"]
                e["modules"]=[{"id":module["id"],"version":module["version"],"definition_ref":ref(module),"fields":{"size":value}}]
                old=e["lineage"].pop("module.size")
                e["lineage"]["module/graph.size/size"]={**old,"module_definition":ref(module)}
    rules=RuleSet.from_dict(data)
    return compile_bundle(rules,examples),examples


class GraphArtifactTests(unittest.TestCase):
    def actual(self,multi):
        binary=runtime_binary()
        if binary is None:self.skipTest("actual graph/chain-capable Rust required")
        rt=RustRuntime(binary);bundle,examples=graph_bundle(multi)
        self.assertTrue(rt.gate(bundle,examples)["passed"])
        ex=next(ex for ex in examples if ex["id"]=="graph-1")
        result=rt.evaluate(bundle,[{k:ex[k] for k in ("raw","source","scope","observation_id")}])[0]
        self.assertEqual(result["outcome"],"complete")
        _verify_event_artifact(result,bundle)
        return result,bundle

    def test_actual_native_graph_legacy_exact_lineage_and_refs(self):
        original,bundle=self.actual(False)
        self.assertEqual(original["event"]["lineage"]["module.size"]["path"],"graph:csv/bytes")
        def wrong_parser(r):
            e=r["event"];fake=bundle["artifact"]["parsers"][0]["ref"]
            e["parser"]=fake;r["matched_parsers"]=[fake]
            for row in e["lineage"].values():row["parser"]=fake
        def wrong_norm(r):
            e=r["event"];fake=bundle["artifact"]["normalizers"][0]["ref"];e["normalization"]=fake
            for row in e["lineage"].values():row["normalization"]=fake
        def delete_field(r):
            e=r["event"];e["modules"][0]["fields"].pop("size");e["lineage"].pop("module.size")
        def extra_field(r):
            e=r["event"];e["modules"][0]["fields"]["extra"]=7;e["lineage"]["module.extra"]=deepcopy(e["lineage"]["module.size"])
        def ref_in_path(r):r["event"]["lineage"]["core.action"]["parser"]={"id":"bad","version":"1.0.0","digest":"0"*64}
        for f in (
            wrong_parser,wrong_norm,delete_field,extra_field,ref_in_path,
            lambda r:r["event"].update(source="wrong.source"),
            lambda r:r["event"].update(capture_schema="9.9.9"),
            lambda r:r["event"].update(class_version="9.9.9"),
            lambda r:r["event"]["core"].update({"class":"wrong.class"}),
            lambda r:r["event"]["lineage"]["core.action"].update(path="graph:json/timestamp"),
            lambda r:r["event"]["lineage"]["module.size"].update(path="/bytes"),
            lambda r:r["event"]["lineage"]["module.size"].update(capture="object"),
            lambda r:r["event"]["lineage"]["module.size"].update(operation="nonempty-string"),
            lambda r:r["event"]["modules"][0]["fields"].update(size=True),
        ):
            row=deepcopy(original);f(row)
            with self.assertRaises(StandError):_verify_event_artifact(row,bundle)

    def test_actual_native_graph_multi_exact_core_and_module_paths(self):
        original,bundle=self.actual(True)
        self.assertEqual(original["event"]["schema_version"],"1.1.0")
        self.assertEqual(original["event"]["lineage"]["module/graph.size/size"]["path"],"graph:csv/bytes")
        for mutate in (
            lambda r:r["event"]["lineage"]["core.event_time"].update(path="graph:csv/bytes"),
            lambda r:r["event"]["lineage"]["module/graph.size/size"].update(path="template:bytes"),
            lambda r:r["event"]["lineage"]["module/graph.size/size"].update(module_definition={"id":"wrong","version":"1.0.0","digest":"0"*64}),
            lambda r:(r["event"]["modules"].clear(),r["event"]["lineage"].pop("module/graph.size/size")),
        ):
            row=deepcopy(original);mutate(row)
            with self.assertRaises(StandError):_verify_event_artifact(row,bundle)

if __name__=="__main__":unittest.main()
