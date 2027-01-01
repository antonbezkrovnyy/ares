"""Actual graph-component closure -> stand semantic class source owner gate.
Runs only with the graph K06 test harness and graph-compatible Rust binary.
"""
from copy import deepcopy
import os,unittest,importlib.util
from ares_core.domains import RuleSet,parse,normalize,ref
from ares_core.bundle_registry import BundleError
from ares_core.f07_pilot import runtime_binary
from ares_core.mp_xp_export import compile_xp
from ares_core.semantic_class import CLASS_FORMAT,SOURCE_FORMAT,CONTROLS_FORMAT
from test_stand_semantic_class import raw_doc,header,release,uid
if importlib.util.find_spec('test_graph_reconcile') is not None:
    import test_graph_reconcile as g
else:g=None

@unittest.skipUnless(g is not None and os.getenv("ARES_GRAPH_RUNTIME_BIN") and
                      runtime_binary(os.getenv("ARES_GRAPH_RUNTIME_BIN")),"graph K06 harness and graph Rust required")
class GraphSemanticClass(unittest.TestCase):
    def test_graph_source_class_owner_import_and_exact_native_closure(self):
        for name in ("setup_stand","publish_components","run_task","graph_task","downstream"):
            setattr(self,name,getattr(g.GraphReconcileTests,name).__get__(self,type(self)))
        stand,svc=self.setup_stand()
        raw=g.wire("teach-user","teach-object","47");intake=stand.ingest(uid(),0,raw)
        self.assertEqual(intake["outcome"],"unknown_format")
        signal,=stand.reconciler.collect(self.source);self.feedback=signal["feedback_ref"]
        pins=self.publish_components();pr=self.graph_task(pins,raw);nr=self.downstream("normalization",pr)
        m={"format":"ares.taxonomy.module/1.0.0","id":"measurement.graph-bytes","version":"1.0.0",
            "description":"Observed dimensioned bytes","slots":[{"name":"size","type":"integer","unit":"bytes"}],
            "fields":[{"name":"size","slot":"size","required":True,"description":"Reported byte size"}],"applicability":{"all_of":[]}}
        def mcase(id,category,state,expected):
            return {"id":id,"category":category,"slots":{"size":state},"expected":expected}
        proof={"format":"ares.taxonomy.module-controls/1.0.0","scope":stand.scope,"target":{k:m[k] for k in ("id","version")},
            "cases":[mcase("positive","positive",{"state":"present","value":7},{"status":"applied","fields":{"size":7}}),
                mcase("boundary","boundary",{"state":"present","value":0},{"status":"applied","fields":{"size":0}}),
                mcase("negative","negative",{"state":"missing"},{"status":"missing_required"})]}
        mr=svc.publish_module(*raw_doc({**header(stand),"definition":m,"controls":proof}))["published"]
        t=deepcopy(self.t);t.pop("module");t.update(format="ares.taxonomy/1.1.0",version="1.1.0",
            modules=[{"module_ref":ref(m),"required":True,"bindings":[{"slot":"size","field":"size_bytes"}]}])
        cls={"format":CLASS_FORMAT,"id":t["class_id"],"version":t["class_version"],
             "description":"Document read class","aliases":["document.access"],"actions":["read"],
             "module_relations":[{"module_ref":ref(m),"required":True}]}
        accept={"status":"matched","class_id":cls["id"],"module_relations":cls["module_relations"]}
        controls={"format":CONTROLS_FORMAT,"scope":stand.scope,"target":{k:cls[k] for k in ("id","version")},
            "cases":[{"id":"p","category":"positive","alias":cls["id"],"action":"read","expected":accept},
                      {"id":"b","category":"boundary","alias":cls["aliases"][0],"action":"read","expected":accept},
                      {"id":"n","category":"negative","alias":cls["id"],"action":"list","expected":{"status":"not_match"}}]}
        cr=svc.publish_semantic_class(*raw_doc({**header(stand),"definition":cls,"module_refs":[mr],"controls":controls}))["published"]
        srbody={"format":SOURCE_FORMAT,"family":"class","id":cls["id"],"version":cls["version"],"contract_id":"graph.semantic-binding",
            "contract_version":"1.0.0","source_id":self.source,"normalization_ref":ref(self.n),"class_ref":ref(cls),
            "condition":t["condition"],"roles":t["core"],"modules":t["modules"]}
        doc={**header(stand),"owner":"taxonomy","class":srbody,"class_release_ref":cr,"module_refs":[mr],"normalization_release_ref":nr}
        sr=svc.publish_catalog(*raw_doc(doc))["published"][0]
        self.assertEqual(svc.reader.release_receipt(sr)["validator"],"local.semantic.class.source.exact")
        view=g.View(self.p,self.defs,self.n)
        def env(user,obj,size,action="read"):
            s=normalize(view,parse(view,g.wire(user,obj,size,action),self.source))
            return {"scope":self.scope,"upstream_ref":nr,"observation_id":uid(),"stage":s}
        def expected(user,obj,size):
            old=g.classified(user,obj,size);old.pop("module");old["sources"].pop("module.size");old["sources"]["module/"+m["id"]+"/size"]="bytes"
            old["modules"]=[{"id":m["id"],"version":m["version"],"definition_ref":ref(m),"fields":{"size":int(size)}}]
            ops={"op":"enum","timestamp":"utc-timestamp","user":"nonempty-string","object":"nonempty-string","bytes":"uint-bytes"}
            old["lineage"]={key:{"capture":field,"path":"graph:"+("json" if field in ("op","timestamp") else "csv")+"/"+field,
                 "operation":ops[field]} for key,field in old["sources"].items()}
            old["lineage"]["module/"+m["id"]+"/size"]["module_definition"]=ref(m)
            return old
        refs=[sr,cr,mr]
        control={"format":"ares.downstream.controls/1.1.0","scope":self.scope,"owner":"taxonomy",
             "target":{k:t[k] for k in ("id","version")},"upstream_ref":nr,"catalog_refs":refs,
             "training":[env("owner-teach","owner-training","19")],
             "frozen":[{"id":"p","category":"positive","upstream":env("owner-validation","case-p","91"),"expected":expected("owner-validation","case-p","91")},
                 {"id":"b","category":"boundary","upstream":env("boundary-user","case-b","0"),"expected":expected("boundary-user","case-b","0")},
                 {"id":"n","category":"negative","upstream":env("negative-user","case-n","7","list"),
                  "expected":{"outcome":"taxonomy_error","diagnostics":["taxonomy.no_class"]}}]}
        tr=release(svc,"taxonomy",t,control,[nr,*refs])
        examples=deepcopy(self.examples)
        for e in examples:
            want=e["expected"]
            if e["id"].startswith("graph-") and want["outcome"]=="complete":
                count=want["modules"][0]["fields"]["size"]
                want["modules"]=[{"id":m["id"],"version":m["version"],"definition_ref":ref(m),"fields":{"size":count}}]
                want["lineage"]=deepcopy(want["lineage"])
                line=want["lineage"].pop("module.size");line["module_definition"]=ref(m)
                want["lineage"]["module/"+m["id"]+"/size"]=line
        result=stand.admit_knowledge(svc.reader,[pr,nr,tr],examples,previous_pin=self.base)
        self.assertEqual(stand.active_pin(),self.base)
        self.assertTrue(all(v in result["closure"] for v in [*list(pins.values()),cr,mr,sr]))
        # Graph source class metadata is valid. This nested JSON/CSV source
        # remains outside the independent narrow XP graph profiles; never
        # synthesize a translation from terminal captures.
        graph=RuleSet([self.p],[self.n],[t],module_definitions=[m],parser_components=self.defs)
        digest=graph.digest
        with self.assertRaisesRegex(BundleError,"^xp\\.unsupported_graph$"):compile_xp(graph,{})
        self.assertEqual(graph.digest,digest)
        self.assertEqual(stand.active_pin(),self.base)
