"""Independent oracle sanity check; ideal native definitions are test-only."""
import copy,unittest
from ares_core import graph_learning_fixture as f
from ares_core.contracts import content_digest,canonical_json
from ares_core.domains import demo_scope,validate_rules
from ares_core.domains.rules import RuleSet,ref,parser_shape
from ares_core.domains.parser_graph import COMPONENT_FORMAT,GRAPH_FORMAT,GraphProgram,ComponentSet
from ares_core.parser_component_controls import freeze_component_doc,component_projection
from ares_core.parser_graph_controls import freeze_graph_doc,disjoint_docs

def atom(id,kind):
    return {"format":COMPONENT_FORMAT,"id":id,"version":f.VERSION,"description":"Test-only independent reference",
            "kind":"atom","matcher":{"kind":kind}}

def reference():
    tag=atom(f.TAG_ID,"hex");payload=atom(f.PAYLOAD_ID,"token")
    frame={"format":COMPONENT_FORMAT,"id":f.FRAME_ID,"version":f.VERSION,"description":"Test-only independent reference",
        "kind":"composite","expression":{"kind":"sequence","parts":[
        {"id":"tag","component_ref":ref(tag),"take":{"kind":"bytes","count":6}},
        {"id":"payload","component_ref":ref(payload),"take":{"kind":"rest"}}]}}
    r={"format":GRAPH_FORMAT,"id":f.GRAPH_ID,"version":f.VERSION,"source":f.SOURCE,"capture_schema":f.VERSION,
       "codec":"component-graph","max_bytes":f.LIMITS.max_input_bytes,"execution_limits":f.limits_dict(f.LIMITS),
       "discriminators":{},"captures":[{"name":k,"key":k,"required":True} for k in f.PATHS],
       "graph":{"layers":[{"id":"cef","source":{"kind":"raw"},"operation":{"kind":"cef"}},
           {"id":"frame","source":{"kind":"layer","layer":"cef","pointer":"/extensions/payload"},
            "operation":{"kind":"component","component_ref":ref(frame)}},
           {"id":"kv","source":{"kind":"layer","layer":"frame","pointer":"/payload"},
            "operation":{"kind":"kv","separator":";","assignment":"=","quote":'"'}},
           {"id":"json","source":{"kind":"layer","layer":"kv","pointer":"/doc"},"operation":{"kind":"json","root":"object"}}],
           "exports":[{"key":k,"layer":p.split("/",1)[0].removeprefix("graph:"),"pointer":"/"+p.split("/",1)[1]}for k,p in sorted(f.PATHS.items())],
           "selectors":[{"layer":"cef","pointer":"/header/signature","value":"PULSE"},{"layer":"json","pointer":"/kind","value":"measurement"}],
           "unmapped":"allow"}}
    return r,sorted([tag,payload,frame],key=lambda v:v["id"])

class FixtureTests(unittest.TestCase):
    def test_preregister_disjoint_and_stable_before_candidates(self):
        scope=demo_scope();manifest=f.preregister(scope)
        self.assertEqual(content_digest(manifest),content_digest(f.preregister(scope)))
        self.assertEqual(manifest["initial_subject_registry_publications"],0)
        self.assertNotIn("component_ref",canonical_json(manifest).decode())
        for spec in f.component_templates():
            sets=[{r["raw"]for r in spec[k]}for k in ("training","controls","blind")]
            self.assertTrue(all(sets[i].isdisjoint(sets[j]) for i in range(3) for j in range(i)))
        for spec in (f.graph_docs(scope),f.base64_docs(scope)):
            sets=[{r["raw"]for r in spec[k]["cases"]}for k in ("training","controls","blind")]
            self.assertTrue(all(sets[i].isdisjoint(sets[j]) for i in range(3) for j in range(i)))
        initial={r["raw"] for r in manifest["runtime_independent_full_suite"]}
        self.assertNotIn(manifest["repeat"]["raw"],initial)
        self.assertNotIn(manifest["runtime_abstain_raw"],initial)

    def test_native_reference_matches_frozen_owner_expectations(self):
        r,defs=reference();by={d["id"]:d for d in defs};scope=demo_scope()
        for spec in f.component_templates():
            target=spec["target"];d=by[target["id"]]
            children={"tag":by[f.TAG_ID],"payload":by[f.PAYLOAD_ID]} if d["id"]==f.FRAME_ID else {}
            docs=f.bind_component_docs(scope,spec,children)
            for label,doc in docs.items():
                freeze_component_doc(doc,scope=scope,target=target,limits=f.LIMITS,teaching=label=="training")
                cs=ComponentSet(defs if children else [d],f.LIMITS)
                for row in doc["cases"]:
                    self.assertEqual(component_projection(d,row["raw"],cs.inspect(ref(d),row["raw"])),row["expected"])
        parser_shape(r);program=GraphProgram(r,defs,f.LIMITS)
        for label,doc in f.graph_docs(scope).items():
            freeze_graph_doc(doc,scope=scope,target=doc["target"],teaching=label=="training")
            for row in doc["cases"]:
                actual=program.run(row["raw"])
                self.assertEqual(actual["outcome"],row["expected"]["outcome"],row["id"])
                self.assertEqual(actual["captures"],row["expected"]["captures"],row["id"])
        n=f.downstream(r);t=f.downstream(r,n)
        sentinel,controls=f.sentinel(scope)
        data=sentinel.to_dict()
        rules=RuleSet(data["parsers"]+[r],data["normalizers"]+[n],data["taxonomies"]+[t],parser_components=defs)
        report=validate_rules(rules,controls+f.full_examples(scope))
        self.assertTrue(report["passed"],report)

    def test_unsupported_required_codec_not_native(self):
        scope=demo_scope();doc=f.base64_docs(scope)
        for label in ("training","controls","blind"):
            freeze_graph_doc(doc[label],scope=scope,target=doc[label]["target"],teaching=label=="training")
        r,_=reference();bad=copy.deepcopy(r)
        bad["graph"]["layers"][0]["operation"]={"kind":"base64"}
        with self.assertRaises(ValueError):parser_shape(bad)
