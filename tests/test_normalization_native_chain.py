"""Exact owner-pinned native typed composition. Real K01/F03 and Python/Rust controls."""
from copy import deepcopy
from pathlib import Path
from uuid import uuid4
import json
import unittest
from jsonschema import Draft202012Validator

from ares_core.compiler import compile_bundle,validate_bundle,validate_bundle_examples
from ares_core.domains.examples import demo_rules,demo_examples,demo_scope
from ares_core.domains.rules import RuleSet,DomainError,ref
from ares_core.domains.pipeline import evaluate
from ares_core.engine_types import Decision,ToolCall
from ares_core.f07_pilot import RustRuntime,runtime_binary
from ares_core.normalization_chain import CHAIN_PROFILE_FORMAT,CHAIN_RULE_FORMAT,CHAIN_OUTPUT_SCHEMA,CHAIN_EXTENSION,catalog_pin
from ares_core.normalization_knowledge import source_controls,lower_profile,LOOKUP,TRANSFORM
from ares_core.normalization_profile_research import NormalizationProfileResearch
from ares_core.contracts import content_digest
from ares_core.runtime_flow import _validate_result,FlowError
from ares_core.runtime_stand import _verify_event_artifact
import test_normalization_knowledge as h

ID=lambda:str(uuid4())

class NativeChainTests(unittest.TestCase):
    setUp=h.NormalizationRecoveryTests.setUp;bootstrap=h.NormalizationRecoveryTests.bootstrap;gate=h.NormalizationRecoveryTests.gate
    args=h.NormalizationRecoveryTests.args;asset=h.NormalizationRecoveryTests.asset;prepare=h.NormalizationRecoveryTests.prepare
    run_script=h.NormalizationRecoveryTests.run_script
    def prepare_chain(self):
        self.prepare();fields=demo_rules().to_dict()["normalizers"][0]["fields"]
        # Two independently published real semantic conversions, not merely
        # an identity step: source read/list -> view/enumerate -> read/list.
        aliases=[]
        for id,mapping in (("intermediate",{"read":"view","list":"enumerate"}),
                           ("canonical",{"view":"read","enumerate":"list"})):
            a,b=list(mapping.items())
            controls=[h.case("positive","positive",a[0],h.accepted(a[1])),
                      h.case("boundary","boundary",b[0],h.accepted(b[1])),
                      h.case("negative","negative","unmapped",h.rejected("unknown_enum"))]
            dictionary=self.asset({"format":LOOKUP,"id":"chain.lookup."+id,"version":"1.0.0",
                          "input":"string","output":"string","mapping":mapping,"unknown":"reject"},controls)
            transform=self.asset({"format":TRANSFORM,"id":"chain.transform."+id,"version":"1.0.0",
                          "input":"scalar","operation":"enum","type":"string","unit":None,"parameters":{},"dictionary":dictionary},controls)
            aliases.append((transform,dictionary))
        b=[];lineage={}
        for f in fields:
            op=f["operation"]
            pairs=aliases if op=="enum" else [(self.transforms[op],None)]
            pins=[p for p,_ in pairs]
            b.append({"capture":f["capture"],"required":f["required"],"semantic":self.sems[f["name"]],"transforms":pins})
            lineage[f["name"]]={"catalog":catalog_pin(),"steps":[{"transform":p,"dictionary":d,"operation":op} for p,d in pairs]}
        profile={"format":CHAIN_PROFILE_FORMAT,"id":"archive.chain","version":"1.0.0","parser":self.p_ref,
            "capture_schema":"1.0.0","bindings":b,"chain_policy":{"max_steps":2,"max_total_steps":6,"max_intermediate_utf8_bytes":64},
            "primitive_catalog":catalog_pin()}
        args=self.args("normalization")
        for row in args["frozen"]:
            if row["expected"]["outcome"]=="normalized":
                for k,v in row["expected"]["fields"].items():v["chain"]=deepcopy(lineage[k])
        self.chain_expected=lineage;return profile,args
    def publish_chain(self):
        p,a=self.prepare_chain()
        proof=self.writer.record_evidence(ID(),kind="controls",content=source_controls(self.scope,None,p,
                             training=a["training"],frozen=a["frozen"]),operation_id=ID())
        self.trusted.append(proof)
        cand=self.catalog.stage_asset(p,evidence_ref=proof,operation_id=ID(),title=p["id"],description="Independent chain-source controls.")
        pr=self.publishers["normalization"].publish(cand,expected_head=None,operation_id=ID())
        d=NormalizationProfileResearch(self.writer,profile_ref=pr,training=a["training"],frozen=a["frozen"],state_path=self.path/"chain-f03",
                           synthetic_authorized=True,model_material_refs=[r["ref"] for r in self.catalog.closure(pr) if r["ref"]["domain"]=="normalization"])
        self.addCleanup(d.close);self.trusted.append(d.controls_ref)
        r,t,_=self.run_script(d,[Decision.tools(ToolCall("normalization.profile_get",{})),
             Decision.tools(ToolCall("normalization.profile_check",{})),Decision.tools(ToolCall("normalization.profile_materialize",{})),
             lambda ctx:Decision.finish(d.candidate_for_slot(ctx.task_id,0))])
        self.assertEqual(r.state,"SUCCEEDED",r)
        pin=self.writer.resolve_version(self.state.get_task(t["task_id"])["result_refs"][0])
        native=self.writer.read_candidate(pin)["content"]
        self.publishers["normalization"].publish(pin,expected_head=None,operation_id=ID())
        return native
    def examples(self,native):
        out=[]
        # Full controls from independent archived fixture; explicit expected
        # normalization values predate the new chain. Add owner-declared step
        # provenance only, never interpret candidate to derive oracle.
        taxonomy=demo_rules().to_dict()["taxonomies"][0];taxonomy["normalization"]=ref(native)
        rules=RuleSet([self.p],[native],[taxonomy])
        by={f["name"]:f for f in native["fields"]}
        paths={"core.class":"action","core.action":"action","core.event_time":"event_time",
               "core.subject":"actor","core.object":"document","module.size":"size_bytes"}
        for e in demo_examples():
            item=deepcopy(e)
            if item["id"]=="trailing":
                item["raw"]=item["raw"].replace('"kind":"document_access"','"family":"archive-read"')
            else:
                raw=json.loads(item["raw"]);kind=raw.pop("kind");raw["family"]="archive-read" if kind=="document_access" else "other"
                item["raw"]=json.dumps(raw)
            if item["expected"]["outcome"]=="complete":
                item["expected"]["lineage"]={k:{"capture":by[v]["capture"],"path":"/"+by[v]["capture"],
                       "operation":by[v]["operation"],"chain":deepcopy(self.chain_expected[v])} for k,v in paths.items()}
            out.append(item)
        resource=deepcopy(out[0]);resource["id"]="chain-resource";resource["category"]="negative";resource["observation_id"]=ID()
        raw=json.loads(resource["raw"]);raw["object"]="x"*65;resource["raw"]=json.dumps(raw)
        resource["expected"]={"outcome":"normalization_error","diagnostics":["normalization.document.resource"]};out.append(resource)
        return rules,out
    def test_owner_profile_native_ir_and_exact_rust_parity(self):
        n=self.publish_chain();self.assertEqual(n["format"],CHAIN_RULE_FORMAT)
        rules,examples=self.examples(n)
        bundle=compile_bundle(rules,examples);self.assertTrue(validate_bundle_examples(bundle,examples)["passed"])
        self.assertEqual(bundle["manifest"]["output_schema"],CHAIN_OUTPUT_SCHEMA)
        self.assertEqual(bundle["manifest"]["extensions"]["normalization"],CHAIN_EXTENSION)
        root=Path(__file__).resolve().parents[1]
        Draft202012Validator(json.loads((root/"schemas/f05/rules.schema.json").read_text())).validate(rules.to_dict())
        Draft202012Validator(json.loads((root/"schemas/f07/ir.bundle.schema.json").read_text())).validate(bundle)
        binary=runtime_binary()
        if binary is None:self.skipTest("actual chain-enabled Rust executable required")
        rt=RustRuntime(binary);report=rt.gate(bundle,examples)
        self.assertTrue(report["passed"],report)
        ex=examples[0];data={k:ex[k] for k in ("raw","scope","source","observation_id")}
        result=rt.evaluate(bundle,[data])[0];self.assertEqual(result["event"]["lineage"]["core.action"]["chain"],self.chain_expected["action"])
        _validate_result(result,bundle["manifest"],data["scope"],data["source"],data["observation_id"],262144)
        _verify_event_artifact(result,bundle)
        # Owner-local preview executes exactly the same typed reusable chain
        # on verified parser captures; no dummy Taxonomy or bypass of K01.
        from ares_core.compiler import compile_parser_preview
        from ares_core.normalization_chain import chain_scope
        from ares_core.normalization_native_preview import native_normalization_stage
        preview_scope=chain_scope(n)
        row={**data,"scope":preview_scope}
        captures=rt._call("parse-preview",compile_parser_preview([self.p]),[row])[0]
        self.assertEqual(captures["outcome"],"unique_match")
        pref={"scope":preview_scope,"domain":"parser","kind":"rule","id":self.p["id"],"version":self.p["version"],"digest":"a"*64}
        envelope={"scope":preview_scope,"upstream_ref":pref,"observation_id":row["observation_id"],"stage":captures}
        stages,_=native_normalization_stage(rt,preview_scope,self.p,n,pref,[envelope])
        self.assertEqual(stages[0]["outcome"],"normalized")
        self.assertEqual(stages[0]["values"]["action"]["lineage"]["chain"],self.chain_expected["action"])
        tampered=deepcopy(result);tampered["event"]["lineage"]["core.action"]["chain"]["steps"][0]["transform"]["digest"]="a"*64
        with self.assertRaises(ValueError):_verify_event_artifact(tampered,bundle)
        foreign={**data,"scope":{**data["scope"],"tenant_id":ID()}}
        self.assertEqual(rt.evaluate(bundle,[foreign])[0]["diagnostics"],["normalization.chain_scope"])
        self.assertEqual(evaluate(rules,foreign["raw"],foreign["scope"],foreign["source"],foreign["observation_id"])["diagnostics"],["normalization.chain_scope"])
        # Adversarial source/bundle rehash is still not permission to execute an
        # invalid typed chain. Recompute every mutable identity without the
        # Python shape checker, then challenge independently compiled Rust.
        for mutation in (
            lambda n:n["chain_policy"].update(max_total_steps=5),
            lambda n:n["primitive_catalog"].update(digest="f"*64),
            lambda n:n["fields"][2]["steps"][0].update(operation="uint-count"),
            lambda n:n["fields"][2]["steps"][1]["dictionary"]["scope"].update(tenant_id=ID()),
        ):
            source=rules.to_dict();bad=source["normalizers"][0];mutation(bad)
            t=source["taxonomies"][0];t["normalization"]=ref(bad)
            forged=deepcopy(bundle)
            ir={"ref":ref(bad),**{k:v for k,v in bad.items() if k not in ("format","id","version")}}
            for f in ir["fields"]:
                from ares_core.domains.rules import TYPES
                f["type"]=TYPES[f["operation"]]
            forged["artifact"]["normalizers"]=[ir]
            forged["artifact"]["taxonomies"]=[{"ref":ref(t),**{k:v for k,v in t.items() if k not in ("format","id","version")}}]
            m=forged["manifest"];m["rules_digest"]=content_digest(source);m["artifact_digest"]=content_digest(forged["artifact"])
            m["bundle_id"]=content_digest({k:v for k,v in m.items() if k!="bundle_id"})
            with self.assertRaises(RuntimeError):rt.evaluate(forged,[data])
    def test_combined_graph_parser_chain_and_legacy_output_native(self):
        from test_graph_native_ir import fixture as graph_fixture
        profile,_=self.prepare_chain();n=lower_profile(profile,self.scope,self.catalog.current)
        data,examples=graph_fixture()
        # Separate native integration fixture: graph Parser and exact already
        # independently published transform/dictionary refs, preserving the
        # existing independent graph capture/path oracle. Not a K01 publish.
        parser=data["parsers"][-1];n.update(parser=ref(parser),id="graph.norm.chain")
        data["normalizers"][-1]=n;data["taxonomies"][-1]["normalization"]=ref(n)
        roles={"core.class":"action","core.action":"action","core.event_time":"event_time",
               "core.subject":"actor","core.object":"document","module.size":"size_bytes"}
        for ex in examples:
            if ex["source"]==parser["source"] and ex["expected"]["outcome"]=="complete":
                ex["expected"]["lineage"]={key:{**row,"chain":deepcopy(self.chain_expected[roles[key]])}
                                            for key,row in ex["expected"]["lineage"].items()}
        rules=RuleSet.from_dict(data);bundle=compile_bundle(rules,examples)
        self.assertTrue(validate_bundle_examples(bundle,examples)["passed"])
        self.assertEqual(bundle["manifest"]["extensions"]["parser"],"1.2.0")
        self.assertEqual(bundle["manifest"]["extensions"]["normalization"],CHAIN_EXTENSION)
        self.assertEqual(bundle["manifest"]["validator_version"],"1.3.0")
        binary=runtime_binary()
        if binary is None:self.skipTest("actual combined graph/chain Rust build required")
        rt=RustRuntime(binary);self.assertTrue(rt.gate(bundle,examples)["passed"])
        inputs=[{k:e[k] for k in ("raw","scope","source","observation_id")} for e in examples if e["expected"]["outcome"]=="complete"]
        results=rt.evaluate(bundle,inputs)
        self.assertIn("1.0.0",{r["event"]["schema_version"] for r in results})
        self.assertIn(CHAIN_OUTPUT_SCHEMA,{r["event"]["schema_version"] for r in results})
        for row in results:
            _verify_event_artifact(row,bundle)

    def test_chain_type_ref_and_terminal_resource_forgery_rejected(self):
        profile,_=self.prepare_chain();n=lower_profile(profile,self.scope,self.catalog.current)
        for mutate in (
            lambda x:x["chain_policy"].update(max_total_steps=5),
            lambda x:x["primitive_catalog"].update(digest="f"*64),
            lambda x:x["fields"][2].update(mapping={"read":"list"}),
            lambda x:x["fields"][2]["steps"][1]["dictionary"]["scope"].update(tenant_id=ID()),
            lambda x:x["fields"][2]["steps"][0].update(operation="uint-count"),
            lambda x:x["fields"][2]["steps"][1].update(transform=x["fields"][2]["steps"][0]["transform"]),
        ):
            bad=deepcopy(n);mutate(bad);d=demo_rules().to_dict();d["parsers"]=[self.p];d["normalizers"]=[bad]
            d["taxonomies"][0]["normalization"]=ref(bad)
            with self.assertRaises(DomainError):RuleSet.from_dict(d)
if __name__=="__main__":unittest.main()
