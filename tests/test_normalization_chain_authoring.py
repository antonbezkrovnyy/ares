"""Actual local F04/K05/F03 ordered chain authoring from authorized material.
No external provider or direct model publication; scripted test of the real port.
"""
import unittest
from copy import deepcopy
from uuid import uuid4
from ares_core.normalization_chain import CHAIN_PROFILE_FORMAT,catalog_pin
from ares_core.normalization_asset_wire import asset_response_schema,materialize_asset,ASSET_FORMATS
from ares_core.normalization_asset_research import NormalizationAssetResearch
from ares_core.normalization_knowledge import NormalizationCatalog
from ares_core.normalization_profile_research import NormalizationProfileResearch
from ares_core.llm_provider import LEGACY_RULE_FORMATS,response_schema,ProposalError
from ares_core.engine_types import Decision,ToolCall
from ares_core.domains.rules import TYPES,DomainError
from ares_core.compiler import compile_bundle,validate_bundle_examples
from ares_core.f07_pilot import RustRuntime,runtime_binary
import test_normalization_native_chain as n
import test_normalization_asset_research as a

ID=lambda:str(uuid4())
def tool(name,**args):return {"action":"tool","tool_id":"normalization.asset."+name,"args":args}
def feedback(slot,problem,evidence,*,blocking=False):
    return {"action":"report_feedback","tool_id":"normalization.report_feedback",
            "args":{"slot":slot,"category":"capability","problem":problem,"remedy":"clarify_contract",
                    "blocking":blocking,"evidence":evidence},
            "feedback":{"problem":"An available chain step cannot consume the typed output.",
                        "requested":"Review compatible ordered transform choices."}}

class ChainAuthoring(unittest.TestCase):
    setUp=n.NativeChainTests.setUp;bootstrap=n.NativeChainTests.bootstrap;gate=n.NativeChainTests.gate
    args=n.NativeChainTests.args;asset=n.NativeChainTests.asset;prepare=n.NativeChainTests.prepare
    prepare_chain=n.NativeChainTests.prepare_chain;run_script=n.NativeChainTests.run_script;examples=n.NativeChainTests.examples
    run_asset=a.AssetTests.run_asset;make_asset=a.AssetTests.make

    def domain(self,*,missing=False):
        profile,args=self.prepare_chain()
        # Only finite exact owner-approved transform options, no authored
        # source profile; authorize exact immutable dependency material.
        transforms=[]
        for b in profile["bindings"]:
            for p in b["transforms"]:
                if p not in transforms:transforms.append(p)
        if missing:
            transforms=[p for p in transforms if self.writer.read(p)["content"]["type"]!="timestamp"]
        contract={"meaning":"Canonical source-bound composed observation.","parser":profile["parser"],
              "capture_schema":profile["capture_schema"],"captures":[b["capture"] for b in profile["bindings"]],
              "semantics":[{"ref":b["semantic"],"required":b["required"]} for b in profile["bindings"]],
              "transforms":transforms,"chain_policy":profile["chain_policy"],"primitive_catalog":catalog_pin()}
        refs={}
        for pin in [contract["parser"],*[x["ref"] for x in contract["semantics"]],*contract["transforms"]]:
            for row in self.catalog.closure(pin):refs[row["ref"]["digest"]]=row["ref"]
        d=self.make_asset(CHAIN_PROFILE_FORMAT,"archive.agent.chain",contract,
                           {"training":args["training"],"frozen":args["frozen"]},refs.values())
        return d,profile,args

    def test_model_selected_composition_catalog_actual_preview_feedback_repair_and_publish(self):
        d,profile,args=self.domain();selection={}
        def decision(view):
            hist=view["history"];assert "authoring" not in view and view["rule_format"]==CHAIN_PROFILE_FORMAT
            # The selected model chooses from actual owner-visible slots; the
            # fixed synthetic policy is a test double, not a claim of live LLM quality.
            if not hist:return tool("inspect")
            if len(hist)==1:return tool("chain_find",kind="transform",mode="all",semantic_slot=0)
            if len(hist)==2:
                ctx=hist[0]["observation"]["material"]["contract"]
                entries=hist[-1]["observation"]["material"]["entries"]
                # Obtain actual slots via visible semantic identity and exact
                # transform catalogue, not native authored content.
                cap=ctx["captures"].index("op")
                sem=next(i for i,r in enumerate(ctx["semantics"]) if r["ref"]["id"]=="semantic.action")
                byid={r["ref"]["id"]:r["slot"] for r in entries}
                first=byid["chain.transform.intermediate"];second=byid["chain.transform.canonical"]
                integer=next(r["slot"] for r in entries if r["operation"]=="uint-bytes")
                selection.update(ctx=ctx,cap=cap,sem=sem,first=first,second=second,integer=integer,entries=entries)
                return tool("chain_read",kind="transform",slot=first)
            if len(hist)==3:return tool("chain_read",kind="transform",slot=selection["second"])
            if len(hist)==4:return tool("chain_preview",sample=0,capture_slot=selection["cap"],semantic_slot=selection["sem"],transform_slots=[selection["integer"],selection["second"]])
            if len(hist)==5:
                assert hist[-1]["observation"]["data"]["reason"]=="type_mismatch"
                return feedback(0,"incompatible_type","observation")
            if len(hist)==6:
                assert hist[-1]["observation"]["data"]["created"]
                return {"action":"tool","tool_id":"normalization.list_open_feedback","args":{"after":0,"limit":8}}
            if len(hist)==7:
                assert hist[-1]["observation"]["data"]["slots"]
                return {"action":"tool","tool_id":"normalization.get_feedback","args":{"feedback_slot":hist[-1]["observation"]["data"]["slots"][0]}}
            if len(hist)==8:
                assert hist[-1]["observation"]["data"]["status"]=="open"
                return tool("chain_preview",sample=0,capture_slot=selection["cap"],semantic_slot=selection["sem"],transform_slots=[selection["first"],selection["second"]])
            if len(hist)==9:
                assert hist[-1]["observation"]["data"]["accepted"]
                ctx=selection["ctx"];ops={"event_time":"utc-timestamp","actor":"nonempty-string","document":"nonempty-string","size_bytes":"uint-bytes"}
                capture={"event_time":"timestamp","actor":"user","action":"op","document":"object","size_bytes":"bytes"}
                correct=[]
                for i,sem in enumerate(ctx["semantics"]):
                    field=sem["ref"]["id"].split(".",1)[1]
                    slots=([selection["first"],selection["second"]] if field=="action" else
                           [next(r["slot"] for r in selection["entries"] if r["operation"]==ops[field])])
                    correct.append({"semantic_slot":i,"capture_slot":ctx["captures"].index(capture[field]),"transform_slots":slots})
                selection["correct"]={"bindings":correct};bad=deepcopy(selection["correct"])
                bad["bindings"][selection["sem"]]["transform_slots"]=[selection["integer"],selection["second"]]
                return a.propose("draft",0,bad)
            if len(hist)==10:return tool("test",target="draft",slot=0)
            if len(hist)==11:
                assert not hist[-1]["observation"]["data"]["passed"]
                return a.propose("repair",1,selection["correct"],base=0)
            if len(hist)==12:return tool("test",target="draft",slot=1)
            if len(hist)==13:
                assert hist[-1]["observation"]["data"]["passed"]
                return tool("stage",slot=1)
            assert hist[-1]["observation"]["data"]["staged"]
            return {"action":"finish","target":"draft","slot":1}
        result,t,ledger=self.run_asset(d,decision)
        self.assertEqual(result.state,"SUCCEEDED",result)
        self.assertTrue(all(row["state"]=="settled" for row in ledger))
        pin=self.writer.resolve_version(t["result_refs"][0]);self.assertIsNone(self.writer.head("component",pin["id"]))
        released=self.publishers["normalization"].publish(pin,expected_head=None,operation_id=ID())
        row,native=self.catalog.profile(released);self.assertEqual(len(native["fields"][2]["steps"]),2)
        materialized=NormalizationProfileResearch(self.writer,profile_ref=released,training=args["training"],frozen=args["frozen"],
                       state_path=self.path/"chain-native",synthetic_authorized=True,
                       model_material_refs=[x["ref"] for x in self.catalog.closure(released) if x["ref"]["domain"]=="normalization"])
        self.addCleanup(materialized.close);self.trusted.append(materialized.controls_ref)
        out,task,_=self.run_script(materialized,[Decision.tools(ToolCall("normalization.profile_get",{})),
                    Decision.tools(ToolCall("normalization.profile_check",{})),Decision.tools(ToolCall("normalization.profile_materialize",{})),
                    lambda ctx:Decision.finish(materialized.candidate_for_slot(ctx.task_id,0))])
        self.assertEqual(out.state,"SUCCEEDED",out);self.assertIsNone(self.writer.head("rule",native["id"]))
        candidate=self.writer.resolve_version(self.state.get_task(task["task_id"])["result_refs"][0])
        released_native=self.publishers["normalization"].publish(candidate,expected_head=None,operation_id=ID())
        self.assertEqual(self.writer.read(released_native)["content"],native)
        rules,examples=self.examples(native);bundle=compile_bundle(rules,examples)
        self.assertTrue(validate_bundle_examples(bundle,examples)["passed"])
        binary=runtime_binary()
        if binary is not None:self.assertTrue(RustRuntime(binary).gate(bundle,examples)["passed"])

    def test_missing_approved_capability_advisory_block_no_candidate(self):
        d,_,_=self.domain(missing=True)
        def decision(view):
            h=view["history"]
            if not h:return tool("inspect")
            if len(h)==1:
                contract=h[0]["observation"]["material"]["contract"]
                sem=next(i for i,s in enumerate(contract["semantics"]) if s["ref"]["id"]=="semantic.event_time")
                return tool("chain_find",kind="transform",mode="terminal",semantic_slot=sem)
            if len(h)==2:
                assert h[-1]["observation"]["data"]["slots"]==[]
                return {"action":"report_feedback","tool_id":"normalization.report_feedback",
                    "args":{"slot":0,"category":"capability","problem":"unsupported_transform","remedy":"add_knowledge",
                            "blocking":True,"evidence":"catalog"},
                    "feedback":{"problem":"The approved catalog contains no terminal timestamp transform.",
                                "requested":"Authorize a compatible timestamp transform for this profile."}}
            if len(h)==3:
                # The conservative corpus screen may forbid a literal type word
                # present in a protected normalized example. A settled local
                # refusal must remain explicit, never an unknown paid retry.
                assert h[-1].get("local_rejection")=="feedback.corpus_copy"
                return {"action":"report_feedback","tool_id":"normalization.report_feedback",
                    "args":{"slot":1,"category":"capability","problem":"unsupported_transform","remedy":"add_knowledge",
                            "blocking":True,"evidence":"catalog"},
                    "feedback":{"problem":"No registered converter yields the required canonical time value.",
                                "requested":"Authorize a compatible time conversion with explicit zone semantics."}}
            assert h[-1]["observation"]["data"]["created"];return {"action":"defer","reason":"insufficient_information"}
        r,t,ledger=self.run_asset(d,decision)
        self.assertEqual((r.state,r.reason_code),("WAIT_INPUT","input.unavailable"));self.assertIsNone(self.writer.head("component",d.rule_id))
        self.assertTrue(all(c["state"]=="settled" for c in ledger))

    def test_chain_wire_forbids_resource_mutation_and_legacy_provider_dispatch(self):
        d,profile,_=self.domain();ctx=d._ctx;contract=ctx["asset_contract"]
        wire={"bindings":[{"semantic_slot":i,"capture_slot":contract["captures"].index(b["capture"]),
                          "transform_slots":[contract["transforms"].index(p) for p in b["transforms"]]}
                         for i,b in enumerate(profile["bindings"])]}
        doc=materialize_asset(ctx,wire)
        self.assertEqual(doc["chain_policy"],contract["chain_policy"])
        self.assertEqual(doc["primitive_catalog"],catalog_pin())
        for edit in (
            lambda v:v.update(chain_policy={"max_steps":32}),
            lambda v:v["bindings"][0].update(transform_slots=["arbitrary-code"]),
            lambda v:v["bindings"][0].update(transform_slots=[True]),
            lambda v:v["bindings"][1].update(semantic_slot=0),
            lambda v:v["bindings"][0]["transform_slots"].append(0),
        ):
            bad=deepcopy(wire);edit(bad)
            with self.assertRaises((DomainError,ValueError)):materialize_asset(ctx,bad)
        with self.assertRaises(ProposalError):response_schema("normalization",rule_format=CHAIN_PROFILE_FORMAT)
        r,t,ledger=self.run_asset(d,lambda _:self.fail("legacy provider saw chain plan"),LEGACY_RULE_FORMATS)
        self.assertEqual(r.state,"BLOCKED");self.assertFalse(ledger)
if __name__=="__main__":unittest.main()
