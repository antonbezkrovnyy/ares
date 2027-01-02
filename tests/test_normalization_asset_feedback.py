"""Scoped K09 feedback on independently authored non-chain normalization assets."""
from copy import deepcopy
from dataclasses import replace
import unittest
from uuid import uuid4

from ares_core.contracts import canonical_json,content_digest
from ares_core.coordinated_chain_admission import ROLE_BY_NAME, ROLE_ORDER, PROFILE as CHAIN_STUDY_PROFILE
from ares_core.coordinated_chain_trace import _allowed_tools, public_shard, validate_public_shard, VERSION as TRACE_VERSION
from ares_core.domains import demo_scope
from ares_core.domains.examples import demo_rules
from ares_core.engine_types import Invocation, OwnerFence
from ares_core.normalization_asset_research import _descriptor
from ares_core.normalization_asset_wire import tool_effects
from ares_core.normalization_chain import CHAIN_PROFILE_FORMAT
from ares_core.normalization_knowledge import SEMANTIC, LOOKUP, TRANSFORM, PROFILE
from ares_core.research_feedback import FeedbackError, FEEDBACK_TOOLS
import test_normalization_asset_research as a
import test_normalization_knowledge as h

ID=lambda:str(uuid4())
TEXT={"problem":"The available capability needs an independent specification.",
      "requested":"Please review the permitted conversion choices."}
CODES={"category":"capability","problem":"unsupported_transform","remedy":"clarify_contract",
       "blocking":True,"evidence":"catalog"}

def report(slot,text=TEXT):
    return {"action":"report_feedback","tool_id":"normalization.report_feedback",
            "args":{"slot":slot,**CODES},"feedback":deepcopy(text)}
def read(name,**args):
    return {"action":"tool","tool_id":"normalization."+name,"args":args}


class AssetFeedback(unittest.TestCase):
    setUp=a.AssetTests.setUp;bootstrap=a.AssetTests.bootstrap;gate=a.AssetTests.gate
    args=a.AssetTests.args;asset=a.AssetTests.asset;prepare=a.AssetTests.prepare
    run_asset=a.AssetTests.run_asset;make=a.AssetTests.make

    def test_exact_descriptor_wire_and_coordinated_trace_roles(self):
        scope=demo_scope()
        feedback={"normalization."+name for name in FEEDBACK_TOOLS}
        for fmt in (SEMANTIC,LOOKUP,TRANSFORM,PROFILE,CHAIN_PROFILE_FORMAT):
            d=_descriptor(scope,fmt)
            tools={t.tool_id:t.effect_class for t in d.tools}
            self.assertEqual(tools,tool_effects(fmt))
            self.assertTrue(feedback <= set(tools))
            self.assertEqual(d.interface_version,"1.0.0")
            if fmt!=CHAIN_PROFILE_FORMAT:
                self.assertEqual(d.definition_ref["content_digest"],content_digest({
                    "toolset_revision":"1.1.0","format":fmt,"tools":[t.definition_ref for t in d.tools]}))
        for role in ROLE_BY_NAME.values():
            if role.provider_format in (SEMANTIC,LOOKUP,TRANSFORM,CHAIN_PROFILE_FORMAT):
                self.assertTrue(feedback <= _allowed_tools(role))
        self.assertFalse(feedback & _allowed_tools(ROLE_BY_NAME["normalization"]))

    def test_asset_feedback_role_trace_keeps_only_closed_result(self):
        # Projection control only: the preceding/next tests execute the
        # actual protected F04/F03 effect and owner readback.
        role=next(r for r in ROLE_BY_NAME.values() if r.provider_format==SEMANTIC)
        task_id=ID()
        turn={"call_id":ID(),"step_id":ID(),"operation_id":ID(),"invocation_id":ID(),
              "state":"settled","receipt":"success","tool_digest":"a"*64,"args_digest":"b"*64,
              "decision":report(1),"summary":{"feedback_slot":1,"created":True,"occurrences":1,
                                                "status":"open","problem":TEXT["problem"]}}
        data={"version":TRACE_VERSION,"profile":CHAIN_STUDY_PROFILE,"run_id":ID(),"case_id":ID(),
              "manifest_digest":"c"*64,"runtime_sha256":"d"*64,"recipient_sha256":"e"*64,
              "transport":"http-loopback-test","role":role.role,"ordinal":ROLE_ORDER.index(role.role)+1,
              "task_id":task_id,"domain":role.domain,"task_kind":role.task_kind,
              "scope_digest":content_digest(demo_scope()),"route_digest":"f"*64,"task_binding_digest":"9"*64,
              "task":{"task_id":task_id,"state":"WAIT_INPUT","turns":[turn]}}
        public=public_shard(data)
        self.assertEqual(validate_public_shard(public),public)
        row=public["task"]["turns"][0]
        self.assertEqual(row["decision"]["tool_id"],"normalization.report_feedback")
        self.assertEqual(row["summary"]["feedback_slot"],1)
        self.assertEqual(row["receipt"],"success")
        self.assertNotIn(TEXT["problem"].encode(),canonical_json(public))
        self.assertNotIn(TEXT["requested"].encode(),canonical_json(public))
        materializer=ROLE_BY_NAME["normalization"]
        with self.assertRaises(ValueError):
            public_shard({**data,"role":materializer.role,"ordinal":ROLE_ORDER.index(materializer.role)+1,
                          "task_kind":materializer.task_kind})
        # No unregistered role can inherit the normalization fallback.
        with self.assertRaises(ValueError):public_shard({**data,"role":"unknown-role"})

    def _domain(self,fmt):
        target="feedback."+str(uuid4()).replace("-","")[:12]
        if fmt==SEMANTIC:
            return self.make(fmt,target,{"field":"actor","meaning":"Canonical actor.",
                     "choices":[{"type":"string","unit":None}]},h.scalar_cases("string"))
        if fmt==LOOKUP:
            values=[{"value":"read","meaning":"read"},{"value":"list","meaning":"list"}]
            return self.make(fmt,target,{"meaning":"Exact action vocabulary.","keys":values,"values":values},
                             h.transform_cases("enum"))
        if fmt==TRANSFORM:
            return self.make(fmt,target,{"meaning":"Exact action conversion.","operations":["enum"],
                             "dictionaries":[self.lookup],"offsets":[]},h.transform_cases("enum"),[self.lookup])
        fields=demo_rules().to_dict()["normalizers"][0]["fields"];transforms=[]
        semantics=[{"ref":self.sems[f["name"]],"required":f["required"]} for f in fields]
        for f in fields:
            pin=self.transforms[f["operation"]]
            if pin not in transforms:transforms.append(pin)
        contract={"meaning":"Canonical source mapping.","parser":self.p_ref,"capture_schema":"1.0.0",
                  "captures":[f["capture"] for f in fields],"semantics":semantics,"transforms":transforms}
        refs={}
        for p in [self.p_ref,*[x["ref"] for x in semantics],*transforms]:
            for row in self.catalog.closure(p):refs[row["ref"]["digest"]]=row["ref"]
        args=self.args("normalization")
        return self.make(fmt,target,contract,{"training":args["training"],"frozen":args["frozen"]},refs.values())

    def _run(self,d,*,deny_copy=False):
        def decide(view):
            history=view["history"]
            if not history:return a.tool("inspect")
            if len(history)==1:
                if deny_copy:
                    return report(0,{"problem":"The literal alice is missing a conversion.",
                                     "requested":"Review the permitted choices."})
                return report(1)
            if deny_copy and len(history)==2:
                self.assertEqual(history[-1].get("local_rejection"),"feedback.corpus_copy")
                return report(1)
            if history[-1].get("tool_id")=="normalization.report_feedback":
                self.assertTrue(history[-1]["observation"]["data"]["created"])
                return read("list_open_feedback",after=0,limit=8)
            if history[-1].get("tool_id")=="normalization.list_open_feedback":
                self.assertEqual(history[-1]["observation"]["data"]["slots"],[1])
                return read("get_feedback",feedback_slot=1)
            self.assertEqual(history[-1]["observation"]["material"],TEXT)
            return {"action":"defer","reason":"insufficient_information"}
        r,t,ledger=self.run_asset(d,decide)
        self.assertEqual((r.state,r.reason_code),("WAIT_INPUT","input.unavailable"))
        self.assertTrue(ledger and all(row["state"]=="settled" for row in ledger))
        self.assertEqual(len(ledger),6 if deny_copy else 5)
        self.assertIsNone(self.writer.head(d._target["kind"],d.rule_id))
        self.assertFalse(self.state.list_requirements(source_task_id=t["task_id"]))
        return t

    def test_feedback_reports_through_actual_bridge_for_all_four_asset_formats(self):
        self.prepare()
        for fmt in (SEMANTIC,LOOKUP,TRANSFORM,PROFILE):
            with self.subTest(format=fmt):
                d=self._domain(fmt)
                t=self._run(d,deny_copy=fmt==SEMANTIC)
                auth=lambda op,o:(o["scope"],o["owner"],o["task"])==(self.scope,"normalization",t["task_id"])
                item=d.read_feedback(t,1,authorize=auth)
                self.assertEqual(item["issue"]["feedback"],TEXT)
                self.assertEqual(item["issue"]["codes"],CODES)
                self.assertEqual(item["status"],"open")
                self.assertEqual(item["occurrences"][0]["observed"]["tool"],"normalization.asset.inspect")
                self.assertEqual(len(item["occurrences"]),1)
                with self.assertRaises(FeedbackError):d.read_feedback(t,1,authorize=lambda *_:False)
                with self.assertRaises(ValueError):d.read_feedback({**t,"scope":{**self.scope,"tenant_id":ID()}},1,authorize=auth)
                with self.assertRaises(ValueError):d.read_feedback({**t,"task_id":ID()},1,authorize=auth)

    def test_scoped_replay_and_commit_fence_are_co_transactional(self):
        self.prepare();d=self._domain(SEMANTIC);t=self._run(d)
        tid=t["task_id"];cp=self.state.get_checkpoint(tid)["checkpoint"]
        receipt=next(row for row in cp["outcomes"] if row["tool_id"]=="normalization.report_feedback")
        req=self.state.get_effect(receipt["operation_id"])["request"]
        desc=d._tools["normalization.report_feedback"]
        call=Invocation(receipt["invocation_id"],receipt["operation_id"],self.scope,tid,
                        t.get("active_attempt_id") or ID(),t["current_epoch"],receipt["step_id"],
                        desc.definition_ref,desc.tool_id,desc.input.check({"slot":1,**CODES},"schema.invalid"),
                        req["policy_ref"],tuple(req["input_refs"]),lambda:None,tuple(req["precondition_refs"]))
        auth=lambda _,o:(o["scope"],o["owner"],o["task"])==(self.scope,"normalization",tid)
        item=d.read_feedback(t,1,authorize=auth);old=d.readback(call)
        self.assertEqual(old.effect_ref,receipt["effect_ref"])
        self.assertEqual(d.execute(call),old)
        self.assertEqual(d.read_feedback(t,1,authorize=auth),item)
        with self.assertRaises(ValueError):d.readback(replace(call,scope={**self.scope,"tenant_id":ID()}))
        with self.assertRaises(ValueError):d.readback(replace(call,typed_args=desc.input.check({"slot":1,**CODES,"blocking":False},"schema.invalid")))
        # New feedback operation loses authority immediately before the private
        # receipt. Both effect and receipt must roll back, not add occurrence 2.
        step=ID();d.bind_feedback(tid,step,2,TEXT)
        args=desc.input.check({"slot":2,**CODES},"schema.invalid")
        basis=d.preconditions(t,desc.tool_id,args);count=[0]
        def denied():
            count[0]+=1
            if count[0]==2:raise OwnerFence("executor.stale_epoch")
        call2=replace(call,invocation_id=ID(),operation_id=ID(),step_id=step,
                      typed_args=args,precondition_refs=basis,reauthorize=denied)
        with self.assertRaises(OwnerFence):d.execute(call2)
        self.assertEqual(d.read_feedback(t,1,authorize=auth),item)
        self.assertIsNone(d.readback(replace(call2,reauthorize=lambda:None)))
        with self.assertRaises(FeedbackError):
            d.review_feedback(t,1,expected_ref=item["ref"],status="verified",
                              evidence_ref=d.task_inputs[0],authorize=auth,verify=lambda *_:False)
        self.assertIsNone(self.writer.head(d._target["kind"],d.rule_id))
        self.assertNotIn(TEXT["problem"].encode(),canonical_json(cp))
