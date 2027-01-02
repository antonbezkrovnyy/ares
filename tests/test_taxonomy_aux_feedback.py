"""K09 exact auxiliary taxonomy owner receipt/HTTP/trace acceptance."""
from copy import deepcopy
from dataclasses import replace
import json
import unittest
from uuid import uuid4

from ares_core.contracts import canonical_json,content_digest
from ares_core.coordinated_chain_admission import ROLE_BY_NAME, ROLE_ORDER, PROFILE
from ares_core.coordinated_chain_trace import (_allowed_tools, public_shard, validate_public_shard,
    VERSION as TRACE_VERSION)
from ares_core.domains import demo_scope
from ares_core.engine_types import Invocation, OwnerFence
from ares_core.module_research import _descriptor as module_descriptor
from ares_core.class_research import _descriptor as class_descriptor
from ares_core.semantic_class import class_id, CLASS_FORMAT
from ares_core.llm_provider import LEGACY_RULE_FORMATS, TAXONOMY_MODULE_FORMAT
from ares_core.research_gateway import _MODULE_TOOL_EFFECTS, _CLASS_TOOL_EFFECTS
from ares_core.research_feedback import FeedbackError, FEEDBACK_TOOLS
from test_research_feedback import TEXT, CODES, drive, tool
import test_research_feedback as feedback_tests
import test_class_authoring_gateway as cls
import test_module_authoring_gateway as mod

ID=lambda:str(uuid4())

def report(slot,text=TEXT):
    return {"action":"report_feedback","tool_id":"taxonomy.report_feedback",
            "args":{"slot":slot,**CODES},"feedback":deepcopy(text)}

def read(name,**args):
    return {"action":"tool","tool_id":"taxonomy."+name,"args":args}

class TaxonomyAuxFeedbackTests(unittest.TestCase):
    def domain(self, kind):
        fixture=(mod.ModuleAuthoringGatewayTests if kind=="module" else cls.ClassGateway)("runTest")
        fixture.setUp();self.addCleanup(fixture.doCleanups)
        d=fixture.domain(fixture.make_args(fixture.normalizer())) if kind=="module" else fixture.domain()[0]
        return fixture,d,d.rule_id if kind=="module" else class_id(d.rule_id)

    def test_exact_pins_wire_and_trace_role_allowlist(self):
        # Original exact 6728ffb descriptor, instruction and validator pins, computed
        # over the public synthetic demo scope. Existing eight tools unchanged.
        previous={"module":("17b4c71d9bbeea8c22fb84023379de56e3e4c3d17f89da9e9ea9996d2a9cb7ec", "37e9017f819c6f4375853598536ae63f07ea8ef7046f3ab8cee95528dbe8455e"),
                  "class":("954f0a0f53ab25a5e378a5851ed24e10d1c1b7984f4e3c12ea0fa924065af246", "dcad3679366d1c649fce5ac4f0ffdd55f0e2beb339313a573494974194d9d1bb")}
        feedback={"taxonomy."+n for n in FEEDBACK_TOOLS}
        for kind, factory, effects, fmt in (("module",module_descriptor,_MODULE_TOOL_EFFECTS,TAXONOMY_MODULE_FORMAT),
                                            ("class",class_descriptor,_CLASS_TOOL_EFFECTS,CLASS_FORMAT)):
            with self.subTest(kind=kind):
                d=factory(demo_scope());tools={t.tool_id:t.effect_class for t in d.tools}
                self.assertEqual(len(tools),11);self.assertEqual(tools,effects)
                self.assertEqual(d.interface_version,"1.0.0")
                self.assertEqual(content_digest([x.definition_ref for x in d.tools[:8]]),previous[kind][0])
                self.assertEqual(d.validator_ref["content_digest"],previous[kind][1])
                self.assertEqual(d.definition_ref["content_digest"],content_digest({
                    "toolset_revision":"1.1.0","format":fmt,"tools":[x.definition_ref for x in d.tools]}))
                self.assertEqual(set(tools),_allowed_tools(ROLE_BY_NAME[kind]))
                self.assertTrue(feedback <= set(tools))
                for t in d.tools[-3:]:
                    self.assertEqual(t.permissions,("taxonomy.feedback.write" if t.effect_class=="draft_mutation" else "taxonomy.feedback.read",))
        self.assertFalse(feedback & _allowed_tools(ROLE_BY_NAME["normalization"]))
        self.assertFalse(feedback & _allowed_tools(ROLE_BY_NAME["parser"]))

    def test_actual_f03_report_read_review_replay_and_scope(self):
        for kind in ("module","class"):
            with self.subTest(kind=kind):
                fx,d,target=self.domain(kind)
                result,task,cp=drive(fx.state,d,"taxonomy",d.task_type,tool("taxonomy",kind+".inspect"))
                self.assertEqual(result.state,"RUNNING",result)
                item,grant,rows=feedback_tests.FeedbackTests.assert_feedback(self,fx.state,d,task,cp,"taxonomy")
                self.assertEqual(item["occurrences"][0]["observed"]["tool"],"taxonomy."+kind+".inspect")
                self.assertIsNone(fx.sessions["taxonomy"].head("dictionary",target))
                self.assertNotIn(TEXT["problem"].encode(),canonical_json(cp))
                # Review is a separately authorized and verified transition.
                from ares_core.downstream_research import _fref
                proof=_fref(d.scope,"evidence",{"review":"independently checked synthetic issue"})
                review=d.review_feedback(task,1,expected_ref=item["ref"],status="verified",evidence_ref=proof,
                    authorize=grant,verify=lambda r,s,p:s=="verified" and p==proof)
                self.assertEqual(review["status"],"verified")
                self.assertEqual(d.read_feedback(task,1,authorize=grant,exact_ref=item["ref"]),item)
                self.assertEqual(d.model_summary(task["task_id"],rows[0]["result_ref"])["status"],"open")
                # Exact operation readback, rollback after lost permission, and
                # cross-tenant/cross-task denied. No K01 fallback for K09.
                receipt=rows[0];req=fx.state.get_effect(receipt["operation_id"])["request"]
                desc=d._tool["taxonomy.report_feedback"]
                call=Invocation(receipt["invocation_id"],receipt["operation_id"],d.scope,task["task_id"],
                    task.get("active_attempt_id") or ID(),task["current_epoch"],receipt["step_id"],desc.definition_ref,
                    desc.tool_id,desc.input.check({"slot":0,**CODES},"schema.invalid"),req["policy_ref"],
                    tuple(req["input_refs"]),lambda:None,tuple(req["precondition_refs"]))
                old=d.readback(call);self.assertEqual(old.effect_ref,receipt["effect_ref"])
                self.assertEqual(d.execute(call),old)
                self.assertEqual(d.read_feedback(task,1,authorize=grant),review)
                with self.assertRaises(ValueError):d.readback(replace(call,scope={**d.scope,"tenant_id":ID()}))
                with self.assertRaises(ValueError):d.readback(replace(call,task_id=ID()))
                step=ID();d.bind_feedback(task["task_id"],step,2,TEXT)
                args=desc.input.check({"slot":2,**CODES},"schema.invalid");basis=d.preconditions(task,desc.tool_id,args)
                count=[0]
                def deny():
                    count[0]+=1
                    if count[0]==3:raise OwnerFence("executor.stale_epoch")
                lost=replace(call,invocation_id=ID(),operation_id=ID(),step_id=step,typed_args=args,
                             precondition_refs=basis,reauthorize=deny)
                with self.assertRaises(OwnerFence):d.execute(lost)
                self.assertEqual(d.read_feedback(task,1,authorize=grant),review)
                self.assertIsNone(d.readback(replace(lost,reauthorize=lambda:None)))
                # Actual live underlying K01 content grant is rechecked even
                # when old report/list/get receipts were already settled.
                pin=d._upstream[0];fx.k._policy=lambda who,action,target:not(action=="content.read" and target==pin)
                try:
                    for row in rows:
                        with self.assertRaises(ValueError):d.model_summary(task["task_id"],row["result_ref"])
                    with self.assertRaises(ValueError):d.readback(call)
                    with self.assertRaises(ValueError):d.read_feedback(task,1,authorize=grant)
                finally:fx.k._policy=None
                # Short frozen values and original unprojected input values
                # cannot be echoed through advisory feedback.
                for val in ("list", "teach-user" if kind=="module" else "teaching-actor",
                            "read" if kind=="module" else "unrelated"):
                    with self.assertRaises(FeedbackError):
                        d.bind_feedback(task["task_id"],ID(),7,{"problem":"The token "+val.upper()+" is unexpected.","requested":"Review the contract."})

    def test_actual_k05_feedback_rejected_copy_then_private_note_and_defer(self):
        for kind in ("module","class"):
            with self.subTest(kind=kind):
                fx,d,target=self.domain(kind)
                def choose(view):
                    h=view["history"]
                    if not h:return read(kind+".inspect")
                    if len(h)==1:return report(0,{"problem":"The token list is unexpected.","requested":"Review the contract."})
                    if len(h)==2:
                        self.assertEqual(h[-1].get("local_rejection"),"feedback.corpus_copy")
                        return report(1)
                    if h[-1].get("tool_id")=="taxonomy.report_feedback":
                        self.assertEqual(h[-1]["observation"]["data"]["feedback_slot"],1)
                        return read("list_open_feedback",after=0,limit=8)
                    if h[-1].get("tool_id")=="taxonomy.list_open_feedback":
                        self.assertEqual(h[-1]["observation"]["data"]["slots"],[1])
                        return read("get_feedback",feedback_slot=1)
                    self.assertEqual(h[-1]["observation"]["material"],TEXT)
                    return {"action":"defer","reason":"insufficient_information"}
                result,peer,tid,ledger=fx.wire(d,choose,formats=(*LEGACY_RULE_FORMATS,d.rule_format),feedback=True)
                self.assertEqual((result.state,result.reason_code),("WAIT_INPUT","input.unavailable"))
                self.assertEqual(len(ledger["calls"]),6)
                self.assertTrue(all(x["state"]=="settled" for x in ledger["calls"]))
                task=fx.state.get_task(tid);item=d.read_feedback(task,1,authorize=lambda *_:True)
                self.assertEqual(item["issue"]["feedback"],TEXT)
                self.assertEqual(len(item["occurrences"]),1)
                cp=fx.state.get_checkpoint(tid)["checkpoint"]
                self.assertNotIn(TEXT["problem"].encode(),canonical_json(cp))
                self.assertNotIn(TEXT["requested"].encode(),canonical_json(cp))
                self.assertIsNone(fx.sessions["taxonomy"].head("dictionary",target))
                self.assertFalse(fx.state.list_requirements(source_task_id=tid))
                schema=peer.payloads[0]["response_format"]["json_schema"]["schema"]
                from jsonschema import Draft202012Validator
                good={"decision":report(2)}
                # Provider wrapper uses a closed decision union. A plain tool
                # call cannot route a feedback-body mutation.
                self.assertTrue(Draft202012Validator(schema).is_valid(good))
                bad={"decision":{**good["decision"],"action":"tool"}};bad["decision"].pop("feedback")
                self.assertFalse(Draft202012Validator(schema).is_valid(bad))

    def test_absent_evidence_cannot_be_fabricated_in_k05(self):
        for kind in ("module","class"):
            with self.subTest(kind=kind):
                fx,d,target=self.domain(kind)
                def choose(view):
                    h=view["history"]
                    if not h:return read(kind+".inspect")
                    if len(h)==1:
                        unavailable=report(2);unavailable["args"]["evidence"]="validation";return unavailable
                    self.assertEqual(h[-1].get("local_rejection"),"feedback.evidence_unavailable")
                    return {"action":"defer","reason":"insufficient_information"}
                result,peer,tid,ledger=fx.wire(d,choose,formats=(*LEGACY_RULE_FORMATS,d.rule_format),feedback=True)
                self.assertEqual((result.state,result.reason_code),("WAIT_INPUT","input.unavailable"))
                self.assertEqual(len(ledger["calls"]),3)
                cp=fx.state.get_checkpoint(tid)["checkpoint"]
                self.assertFalse(any(x["tool_id"]=="taxonomy.report_feedback" for x in cp["outcomes"]))
                with self.assertRaises(FeedbackError):d.read_feedback(fx.state.get_task(tid),1,authorize=lambda *_:True)
                self.assertIsNone(fx.sessions["taxonomy"].head("dictionary",target))

    def test_missing_feedback_permission_is_not_an_authoring_capability(self):
        for kind in ("module","class"):
            with self.subTest(kind=kind):
                fx,d,target=self.domain(kind)
                def choose(view):
                    self.assertFalse({"taxonomy."+n for n in FEEDBACK_TOOLS} & {x["name"] for x in view["tools"]})
                    return {"action":"defer","reason":"insufficient_information"}
                result,peer,tid,ledger=fx.wire(d,choose,formats=(*LEGACY_RULE_FORMATS,d.rule_format))
                self.assertEqual((result.state,result.reason_code),("WAIT_INPUT","input.unavailable"))
                self.assertEqual(len(ledger["calls"]),1)
                self.assertIsNone(fx.sessions["taxonomy"].head("dictionary",target))

    def test_public_trace_projection_feedback_text_excluded(self):
        for kind in ("module","class"):
            role=ROLE_BY_NAME[kind];tid=ID()
            turn={"call_id":ID(),"step_id":ID(),"operation_id":ID(),"invocation_id":ID(),
                  "state":"settled","receipt":"success","tool_digest":"a"*64,"args_digest":"b"*64,
                  "decision":report(1),"summary":{"feedback_slot":1,"created":True,"occurrences":1,
                                                    "status":"open","problem":TEXT["problem"]}}
            data={"version":TRACE_VERSION,"profile":PROFILE,"run_id":ID(),"case_id":ID(),
                "manifest_digest":"c"*64,"runtime_sha256":"d"*64,"recipient_sha256":"e"*64,
                "transport":"http-loopback-test","role":role.role,"ordinal":ROLE_ORDER.index(role.role)+1,
                "task_id":tid,"domain":role.domain,"task_kind":role.task_kind,
                "scope_digest":content_digest(demo_scope()),"route_digest":"f"*64,"task_binding_digest":"9"*64,
                "task":{"task_id":tid,"state":"WAIT_INPUT","turns":[turn]}}
            public=public_shard(data);self.assertEqual(validate_public_shard(public),public)
            row=public["task"]["turns"][0];self.assertEqual(row["decision"]["tool_id"],"taxonomy.report_feedback")
            self.assertEqual(row["summary"]["feedback_slot"],1)
            self.assertNotIn(TEXT["problem"].encode(),canonical_json(public))
            self.assertNotIn(TEXT["requested"].encode(),canonical_json(public))
            wrong=deepcopy(data);wrong["task"]["turns"][0]["decision"]["tool_id"]="taxonomy."+("class" if kind=="module" else "module")+".inspect"
            with self.assertRaises(ValueError):public_shard(wrong)

if __name__=='__main__':unittest.main()
