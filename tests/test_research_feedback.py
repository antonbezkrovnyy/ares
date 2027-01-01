"""K09: actual F03 domain tools, independent gates and private task-bound SQLite.

No external provider, credentials, raw customer data or transferred MVP++ rules.
"""
import copy
import json
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4

from ares_core.engine import AgentEngine
from ares_core.engine_fixture import FixturePolicy, ScriptedGateway
from ares_core.engine_types import Decision, Invocation, Limits, ToolCall
from ares_core.knowledge_registry import KnowledgeRegistry
from ares_core.parser_controls import parser_publication_gate
from ares_core.parser_research import ParserResearchDomain
from ares_core.research_feedback import FeedbackError, validate_feedback_text
from ares_core.state import SQLiteStateStore

import test_downstream_research as downstream_fixture
import test_parser_research as parser_fixture

ID = lambda: str(uuid4())
TEXT = {"problem": "The field contract is unclear. An independent example is needed.",
        "requested": "Please clarify the expected behavior for absent values."}
CODES = {"category": "evidence", "problem": "insufficient_evidence", "remedy": "supply_examples",
         "blocking": True, "evidence": "observation"}


def tool(owner, name, **args):
    return Decision.tools(ToolCall(owner+"."+name, args))


def report(domain, owner, slot):
    def decision(ctx):
        domain.bind_feedback(ctx.task_id, ctx.step_id, slot, TEXT)
        return tool(owner, "report_feedback", slot=slot, **CODES)
    return decision


def drive(state, domain, owner, task_type, observe, *, extra=()):
    task = state.create_task(ID(), owner_domain=owner, kind=task_type, operation_id=ID(),
                             input_refs=domain.task_inputs, goal_criteria=domain.goal_criteria)
    task = state.transition_task(task["task_id"], "READY", expected_revision=task["revision"], operation_id=ID())
    attempt = ID()
    task = state.start_attempt(task["task_id"], attempt, expected_revision=task["revision"], operation_id=ID())
    policy = FixturePolicy(state.scope)
    policy.permissions |= {p for d in domain.descriptor.tools for p in (*d.permissions, "tool."+d.effect_class)}
    steps = [observe, report(domain, owner, 0), tool(owner, "list_open_feedback", after=0, limit=1),
             tool(owner, "get_feedback", feedback_slot=1), report(domain, owner, 1),
             tool(owner, "get_feedback", feedback_slot=1), *extra]
    gateway = ScriptedGateway(steps)
    result = AgentEngine(state, domain, gateway, policy=policy, limits=Limits(max_model_calls=16)).run(
        task["task_id"], attempt, task["current_epoch"], max_steps=len(steps))
    return result, task, state.get_checkpoint(task["task_id"])["checkpoint"]


class FeedbackTests(unittest.TestCase):
    def assert_feedback(self, state, domain, task, cp, owner):
        tid = task["task_id"]
        rows = [x for x in cp["outcomes"] if x["tool_id"].endswith(("report_feedback", "list_open_feedback", "get_feedback"))]
        self.assertEqual(len(rows), 5)
        self.assertTrue(all(x["status"] == "success" for x in rows))
        a, listed, get, b, final = [domain.model_summary(tid, x["result_ref"]) for x in rows]
        self.assertEqual(a, {"feedback_slot":1,"created":True,"occurrences":1,"status":"open"})
        self.assertEqual(listed, {"slots":[1],"next_after":0,"complete":True})
        self.assertEqual(get, {"feedback_slot":1,**CODES,"occurrences":1,"status":"open"})
        self.assertEqual(b, {"feedback_slot":1,"created":False,"occurrences":2,"status":"open"})
        self.assertEqual(final, {"feedback_slot":1,**CODES,"occurrences":2,"status":"open"})
        self.assertEqual(domain.model_material(tid, rows[-1]["result_ref"]), TEXT)
        self.assertNotIn(TEXT["problem"], json.dumps(cp))
        self.assertNotIn(TEXT["requested"], json.dumps(cp))
        for r in rows[0], rows[3]:
            self.assertEqual(r["effect_ref"]["entity"]["kind"], "research_feedback_occurrence")
            self.assertEqual(state.get_effect(r["operation_id"])["state"], "CONFIRMED")
        self.assertNotEqual(rows[0]["effect_ref"], rows[3]["effect_ref"])
        owner_grant = lambda op, obj: (obj["owner"],obj["task"],obj["scope"]) == (owner,tid,task["scope"])
        private = domain.read_feedback(task, 1, authorize=owner_grant)
        self.assertEqual(private["issue"]["feedback"], TEXT)
        self.assertEqual(private["issue"]["inputs"], domain.task_inputs)
        self.assertEqual(private["issue"]["owner"], owner)
        self.assertEqual(len(private["occurrences"]), 2)
        observed = cp["outcomes"][0]["result_ref"]
        self.assertTrue(all(x["result_ref"] == observed for x in private["occurrences"]))
        self.assertTrue(all(x["observed"]["tool"] == cp["outcomes"][0]["tool_id"] and
                            x["observed"]["summary"] == domain.model_summary(tid, observed)
                            for x in private["occurrences"]))
        with self.assertRaises(FeedbackError): domain.read_feedback(task, 1, authorize=lambda *_: False)
        with self.assertRaises(Exception): domain.read_feedback({**task,"task_id":ID()}, 1, authorize=owner_grant)
        with self.assertRaises(Exception): domain.read_feedback({**task,"scope":{**task["scope"],"tenant_id":ID()}},1,authorize=owner_grant)
        # A deliberately unverified review cannot convert a model's blocking hint into proof.
        with self.assertRaises(FeedbackError):
            domain.review_feedback(task,1,expected_ref=private["ref"],status="verified",
                evidence_ref=domain.task_inputs[0],authorize=owner_grant,verify=lambda *_:False)
        self.assertEqual(domain.read_feedback(task,1,authorize=owner_grant)["status"],"open")
        self.assertEqual(state.get_task(tid)["state"],"RUNNING")  # no automatic requirement or gate outcome
        self.assertFalse(state.list_requirements(source_task_id=tid))
        return private, owner_grant, rows

    def test_parser_catalog_scope_feedback_replay_and_owner_verification(self):
        p = parser_fixture
        with tempfile.TemporaryDirectory() as tmp, SQLiteStateStore(Path(tmp)/"state.sqlite") as db:
            folder, scope = Path(tmp), p.demo_scope()
            session = db.session(scope,ID())
            trusted, denied = [], set()
            k = KnowledgeRegistry(folder/"catalog", gate=lambda ctx: parser_publication_gate(ctx,trusted_controls=trusted),
                                  policy=lambda who,action,target: action not in denied)
            self.addCleanup(k.close)
            owner = k.session(scope,"parser-owner",roles=("owner",),domain="parser")
            evidence = owner.record_evidence("suite",kind="controls",content={"target":p.RID,"cases":p.cases()},operation_id=ID())
            trusted.append(evidence)
            pin = owner.stage(kind="rule",id=p.RID,version="1.0.0",title="Teaching parser",
                              description="Published meter template",tags=("meter",),content=p.rule(),evidence=[evidence],operation_id=ID())
            owner.publish(pin,expected_head=None,operation_id=ID())
            args = dict(source=p.SOURCE,rule_id="new-parser-target",training=[p.TRAIN],controls=p.cases(),catalog=owner,
                        store_path=folder/"parser",synthetic_authorized=True)
            domain=ParserResearchDomain(scope,**args)
            try:
                result, task, cp=drive(session,domain,"parser","research_parser",tool("parser","probe",sample=0),
                    extra=(tool("parser","search",mode="source"),tool("parser","evaluate",target="catalog",slot=0)))
                self.assertEqual(result.state,"RUNNING",result)
                private, grant, rows=self.assert_feedback(session,domain,task,cp,"parser")
                review_ref=cp["outcomes"][-1]["evidence_refs"][0]
                proof=domain.evidence(task["task_id"],review_ref)
                self.assertTrue(proof["report"]["passed"])
                def verify(record, status, ref):
                    return status in ("verified","resolved") and ref==review_ref and domain.evidence(
                        task["task_id"],ref)["report"]["passed"]
                reviewed=domain.review_feedback(task,1,expected_ref=private["ref"],status="verified",
                                                evidence_ref=review_ref,authorize=grant,verify=verify)
                self.assertEqual(reviewed["status"],"verified")
                resolved=domain.review_feedback(task,1,expected_ref=reviewed["ref"],status="resolved",
                                                evidence_ref=review_ref,authorize=grant,verify=verify)
                self.assertEqual(resolved["status"],"resolved")
                self.assertEqual(domain.model_summary(task["task_id"],rows[0]["result_ref"])["status"],"open")
                with self.assertRaises(FeedbackError):
                    domain.review_feedback(task,1,expected_ref=private["ref"],status="verified",
                                            evidence_ref=review_ref,authorize=grant,verify=verify)
                with self.assertRaises(FeedbackError):
                    domain.bind_feedback(task["task_id"],ID(),7,{"problem":p.TRAIN,"requested":"Review values."})
            finally:
                domain.close()
            reopened=ParserResearchDomain(scope,**args)
            try:
                self.assertEqual(reopened.read_feedback(task,1,authorize=grant),resolved)
                self.assertEqual(reopened.read_feedback(task,1,authorize=grant,exact_ref=private["ref"]),private)
                self.assertEqual(reopened.model_material(task["task_id"], rows[-1]["result_ref"]),TEXT)
                # New task_id with same input snapshot does not inherit private feedback.
                self.assertEqual(reopened._feedback.list_open(ID(),{"after":0,"limit":16})[0]["slots"],[])
            finally:
                reopened.close()

    def test_normalization_and_taxonomy_actual_catalog_and_advisory_tools(self):
        fixture=downstream_fixture.Research("runTest")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        for owner in ("normalization","taxonomy"):
            with self.subTest(owner=owner):
                up=fixture.p_ref if owner=="normalization" else fixture.normalizer()
                args=fixture.args(owner,up=up)
                # The helper normalizer publishes a separate target; don't let exact reuse
                # suppress the new task's intended tool exercise.
                args["rule_id"]="new-"+owner
                domain=fixture.create(owner,args)
                result,task,cp=drive(fixture.state,domain,owner,"research_rule",tool(owner,"inspect"))
                self.assertEqual(result.state,"RUNNING",result)
                private,grant,rows=self.assert_feedback(fixture.state,domain,task,cp,owner)
                again=fixture.create(owner,args)
                self.assertEqual(again.read_feedback(task,1,authorize=grant),private)
                self.assertEqual(again.model_material(task["task_id"],rows[-1]["result_ref"]),TEXT)
                self.assertIsNone(fixture.sessions[owner].head("rule",domain.rule_id))

    def test_text_egress_shape_and_grant_reject_arbitrary_strings(self):
        for value in [
            {"problem":"paste https://bad.invalid/secret","requested":"Review the entry."},
            {"problem":"see raw\nlog line","requested":"Review."},
            {"problem":"key=value","requested":"Review."},
            {"problem":"payload 777712345","requested":"Review."},
            {"problem":"a"*181,"requested":"Review."},
            {"problem":"A concern.","requested":"Review.","chain_of_thought":"hidden"},
            {"problem":"BEGIN PRIVATE KEY","requested":"Review."}]:
            with self.subTest(value=value), self.assertRaises(FeedbackError): validate_feedback_text(value)
        self.assertEqual(validate_feedback_text(TEXT),TEXT)
        p=parser_fixture
        d=ParserResearchDomain(p.demo_scope(),source=p.SOURCE,rule_id="no-egress",training=[p.TRAIN],controls=p.cases())
        self.addCleanup(d.close)
        with self.assertRaises(FeedbackError): d.bind_feedback(ID(),ID(),0,TEXT)
        tool=d._tools["parser.report_feedback"]
        with self.assertRaises(Exception): tool.input.check({"slot":0,**CODES,"summary":TEXT["problem"]},"tool.invalid_arguments")
