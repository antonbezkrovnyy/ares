"""Independent module authorship and exact reuse through actual F03/K01."""
import copy
import json
import unittest

from ares_core.contracts import canonical_json
from ares_core.domains.rules import DomainError, ref
from ares_core.downstream_module_catalog import MODULE_FORMAT, CONTROLS_FORMAT, verify_module_definition
from ares_core.engine_types import Decision, ToolCall
from ares_core.knowledge_registry import KnowledgeError, to_version_ref
from ares_core.module_research import ModuleResearchDomain, publish_module_terminal
from ares_core.downstream_research import verify_staged
import test_downstream_research as support


def uid():
    return support.uid()


def present(value):
    return {"state":"present","value":value}


def missing():
    return {"state":"missing"}


class Authoring(unittest.TestCase):
    setUp=support.Research.setUp
    bootstrap=support.Research.bootstrap
    args=support.Research.args
    create=support.Research.create
    normalizer=support.Research.normalizer
    run_script=support.Research.run_script

    def gate(self,ctx):
        if ctx["candidate"]["content"].get("format")==MODULE_FORMAT:
            self.contexts.append(ctx)
            return verify_module_definition(ctx,trusted_controls=self.trusted)
        return support.Research.gate(self,ctx)

    def make_args(self, up, *, target="document.measurement", reuse=(), export=(), synthetic=True):
        # Actual authorized normalized observations from independently frozen
        # K04 upstream research. Authoring sees abstract slots only.
        examples=self.args("taxonomy",up=up)["training"]
        slots=[{"name":"operation","type":"string","unit":None},{"name":"size","type":"integer","unit":"bytes"}]
        bindings=[{"slot":"operation","field":"action"},{"slot":"size","field":"size_bytes"}]
        teaching=[{"upstream":examples[0],"bindings":bindings,
                   "expected":{"status":"applied","fields":{"bytes":128}}},
                  {"upstream":examples[1],"bindings":bindings,
                   "expected":{"status":"not_applicable"}}]
        def c(name,cat,operation,size,status,fields=None):
            return {"id":name,"category":cat,"slots":{"operation":operation,"size":size},
                    "expected":{"status":status,**({"fields":fields} if fields is not None else {})}}
        controls={"format":CONTROLS_FORMAT,"scope":self.scope,"target":{"id":target,"version":"1.0.0"},
            "cases":[c("positive","positive",present("read"),present(2048),"applied",{"bytes":2048}),
                     c("zero","boundary",present("read"),present(0),"applied",{"bytes":0}),
                     c("excluded","negative",present("list"),present(72),"not_applicable"),
                     c("unknown","negative",missing(),present(2),"unknown"),
                     c("required-missing","negative",present("read"),missing(),"missing_required")]}
        return dict(module_id=target,module_version="1.0.0",purpose="Document read measurement in bytes",
                    semantic_slots=slots,training=teaching,controls=controls,
                    state_path=self.path/(target+".sqlite"),reuse_refs=reuse,model_catalog_refs=export,
                    synthetic_authorized=synthetic)

    def domain(self,args):
        d=ModuleResearchDomain(self.sessions["taxonomy"],**args)
        self.addCleanup(d.close)
        return d

    def proposal(self,args):
        return {"format":MODULE_FORMAT,"id":args["module_id"],"version":args["module_version"],
                "description":"Size of a read document, in bytes.","slots":args["semantic_slots"],
                "fields":[{"name":"bytes","slot":"size","required":True,"description":"Observed size in bytes."}],
                "applicability":{"all_of":[{"slot":"operation","op":"equals","value":"read"}]}}

    def call(self,name,**args):
        return Decision.tools(ToolCall("taxonomy.module."+name,args))

    def bind(self,d,native,slot=0,base=None):
        def step(ctx):
            d.bind_proposal(ctx.task_id,ctx.step_id,slot,native)
            return self.call("draft",slot=slot) if base is None else self.call("repair",slot=slot,base=base)
        return step

    def finish(self,d,slot=0,*,target="draft"):
        return lambda ctx:Decision.finish(d.candidate_for_slot(ctx.task_id,slot,target=target))

    def publish(self,d,task,*,approve=True):
        return publish_module_terminal(self.state,d,self.sessions["taxonomy"],self.publishers["taxonomy"],
            task["task_id"],authorize=lambda *x:approve,expected_head=d.expected_head)

    def visible(self,d,task,gw,name):
        rr=next(r["result_ref"] for c in gw.contexts for r in c.results if r["tool_id"]=="taxonomy.module."+name)
        return d.model_summary(task["task_id"],rr),d.model_material(task["task_id"],rr)

    def author(self,up):
        args=self.make_args(up);d=self.domain(args)
        bad=self.proposal(args);bad["applicability"]["all_of"]=[]
        good=self.proposal(args)
        steps=[self.call("inspect"),self.call("search",mode="approved"),self.bind(d,bad),
               self.call("preview",target="draft",slot=0,sample=1),self.call("test",target="draft",slot=0),
               self.call("stage",slot=0),self.bind(d,good,slot=1,base=0),
               self.call("preview",target="draft",slot=1,sample=1),self.call("test",target="draft",slot=1),
               self.call("stage",slot=1),self.finish(d,1)]
        result,task,gw=self.run_script(d,steps)
        self.assertEqual(result.state,"SUCCEEDED",result)
        self.assertIsNone(d.candidate_for_slot(task["task_id"],0))
        self.assertEqual(d.rule_format,MODULE_FORMAT)
        self.assertEqual(d.proposal_context(None)["semantic_slots"],args["semantic_slots"])
        self.assertIsNone(self.sessions["taxonomy"].head("dictionary",d.rule_id))
        # The owner, not a model, separately authorizes publication.
        with self.assertRaisesRegex(DomainError,"module.publish_denied"):
            self.publish(d,task,approve=False)
        with self.assertRaisesRegex(KnowledgeError,"knowledge.gate_rejected"):
            self.publish(d,task)
        # K01 operation id binds the rejected verdict. Use the authorized gate
        # in actual composition before publishing; a new rejected candidate
        # must not be retried with a different approval under the same ID.
        return d,task,gw,args

    def successful_author(self,up):
        args=self.make_args(up);d=self.domain(args)
        self.trusted.append(d.controls_ref)
        good=self.proposal(args)
        result,task,gw=self.run_script(d,[self.call("inspect"),self.call("search",mode="approved"),
            self.bind(d,good),self.call("preview",target="draft",slot=0,sample=0),
            self.call("test",target="draft",slot=0),self.call("stage",slot=0),self.finish(d)])
        self.assertEqual(result.state,"SUCCEEDED",result)
        self.assertIsNone(self.sessions["taxonomy"].head("dictionary",d.rule_id))
        published=self.publish(d,task)
        self.assertEqual(self.publish(d,task),published)  # exact lost-response readback
        self.assertFalse(published["reused"])
        return d,task,gw,args,published["registry_ref"]

    def test_true_authoring_repair_and_separate_gate(self):
        up=self.normalizer()
        d,task,gw,args=self.author(up)
        # Teaching projected abstract slots, not arbitrary upstream/raw or
        # frozen values. The bad candidate's independent controls reject it.
        summary,material=self.visible(d,task,gw,"inspect")
        self.assertEqual(summary,{"observations":2,"slots":2})
        self.assertIn("128",json.dumps(material))
        self.assertNotIn("teach-user",json.dumps(material))
        self.assertNotIn("2048",json.dumps(material))
        self.assertNotIn("raw",json.dumps(material))
        test_summary,test_material=self.visible(d,task,gw,"test")
        self.assertFalse(test_summary["passed"])
        self.assertFalse(test_summary["negative"])
        self.assertIsNone(test_material)
        self.assertIsNone(self.sessions["taxonomy"].head("dictionary",d.rule_id))
        self.assertNotIn(b"2048",canonical_json(self.state.get_checkpoint(task["task_id"])))
        self.assertNotIn(b"teach-user",canonical_json(self.state.get_checkpoint(task["task_id"])))

    def test_publish_and_exact_zero_call_reuse_then_cross_identity_owner_approved_reuse(self):
        up=self.normalizer()
        d,task,gw,args,pin=self.successful_author(up)
        self.assertTrue(verify_module_definition(self.contexts[-1],trusted_controls=self.trusted)["passed"])
        self.assertEqual(self.sessions["taxonomy"].read(pin)["content"],self.proposal(args))
        reopened=self.domain(args)
        result,reuse_task,_=self.run_script(reopened,[])
        self.assertEqual((result.state,result.model_calls,result.tool_calls),("SUCCEEDED",0,0))
        self.assertTrue(self.publish(reopened,reuse_task)["reused"])
        # Exact independent module reused for a different owner semantic goal
        # only after authorized search/read and new independently frozen suite.
        alias=self.make_args(up,target="document.other-measurement",reuse=[pin],export=[pin])
        other=self.domain(alias)
        result,t,g=self.run_script(other,[self.call("search",mode="approved"),self.call("read",slot=0),
             self.call("test",target="catalog",slot=0),self.finish(other,target="catalog")])
        self.assertEqual(result.state,"SUCCEEDED",result)
        _,material=self.visible(other,t,g,"read")
        self.assertEqual(material["definition"],self.proposal(args))
        self.assertTrue(self.publish(other,t)["reused"])
        self.assertEqual(self.publish(other,t)["registry_ref"],pin)
        self.assertIsNone(self.sessions["taxonomy"].head("dictionary",alias["module_id"]))
        # Never duplicate a known owner-approved equivalent by ignoring search.
        dup=self.domain(self.make_args(up,target="document.duplicate",reuse=[pin]))
        native=self.proposal(self.make_args(up,target="document.duplicate"))
        result,t,g=self.run_script(dup,[self.bind(dup,native),self.call("test",target="draft",slot=0),
            self.call("stage",slot=0),Decision.finish(support.fixture_ref(self.scope,"candidate",99,{"bad":True}))])
        self.assertNotEqual(result.state,"SUCCEEDED")
        self.assertIsNone(dup.candidate_for_slot(t["task_id"],0))
        rejection=next(r for c in g.contexts for r in c.results if r["tool_id"]=="taxonomy.module.stage")
        self.assertEqual(rejection["reason_code"],"module.reuse_available")
        from ares_core.tool_rejection import rejection_reason
        self.assertEqual(rejection_reason("normalization","module.reuse_available"),"tool.rejected")
        self.assertEqual(rejection_reason("taxonomy","module.arbitrary-text"),"tool.rejected")

    def test_frozen_acl_authority_and_unbound_proposals(self):
        up=self.normalizer()
        args=self.make_args(up)
        for change in ("overlap","lineage","scope","binding","controls","slots"):
            bad=copy.deepcopy(args)
            if change=="overlap":
                bad["controls"]["cases"][0]["slots"]={"operation":present("read"),"size":present(128)}
            elif change=="lineage":
                bad["training"][0]["upstream"]["stage"]["values"]["action"]["lineage"]["capture"]="object"
            elif change=="scope":
                bad["training"][0]["upstream"]["scope"]["tenant_id"]=uid()
            elif change=="binding":bad["training"][0]["bindings"][0]["field"]="size_bytes"
            elif change=="controls":bad["controls"]["cases"]=bad["controls"]["cases"][:2]
            else:bad["semantic_slots"].reverse()
            with self.subTest(change=change),self.assertRaises(DomainError):
                self.domain(bad)
        d=self.domain(args)
        with self.assertRaises(DomainError):
            d.bind_proposal(uid(),uid(),0,self.proposal(args))
        bad=self.proposal(args);bad["id"]="other.module"
        result,t,_=self.run_script(d,[self.call("stage",slot=0),
              Decision.finish(support.fixture_ref(self.scope,"candidate",99,{"bad":True}))])
        self.assertNotEqual(result.state,"SUCCEEDED")
        with self.assertRaises(DomainError):
            d.bind_proposal(t["task_id"],uid(),0,bad)
        self.assertIsNone(self.sessions["taxonomy"].head("dictionary",d.rule_id))
        # A protected read must re-cross upstream authorization, even after a
        # successful earlier receipt (no cached grant).
        d2=self.domain(args)
        result,t,g=self.run_script(d2,[self.call("inspect"),
            Decision.finish(support.fixture_ref(self.scope,"candidate",99,{"bad":True}))])
        rr=next(r["result_ref"] for c in g.contexts for r in c.results if r["tool_id"]=="taxonomy.module.inspect")
        self.k._policy=lambda actor,action,target:not(action=="content.read" and target==up)
        try:
            with self.assertRaises(KnowledgeError):
                d2.model_material(t["task_id"],rr)
        finally:
            self.k._policy=None

    def test_stage_crash_reopens_exact_snapshot_and_never_publishes_unknown_task(self):
        from ares_core.engine import AgentEngine
        from ares_core.engine_fixture import FixturePolicy, ScriptedGateway
        from ares_core.engine_types import Limits
        up=self.normalizer();args=self.make_args(up);d=self.domain(args)
        self.assertTrue(d.model_material_authorized)
        capture=[]
        class ProcessCrash(BaseException):
            pass
        def crash(call,*rest):
            capture.append(call)
            raise ProcessCrash()
        d._stage_receipt=crash
        task=self.state.create_task(uid(),owner_domain="taxonomy",kind=d.task_type,operation_id=uid(),
                                    input_refs=d.task_inputs,goal_criteria=d.goal_criteria)
        task=self.state.transition_task(task["task_id"],"READY",expected_revision=task["revision"],operation_id=uid())
        aid=uid()
        task=self.state.start_attempt(task["task_id"],aid,expected_revision=task["revision"],operation_id=uid())
        epoch=task["current_epoch"];pol=FixturePolicy(self.scope);pol.permissions|={"tool.validate"}
        reopened=None
        gw=ScriptedGateway([self.bind(d,self.proposal(args)),self.call("test",target="draft",slot=0),
                            self.call("stage",slot=0),
                            lambda ctx: Decision.finish(reopened.candidate_for_slot(ctx.task_id,0))])
        engine=AgentEngine(self.state,d,gw,policy=pol,limits=Limits(max_model_calls=16,max_tool_calls=32))
        with self.assertRaises(ProcessCrash):
            engine.run(task["task_id"],aid,epoch,max_steps=32)
        self.assertEqual(len(capture),1)
        op=capture[0].operation_id
        self.assertEqual(self.state.get_effect(op)["state"],"DISPATCHED")
        with self.assertRaisesRegex(DomainError,"module.publish_task"):
            self.publish(d,task)
        # An unrelated release advances the K01 watermark, not the old task pin.
        self.bootstrap("taxonomy",kind="dictionary",id="other.unrelated",version="1.0.0",
                       title="Unrelated",description="Unrelated fixture",tags=[],content={"unrelated":True})
        with self.assertRaises(DomainError):
            self.domain(args).candidate_for_slot(task["task_id"],0)
        reopened=self.domain({**args,"catalog_snapshot":d.catalog_snapshot})
        self.assertIsNone(reopened.candidate_for_slot(task["task_id"],0))
        reopened.execute=lambda c:self.fail("uncertain K01 stage must not be dispatched twice")
        resume=AgentEngine(self.state,reopened,gw,policy=pol,limits=Limits(max_model_calls=16,max_tool_calls=32))
        result=resume.run(task["task_id"],aid,epoch,max_steps=32)
        self.assertEqual(result.state,"SUCCEEDED",result)
        self.assertEqual(self.state.get_effect(op)["state"],"CONFIRMED")
        self.assertIsNotNone(reopened.candidate_for_slot(task["task_id"],0))
        self.assertIsNone(self.sessions["taxonomy"].head("dictionary",d.rule_id))

    def test_version_evolution_requires_original_owner_base_and_independent_regression(self):
        up=self.normalizer()
        _,_,_,args,pin=self.successful_author(up)
        upgrade=copy.deepcopy(args)
        upgrade["module_version"]="1.1.0"
        upgrade["controls"]["target"]["version"]="1.1.0"
        upgrade["state_path"]=self.path/"upgrade.sqlite"
        no_base=self.domain(upgrade)
        steps=[self.bind(no_base,self.proposal(upgrade)),
               self.call("test",target="draft",slot=0),self.call("stage",slot=0),
               Decision.finish(support.fixture_ref(self.scope,"candidate",99,{"bad":True}))]
        result,t,_=self.run_script(no_base,steps)
        self.assertNotEqual(result.state,"SUCCEEDED")
        self.assertIsNone(no_base.candidate_for_slot(t["task_id"],0))
        upgrade["expected_head"]=pin
        d=self.domain(upgrade);self.trusted.append(d.controls_ref)
        self.assertEqual(d.expected_head,pin)
        result,t,_=self.run_script(d,[self.bind(d,self.proposal(upgrade)),
            self.call("test",target="draft",slot=0),self.call("stage",slot=0),self.finish(d)])
        self.assertEqual(result.state,"SUCCEEDED")
        with self.assertRaisesRegex(DomainError,"module.publish_base"):
            publish_module_terminal(self.state,d,self.sessions["taxonomy"],self.publishers["taxonomy"],
                                    t["task_id"],authorize=lambda *a:True)
        published=self.publish(d,t)
        self.assertEqual(published["registry_ref"]["version"],"1.1.0")
        self.assertEqual(self.publish(d,t),published)
        self.assertTrue(self.contexts[-1]["previous"]["ref"]==pin)
        self.assertTrue(verify_module_definition(self.contexts[-1],trusted_controls=self.trusted)["checks"]["regression"])
        self.assertEqual(self.sessions["taxonomy"].read(pin)["content"],self.proposal(args))

    def test_actual_protected_observation_size_checked_before_synthetic_admission(self):
        from ares_core.domains import normalize, parse
        from ares_core.research_material import MAX_OBSERVATION_BYTES
        up=self.normalizer();view=support.View(self.p,self.n)
        slots=[{"name":"object","type":"string","unit":None}]
        teaching=[]
        for i in range(9):
            value=str(i)+"x"*2900
            raw={"family":"archive-read","timestamp":"2026-09-11T12:00:00+02:00",
                 "user":"teaching-user","op":"read","object":value,"bytes":"1"}
            normalized=normalize(view,parse(view,json.dumps(raw,separators=(",",":")),self.p["source"]))
            self.assertEqual(normalized["outcome"],"normalized")
            teaching.append({"upstream":{"scope":self.scope,"upstream_ref":up,"observation_id":uid(),
                                         "stage":normalized},
                             "bindings":[{"slot":"object","field":"document"}],
                             "expected":{"status":"applied","fields":{"identity":value}}})
        target="document.large-object";version="1.0.0"
        controls={"format":CONTROLS_FORMAT,"scope":self.scope,"target":{"id":target,"version":version},"cases":[
            {"id":"positive","category":"positive","slots":{"object":present("small-a")},
             "expected":{"status":"applied","fields":{"identity":"small-a"}}},
            {"id":"boundary","category":"boundary","slots":{"object":present("small-b")},
             "expected":{"status":"applied","fields":{"identity":"small-b"}}},
            {"id":"negative","category":"negative","slots":{"object":missing()},
             "expected":{"status":"missing_required"}}]}
        args=dict(module_id=target,module_version=version,purpose="Document identity",semantic_slots=slots,
                  training=teaching,controls=controls,state_path=self.path/"oversize.sqlite",synthetic_authorized=True)
        with self.assertRaisesRegex(DomainError,"module.research_material_size"):
            self.domain(args)
        local=self.domain({**args,"synthetic_authorized":False})
        self.assertFalse(local.model_material_authorized)
        self.assertGreater(len(canonical_json(local._inspect_material())),MAX_OBSERVATION_BYTES)
        result,t,g=self.run_script(local,[self.call("inspect"),
            Decision.finish(support.fixture_ref(self.scope,"candidate",99,{"local":True}))])
        _,material=self.visible(local,t,g,"inspect")
        self.assertIsNone(material)
