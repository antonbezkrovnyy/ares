"""Only in-process activities are exercised; no simulated claims about Temporal/NATS."""
import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

from ares_core._f04 import ControlError
from ares_core.engine import AgentEngine, Decision, ToolCall
from ares_core.engine_fixture import FixtureDomain, ScriptedGateway
from ares_core.orchestration import LocalWorkflow
from ares_core.state import SQLiteStateStore, StateError

from test_gateway import Harness, id4, protected


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        tmp=self.enterContext(TemporaryDirectory())
        self.path=Path(tmp)/"control.sqlite"
        self.store=self.enterContext(SQLiteStateStore(self.path,neighbors={("normalization","parser"),("parser","normalization")}))
        self.h=Harness(self.store,slots=2); self.s=self.h.session; self.w=self.h.wf

    def parent_and_requirement(self):
        parent=self.h.task("normalization"); child=self.h.task("parser")
        a=self.h.start(parent); parent=self.s.get_task(parent["task_id"])
        req=self.s.create_requirement(id4(),source_task_id=parent["task_id"],target_task_id=child["task_id"],
                                      requester_domain="normalization",target_domain="parser",
                                      criteria=[{"field":"size","unit":"bytes"}],operation_id=id4())
        return parent,child,a,req

    def satisfy(self,req):
        for to in ("ACCEPTED","VERIFICATION","SATISFIED"):
            meta={}
            if to=="SATISFIED":
                meta.update(resolved_artifact_refs=[protected(self.h.scope)["version"]],
                            resolved_evidence_refs=[protected(self.h.scope)["version"]])
            req=self.s.transition_requirement(req["requirement_id"],to,expected_revision=req["revision"],
                                              operation_id=id4(),**meta)
        return req

    def test_fc09_existing_child_releases_parent_admission_and_rechecks_no_model(self):
        parent,child,a,req=self.parent_and_requirement(); tid=parent["task_id"]; rid=req["requirement_id"]
        _,call=self.h.request(a)
        # Parent is normalization; materialize a matching current route so an unsent reservation is observable.
        call=replace(call,route_policy_ref=self.h.gw.install_route(replace(self.h.policy,policy_id=id4(),owner_domain="normalization")))
        self.h.gw.reserve(call,admission_id=a["admission_id"])
        op=id4()
        waiting=self.w.wait_dependency(tid,rid,expected_revision=parent["revision"],epoch=a["epoch"],operation_id=op)
        self.assertEqual(self.w.wait_dependency(tid,rid,expected_revision=parent["revision"],epoch=a["epoch"],operation_id=op),waiting)
        self.assertEqual(self.h.sch.get(a["admission_id"])["state"],"released")
        self.assertEqual(self.h.gw.get(call.call_id)["state"],"released")
        done=self.satisfy(req)
        seen=[]
        def check(t,r):
            seen.append(r["resolved_artifact_refs"])
            return t["task_id"]==tid and r["criteria"][0]["unit"]=="bytes"
        signal=id4()
        resumed=self.w.signal_requirement(tid,rid,expected_revision=waiting["revision"],operation_id=signal,recheck=check)
        self.assertEqual(resumed["state"],"READY")
        self.assertEqual(seen,[done["resolved_artifact_refs"]])
        self.assertEqual(self.w.signal_requirement(tid,rid,expected_revision=waiting["revision"],operation_id=signal,recheck=check),resumed)
        self.assertEqual(len(seen),1); self.assertEqual(self.h.sent,[])

    def test_fc10_parent_checks_own_criterion_not_child_status(self):
        parent,child,a,req=self.parent_and_requirement(); tid=parent["task_id"]; rid=req["requirement_id"]
        wait=self.w.wait_dependency(tid,rid,expected_revision=parent["revision"],epoch=a["epoch"],operation_id=id4())
        self.satisfy(req)
        r=self.w.signal_requirement(tid,rid,expected_revision=wait["revision"],operation_id=id4(),
                                    recheck=lambda p,q:False)
        self.assertEqual((r["state"],r["reason_code"]),("BLOCKED","dependency.unsatisfied"))
        self.assertEqual(self.h.sent,[])

    def test_resume_cannot_bypass_requester_even_when_dependency_satisfied_while_paused(self):
        parent,_,a,req=self.parent_and_requirement()
        tid,rid=parent["task_id"],req["requirement_id"]
        wait=self.w.wait_dependency(tid,rid,expected_revision=parent["revision"],epoch=a["epoch"],operation_id=id4())
        self.satisfy(req)
        with self.assertRaises(ControlError) as exc:
            self.w.resume(tid,expected_revision=wait["revision"],operation_id=id4())
        self.assertEqual(exc.exception.code,"state.transition")
        paused=self.w.pause(tid,expected_revision=wait["revision"],operation_id=id4())
        with self.assertRaises(ControlError) as exc:
            self.w.resume(tid,expected_revision=paused["revision"],operation_id=id4())
        self.assertEqual(exc.exception.code,"dependency.unsatisfied")
        checked=self.w.signal_requirement(tid,rid,expected_revision=paused["revision"],operation_id=id4(),
                                          recheck=lambda p,child:bool(child["resolved_evidence_refs"]))
        self.assertEqual(checked["state"],"PAUSED")
        self.assertEqual(self.w.resume(tid,expected_revision=checked["revision"],operation_id=id4())["state"],"READY")

    def test_hidden_satisfied_but_unreviewed_sibling_blocks_ready(self):
        parent,child,a,first=self.parent_and_requirement()
        tid=parent["task_id"]; rid=first["requirement_id"]
        other=self.s.create_requirement(id4(),source_task_id=tid,target_task_id=child["task_id"],
                                        requester_domain="normalization",target_domain="parser",
                                        criteria=[{"field":"second"}],operation_id=id4())
        wait=self.w.wait_dependency(tid,rid,expected_revision=parent["revision"],epoch=a["epoch"],operation_id=id4())
        self.satisfy(first); self.satisfy(other)
        hidden=other["requirement_id"]
        def policy(principal,action,subject):
            return not (action=="read" and subject and subject.get("kind")=="requirement" and subject.get("id")==hidden)
        with SQLiteStateStore(self.path,policy=policy) as filtered:
            h=Harness(filtered,scope=self.h.scope,slots=2,policy=False)
            with self.assertRaises(StateError) as exc:
                h.wf.signal_requirement(tid,rid,expected_revision=wait["revision"],operation_id=id4(),
                                        recheck=lambda *args:True)
            self.assertIn(exc.exception.code,{"scope.denied","policy.denied"})
        self.assertEqual(self.s.get_task(tid)["state"],"WAIT_DEPENDENCY")
        self.assertEqual(self.w.signal_requirement(tid,rid,expected_revision=wait["revision"],operation_id=id4(),
                                                  recheck=lambda *args:True)["state"],"WAIT_DEPENDENCY")
        self.assertEqual(self.w.signal_requirement(tid,hidden,expected_revision=wait["revision"],operation_id=id4(),
                                                  recheck=lambda *args:True)["state"],"READY")

    def test_fc11_cycle_rejected_on_authoritative_graph_without_extra_workflow(self):
        parent,child,_,req=self.parent_and_requirement()
        with self.assertRaises(StateError) as e:
            with self.s.atomic():
                self.s.create_requirement(id4(),source_task_id=child["task_id"],target_task_id=parent["task_id"],
                                          requester_domain="parser",target_domain="normalization",
                                          criteria=[{"field":"size"}],operation_id=id4())
        self.assertEqual(e.exception.code,"dependency.cycle")
        self.assertEqual(self.s.list_requirements(source_task_id=child["task_id"]),[])
        self.assertEqual(self.s.get_requirement(req["requirement_id"])["state"],"REQUESTED")

    def test_fc14_pause_resume_does_not_restore_old_fence(self):
        a,r=self.h.request(); tid=r.task_ref["id"]; rev=self.s.get_task(tid)["revision"]
        paused=self.w.pause(tid,expected_revision=rev,operation_id=id4())
        resumed=self.w.resume(tid,expected_revision=paused["revision"],operation_id=id4())
        b=self.h.start(resumed)
        self.assertGreater(b["epoch"],a["epoch"]); self.assertEqual(self.h.sch.get(a["admission_id"])["state"],"revoked")
        with self.assertRaises(StateError) as e: self.h.gw.reserve(r,admission_id=a["admission_id"])
        self.assertEqual(e.exception.code,"executor.stale_epoch")

    def test_fc19_lost_ack_rebuilds_projection_without_task_or_model_replay(self):
        a,r=self.h.request(); tid=r.task_ref["id"]; self.h.gw.invoke(r,admission_id=a["admission_id"])
        msg=id4()
        def lost_ack(): raise TimeoutError("queue unavailable")
        with self.assertRaises(TimeoutError): self.w.deliver(tid,message_id=msg,ack=lost_ack)
        with SQLiteStateStore(self.path) as reopened:
            h=Harness(reopened,scope=self.h.scope,clock=self.h.clock,slots=2,policy=False)
            acks=[]
            observed=h.wf.deliver(tid,message_id=msg,ack=lambda:acks.append(True))
            self.assertEqual(observed["calls"],[{"call_id":r.call_id,"state":"settled"}])
            self.assertEqual(observed,h.wf.reconcile(tid))
            self.assertEqual(acks,[True])
        self.assertEqual(self.h.sent,[r.call_id])
        self.assertEqual(self.s.get_effect(r.operation_id)["dispatch_count"],1)
        self.assertEqual(self.s.get_task(tid)["active_attempt_id"],a["attempt_id"])

    def test_expired_admission_fences_domain_at_sensitive_owner_boundary(self):
        domain=FixtureDomain(self.h.scope,domain_id="parser")
        tid=id4(); t=self.s.create_task(tid,owner_domain="parser",kind="investigate",operation_id=id4())
        t=self.s.transition_task(tid,"READY",expected_revision=t["revision"],operation_id=id4()); a=self.h.start(t,ttl=2)
        script=ScriptedGateway([Decision.tools(ToolCall("draft",{"slot":"a"}))])
        domain.before_execute=lambda _: self.h.clock.tick(3)
        engine=AgentEngine(self.s,domain,script)
        outcome=self.w.run_engine(engine,tid,a)
        self.assertEqual(domain.mutations,0)
        self.assertIn(outcome.state,{"WAIT_RESOURCE","WAIT_RETRY"})
        self.assertIn(self.h.sch.get(a["admission_id"])["state"],{"expired","released"})


if __name__=="__main__": unittest.main()
