"""F04 local fault scenarios. All model routes are synthetic callback fixtures."""
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from ares_core._f04 import ControlError, timestamp
from ares_core.contracts import content_digest
from ares_core.gateway import ContextAccess, Limits, ModelGateway, ModelRequest, ProviderResult, RoutePolicy
from ares_core.orchestration import LocalWorkflow
from ares_core.scheduler import Scheduler
from ares_core.state import SQLiteStateStore, StateError


def id4(): return str(uuid4())


def money(value): return {"currency":"USD","amount":value}


def protected(scope,*,category="synthetic",kind="evidence"):
    return {"version":{"entity":{"kind":kind,"id":id4(),"scope":dict(scope)},"revision":1,
                       "content_digest":content_digest({"synthetic":"fixture"})},
            "content_kind":"fixture","size_bytes":8,"category":category}


class Clock:
    def __init__(self): self.now=datetime(2027,1,1,8,tzinfo=timezone.utc)
    def __call__(self): return self.now
    def tick(self,seconds): self.now+=timedelta(seconds=seconds)


class Harness:
    def __init__(self,db,*,scope=None,slots=4,limit=None,clock=None,providers=None,policy=True,principal=None):
        self.scope=scope or {k:id4() for k in ("installation_id","tenant_id","environment_id")}
        self.clock=clock or Clock()
        self.session=db.session(self.scope,principal or id4(),roles=("owner",))
        self.sch=Scheduler(self.session,{"research":slots},clock=self.clock)
        self.result=ProviderResult(protected(self.scope),3,2,money("0.000010"))
        self.sent=[]
        def offline(r):
            self.sent.append(r.call_id)
            return self.result
        self.access=ContextAccess(True,("synthetic",),True)
        self.gw=ModelGateway(self.session,self.sch,providers=providers or {"offline":offline},
                             context_access=lambda r:self.access,lease_seconds=5,platform_admin=True)
        self.wf=LocalWorkflow(self.session,self.sch,self.gw)
        self.lim=limit or Limits(2,9,80,90,money("0.100000"))
        if policy:
            for dim,key in (("provider","offline"),("tenant",self.scope["tenant_id"]),("payer","ares")):
                self.gw.set_limits(dim,key,self.lim)
            self.policy=RoutePolicy(id4(),"parser","offline","offline.synthetic","community_hosted","ares",
                                    ("synthetic",),self.lim)
            self.ref=self.gw.install_route(self.policy)

    def task(self,domain="parser"):
        t=self.session.create_task(id4(),owner_domain=domain,kind="test",operation_id=id4())
        return self.session.transition_task(t["task_id"],"READY",expected_revision=t["revision"],operation_id=id4())

    def start(self,task=None,ttl=60):
        t=task or self.task()
        return self.sch.start(t["task_id"],id4(),expected_revision=t["revision"],operation_id=id4(),ttl_seconds=ttl)

    def request(self,admission=None):
        a=admission or self.start()
        return a, ModelRequest(id4(),id4(),dict(self.scope),a["task_ref"],a["attempt_id"],a["epoch"],id4(),self.ref,
                               "offline.synthetic","ares","community_hosted",protected(self.scope),8,6,money("0.0500"),
                               timestamp(self.clock()+timedelta(seconds=180)),("synthetic",))


class GatewayTests(unittest.TestCase):
    def setUp(self):
        tmp=self.enterContext(TemporaryDirectory())
        self.path=Path(tmp)/"state.sqlite"
        self.db=self.enterContext(SQLiteStateStore(self.path))
        self.h=Harness(self.db); self.g=self.h.gw

    def fails(self,fn,code):
        with self.assertRaises((ControlError,StateError)) as e: fn()
        self.assertEqual(e.exception.code,code)

    def test_stable_completed_result_and_actual_cost(self):
        a,r=self.h.request(); aid=a["admission_id"]
        old=self.g.invoke(r,admission_id=aid)
        self.assertEqual(self.g.invoke(r,admission_id=aid),old)
        self.assertEqual(old["state"],"settled"); self.assertEqual(old["actual_cost"],money("0.000010"))
        self.assertEqual(self.h.sent,[r.call_id])
        self.assertEqual(self.h.session.get_effect(r.operation_id)["dispatch_count"],1)
        self.fails(lambda:self.g.invoke(replace(r,estimated_output_tokens=8),admission_id=aid),"operation.key_conflict")

    def test_fc12_quota_exhaustion_is_wait_never_customer_fallback(self):
        self.g.set_limits("payer","ares",replace(self.h.lim,max_calls=0),expected_revision=1)
        charged=[]
        self.g.providers["paid"]=lambda r:charged.append(r)
        paid=replace(self.h.policy,policy_id=id4(),payer="customer",route_kind="customer_provider",
                     provider_resource_key="paid",customer_authorized=True)
        self.g.install_route(paid)
        a,r=self.h.request()
        self.fails(lambda:self.h.wf.invoke(r,admission_id=a["admission_id"]),"resource.quota_exhausted")
        self.assertIsNone(self.g.get(r.call_id))
        self.assertEqual(self.h.sch.get(a["admission_id"])["state"],"released")
        self.assertEqual(self.h.session.get_task(r.task_ref["id"])["state"],"WAIT_RESOURCE")
        self.assertEqual((self.h.sent,charged),([],[]))

    def test_fc12_missing_route_is_unavailable_not_paid(self):
        a,r=self.h.request(); self.g.providers.clear()
        self.fails(lambda:self.h.wf.invoke(r,admission_id=a["admission_id"]),"resource.unavailable")
        self.assertEqual(self.h.session.get_task(r.task_ref["id"])["state"],"WAIT_RESOURCE")

    def test_fc13_unknown_keeps_slot_budget_on_expiry_and_restart(self):
        a,r=self.h.request(); self.g.set_limits("provider","offline",replace(self.h.lim,max_concurrent=1),expected_revision=1)
        self.g.reserve(r,admission_id=a["admission_id"]); self.g.dispatch(r,admission_id=a["admission_id"])
        self.h.clock.tick(7)
        with SQLiteStateStore(self.path) as again:
            other=Harness(again,scope=self.h.scope,clock=self.h.clock,policy=False,principal=self.h.session.principal_id)
            other.ref=self.h.ref
            other.gw.sweep()
            report=other.gw.get(r.call_id)
            self.assertEqual(report["state"],"unknown"); self.assertEqual(report["reserved_input_tokens"],8)
            self.assertEqual(report["estimated_max_cost"],money("0.0500")); self.assertNotIn("actual_cost",report)
            self.fails(lambda:other.gw.invoke(r,admission_id=a["admission_id"]),"effect.unknown")
            a2,r2=other.request()
            self.fails(lambda:other.gw.reserve(r2,admission_id=a2["admission_id"]),"resource.quota_exhausted")
            res=other.gw.reconcile(r.call_id,result=self.h.result)
            self.assertEqual(other.gw.reconcile(r.call_id,result=self.h.result),res)
            self.assertEqual(other.gw.invoke(r2,admission_id=a2["admission_id"])["state"],"settled")
        self.assertEqual(self.h.session.get_effect(r.operation_id)["dispatch_count"],1)

    def test_fc14_cancel_releases_only_certainly_unsent_calls(self):
        a,r=self.h.request(); _,s=self.h.request(a)
        self.g.reserve(s,admission_id=a["admission_id"]); self.g.reserve(r,admission_id=a["admission_id"])
        self.g.dispatch(r,admission_id=a["admission_id"])
        task=self.h.session.get_task(r.task_ref["id"])
        self.h.wf.cancel(task["task_id"],expected_revision=task["revision"],operation_id=id4())
        self.assertEqual(self.g.get(s.call_id)["state"],"released")
        self.assertEqual(self.g.get(r.call_id)["state"],"dispatched")
        self.g.reconcile(r.call_id,result=self.h.result)
        self.assertEqual(self.h.session.get_task(task["task_id"])["state"],"CANCELLED")
        _,extra=self.h.request(a)
        self.fails(lambda:self.g.reserve(extra,admission_id=a["admission_id"]),"executor.stale_epoch")

    def test_fc17_policy_change_between_prepare_and_send(self):
        a,r=self.h.request(); aid=a["admission_id"]
        self.g.reserve(r,admission_id=aid)
        self.g.install_route(replace(self.h.policy,enabled=False),expected_revision=1)
        self.fails(lambda:self.g.invoke(r,admission_id=aid),"policy.denied")
        self.assertEqual(self.h.sent,[])
        self.assertNotEqual(self.h.session.get_effect(r.operation_id)["state"],"DISPATCHED")

    def test_fc17_current_source_grant_and_data_categories_not_agents_claim(self):
        a,r=self.h.request(); aid=a["admission_id"]
        for grant in (ContextAccess(False,("synthetic",),True),ContextAccess(True,("synthetic","private"),True),
                      ContextAccess(True,("synthetic",),False)):
            self.h.access=grant
            self.fails(lambda:self.g.invoke(r,admission_id=aid),"policy.denied")
        self.h.access=ContextAccess(True,("synthetic",),True)
        self.assertEqual(self.h.sent,[])
        self.g.invoke(r,admission_id=aid)
        self.assertEqual(self.h.sent,[r.call_id])

    def test_authoritative_currency_and_customer_permission(self):
        a,r=self.h.request()
        self.fails(lambda:self.g.reserve(replace(r,estimated_max_cost={"currency":"EUR","amount":"0"}),admission_id=a["admission_id"]),"policy.denied")
        p=replace(self.h.policy,policy_id=id4(),payer="customer",route_kind="customer_local",customer_authorized=False)
        self.fails(lambda:self.g.install_route(p),"policy.denied")

    def test_scope_isolation_and_aggregated_provider_limit(self):
        scopes={**self.h.scope,"tenant_id":id4(),"environment_id":id4()}
        other=Harness(self.db,scope=scopes,policy=False)
        other.gw.set_limits("tenant",scopes["tenant_id"],other.lim)
        other.ref=other.gw.install_route(replace(self.h.policy,policy_id=id4()))
        self.g.set_limits("provider","offline",replace(self.h.lim,max_concurrent=1),expected_revision=1)
        a,r=self.h.request(); self.g.reserve(r,admission_id=a["admission_id"])
        self.assertIsNone(other.gw.get(r.call_id))
        b,s=other.request()
        self.fails(lambda:other.gw.reserve(s,admission_id=b["admission_id"]),"resource.quota_exhausted")
        self.fails(lambda:other.gw.reserve(r,admission_id=a["admission_id"]),"scope.denied")

    def test_no_implicit_unlimited_budget_and_cannot_change_platform_caps(self):
        a,r=self.h.request()
        unsafe=ModelGateway(self.h.session,self.h.sch)
        self.fails(lambda:unsafe.set_limits("provider","offline",self.h.lim,expected_revision=1),"scope.denied")
        self.fails(lambda:self.g.reserve(replace(r,payer="customer"),admission_id=a["admission_id"]),"policy.denied")

    def test_surprising_measured_overrun_is_charged(self):
        self.h.result=replace(self.h.result,actual_cost=money("0.111"))
        a,r=self.h.request(); self.g.invoke(r,admission_id=a["admission_id"])
        _,extra=self.h.request(a)
        self.fails(lambda:self.g.reserve(extra,admission_id=a["admission_id"]),"resource.quota_exhausted")

    def test_atomic_competing_dispatch_same_call_independent_connections(self):
        a,r=self.h.request(); aid=a["admission_id"]
        gate=threading.Barrier(2,timeout=4); sends=[]; lock=threading.Lock()
        def provider(req):
            with lock: sends.append(req.call_id)
            return self.h.result
        def invoke():
            with SQLiteStateStore(self.path) as again:
                h=Harness(again,scope=self.h.scope,clock=self.h.clock,providers={"offline":provider},policy=False,principal=self.h.session.principal_id)
                gate.wait()
                try: return h.gw.invoke(r,admission_id=aid)["state"]
                except ControlError as exc: return exc.code
        with ThreadPoolExecutor(max_workers=2) as pool:
            results=[f.result() for f in (pool.submit(invoke),pool.submit(invoke))]
        self.assertEqual(sends,[r.call_id]); self.assertIn("settled",results)
        self.assertTrue(set(results)<={"settled","effect.unknown","effect.not_dispatchable"})

    def test_checkpoint_before_any_gateway_row_atomically_seals_previous_call_id(self):
        a,r=self.h.request()
        entry=self.g.recover_for_attempt(r.call_id,task_id=r.task_ref["id"],attempt_id=a["attempt_id"],epoch=a["epoch"])
        self.assertEqual(entry,{"state":"released","reason_code":"model.not_dispatched"})
        self.fails(lambda:self.g.invoke(r,admission_id=a["admission_id"]),"model.not_dispatched")
        self.assertEqual(self.h.sent,[])
        fresh=replace(r,call_id=id4(),step_id=id4(),operation_id=id4())
        self.assertEqual(self.g.invoke(fresh,admission_id=a["admission_id"])["state"],"settled")
        self.assertEqual(self.h.sent,[fresh.call_id])

    def test_prepared_no_dispatch_and_uncertain_external_effect_are_distinct(self):
        a,r=self.h.request(); self.g.reserve(r,admission_id=a["admission_id"])
        data=self.g.recover_for_attempt(r.call_id,task_id=r.task_ref["id"],attempt_id=a["attempt_id"],epoch=a["epoch"])
        self.assertEqual(data["reason_code"],"model.not_dispatched")
        self.assertEqual(self.h.session.get_effect(r.operation_id)["state"],"REJECTED")
        _,q=self.h.request(a); aid=a["admission_id"]
        self.g.reserve(q,admission_id=aid); self.g.dispatch(q,admission_id=aid); self.g.mark_unknown(q.call_id)
        self.assertEqual(self.h.session.get_effect(q.operation_id)["state"],"UNKNOWN")
        proof=protected(self.h.scope)
        self.fails(lambda:self.g.reconcile_not_applied(q.call_id,evidence_ref=proof),"effect.unknown")
        self.g.verify_not_applied=lambda call,ref: call["call_id"]==q.call_id and ref==proof
        self.assertEqual(self.g.reconcile_not_applied(q.call_id,evidence_ref=proof)["state"],"released")
        self.assertEqual(self.h.session.get_effect(q.operation_id)["state"],"REJECTED")
        self.fails(lambda:self.g.invoke(q,admission_id=aid),"effect.not_applied")
        self.assertEqual(self.h.sent,[])

    def test_replay_of_settled_result_rechecks_both_result_and_receipt_read_grants(self):
        denied=set()
        with SQLiteStateStore(self.path,policy=lambda who,action,subject: action not in denied) as authority:
            replica=Harness(authority,scope=self.h.scope,clock=self.h.clock,policy=False,
                            principal=self.h.session.principal_id)
            replica.ref=self.h.ref
            replica.result=replace(replica.result,provider_receipt_ref=protected(self.h.scope))
            a,r=replica.request(); aid=a["admission_id"]
            self.assertEqual(replica.gw.invoke(r,admission_id=aid)["state"],"settled")
            for which in ("gateway.read", "gateway.read_result", "gateway.read_receipt"):
                denied.add(which)
                self.fails(lambda:replica.gw.invoke(r,admission_id=aid),"policy.denied")
                denied.remove(which)
            self.assertEqual(replica.sent,[r.call_id])

    def test_route_cap_and_tenant_shared_across_environments(self):
        a,r=self.h.request(); self.g.reserve(r,admission_id=a["admission_id"])
        self.g.set_limits("tenant",self.h.scope["tenant_id"],replace(self.h.lim,max_input_tokens=10),
                          expected_revision=1)
        other=Harness(self.db,scope={**self.h.scope,"environment_id":id4()},policy=False)
        other.ref=other.gw.install_route(replace(self.h.policy,policy_id=id4()))
        b,q=other.request()
        self.fails(lambda:other.gw.reserve(q,admission_id=b["admission_id"]),"resource.quota_exhausted")
        self.g.set_limits("tenant",self.h.scope["tenant_id"],self.h.lim,expected_revision=2)
        newref=self.g.install_route(replace(self.h.policy,limits=replace(self.h.lim,max_output_tokens=0)),
                                    expected_revision=1)
        _,new=self.h.request(a)
        self.fails(lambda:self.g.reserve(replace(new,route_policy_ref=newref),admission_id=a["admission_id"]),
                   "resource.quota_exhausted")

    def test_provider_errors_never_exposed_or_retried(self):
        a,r=self.h.request()
        def timeout(req):
            self.h.sent.append(req.call_id); raise TimeoutError("untrusted provider body")
        self.g.providers["offline"]=timeout
        self.fails(lambda:self.g.invoke(r,admission_id=a["admission_id"]),"effect.unknown")
        self.fails(lambda:self.g.invoke(r,admission_id=a["admission_id"]),"effect.unknown")
        self.assertEqual(self.h.sent,[r.call_id]); self.assertEqual(self.g.get(r.call_id)["accounting_status"],"unknown")


if __name__=="__main__":
    unittest.main()
