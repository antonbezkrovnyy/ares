import hashlib
from copy import deepcopy
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4
from ares_core._f04 import timestamp,ControlError
from ares_core.contracts import canonical_json,content_digest
from ares_core.gateway import ContextAccess,Limits,ModelGateway,ModelRequest,ProviderResult,RoutePolicy
from ares_core.scheduler import Scheduler
from ares_core.state import SQLiteStateStore
from ares_core.research_material import ResearchMaterial
from ares_core.provider_egress_gate import ProviderEgressGate,EgressError,FORMAT,BINDING,resource
from test_gateway import Clock,protected

def uid():return str(uuid4())
def money(a='0'):return {'currency':'USD','amount':a}
def wire(v):
    body=canonical_json(v);return body,hashlib.sha256(body).hexdigest()

class EgressTests(TestCase):
    def setUp(self):
        t=self.enterContext(TemporaryDirectory());self.path=Path(t)/'state.db';self.db=self.enterContext(SQLiteStateStore(self.path));self.scope={k:uid() for k in ('installation_id','tenant_id','environment_id')};self.operator=uid();self.session=self.db.session(self.scope,self.operator,roles=('owner',));self.clock=Clock();self.account=uid();self.source='synthetic.source';self.origins={};self.contexts={};self.sends=[]
        self.material=self.enterContext(ResearchMaterial(Path(t)/'material.db',self.scope,clock=self.clock))
        self.scheduler=Scheduler(self.session,{'research':4},clock=self.clock)
        def no_provider(_):raise AssertionError('no provider invocation in pure mock test')
        self.gw=ModelGateway(self.session,self.scheduler,providers={resource(self.account):no_provider},context_access=lambda r:ContextAccess(True,('synthetic',),True),clock=self.clock,lease_seconds=10,platform_admin=True)
        self.policy={'format':FORMAT,'scope':self.scope,'source':self.source,'operator_id':self.operator,'account_id':self.account,'endpoint':'https://example.invalid/v1/chat/completions','model':'synthetic-model','payer':'customer','route_kind':'customer_provider','classification':'synthetic_fixture','secret_version':uid(),'expires_at_ms':self.ms()+600000,'plan':{'max_concurrent':2,'requests_per_minute':1,'context_tokens':138000,'max_completion_tokens':16384},'max_handoffs':8,'max_input_total':100000,'max_output_total':100000,'max_cost':money(),'max_call_cost':money(),'input_rate':'0','output_rate':'0','included_plan_authorized':True}
        self.limits=Limits(2,8,100000,100000,money())
        for dim,k in (('provider',resource(self.account)),('tenant',self.scope['tenant_id']),('payer','customer')):self.gw.set_limits(dim,k,self.limits)
        self.route=self.gw.install_route(RoutePolicy(uid(),'parser',resource(self.account),self.policy['model'],'customer_provider','customer',('synthetic',),self.limits,customer_authorized=True))
        self.gate=self.open_gate(self.session)
    def ms(self):return int(self.clock().timestamp()*1000)
    def open_gate(self,session,source=None):
        return ProviderEgressGate(session,source=source or self.source,operator_id=self.operator,origin_reader=lambda b:deepcopy(self.origins[b['case_id']]),grant_reader=lambda b:self.material.grant(b['task_ref'],b['route_ref'],b['domain']),context_reader=lambda r,b:deepcopy(self.contexts[r.call_id]),clock=self.ms)
    def install(self):return self.gate.install(*wire(self.policy),authorize=True)
    def task(self,*,bind=True,gate=None,policy_doc=None):
        gate=gate or self.gate;policy_doc=policy_doc or self.policy
        t=self.session.create_task(uid(),owner_domain='parser',kind='test',operation_id=uid());t=self.session.transition_task(t['task_id'],'READY',expected_revision=t['revision'],operation_id=uid());a=self.scheduler.start(t['task_id'],uid(),expected_revision=t['revision'],operation_id=uid(),ttl_seconds=300)
        b={'format':BINDING,'scope':self.scope,'source':policy_doc['source'],'operator_id':self.operator,'policy_digest':content_digest(policy_doc),'case_id':uid(),'task_ref':a['task_ref'],'route_ref':self.route,'domain':'parser','classification':'synthetic_fixture','origin_manifest_digest':'a'*64,'plan_sha256':'b'*64,'suite_sha256':'c'*64,'expires_at_ms':self.ms()+240000}
        self.origins[b['case_id']]={k:b[k] for k in ('scope','source','operator_id','case_id','classification','origin_manifest_digest','plan_sha256','suite_sha256')}
        self.material.authorize_task(a['task_ref'],self.route,'parser',synthetic_authorized=True,available_until=timestamp(self.clock()+timedelta(seconds=240)))
        r=ModelRequest(uid(),uid(),self.scope,a['task_ref'],a['attempt_id'],a['epoch'],uid(),self.route,policy_doc['model'],'customer','customer_provider',protected(self.scope),8,6,money(),timestamp(self.clock()+timedelta(seconds=180)),('synthetic',))
        self.contexts[r.call_id]={'task_ref':r.task_ref,'route_ref':r.route_policy_ref,'context_ref_digest':content_digest(r.context_ref),'category':'synthetic'}
        if bind:gate.bind(b,authorize=True)
        return a,r,b
    def dispatch(self,a,r):self.gw.reserve(r,admission_id=a['admission_id']);self.gw.dispatch(r,admission_id=a['admission_id'])
    def complete(self,r):self.gw.reconcile(r.call_id,result=ProviderResult(protected(self.scope),3,2,money()))
    def mock(self,r):return self.gate.mock_handoff(r,'d'*64,sink=self.sends.append,authorize_mock=True)

    def test_default_and_classification_scope_context_denial(self):
        a,r,b=self.task(bind=False);self.assertFalse(self.gate.status()['enabled'])
        with self.assertRaises(EgressError):self.gate.before_intent(r)
        with self.assertRaises(EgressError):self.gate.install(*wire(self.policy),authorize=False)
        for p in ({**self.policy,'classification':'customer_live'},
                  {**self.policy,'endpoint':'http://example.invalid/v1/chat/completions'},
                  {**self.policy,'endpoint':'https://127.0.0.1/v1/chat/completions'},
                  {**self.policy,'endpoint':'https://@example.invalid/v1/chat/completions'},
                  {**self.policy,'endpoint':'https://example.invalid/v1/../chat/completions'},
                  {**self.policy,'plan':{**self.policy['plan'],'requests_per_minute':121}}):
            with self.assertRaises((EgressError,ValueError)):self.gate.install(*wire(p),authorize=True)
        self.install();orig=self.origins[b['case_id']];self.origins[b['case_id']]={**orig,'classification':'customer_live'}
        with self.assertRaises(EgressError):self.gate.bind(b,authorize=True)
        self.origins[b['case_id']]=orig;self.gate.bind(b,authorize=True)
        with self.assertRaises(EgressError):self.gate.before_intent(replace(r,data_categories=('private',)))
        with self.assertRaises(EgressError):self.gate.before_intent(replace(r,context_ref=protected(self.scope)))
        with self.assertRaises(EgressError):self.gate.before_intent(replace(r,estimated_input_tokens=138000,estimated_output_tokens=16384))
        self.assertEqual(self.sends,[]);self.assertIsNone(self.gw.get(r.call_id))

    def test_shared_rate_across_cases_restart_and_unknown_receipt(self):
        self.install();a,r,b=self.task();self.assertTrue(self.gate.before_intent(r)['allowed']);self.dispatch(a,r)
        receipt=self.mock(r);self.assertEqual(len(self.sends),1);self.assertTrue(receipt['possible_handoff']);self.complete(r)
        a2,r2,b2=self.task();d=self.gate.before_intent(r2);self.assertFalse(d['allowed']);self.assertEqual(d['reason'],'egress.rate_deferred');self.assertEqual(d['retry_after_ms'],60000)
        with SQLiteStateStore(self.path) as again:
            other=again.session(self.scope,self.operator,roles=('owner',));g=self.open_gate(other)
            with self.assertRaisesRegex(EgressError,'duplicate_handoff'):g.record_handoff(r,'d'*64)
            self.assertEqual(g.before_intent(r2)['retry_after_ms'],60000)
            self.clock.tick(-1);self.assertTrue(g.status()['clock_regression'])
            with self.assertRaisesRegex(EgressError,'clock_regression'):g.before_intent(r2)
            self.clock.tick(62);self.assertTrue(g.before_intent(r2)['allowed'])
        self.dispatch(a2,r2)
        def lose(_):raise RuntimeError('PRIVATE_MOCK_TRANSPORT_LOST')
        with self.assertRaisesRegex(EgressError,'mock_handoff_uncertain') as e:
            self.gate.mock_handoff(r2,'e'*64,sink=lose,authorize_mock=True)
        self.assertNotIn('PRIVATE_MOCK_TRANSPORT_LOST',str(e.exception))
        with self.assertRaisesRegex(EgressError,'duplicate_handoff'):self.mock(r2)
        self.assertEqual(self.gate.status()['possible_handoffs'],2);self.assertEqual(self.gate.status()['actual_provider_calls'],0)
        self.assertEqual(self.gw.get(r2.call_id)['state'],'dispatched')

    def test_revoke_after_dispatch_refuses_mock_handoff(self):
        self.install();a,r,b=self.task();self.dispatch(a,r);self.gate.revoke(authorize=True)
        with self.assertRaises(EgressError):self.mock(r)
        self.assertEqual(self.sends,[]);self.assertEqual(self.gw.get(r.call_id)['state'],'dispatched');self.assertFalse(self.gate.status()['enabled'])
        self.assertFalse(self.install()['enabled'])  # exact reapproval cannot undo revoke

    def test_same_account_two_source_policies_share_actual_rate(self):
        self.install();a,r,_=self.task();self.dispatch(a,r);self.mock(r);self.complete(r)
        p2={**self.policy,'source':'synthetic.other'}
        g2=self.open_gate(self.session,source=p2['source']);g2.install(*wire(p2),authorize=True)
        a2,r2,_=self.task(gate=g2,policy_doc=p2)
        self.assertEqual(g2.before_intent(r2)['reason'],'egress.rate_deferred')
        self.assertEqual(g2.status()['possible_handoffs'],1)
        self.clock.tick(60)
        self.assertTrue(g2.before_intent(r2)['allowed'])

    def test_rate_denial_after_actual_dispatch_never_sends_or_releases(self):
        self.install();a,r,_=self.task();a2,r2,_=self.task()
        self.assertTrue(self.gate.before_intent(r)['allowed']);self.assertTrue(self.gate.before_intent(r2)['allowed'])
        self.dispatch(a,r);self.dispatch(a2,r2);self.mock(r)
        with self.assertRaisesRegex(EgressError,'rate_denied'):self.mock(r2)
        self.assertEqual(len(self.sends),1);self.assertEqual(self.gate.status()['possible_handoffs'],1)
        self.assertEqual(self.gw.get(r2.call_id)['state'],'dispatched')

    def test_receipt_write_rollback_no_mock_effect(self):
        self.install();a,r,_=self.task();self.dispatch(a,r)
        with self.session.atomic() as db:
            db.execute("CREATE TRIGGER fail_egress_write BEFORE UPDATE ON provider_egress_account BEGIN SELECT RAISE(ABORT,'test fault'); END")
        with self.assertRaisesRegex(EgressError,'store_unavailable'):self.mock(r)
        self.assertEqual(self.sends,[])
        self.assertEqual(self.gate.status()['possible_handoffs'],0)
        self.assertEqual(self.gw.get(r.call_id)['state'],'dispatched')
        with self.session.atomic() as db:
            self.assertEqual(db.execute('SELECT highwater_ms FROM provider_egress_account').fetchone()[0],0)
            db.execute('DROP TRIGGER fail_egress_write')
        # No retry of uncertain effect is performed automatically; caller
        # must reconcile original F04 state. Test only validates rollback.

    def test_expired_actual_dispatch_lease_refuses_handoff(self):
        self.install();a,r,_=self.task();self.dispatch(a,r);self.clock.tick(11)
        with self.assertRaisesRegex(EgressError,'dispatch_lease_expired'):self.mock(r)
        self.assertEqual(self.sends,[]);self.assertEqual(self.gw.get(r.call_id)['state'],'dispatched')

    def test_unknown_f04_slot_blocks_concurrent_preflight_and_f04_reserve(self):
        # Replace test-only owner caps before binding; actual F04 independently enforces them.
        self.policy['plan']={**self.policy['plan'],'max_concurrent':1,'requests_per_minute':120}
        lim=Limits(1,8,100000,100000,money())
        for dim,k in (('provider',resource(self.account)),('tenant',self.scope['tenant_id']),('payer','customer')):
            self.gw.set_limits(dim,k,lim,expected_revision=1)
        policy_id=self.route['entity']['id']
        self.route=self.gw.install_route(RoutePolicy(policy_id,'parser',resource(self.account),self.policy['model'],'customer_provider','customer',('synthetic',),lim,customer_authorized=True),expected_revision=1)
        self.install();a,r,_=self.task();self.dispatch(a,r);self.mock(r)
        self.gw.mark_unknown(r.call_id)
        a2,r2,_=self.task();self.assertEqual(self.gate.before_intent(r2)['reason'],'egress.concurrent_deferred')
        with self.assertRaises(ControlError):self.gw.reserve(r2,admission_id=a2['admission_id'])
        self.assertEqual(len(self.sends),1);self.assertEqual(self.gw.get(r.call_id)['state'],'unknown')

    def test_two_independent_sqlite_sessions_compete_for_one_rate_slot(self):
        self.install();a,r,_=self.task();a2,r2,_=self.task()
        self.assertTrue(self.gate.before_intent(r)['allowed']);self.assertTrue(self.gate.before_intent(r2)['allowed'])
        self.dispatch(a,r);self.dispatch(a2,r2)
        barrier=Barrier(2)
        def run(req):
            with SQLiteStateStore(self.path) as db:
                ses=db.session(self.scope,self.operator,roles=('owner',));g=self.open_gate(ses)
                barrier.wait(timeout=3)
                try:g.mock_handoff(req,'d'*64,sink=self.sends.append,authorize_mock=True);return 'sent'
                except EgressError as e:return str(e)
        with ThreadPoolExecutor(max_workers=2) as pool:
            result=list(pool.map(run,(r,r2)))
        self.assertEqual(sorted(result),['egress.rate_denied','sent'])
        self.assertEqual(len(self.sends),1)
        self.assertEqual(self.gate.status()['possible_handoffs'],1)
        self.assertEqual(self.gw.get(r.call_id)['state'],'dispatched')
        self.assertEqual(self.gw.get(r2.call_id)['state'],'dispatched')

    def test_receipt_digest_and_account_highwater_tamper_fail_closed(self):
        self.install();a,r,_=self.task();self.dispatch(a,r);self.mock(r);self.complete(r)
        a2,r2,_=self.task()
        with self.session.atomic() as db:
            db.execute("UPDATE provider_egress_handoff SET digest=?",('0'*64,))
        with self.assertRaisesRegex(EgressError,'receipt_integrity'):
            self.gate.before_intent(r2)
        self.assertEqual(len(self.sends),1)
        with self.session.atomic() as db:
            db.execute('UPDATE provider_egress_account SET highwater_ms=0')
        with self.assertRaisesRegex(EgressError,'account_integrity'):
            self.gate.status()

    def test_paid_budget_exact_fraction_and_owner_total(self):
        self.policy.update(included_plan_authorized=False,input_rate='1',output_rate='1',
                           max_cost=money('0.000014'),max_call_cost=money('0.000014'))
        lim=Limits(2,8,100000,100000,money('0.000014'))
        # F04 rejects currency changes, but same-currency cap revision is explicit.
        for dim,k in (('provider',resource(self.account)),('tenant',self.scope['tenant_id']),('payer','customer')):
            self.gw.set_limits(dim,k,lim,expected_revision=1)
        pid=self.route['entity']['id']
        self.route=self.gw.install_route(RoutePolicy(pid,'parser',resource(self.account),self.policy['model'],
            'customer_provider','customer',('synthetic',),lim,customer_authorized=True),expected_revision=1)
        self.install();a,r,_=self.task()
        with self.assertRaisesRegex(EgressError,'request_cost'):self.gate.before_intent(r)
        r=replace(r,estimated_max_cost=money('0.000014'))
        self.assertTrue(self.gate.before_intent(r)['allowed']);self.dispatch(a,r);self.mock(r)
        self.gw.reconcile(r.call_id,result=ProviderResult(protected(self.scope),3,2,money('0.000005')))
        self.clock.tick(60)
        a2,r2,_=self.task();r2=replace(r2,estimated_max_cost=money('0.000014'))
        # Conservative possible-handoff estimate budget does not reuse uncertain
        # or merely lower actual cost. Owner must explicitly approve a new policy elsewhere.
        with self.assertRaisesRegex(EgressError,'policy_budget'):self.gate.before_intent(r2)
        self.assertEqual(len(self.sends),1)

    def test_reserved_is_not_dispatch_and_revoked_k05_grant_denies_dispatch_handoff(self):
        self.install();a,r,_=self.task()
        self.gw.reserve(r,admission_id=a['admission_id'])
        with self.assertRaisesRegex(EgressError,'dispatch_binding'):self.mock(r)
        self.gw.dispatch(r,admission_id=a['admission_id'])
        self.material.revoke_task(r.task_ref['id'])
        with self.assertRaisesRegex(EgressError,'material_denied'):self.mock(r)
        self.assertEqual(self.gate.status()['possible_handoffs'],0)
        self.assertEqual(self.gw.get(r.call_id)['state'],'dispatched')
        self.assertEqual(self.sends,[])
