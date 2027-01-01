"""F01 research and F02 tasks, F03 trusted fixture domains, F04 real *local* control adapters."""
from __future__ import annotations

from contextlib import ExitStack
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from ares_core.contracts import check_reference, content_digest, digest_bytes, validate_contract
from ares_core.engine import AgentEngine, Decision, ToolCall
from ares_core.engine_fixture import FixtureDomain
from ares_core.gateway import ContextAccess, Limits, ModelGateway, ModelRequest, ProviderResult, RoutePolicy
from ares_core.orchestration import GatewayDecisionAdapter, LocalWorkflow
from ares_core.scheduler import Scheduler
from ares_core.state import SQLiteStateStore

from test_integration_core import examples, new_id, vectors


def entity(scope, kind, ident=None):
    return {'kind': kind, 'id': ident or new_id(), 'scope': deepcopy(scope)}


def version(scope, kind, value):
    return {'entity': entity(scope, kind), 'revision': 1, 'content_digest': content_digest(value)}


class BoundedWorkflowIntegration(unittest.TestCase):
    """Fixture owners stand in for agents; the scheduler, gateway, engine and storage do not."""

    def setUp(self):
        ctx = self.enterContext(ExitStack())
        self.dbpath = Path(ctx.enter_context(TemporaryDirectory())) / 'state.sqlite3'
        db = ctx.enter_context(SQLiteStateStore(self.dbpath))
        self.store = db
        fixture = vectors()
        samples = fixture['raw_synthetic_fixture']['records']
        wire = ('\n'.join(samples) + '\n').encode('utf-8')
        self.command = fixture['examples']['research.create']
        self.input_digest = digest_bytes(wire)
        self.assertEqual(self.input_digest, self.command['payload']['data']['input_set']['version']['content_digest'])
        self.assertEqual(len(samples), self.command['payload']['data']['input_count'])
        self.scope = self.command['scope']
        # Already-authenticated principals in a local harness, not an authentication endpoint.
        self.owner = db.session(self.scope, new_id(), roles=('owner',))
        self.research = db.session(self.scope, fixture['examples']['Principal']).apply_envelope(self.command)
        self.research_ref = {'entity': entity(self.scope, 'research', self.research['research_id']),
                             'revision': self.research['revision']}
        self.now = datetime(2026, 3, 10, 10, 16, tzinfo=timezone.utc)
        self.clock = lambda: self.now
        self.scheduler = Scheduler(self.owner, capacities={'research': 2}, clock=self.clock)

    def task(self, domain_id):
        ident = new_id()
        task = self.owner.create_task(ident, owner_domain=domain_id, kind='investigate', operation_id=new_id(),
                                      research_ref=self.research_ref, trigger_ref=self.research_ref,
                                      goal_criteria=self.research['criteria'], policy_ref=self.research['policy_ref'],
                                      input_refs=[self.research['input_set']['version']])
        return self.owner.transition_task(ident, 'READY', expected_revision=task['revision'], operation_id=new_id())

    def admit(self, task):
        return self.scheduler.start(task['task_id'], new_id(), expected_revision=task['revision'],
                                    operation_id=new_id(), ttl_seconds=30)

    def configure(self, *, owner_domain='fixture', max_calls=5, fail_response=False):
        # Cost is fictitious. No provider SDK or network transport exists in this scenario.
        self.sent = []
        self.reference_decisions = {}
        self.script = []
        self.requests = {}

        def offline(request):
            self.sent.append(request.call_id)
            if fail_response:
                raise TimeoutError('synthetic: receipt unavailable')
            decision = self.script.pop(0)
            wire = decision.to_wire()
            ref = self.protected('model_result', wire)
            self.reference_decisions[ref['version']['content_digest']] = decision
            return ProviderResult(ref, actual_input_tokens=3, actual_output_tokens=2,
                                  actual_cost={'currency': 'USD', 'amount': '0.001'})

        def context_access(r):
            check_reference('ProtectedRef', self.research['input_set'], self.scope,
                            at=self.now.isoformat(timespec='microseconds').replace('+00:00', 'Z'))
            return ContextAccess(r.context_ref == self.context_ref, ('synthetic',), True)

        self.gateway = ModelGateway(self.owner, self.scheduler, providers={'offline': offline},
                                    context_access=context_access, platform_admin=True, lease_seconds=5)
        self.workflow = LocalWorkflow(self.owner, self.scheduler, self.gateway)
        limits = Limits(max_concurrent=1, max_calls=max_calls, max_input_tokens=100, max_output_tokens=100,
                        max_cost={'currency': 'USD', 'amount': '1.00'})
        for key, bucket in (('provider', 'offline'), ('tenant', self.scope['tenant_id']), ('payer', 'ares')):
            self.gateway.set_limits(key, bucket, limits)
        self.route_ref = self.gateway.install_route(RoutePolicy(new_id(), owner_domain, 'offline', 'offline.model',
                                                               'community_hosted', 'ares', ('synthetic',), limits))
        self.context_ref = self.protected('model_context', {'fixture': 'document-read', 'records': 4, 'source_digest': self.input_digest})

    def protected(self, kind, value):
        from ares_core.contracts import canonical_json
        ref = {'version': version(self.scope, kind, value), 'content_kind': kind,
               'category': 'synthetic', 'size_bytes': len(canonical_json(value))}
        validate_contract('ProtectedRef', ref)
        return ref

    def request(self, task_id, admission, call_id=None, step_id=None):
        return ModelRequest(call_id=call_id or new_id(), operation_id=new_id(), scope=self.scope,
                            task_ref=entity(self.scope, 'task', task_id), attempt_id=admission['attempt_id'],
                            epoch=admission['epoch'], step_id=step_id or new_id(), route_policy_ref=self.route_ref,
                            requested_model='offline.model', payer='ares', route_kind='community_hosted',
                            context_ref=self.context_ref, estimated_input_tokens=8, estimated_output_tokens=8,
                            estimated_max_cost={'currency': 'USD', 'amount': '0.01'},
                            deadline='2026-03-10T11:15:00.000000Z', data_categories=('synthetic',))

    def bridge(self, admission):
        def request_for(ctx):
            if ctx.call_id not in self.requests:
                self.requests[ctx.call_id] = self.request(ctx.task_id, admission, ctx.call_id, ctx.step_id)
            return self.requests[ctx.call_id], admission['admission_id']

        def resolve(ref):
            outcome = self.reference_decisions[ref['version']['content_digest']]
            self.assertEqual(content_digest(outcome.to_wire()), ref['version']['content_digest'])
            return outcome

        return GatewayDecisionAdapter(self.workflow, request_for=request_for, resolve_decision=resolve)

    def test_one_research_runs_through_real_admission_gateway_tool_and_validator(self):
        self.configure()
        # Redelivery does not enqueue/reallocate an independent research object.
        replay = deepcopy(self.command); replay['message_id'] = new_id()
        with SQLiteStateStore(self.dbpath) as another:
            receipt = another.session(self.scope, examples()['Principal']).apply_envelope(replay)
            self.assertEqual(receipt, self.research)
        task = self.task('fixture')
        admission = self.admit(task)
        domain = FixtureDomain(self.scope)
        self.script = [Decision.tools(ToolCall('lookup', {'slot': 'a'})), Decision.finish(domain.candidate_ref)]
        engine = AgentEngine(self.owner, domain, self.bridge(admission))
        outcome = self.workflow.run_engine(engine, task['task_id'], admission, max_steps=8)
        self.assertEqual(outcome.state, 'SUCCEEDED', outcome)
        self.assertTrue(outcome.evidence_refs)
        self.assertEqual((outcome.model_calls, outcome.tool_calls), (2, 1))
        self.assertEqual(len(set(self.sent)), 2)
        self.assertEqual(set(self.requests), set(self.sent))
        self.assertEqual(self.script, [])
        for call_id in self.sent:
            actual = self.gateway.get(call_id)
            self.assertEqual((actual['state'], actual['accounting_status']), ('settled', 'confirmed'))
            self.assertEqual(actual['actual_cost'], {'currency': 'USD', 'amount': '0.001'})
        self.assertEqual(self.owner.list_pending_effects(task['task_id']), [])
        self.assertEqual(self.scheduler.get(admission['admission_id'])['state'], 'released')
        with SQLiteStateStore(self.dbpath) as reopened:
            view = reopened.session(self.scope, self.owner.principal).recover_task(task['task_id'])
            self.assertEqual(view['task']['state'], 'SUCCEEDED')
            self.assertGreater(view['checkpoint']['revision'], 0)
            self.assertEqual(view['task']['research_ref'], self.research_ref)
            self.assertIn(domain.candidate_ref, view['task']['result_refs'])

    def test_no_provider_calls_and_no_paid_fallback_when_scoped_quota_is_zero(self):
        self.configure(max_calls=0)
        task = self.task('fixture'); admission = self.admit(task)
        engine = AgentEngine(self.owner, FixtureDomain(self.scope), self.bridge(admission))
        outcome = self.workflow.run_engine(engine, task['task_id'], admission, max_steps=3)
        self.assertEqual((outcome.state, outcome.reason_code), ('WAIT_RESOURCE', 'resource.quota_exhausted'))
        self.assertEqual(self.sent, [])
        self.assertEqual(self.owner.list_pending_effects(task['task_id']), [])
        self.assertEqual(self.scheduler.get(admission['admission_id'])['state'], 'released')

    def test_lost_provider_reply_survives_lease_cancel_and_restart_without_second_send(self):
        from ares_core.gateway import ControlError

        self.configure(fail_response=True)
        task = self.task('fixture'); admission = self.admit(task)
        wanted = self.request(task['task_id'], admission)
        for _ in range(2):
            with self.assertRaises(ControlError) as exc:
                self.gateway.invoke(wanted, admission_id=admission['admission_id'])
            self.assertEqual(exc.exception.code, 'effect.unknown')
        self.assertEqual(self.sent, [wanted.call_id])
        self.now += timedelta(seconds=6)  # after the 5-second call lease; admission remains valid
        self.gateway.sweep()
        unknown = self.gateway.get(wanted.call_id)
        self.assertEqual((unknown['state'], unknown['accounting_status']), ('unknown', 'unknown'))
        self.assertEqual(unknown['reserved_input_tokens'], 8)
        self.assertNotIn('actual_cost', unknown)
        self.assertEqual(self.owner.get_effect(wanted.operation_id)['state'], 'UNKNOWN')
        # Waiting on the old response holds the single offline provider slot for this scope.
        extra_task = self.task('fixture'); extra_admission = self.admit(extra_task)
        with self.assertRaises(ControlError) as exc:
            self.gateway.reserve(self.request(extra_task['task_id'], extra_admission),
                                 admission_id=extra_admission['admission_id'])
        self.assertEqual(exc.exception.code, 'resource.quota_exhausted')
        self.workflow.cancel(task['task_id'], expected_revision=self.owner.get_task(task['task_id'])['revision'],
                             operation_id=new_id())
        self.assertEqual(self.owner.get_task(task['task_id'])['state'], 'CANCELLED')
        self.assertEqual(self.sent, [wanted.call_id])
        late = ProviderResult(self.protected('model_result', {'receipt': 'offline-confirmed'}), 6, 2,
                              {'currency': 'USD', 'amount': '0.002'})
        with SQLiteStateStore(self.dbpath) as restarted:
            actor = restarted.session(self.scope, self.owner.principal)
            fresh_gateway = ModelGateway(actor, Scheduler(actor, clock=self.clock))
            self.assertEqual(fresh_gateway.get(wanted.call_id)['state'], 'unknown')
            settled = fresh_gateway.reconcile(wanted.call_id, result=late)
            self.assertEqual(settled['actual_cost'], late.actual_cost)
            self.assertEqual(fresh_gateway.reconcile(wanted.call_id, result=late), settled)
            self.assertEqual(actor.get_effect(wanted.operation_id)['state'], 'CONFIRMED')
            self.assertEqual(actor.get_task(task['task_id'])['state'], 'CANCELLED')
            self.assertEqual(actor.list_pending_effects(task['task_id']), [])
        self.assertEqual(self.sent, [wanted.call_id])

    def _neighbor_scenario(self, claimed_unit):
        self.configure(owner_domain='normalization')
        parent, child = self.task('normalization'), self.task('parser')
        parent_grant = self.admit(parent)
        request = self.owner.create_requirement(
            new_id(), source_task_id=parent['task_id'], target_task_id=child['task_id'],
            requester_domain='normalization', target_domain='parser', criteria=self.research['criteria'],
            capability_kind='fixture.lookup', operation_id=new_id())
        req_id = request['requirement_id']
        self.workflow.wait_dependency(parent['task_id'], req_id,
                                      expected_revision=self.owner.get_task(parent['task_id'])['revision'],
                                      epoch=parent_grant['epoch'], operation_id=new_id())
        self.assertEqual(self.scheduler.get(parent_grant['admission_id'])['state'], 'released')
        self.assertEqual(self.owner.get_task(parent['task_id'])['state'], 'WAIT_DEPENDENCY')
        child_domain = FixtureDomain(self.scope, existing=True, domain_id='parser')
        child_grant = self.admit(child)
        child_engine = AgentEngine(self.owner, child_domain, self.bridge(child_grant))
        found = self.workflow.run_engine(child_engine, child['task_id'], child_grant, max_steps=2)
        self.assertEqual((found.state, found.model_calls), ('SUCCEEDED', 0))
        self.assertTrue(found.evidence_refs)
        # This is the receiving owner's synthetic typed result, not a real parser release.
        observed = {'field_ref': 'bytes', 'expected_type': 'integer', 'unit': claimed_unit}
        measured = version(self.scope, 'fixture_observation', observed)
        for state in ('ACCEPTED', 'VERIFICATION', 'SATISFIED'):
            kwargs = ({'resolved_artifact_refs': [child_domain.candidate_ref, measured],
                       'resolved_evidence_refs': list(found.evidence_refs)} if state == 'SATISFIED' else {})
            request = self.owner.transition_requirement(req_id, state, expected_revision=request['revision'],
                                                        operation_id=new_id(), **kwargs)
        self.assertEqual(self.owner.get_task(parent['task_id'])['state'], 'WAIT_DEPENDENCY')
        checked = []
        def parent_verifier(task, answer):
            self.assertEqual(task['research_ref'], self.research_ref)
            self.assertIn(measured, answer['resolved_artifact_refs'])
            self.assertEqual(measured['content_digest'], content_digest(observed))
            self.assertEqual(answer['resolved_evidence_refs'], list(found.evidence_refs))
            checked.append(answer['revision'])
            return all(observed.get(k) == task['goal_criteria'][0][k]
                       for k in ('field_ref', 'expected_type', 'unit'))

        signal = {'expected_revision': self.owner.get_task(parent['task_id'])['revision'],
                  'operation_id': new_id(), 'recheck': parent_verifier}
        current = self.workflow.signal_requirement(parent['task_id'], req_id, **signal)
        replay = self.workflow.signal_requirement(parent['task_id'], req_id, **signal)
        self.assertEqual(current, replay)
        self.assertEqual(checked, [request['revision']])
        self.assertEqual(self.sent, [])
        return current, parent_grant

    def test_neighbor_existing_artifact_with_wrong_unit_blocks_parent_even_when_satisfied(self):
        current, _ = self._neighbor_scenario(claimed_unit='records')
        self.assertEqual((current['state'], current['reason_code']), ('BLOCKED', 'dependency.unsatisfied'))

    def test_neighbor_match_wakes_parent_but_only_fresh_attempt_can_finish(self):
        current, stale = self._neighbor_scenario(claimed_unit='bytes')
        self.assertEqual(current['state'], 'READY')
        grant = self.admit(current)
        self.assertNotEqual(grant['attempt_id'], stale['attempt_id'])
        self.assertGreater(grant['epoch'], stale['epoch'])
        parent_domain = FixtureDomain(self.scope, existing=True, domain_id='normalization')
        parent_engine = AgentEngine(self.owner, parent_domain, self.bridge(grant))
        outcome = self.workflow.run_engine(parent_engine, current['task_id'], grant, max_steps=2)
        self.assertEqual((outcome.state, outcome.model_calls), ('SUCCEEDED', 0))
        self.assertTrue(outcome.evidence_refs)
        self.assertEqual(self.sent, [])

    def test_distinct_scheduler_admits_worker_but_another_worker_cannot_take_the_attempt(self):
        from ares_core.state import StateError
        self.configure()
        worker = self.store.session(self.scope, new_id(), roles=('worker',))
        impostor = self.store.session(self.scope, new_id(), roles=('worker',))
        planner = self.store.session(self.scope, new_id(), roles=('scheduler',))
        scheduler = Scheduler(planner, clock=self.clock)
        task = self.task('fixture'); tid = task['task_id']
        admission = scheduler.start(tid, new_id(), expected_revision=task['revision'], operation_id=new_id(),
                                    executor_id=worker.principal_id)
        self.assertEqual(worker.get_attempt(admission['attempt_id'])['executor_id'], worker.principal_id)
        with self.assertRaises(StateError) as denied:
            impostor.assert_attempt(tid, attempt_id=admission['attempt_id'], epoch=admission['epoch'])
        self.assertEqual(denied.exception.code, 'scope.denied')
        domain = FixtureDomain(self.scope); domain.policy.role = 'worker'
        self.script = [Decision.finish(domain.candidate_ref)]
        result = self.workflow.run_engine(AgentEngine(worker, domain, self.bridge(admission)), tid, admission)
        self.assertEqual(result.state, 'SUCCEEDED')
        self.assertEqual(result.model_calls, 1)
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(scheduler.get(admission['admission_id'])['state'], 'released')

    def test_reconciliation_repairs_committed_terminal_task_and_its_one_slot_after_restart(self):
        self.configure()
        first, next_task = self.task('fixture'), self.task('fixture')
        planner = Scheduler(self.owner, {'only': 1}, clock=self.clock)
        grant = planner.start(first['task_id'], new_id(), expected_revision=first['revision'],
                              resource_class='only', operation_id=new_id())
        # Inject worker loss between the domain commit and workflow cleanup. Deliberately bypass
        # run_engine only here; normal callers use the public orchestrated tick.
        domain = FixtureDomain(self.scope, existing=True)
        result = AgentEngine(self.owner, domain, self.bridge(grant)).run(
            first['task_id'], grant['attempt_id'], grant['epoch'], max_steps=3)
        self.assertEqual(result.state, 'SUCCEEDED')
        with SQLiteStateStore(self.dbpath) as fresh:
            actor = fresh.session(self.scope, self.owner.principal)
            planner = Scheduler(actor, clock=self.clock)
            workflow = LocalWorkflow(actor, planner, ModelGateway(actor, planner))
            observed = workflow.reconcile(first['task_id'])
            self.assertEqual(observed['state'], 'SUCCEEDED')
            self.assertEqual(planner.get(grant['admission_id'])['state'], 'released')
            second_grant = planner.start(next_task['task_id'], new_id(), expected_revision=next_task['revision'],
                                         resource_class='only', operation_id=new_id())
            self.assertEqual(second_grant['state'], 'granted')
            self.assertEqual(workflow.reconcile(first['task_id']), observed)
        self.assertEqual(self.sent, [])

    def test_restart_before_first_gateway_reservation_seals_old_id_and_calls_provider_once(self):
        from ares_core.gateway import ControlError
        self.configure()
        task = self.task('fixture'); tid = task['task_id']; admission = self.admit(task)
        domain = FixtureDomain(self.scope)
        captured = []

        class WorkerLost(BaseException):
            pass

        class ProcessInterruption:
            def decide(_, ctx):
                captured.append(ctx)
                raise WorkerLost()  # after F03 persists intent, before F04 reserve / external dispatch
            def recover(_, call_id):
                raise AssertionError('not a recovery tick')

        with self.assertRaises(WorkerLost):
            self.workflow.run_engine(AgentEngine(self.owner, domain, ProcessInterruption()), tid, admission)
        self.assertEqual(self.sent, [])
        self.assertEqual(len(captured), 1)
        stalled = captured[0]
        self.assertIsNone(self.gateway.get(stalled.call_id))
        self.assertEqual(self.owner.get_checkpoint(tid)['checkpoint']['pending']['call_id'], stalled.call_id)
        # New connection, workflow and engine. The old worker could still turn up later, so a negative
        # read alone would not be enough: the old call ID must be retired before a new send.
        with SQLiteStateStore(self.dbpath) as fresh:
            actor = fresh.session(self.scope, self.owner.principal)
            planner = Scheduler(actor, clock=self.clock)
            self.gateway = ModelGateway(actor, planner, providers=self.gateway.providers,
                                        context_access=self.gateway.context_access)
            self.workflow = LocalWorkflow(actor, planner, self.gateway)
            recovered_domain = FixtureDomain(self.scope)
            self.script = [Decision.finish(recovered_domain.candidate_ref)]
            result = self.workflow.run_engine(AgentEngine(actor, recovered_domain, self.bridge(admission)),
                                              tid, admission, max_steps=8)
            self.assertEqual((result.state, result.model_calls), ('SUCCEEDED', 1))
            self.assertEqual(len(self.sent), 1)
            self.assertNotEqual(stalled.call_id, self.sent[0])
            late_request = self.request(tid, admission, stalled.call_id, stalled.step_id)
            with self.assertRaises(ControlError) as denied:
                self.gateway.reserve(late_request, admission_id=admission['admission_id'])
            self.assertEqual(denied.exception.code, 'model.not_dispatched')
            self.assertEqual(len(self.sent), 1)
            self.assertEqual(actor.list_pending_effects(tid), [])

    def test_expiring_true_scheduler_lease_before_domain_write_prevents_mutation(self):
        self.configure()
        task = self.task('fixture'); tid = task['task_id']; grant = self.admit(task)
        domain = FixtureDomain(self.scope)
        self.script = [Decision.tools(ToolCall('draft', {'slot': 'a'})), Decision.finish(domain.candidate_ref)]
        attempted = []
        def expire_at_owner(invocation):
            attempted.append(invocation.operation_id)
            self.now += timedelta(seconds=31)  # issued for 30s; no elapsed real time or sleeps
        domain.before_execute = expire_at_owner
        engine = AgentEngine(self.owner, domain, self.bridge(grant))
        result = self.workflow.run_engine(engine, tid, grant, max_steps=8)
        self.assertEqual(len(attempted), 1)
        self.assertIn(result.state, {'WAIT_RESOURCE', 'WAIT_RETRY', 'BLOCKED'})
        self.assertEqual(domain.mutations, 0)
        self.assertEqual(domain.executions, [])
        self.assertEqual(len(self.sent), 1)
        self.assertIn(self.scheduler.get(grant['admission_id'])['state'], {'released', 'expired'})
