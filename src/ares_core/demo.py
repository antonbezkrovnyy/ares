"""Run the synthetic, non-billing F01–F04 happy path from this source checkout."""
from __future__ import annotations

import argparse
from copy import deepcopy
from datetime import datetime, timezone
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from .contracts import canonical_json, check_reference, content_digest, digest_bytes, load_json
from .engine import AgentEngine, Decision, ToolCall
from .engine_fixture import FixtureDomain
from .gateway import ContextAccess, Limits, ModelGateway, ModelRequest, ProviderResult, RoutePolicy
from .orchestration import GatewayDecisionAdapter, LocalWorkflow
from .scheduler import Scheduler
from .state import SQLiteStateStore


def uid():
    return str(uuid4())


def run(vectors: dict) -> dict:
    """Each run owns and discards its database; no existing installation is touched."""
    sample, fixture = vectors['examples'], vectors['raw_synthetic_fixture']
    command, actor = sample['research.create'], sample['Principal']
    scope = command['scope']
    # The sampled evidence is valid on this fixture's clock, not indefinitely.
    now = datetime(2026, 3, 10, 10, 16, tzinfo=timezone.utc)
    data = ('\n'.join(fixture['records']) + '\n').encode('utf-8')
    with TemporaryDirectory() as tmp, SQLiteStateStore(Path(tmp) / 'ares.sqlite3') as store:
        submitter = store.session(scope, actor)
        owner = store.session(scope, uid(), roles=('owner',))  # trusted single-process composition
        research = submitter.apply_envelope(command)
        duplicate = deepcopy(command)
        duplicate['message_id'] = uid()
        if submitter.apply_envelope(duplicate) != research:
            raise RuntimeError('duplicate research receipt changed')
        raw = research['input_set']
        if digest_bytes(data) != raw['version']['content_digest'] or len(data) != raw['size_bytes']:
            raise ValueError('synthetic corpus does not match its declared reference')
        clock = lambda: now
        scheduler = Scheduler(owner, {'research': 1}, clock=clock)
        domain = FixtureDomain(scope)
        decisions = iter([Decision.tools(ToolCall('lookup', {'slot': 'a'})), Decision.finish(domain.candidate_ref)])
        reads = {}
        calls = []
        def protect(kind, payload):
            return {'version': {'entity': {'scope': scope, 'kind': kind, 'id': uid()}, 'revision': 1,
                                'content_digest': content_digest(payload)}, 'size_bytes': len(canonical_json(payload)),
                    'content_kind': kind, 'category': 'synthetic'}
        context = protect('model_context', {'records': research['input_count'], 'digest': digest_bytes(data)})
        def access(request):
            check_reference('ProtectedRef', raw, scope, at='2026-03-10T10:16:00.000000Z')
            return ContextAccess(request.context_ref == context, ('synthetic',), True)
        def offline(request):
            decision = next(decisions); ref = protect('model_result', decision.to_wire())
            reads[ref['version']['content_digest']] = decision
            calls.append(request.call_id)
            return ProviderResult(ref, 3, 2, {'currency': 'USD', 'amount': '0'})
        gateway = ModelGateway(owner, scheduler, providers={'offline': offline}, context_access=access,
                              platform_admin=True)
        limits = Limits(1, 2, 128, 128, {'currency': 'USD', 'amount': '0'})
        for dim, key in (('provider', 'offline'), ('tenant', scope['tenant_id']), ('payer', 'ares')):
            gateway.set_limits(dim, key, limits)
        policy = gateway.install_route(RoutePolicy(uid(), 'fixture', 'offline', 'demo.model', 'community_hosted',
                                                   'ares', ('synthetic',), limits))
        workflow = LocalWorkflow(owner, scheduler, gateway)
        request_ref = {'entity': {'kind': 'research', 'id': research['research_id'], 'scope': scope}, 'revision': 1}
        task = owner.create_task(uid(), owner_domain='fixture', kind='investigate', operation_id=uid(),
                                 research_ref=request_ref, trigger_ref=request_ref,
                                 input_refs=[raw['version']], goal_criteria=research['criteria'])
        tid = task['task_id']
        ready = owner.transition_task(tid, 'READY', expected_revision=task['revision'], operation_id=uid())
        admission = scheduler.start(tid, uid(), expected_revision=ready['revision'], operation_id=uid())
        reqs = {}
        def for_context(ctx):
            if ctx.call_id not in reqs:
                reqs[ctx.call_id] = ModelRequest(
                    ctx.call_id, uid(), scope, admission['task_ref'], ctx.attempt_id, ctx.epoch, ctx.step_id,
                    policy, 'demo.model', 'ares', 'community_hosted', context, 6, 4,
                    {'currency': 'USD', 'amount': '0'}, '2026-03-10T11:15:00.000000Z', ('synthetic',))
            return reqs[ctx.call_id], admission['admission_id']
        def resolve(ref):
            decision = reads[ref['version']['content_digest']]
            if content_digest(decision.to_wire()) != ref['version']['content_digest']:
                raise ValueError('decision digest changed')
            return decision
        engine = AgentEngine(owner, domain, GatewayDecisionAdapter(workflow, for_context, resolve))
        result = workflow.run_engine(engine, tid, admission, max_steps=8)
        return {'mode': 'local-synthetic', 'input_records': research['input_count'],
                'research_revisions': research['revision'], 'duplicate_reused': True,
                'state': result.state, 'offline_model_calls': len(calls), 'tool_calls': result.tool_calls,
                'evidence_refs': len(result.evidence_refs), 'admission': scheduler.get(admission['admission_id'])['state'],
                'unsettled_effects': len(owner.list_pending_effects(tid)), 'external_calls': 0}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--vectors', type=Path, default=Path('schemas/f01/fixtures/contract-vectors.json'),
                        help='path to the distributed synthetic F01 contract vectors')
    result = run(load_json(parser.parse_args().vectors.read_bytes()))
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if result['state'] == 'SUCCEEDED' else 1


if __name__ == '__main__':
    raise SystemExit(main())
