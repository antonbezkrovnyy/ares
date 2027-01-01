"""F02 local acceptance. Real file-backed SQLite; no mocks of durable side effects."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Barrier
import unittest
from uuid import uuid4

from ares_core.contracts import content_digest, validate_contract
from ares_core.state import SQLiteStateStore, StateError


def uid():
    return str(uuid4())


def version(scope, kind='evidence', text='synthetic'):
    return {'entity':{'kind':kind,'id':uid(),'scope':dict(scope)},'revision':1,
            'content_digest':content_digest({'case':text})}


class F02(unittest.TestCase):
    def setUp(self):
        self.dir = self.enterContext(TemporaryDirectory())
        self.path = Path(self.dir)/'state.db'
        self.policy_blocks = set()
        self.store = self.enterContext(SQLiteStateStore(self.path, neighbors={
            ('norm','parser'),('parser','taxonomy'),('taxonomy','norm')},
            policy=lambda actor,action,subject: (action, (subject or {}).get('id')) not in self.policy_blocks))
        vectors = json.loads((Path(__file__).resolve().parents[1]/'schemas/f01/fixtures/contract-vectors.json')
                             .read_text())['examples']
        self.scope, self.actor, self.cmd = vectors['Scope'], vectors['Principal'], vectors['research.create']
        self.session = self.store.session(self.scope,uid())
        self.researcher = self.store.session(self.scope,self.actor)

    def fails(self, code, fn, *args, **kwargs):
        with self.assertRaises(StateError) as error:
            fn(*args,**kwargs)
        self.assertEqual(error.exception.code,code)
        return error.exception

    def task(self, domain='parser'):
        return self.session.create_task(uid(),owner_domain=domain,kind='synthetic',operation_id=uid())

    def run_task(self, domain='parser', executor_id=None):
        task_id = self.task(domain)['task_id']
        s = self.session
        s.transition_task(task_id,'READY',expected_revision=1,operation_id=uid())
        return s.start_attempt(task_id,uid(),expected_revision=2,operation_id=uid(),
                               executor_id=executor_id or 'local')

    def revise_command(self, previous, expected):
        c = deepcopy(self.cmd)
        c.update(message_type='research.revise',message_id=uid(),operation_id=uid(),
                 expected_revision=expected,
                 subject={'kind':'research','id':previous['research_id'],'scope':self.scope})
        c['payload'].update(schema_id='research.revise')
        c['payload']['data'].update(client_operation_id=c['operation_id'], input_count=17)
        return c

    def test_fc01_fc02_fc04_research_semantic_and_transport_replay(self):
        s = self.researcher
        first = s.apply_envelope(self.cmd)
        self.assertEqual(first,s.operation_result(self.cmd['operation_id']))
        self.assertEqual('CONFIRMED',s.get_effect(self.cmd['operation_id'])['state'])
        second = self.revise_command(first,1)
        result = s.apply_envelope(second)
        self.assertEqual((result['revision'],result['prior_request_revision']),(2,1))
        self.assertEqual(first,s.get_research(first['research_id'],revision=1))
        self.assertEqual(first,s.apply_envelope(self.cmd))  # success despite subsequent revision
        retry = deepcopy(self.cmd)
        retry.update(message_id=uid(),correlation_id=uid())
        self.assertEqual(first,s.apply_envelope(retry))
        corrupt = deepcopy(self.cmd)
        corrupt['correlation_id'] = uid()
        self.fails('integrity.failed',s.apply_envelope,corrupt)
        collision = deepcopy(retry)
        collision['message_id'] = uid()
        collision['payload']['data']['input_count'] += 1
        self.fails('operation.key_conflict',s.apply_envelope,collision)
        self.fails('revision.conflict',s.apply_envelope,self.revise_command(first,1))
        self.assertEqual(len(s.list_outbox()),2)
        for event in s.list_outbox():
            validate_contract('MessageEnvelope',event['envelope'])
        self.session.mark_outbox_published(s.list_outbox()[0]['event_id'])
        self.session.mark_outbox_published(s.list_outbox()[0]['event_id'])
        self.assertEqual(len(s.list_outbox(pending_only=True)),1)

    def test_fc03_fc20_current_policy_object_readability_and_scope(self):
        s = self.researcher
        result = s.apply_envelope(self.cmd)
        self.policy_blocks.add(('read',result['research_id']))
        self.fails('policy.denied',s.apply_envelope,self.cmd)
        self.fails('policy.denied',s.operation_result,self.cmd['operation_id'])
        self.fails('policy.denied',s.get_research,result['research_id'])
        self.assertEqual(s.list_outbox(),[])
        self.policy_blocks.clear()
        for dimension in self.scope:
            other_scope = {**self.scope,dimension:uid()}
            other = self.store.session(other_scope,uid())
            self.fails('scope.denied',other.apply_envelope,self.cmd)
            self.fails('state.not_found',other.get_research,result['research_id'])
            self.fails('state.not_found',other.get_effect,self.cmd['operation_id'])
            self.assertEqual(other.list_outbox(),[])
        foreign_input = deepcopy(self.cmd)
        foreign_input['schema_version'] = '8.0.0'
        self.fails('schema.unsupported',s.apply_envelope,foreign_input)
        reader = self.store.session(self.scope,uid(),roles=('reader',))
        self.fails('scope.denied',reader.apply_envelope,self.cmd)
        fresh = self.store.session(self.scope,uid(),roles=('researcher',))
        self.fails('operation.key_conflict',fresh.apply_envelope,self.cmd)
        self.fails('scope.denied',self.store.session,{**self.scope,'tenant_id':uid()},self.actor)
        other_scoped = self.store.session({**self.scope,'tenant_id':uid()},uid())
        self.fails('scope.denied',other_scoped.create_task,uid(),owner_domain='parser',
                   kind='synthetic',operation_id=uid(),trigger_ref=version(self.scope,'research'))

    def test_fc05_process_exit_rolls_back_business_intent_and_outbox(self):
        # A real unclean process exit between local mutation and outer commit.
        task_id, op = uid(), uid()
        script = """import json,os,sys
from ares_core.state import SQLiteStateStore
path,sc,p,task,op=sys.argv[1:]
db=SQLiteStateStore(path)
s=db.session(json.loads(sc),p)
with s.atomic():
    s.create_task(task,owner_domain='parser',kind='synthetic',operation_id=op)
    os._exit(23)
"""
        proc = subprocess.run([sys.executable,'-c',script,str(self.path),json.dumps(self.scope),
                               self.session.principal_id,task_id,op],timeout=12,check=False)
        self.assertEqual(proc.returncode,23)
        self.fails('state.not_found',self.session.get_task,task_id)
        self.assertEqual(self.session.list_outbox(),[])
        self.fails('state.not_found',self.session.operation_result,op)
        created = self.session.create_task(task_id,owner_domain='parser',kind='synthetic',operation_id=op)
        with SQLiteStateStore(self.path) as fresh:
            other=fresh.session(self.scope,self.session.principal_id)
            self.assertEqual(other.create_task(task_id,owner_domain='parser',kind='synthetic',operation_id=op),
                             created)
            self.assertEqual(len(other.list_outbox()),1)

    def test_independent_writers_cas_has_one_winner_one_fact(self):
        task_id = self.task()['task_id']
        with SQLiteStateStore(self.path) as second:
            sessions=(self.session,second.session(self.scope,self.session.principal_id))
            barrier=Barrier(2,timeout=5)
            def change(s):
                barrier.wait()
                try:
                    return s.transition_task(task_id,'READY',expected_revision=1,operation_id=uid())['state']
                except StateError as err:
                    return err.code
            with ThreadPoolExecutor(max_workers=2) as pool:
                self.assertCountEqual(pool.map(change,sessions),['READY','revision.conflict'])
            self.assertEqual(len(self.session.list_outbox()),2)
            self.assertEqual(self.session.get_task(task_id)['revision'],2)

    def test_fc06_fc14_cancel_inflight_fence_and_separate_reconciliation(self):
        worker_id = uid()
        worker = self.store.session(self.scope,worker_id,roles=('worker',))
        alien_worker = self.store.session(self.scope,uid(),roles=('worker',))
        ledger = self.store.session(self.scope,uid(),roles=('ledger',))
        task = self.run_task(executor_id=worker_id)
        tid, e, epoch = task['task_id'], uid(), task['current_epoch']
        req = {'effect_class':'external','candidate_ref':version(self.scope,'candidate')}
        self.fails('scope.denied',alien_worker.begin_effect,tid,e,epoch=epoch,operation_id=uid(),request=req)
        worker.begin_effect(tid,e,epoch=epoch,operation_id=uid(),request=req)
        dispatch = uid()
        self.assertTrue(worker.claim_dispatch(e,epoch=epoch,operation_id=dispatch))
        self.assertFalse(worker.claim_dispatch(e,epoch=epoch,operation_id=dispatch))
        worker.mark_effect_unknown(e,epoch=epoch,operation_id=uid())
        self.fails('effect.unknown',worker.claim_dispatch,e,epoch=epoch,operation_id=uid())
        cancelled = self.session.transition_task(tid,'CANCELLED',expected_revision=3,operation_id=uid())
        self.assertIsNone(cancelled['active_attempt_id'])
        self.assertGreater(cancelled['current_epoch'],epoch)
        self.fails('executor.stale_epoch',worker.confirm_effect,e,epoch=epoch,operation_id=uid(),
                   evidence={'receipt_ref':version(self.scope,'receipt')})
        self.fails('scope.denied',worker.reconcile_effect,e,to_state='CONFIRMED',
                   evidence={'receipt_ref':version(self.scope,'receipt')},operation_id=uid())
        ledger.reconcile_effect(e,to_state='CONFIRMED',operation_id=uid(),
                                evidence={'receipt_ref':version(self.scope,'receipt')})
        self.assertEqual(ledger.get_effect(e)['dispatch_count'],1)
        self.assertEqual(self.session.get_task(tid),cancelled)
        self.assertEqual(self.session.list_pending_effects(tid),[])

    def test_deliberate_safe_retry_requires_proof_budget_live_epoch_new_dispatch(self):
        task = self.run_task()
        s, tid, epoch, effect = self.session, task['task_id'], task['current_epoch'], uid()
        s.begin_effect(tid,effect,epoch=epoch,operation_id=uid(),request={'class':'external'})
        s.claim_dispatch(effect,epoch=epoch,operation_id=uid())
        row = s.mark_effect_unknown(effect,epoch=epoch,operation_id=uid())
        proof = {'kind':'idempotent_endpoint','evidence_ref':version(self.scope)}
        retry = dict(epoch=epoch,operation_id=uid(),expected_revision=row['revision'],proof=proof)
        self.fails('effect.unknown',s.retry_effect,effect,**retry,budget_allowed=False)
        self.assertTrue(s.retry_effect(effect,**retry,budget_allowed=True))
        self.assertFalse(s.retry_effect(effect,**retry,budget_allowed=True))
        self.assertEqual(s.get_effect(effect)['dispatch_count'],2)

    def test_checkpoint_pins_existing_ledger_revision_without_turning_a_plan_into_proof(self):
        task=self.run_task()
        tid,epoch,e=task['task_id'],task['current_epoch'],uid()
        s=self.session
        ref={'entity':{'kind':'effect','id':e,'scope':self.scope},'revision':1}
        payload={'program_position':'dispatch','ledger_refs':[ref]}
        self.fails('input.unavailable',s.save_checkpoint,tid,epoch=epoch,expected_revision=0,
                   operation_id=uid(),checkpoint=payload)
        self.assertIsNone(s.get_checkpoint(tid))
        eff=s.begin_effect(tid,e,epoch=epoch,operation_id=uid(),request={'kind':'external'})
        ref['content_digest']='0'*64
        self.fails('integrity.failed',s.save_checkpoint,tid,epoch=epoch,expected_revision=0,
                   operation_id=uid(),checkpoint=payload)
        ref['content_digest']=content_digest(eff)
        saved=s.save_checkpoint(tid,epoch=epoch,expected_revision=0,operation_id=uid(),checkpoint=payload)
        self.assertEqual(saved['checkpoint']['ledger_refs'],[ref])
        other=self.run_task()
        self.fails('scope.denied',s.save_checkpoint,other['task_id'],epoch=other['current_epoch'],
                   expected_revision=0,operation_id=uid(),checkpoint=payload)

    def test_fc18_checkpoint_and_step_reopen_fenced_resume(self):
        s, task = self.session,self.run_task()
        tid, epoch = task['task_id'],task['current_epoch']
        step_id = uid()
        params = dict(kind='tool',epoch=epoch,attempt_id=task['active_attempt_id'],input_refs=[version(self.scope)])
        s.record_step(tid,step_id,state='planned',expected_revision=0,operation_id=uid(),**params)
        s.record_step(tid,step_id,state='running',expected_revision=1,operation_id=uid(),**params)
        s.record_step(tid,step_id,state='settled',expected_revision=2,operation_id=uid(),
                      result_refs=[version(self.scope)],**params)
        checkpoint = {'program_position':'validated','version_refs':[version(self.scope,'validator')],
                      'evidence_refs':[version(self.scope)],'ledger_refs':[],'budget_used':{'tokens':7}}
        first = s.save_checkpoint(tid,epoch=epoch,expected_revision=0,checkpoint=checkpoint,operation_id=uid())
        self.fails('revision.conflict',s.save_checkpoint,tid,epoch=epoch,expected_revision=0,
                   checkpoint={'program_position':'wrong'},operation_id=uid())
        wait = s.transition_task(tid,'WAIT_RESOURCE',expected_revision=3,epoch=epoch,
                                 reason_code='resource.quota_exhausted',operation_id=uid())
        with SQLiteStateStore(self.path) as second:
            other = second.session(self.scope,s.principal_id)
            snapshot = other.recover_task(tid)
            self.assertEqual(snapshot['checkpoint'],first)
            self.assertEqual(snapshot['task'],wait)
            self.assertEqual(other.get_step(step_id)['state'],'settled')
            ready = other.transition_task(tid,'READY',expected_revision=wait['revision'],operation_id=uid())
            new = other.start_attempt(tid,uid(),expected_revision=ready['revision'],operation_id=uid())
            self.assertGreater(new['current_epoch'],epoch)
            self.fails('executor.stale_epoch',other.save_checkpoint,tid,epoch=epoch,expected_revision=1,
                       checkpoint={'program_position':'late'},operation_id=uid())
            self.assertEqual(other.get_checkpoint(tid)['checkpoint']['evidence_refs'],checkpoint['evidence_refs'])

    def test_fc11_atomic_cycle_and_target_only_verified_resolution(self):
        s=self.session
        a,b,c=[self.task(domain=d)['task_id'] for d in ('norm','parser','taxonomy')]
        def req(src,dst,sd,td):
            return s.create_requirement(uid(),source_task_id=src,target_task_id=dst,requester_domain=sd,
                                        target_domain=td,criteria=['fixed'],operation_id=uid())
        first = req(a,b,'norm','parser')
        req(b,c,'parser','taxonomy')
        before = s.list_outbox()
        cycle = self.fails('dependency.cycle',req,c,a,'taxonomy','norm')
        self.assertEqual(cycle.cycle,(c,a,b,c))
        self.assertEqual(before,s.list_outbox())
        self.assertEqual(s.list_requirements(c),[])
        rid = first['requirement_id']
        target = self.store.session(self.scope,uid(),roles=('domain',),domain='parser')
        wrong = self.store.session(self.scope,uid(),roles=('domain',),domain='norm')
        self.fails('scope.denied',wrong.transition_requirement,rid,'ACCEPTED',expected_revision=1,operation_id=uid())
        for rev,to in enumerate(('ACCEPTED','VERIFICATION'),1):
            target.transition_requirement(rid,to,expected_revision=rev,operation_id=uid())
        self.fails('validation.failed',target.transition_requirement,rid,'SATISFIED',expected_revision=3,
                   operation_id=uid(),resolved_artifact_refs=[],resolved_evidence_refs=[])
        result=target.transition_requirement(rid,'SATISFIED',expected_revision=3,operation_id=uid(),
                                             resolved_artifact_refs=[version(self.scope,'release')],
                                             resolved_evidence_refs=[version(self.scope)])
        self.assertEqual(result['criteria'],first['criteria'])
        self.assertEqual(s.get_task(a)['state'],'REQUESTED') # child is not parent success
        self.assertEqual(req(c,a,'taxonomy','norm')['state'],'REQUESTED') # edge removed, now safe

    def test_local_intent_receipt_never_confirms_external_operation_or_reuses_its_id(self):
        task = self.run_task()
        s, tid, epoch = self.session,task['task_id'],task['current_epoch']
        business, intent, dispatch, call = uid(),uid(),uid(),uid()
        s.begin_effect(tid,business,epoch=epoch,operation_id=intent,request={'call_id':call})
        s.claim_dispatch(business,epoch=epoch,operation_id=dispatch)
        for key in (business,intent,dispatch):
            self.assertEqual(s.get_effect(key)['state'],'DISPATCHED')
        s.mark_effect_unknown(business,epoch=epoch,operation_id=uid())
        self.assertEqual(s.operation_result(intent)['state'],'INTENT') # historical local receipt
        self.assertEqual(s.get_effect(intent)['operation_id'],business)
        self.assertEqual(s.get_effect(intent)['state'],'UNKNOWN')
        self.assertEqual(s.get_effect(dispatch,revision=1)['state'],'INTENT')
        # Neither a new local command nor a second external intent can hijack either ID.
        self.fails('operation.key_conflict',s.create_task,uid(),owner_domain='parser',kind='synthetic',
                   operation_id=business)
        self.fails('operation.key_conflict',s.begin_effect,tid,intent,epoch=epoch,operation_id=uid(),
                   request={'call_id':uid()})
        self.assertEqual(s.get_effect(business)['dispatch_count'],1)

    def test_dispatch_rechecks_own_revision_even_if_attempt_is_still_active(self):
        s,task=self.session,self.run_task()
        tid,epoch,e=task['task_id'],task['current_epoch'],uid()
        s.begin_effect(tid,e,epoch=epoch,operation_id=uid(),request={'purpose':'synthetic'})
        s.transition_task(tid,'VALIDATING',epoch=epoch,expected_revision=3,operation_id=uid())
        self.fails('revision.conflict',s.claim_dispatch,e,epoch=epoch,operation_id=uid())
        self.assertEqual(s.get_effect(e)['state'],'INTENT')
        # Owner supplies a freshly checked expected revision within the same attempt.
        self.assertTrue(s.claim_dispatch(e,epoch=epoch,expected_task_revision=4,operation_id=uid()))

    def test_domain_assignment_required_for_task_checkpoint_step_effect_and_replay(self):
        # Same tenant AND same authenticated principal/role after reassignment.
        # No custom resource ACL supplies this domain guard.
        actor=uid()
        parser=self.store.session(self.scope,actor,roles=('domain',),domain='parser')
        other=self.store.session(self.scope,actor,roles=('domain',),domain='taxonomy')
        task=self.run_task('parser')
        tid,epoch=task['task_id'],task['current_epoch']
        self.fails('scope.denied',other.transition_task,tid,'VALIDATING',epoch=epoch,
                   expected_revision=3,operation_id=uid())
        self.fails('scope.denied',other.record_step,tid,uid(),kind='tool',state='planned',
                   epoch=epoch,expected_revision=0,operation_id=uid())
        self.fails('scope.denied',other.save_checkpoint,tid,epoch=epoch,expected_revision=0,
                   operation_id=uid(),checkpoint={'program_position':'no'})
        e,op=uid(),uid()
        params={'epoch':epoch,'operation_id':op,'request':{'kind':'read'}}
        self.fails('scope.denied',other.begin_effect,tid,e,**params)
        parser.begin_effect(tid,e,**params)
        before=parser.list_outbox()
        self.fails('scope.denied',other.begin_effect,tid,e,**params) # replay by reassigned identity
        self.fails('scope.denied',other.claim_dispatch,e,epoch=epoch,operation_id=uid())
        self.assertEqual(parser.get_effect(e)['state'],'INTENT')
        self.assertEqual(parser.list_outbox(),before)
        self.assertTrue(parser.claim_dispatch(e,epoch=epoch,operation_id=uid()))

    def test_racing_late_requirement_and_finish_never_both_commit(self):
        s, parent, child = self.session,self.run_task('norm'),self.task('parser')
        tid,epoch=parent['task_id'],parent['current_epoch']
        s.transition_task(tid,'VALIDATING',expected_revision=3,epoch=epoch,operation_id=uid())
        s.transition_task(tid,'VALIDATED',expected_revision=4,epoch=epoch,operation_id=uid(),
                          evidence_refs=[version(self.scope)])
        with SQLiteStateStore(self.path,neighbors={('norm','parser')}) as independent:
            other=independent.session(self.scope,s.principal_id)
            gate=Barrier(2,timeout=5)
            def finish():
                gate.wait()
                try:
                    return s.transition_task(tid,'SUCCEEDED',epoch=epoch,expected_revision=5,
                                             operation_id=uid(),result_refs=[version(self.scope,'release')])['state']
                except StateError as exc:
                    return exc.code
            def add_dependency():
                gate.wait()
                try:
                    return other.create_requirement(uid(),source_task_id=tid,target_task_id=child['task_id'],
                        requester_domain='norm',target_domain='parser',criteria=['synthetic'],operation_id=uid())['state']
                except StateError as exc:
                    return exc.code
            with ThreadPoolExecutor(max_workers=2) as pool:
                left,right=pool.submit(finish),pool.submit(add_dependency)
                results=(left.result(timeout=10),right.result(timeout=10))
            self.assertIn(results,{('SUCCEEDED','state.transition'),('dependency.unsatisfied','REQUESTED')})
        # Always exercise the late-edge winner case, regardless of OS scheduling above.
        if results[1]=='REQUESTED':
            p=parent
        else:
            p=self.run_task('norm')
            s.transition_task(p['task_id'],'VALIDATING',expected_revision=3,epoch=p['current_epoch'],operation_id=uid())
            s.transition_task(p['task_id'],'VALIDATED',expected_revision=4,epoch=p['current_epoch'],operation_id=uid(),
                              evidence_refs=[version(self.scope)])
            s.create_requirement(uid(),source_task_id=p['task_id'],target_task_id=child['task_id'],requester_domain='norm',
                                 target_domain='parser',criteria=['synthetic'],operation_id=uid())
        self.fails('dependency.unsatisfied',s.transition_task,p['task_id'],'SUCCEEDED',epoch=p['current_epoch'],
                   expected_revision=5,operation_id=uid(),result_refs=[version(self.scope,'release')])

    def test_dispatch_keywords_cannot_bypass_owner_approved_retry(self):
        p=self.run_task()
        s, e, epoch = self.session,uid(),p['current_epoch']
        s.begin_effect(p['task_id'],e,epoch=epoch,operation_id=uid(),request={'kind':'external'})
        s.claim_dispatch(e,epoch=epoch,operation_id=uid())
        s.mark_effect_unknown(e,epoch=epoch,operation_id=uid())
        for guard in ({'safe_retry':True}, {'reconcile':True}, {'evidence':{'fake':True}}):
            self.fails('schema.invalid',s.claim_dispatch,e,epoch=epoch,operation_id=uid(),**guard)
        self.assertEqual(s.get_effect(e)['dispatch_count'],1)

    def test_scheduler_does_not_become_domain_validator(self):
        task = self.run_task()
        sched = self.store.session(self.scope,uid(),roles=('scheduler',))
        self.fails('scope.denied',sched.transition_task,task['task_id'],'VALIDATING',
                   expected_revision=3,operation_id=uid())
        self.assertEqual(self.session.get_task(task['task_id'])['state'],'RUNNING')

    def test_hidden_unresolved_effect_blocks_success_without_leaking_its_id(self):
        s, task = self.session,self.run_task()
        tid, epoch, effect = task['task_id'],task['current_epoch'],uid()
        s.begin_effect(tid,effect,epoch=epoch,operation_id=uid(),request={'kind':'external'})
        s.claim_dispatch(effect,epoch=epoch,operation_id=uid())
        s.transition_task(tid,'VALIDATING',epoch=epoch,expected_revision=3,operation_id=uid())
        s.transition_task(tid,'VALIDATED',epoch=epoch,expected_revision=4,operation_id=uid(),
                          evidence_refs=[version(self.scope)])
        self.policy_blocks.add(('read',effect))
        self.assertEqual(s.list_pending_effects(tid),[])
        error=self.fails('effect.unknown',s.transition_task,tid,'SUCCEEDED',epoch=epoch,
                         expected_revision=5,operation_id=uid(),result_refs=[version(self.scope,'release')])
        self.assertNotIn(effect,str(error))
        self.assertEqual(s.get_task(tid)['state'],'VALIDATED')

    def test_failures_never_write_raw_or_secret_data(self):
        task=self.run_task()
        self.fails('policy.denied',self.session.begin_effect,task['task_id'],uid(),epoch=task['current_epoch'],
                   operation_id=uid(),request={'payload':{'raw_event':'SENSITIVE-SYNTHETIC'}})
        self.assertEqual(self.session.list_pending_effects(task['task_id']),[])

if __name__ == '__main__':
    unittest.main()
