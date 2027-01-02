"""Durable control claims independent of Temporal SDK; real service opt-in."""
import asyncio
import os
import unittest
from unittest.mock import patch
from ares_core.f07_pilot import runtime_binary
from ares_core.runtime_stand import RuntimeStand
from ares_core.stand_learning import LearningError
from ares_core.stand_learning_supervisor import LearningSupervisor
from ares_core.stand_worker import _daemon_lock
from ares_core.stand_control_backend import ControlBackend,ControlLimits,_op,supervisor_task_queue,supervisor_workflow_id
import test_stand_learning_supervisor as fixture
try:
    from temporalio.client import Client
    from ares_core.stand_control_temporal import notify_supervisor,run_supervisor_worker,SupervisorControlWorkflow
    SDK=True
except ImportError:SDK=False
class Lost(BaseException):pass

def make(test,*,max_ticks=64,poll_seconds=1):
    f=fixture.LearningSupervisorTests('test_one_atomic_approval_full_chain_restarts_without_new_calls')
    f.setUp();test.addCleanup(f.doCleanups);status=f.approve()
    b={k:status[k] for k in ('scope','source','operator_id','policy_digest')}
    limits=ControlLimits(poll_seconds=poll_seconds,max_ticks=max_ticks,activity_timeout_seconds=780)
    backend=ControlBackend(f.f.root,f.f.binary,b,limits)
    base={'binding':b,'limits_digest':backend.limit_digest}
    return f,b,limits,backend,base

@unittest.skipUnless(runtime_binary(),'requires actual Rust')
class TemporalControlBackendTests(unittest.TestCase):
    def test_exact_completed_receipt_readback_and_durable_control_cap(self):
        f,b,limits,backend,base=make(self,max_ticks=1)
        with _daemon_lock(f.f.root):
            first=backend.observe(base);self.assertEqual(first['phase'],'awaiting_evidence')
            req={**base,'sequence':1,'operation_id':_op(b,1)}
            result=backend.tick(req);self.assertEqual((result['status'],result['phase']),('completed','executing'))
            reopened=ControlBackend(f.f.root,f.f.binary,b,limits)
            self.assertEqual(reopened.tick_status(req),result);self.assertEqual(reopened.tick(req),result)
            obs=reopened.observe(base);self.assertEqual(obs['phase'],'control_budget_exhausted');self.assertFalse(obs['enabled'])
            wrong=ControlBackend(f.f.root,f.f.binary,b,ControlLimits(1,2,780))
            with self.assertRaisesRegex(LearningError,'temporal_control_limits_changed'):
                wrong.observe({'binding':b,'limits_digest':wrong.limit_digest})
        self.assertEqual(f.x.posts,[])
        with RuntimeStand.open(f.f.root,runtime_binary=f.f.binary) as s:
            self.assertEqual(LearningSupervisor(s).status()['learning']['queue_states']['prepared'],1)
    def test_lost_control_receipt_after_actual_child_commit_is_uncertain(self):
        f,b,limits,backend,base=make(self)
        req={**base,'sequence':1,'operation_id':_op(b,1)}
        original=LearningSupervisor.tick
        def lose(self,**kw):
            original(self,**kw);raise Lost()
        with _daemon_lock(f.f.root):
            with patch.object(LearningSupervisor,'tick',lose),self.assertRaises(Lost):backend.tick(req)
            reopened=ControlBackend(f.f.root,f.f.binary,b,limits)
            self.assertEqual(reopened.tick_status(req)['status'],'uncertain')
            self.assertEqual(reopened.tick(req)['status'],'uncertain')
            self.assertEqual(reopened.observe(base)['phase'],'needs_reconcile')
            req2={**base,'sequence':2,'operation_id':_op(b,2)}
            self.assertEqual(reopened.tick(req2)['status'],'uncertain')
        self.assertEqual(f.x.posts,[])
        with RuntimeStand.open(f.f.root,runtime_binary=f.f.binary) as s:
            self.assertEqual(LearningSupervisor(s).status()['learning']['queue_states']['prepared'],1)
            with self.assertRaisesRegex(LearningError,'supervisor_temporal_control_required'):LearningSupervisor(s).tick()
    def test_wrong_binding_timeout_busy_and_revoke_do_not_dispatch(self):
        f,b,limits,backend,base=make(self)
        req={**base,'sequence':1,'operation_id':_op(b,1)}
        with _daemon_lock(f.f.root):
            with self.assertRaisesRegex(LearningError,'temporal_control_request'):backend.observe({**base,'binding':{**b,'source':'other'}})
            with self.assertRaisesRegex(LearningError,'temporal_control_operation'):backend.tick({**req,'operation_id':_op(b,2)})
            short=ControlBackend(f.f.root,f.f.binary,b,ControlLimits(1,64,779))
            with self.assertRaisesRegex(LearningError,'temporal_control_timeout'):short.observe({'binding':b,'limits_digest':short.limit_digest})
            with RuntimeStand.open(f.f.root,runtime_binary=f.f.binary):self.assertEqual(backend.tick(req)['status'],'busy')
            self.assertEqual(backend.tick_status(req)['status'],'absent')
            with RuntimeStand.open(f.f.root,runtime_binary=f.f.binary) as s:LearningSupervisor(s).revoke(authorize=True)
            self.assertEqual(backend.observe(base)['phase'],'revoked');self.assertEqual(backend.tick(req)['status'],'stale')
        self.assertEqual(f.x.posts,[])

@unittest.skipUnless(SDK,'install Temporal SDK for sandbox validation')
class TemporalControlSDKTests(unittest.IsolatedAsyncioTestCase):
    async def test_workflow_sandbox_accepts_definition(self):
        from temporalio import workflow
        from temporalio.worker.workflow_sandbox import SandboxedWorkflowRunner
        SandboxedWorkflowRunner().prepare_workflow(workflow._Definition.must_from_class(SupervisorControlWorkflow))

ADDR=os.environ.get('TEMPORAL_ADDRESS','')
LOCAL=ADDR.rsplit(':',1)[0] in ('127.0.0.1','localhost','temporal','[::1]')
@unittest.skipUnless(SDK and runtime_binary() and LOCAL,'requires isolated local real Temporal service')
class TemporalControlRealTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_workflow_three_owners_cas_replay_and_terminal_no_restart(self):
        f,b,limits,backend,base=make(self,poll_seconds=3)
        client=await Client.connect(ADDR,namespace=os.environ.get('TEMPORAL_NAMESPACE','default'))
        queue=supervisor_task_queue(b)
        def start():
            stop=asyncio.Event();worker=asyncio.create_task(run_supervisor_worker(client,root=f.f.root,runtime_binary=f.f.binary,binding=b,task_queue=queue,limits=limits,stop=stop));return stop,worker
        original_tick=ControlBackend.tick
        def lose_reply(self,req):
            v=original_tick(self,req)
            if req['sequence']==1 and v['status']=='completed':raise RuntimeError('synthetic lost activity response')
            return v
        with _daemon_lock(f.f.root):
            # Lose the first Activity response *after* the durable child and
            # outer receipt commit. Restart the worker before any model call.
            lost=patch.object(ControlBackend,'tick',lose_reply);lost.start()
            stop,worker=start()
            try:
                handle=await notify_supervisor(client,b,task_queue=queue,limits=limits)
                self.assertEqual(handle.id,supervisor_workflow_id(b))
                req={**base,'sequence':1,'operation_id':_op(b,1)}
                async def first_completed():
                    while True:
                        v=await asyncio.to_thread(backend.tick_status,req)
                        if v['status']=='completed':return v
                        await asyncio.sleep(.05)
                first=await asyncio.wait_for(first_completed(),timeout=30)
                self.assertEqual(first['phase'],'executing')
            finally:
                stop.set();await asyncio.wait_for(worker,timeout=60);lost.stop()
            # Restart worker after the completed F02 preparation receipt, not a
            # new workflow/operation identity. No model request yet.
            self.assertEqual(f.x.posts,[])
            self.assertEqual(backend.tick_status(req),first)
            stop,worker=start()
            try:
                same=await notify_supervisor(client,b,task_queue=queue,limits=limits)
                self.assertEqual(same.id,handle.id)
                result=await asyncio.wait_for(handle.result(),timeout=300)
                self.assertEqual(result['phase'],'completed',result)
                self.assertEqual(len(f.x.posts),20);self.assertEqual(f.x.errors,[])
                same=await notify_supervisor(client,b,task_queue=queue,limits=limits)
                self.assertEqual(await asyncio.wait_for(same.result(),timeout=30),result)
                self.assertEqual(len(f.x.posts),20)
                with self.assertRaisesRegex(LearningError,'temporal_control_limits_changed'):
                    await notify_supervisor(client,b,task_queue=queue,limits=ControlLimits(3,63,780))
                with RuntimeStand.open(f.f.root,runtime_binary=f.f.binary) as s:
                    sup=LearningSupervisor(s).status();self.assertEqual(sup['phase'],'completed')
                    self.assertEqual(sup['activation']['replay_proof']['attempt'],2)
                    self.assertEqual(s.active_pin(),sup['activation']['target_pin'])
                self.assertEqual(backend.observe(base)['phase'],'completed')
                from temporalio.worker import Replayer
                history=await handle.fetch_history()
                encoded=b''.join(event.SerializeToString() for event in history.events)
                for marker in (b'stand-teaching',b'private-blind',b'private-adaptive',b'local-one-off-test-key',b'chat/completions',b'api_key_env',b'route_sha256'):
                    self.assertNotIn(marker,encoded)
                await Replayer(workflows=[SupervisorControlWorkflow]).replay_workflow(history)
            finally:stop.set();await asyncio.wait_for(worker,timeout=60)
