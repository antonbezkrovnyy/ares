"""One daemon, independent no-provider collection, real local optional services."""
import asyncio,os,unittest
from unittest.mock import patch
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit
from uuid import uuid4
from ares_core.contracts import load_json
from ares_core.domains import SOURCE,baseline_record,demo_record
from ares_core.f07_pilot import runtime_binary
from ares_core.runtime_stand import RuntimeStand,StandError,CHANNEL
from ares_core.stand_learning_supervisor import LearningSupervisor
from ares_core.stand_worker import _daemon_lock,WorkerError
from ares_core.stand_control import PollLimits,run_control,status,StandControlError
from ares_core.nats_transport import DeliveryPolicy,ScopedRoute,JetStreamTransport
from ares_core.stand_control_backend import ControlLimits,supervisor_workflow_id
from test_stand_control_temporal import make,SDK,ADDR,LOCAL
from test_runtime_stand import provision

async def wait_for(root,binary,predicate,timeout=30):
    async def loop():
        while True:
            try:
                s=await asyncio.to_thread(status,root,runtime_binary=binary)
                if predicate(s):return s
            except StandError as e:
                if str(e)!='stand.busy':raise
            await asyncio.sleep(.2)
    return await asyncio.wait_for(loop(),timeout)

async def owner(root,binary,fn,timeout=30):
    def call():
        with RuntimeStand.open(root,runtime_binary=binary) as s:return fn(s)
    async def loop():
        while True:
            try:return await asyncio.to_thread(call)
            except StandError as e:
                if str(e)!='stand.busy':raise
            await asyncio.sleep(.1)
    return await asyncio.wait_for(loop(),timeout)

@unittest.skipUnless(runtime_binary(),'actual Rust')
class StandControlTests(unittest.IsolatedAsyncioTestCase):
    async def test_no_policy_recovers_initial_and_collects_without_provider(self):
        tmp=self.enterContext(TemporaryDirectory());root=Path(tmp)/'stand';binary=runtime_binary()
        with RuntimeStand.create(root,SOURCE,demo_profile=True,runtime_binary=binary) as s:
            provision(s)
            a=s.flow.intake(s.scope,s.source,str(uuid4()),0,baseline_record());b=s.flow.intake(s.scope,s.source,str(uuid4()),0,demo_record())
            self.assertEqual((a['outcome'],b['outcome']),('received','received'))
        stop=asyncio.Event();lim=ControlLimits(1,8,780);context=[]
        task=asyncio.create_task(run_control(root=root,runtime_binary=binary,poll_limits=PollLimits(1,32),control_limits=lim,stop=stop,verify_context=lambda s:context.append(s.source)))
        try:
            found=await wait_for(root,binary,lambda v:(v['latest_recorded'] or {}).get('recorded_recovered_initial')==2)
            r=found['latest_recorded'];self.assertEqual((r['recorded_collected'],r['provider_mode'],r['workflow'],found['supervisor']['phase']),(1,'local_provider_unconfigured',None,'disabled'))
            await wait_for(root,binary,lambda v:(v['latest_recorded'] or {}).get('recorded_polls',0)>=2)
            self.assertEqual(context,[SOURCE])
        finally:stop.set();await asyncio.wait_for(task,30)
        with RuntimeStand.open(root,runtime_binary=binary) as s:
            self.assertEqual(s.observation(a['observation_id'])['outcome'],'complete');self.assertEqual(s.observation(b['observation_id'])['outcome'],'unknown_format')
            self.assertEqual(s.feedback(b['observation_id'],1)['status'],'awaiting_plan')
    async def test_default_approved_policy_no_provider_and_exclusive_daemon(self):
        f,b,lim,backend,_=make(self)
        stop=asyncio.Event();t=asyncio.create_task(run_control(root=f.f.root,runtime_binary=f.f.binary,poll_limits=PollLimits(1,32),control_limits=lim,stop=stop))
        try:
            s=await wait_for(f.f.root,f.f.binary,lambda v:v['latest_recorded'] is not None and v['latest_recorded']['recorded_polls']>=1)
            self.assertEqual(s['latest_recorded']['provider_mode'],'local_provider_unconfigured');self.assertIsNone(s['latest_recorded']['workflow']);self.assertEqual(f.x.posts,[])
            self.assertEqual(s['supervisor']['phase'],'awaiting_evidence')
            with self.assertRaises((WorkerError,StandError)):
                with _daemon_lock(f.f.root):pass
        finally:stop.set();await asyncio.wait_for(t,30)
        self.assertEqual(f.x.posts,[])
        self.assertTrue(status(f.f.root,runtime_binary=f.f.binary)['latest_recorded']['stopped'])
    async def test_authorized_binding_requires_explicit_client_and_exact_identity(self):
        f,b,lim,backend,_=make(self);stop=asyncio.Event()
        kwargs=dict(root=f.f.root,runtime_binary=f.f.binary,poll_limits=PollLimits(1,32),control_limits=lim,stop=stop)
        with self.assertRaisesRegex(StandControlError,'synthetic_binding'):await run_control(**kwargs,authorized_binding=b)
        with self.assertRaisesRegex(StandControlError,'synthetic_binding'):await run_control(**kwargs,client=object(),authorized_binding={**b,'source':'other'})
        self.assertEqual(f.x.posts,[])

@unittest.skipUnless(SDK and runtime_binary(),'actual Rust and SDK')
class StandControlFailureTests(unittest.IsolatedAsyncioTestCase):
    async def test_unavailable_temporal_start_does_not_stop_collection_or_retry_effect(self):
        f,b,lim,backend,_=make(self);attempts=[];stop=asyncio.Event()
        async def unavailable(*a,**kw):attempts.append(1);raise RuntimeError('synthetic unavailable')
        with patch('ares_core.stand_control_temporal.notify_supervisor',new=unavailable):
            task=asyncio.create_task(run_control(root=f.f.root,runtime_binary=f.f.binary,client=object(),poll_limits=PollLimits(1,32),control_limits=lim,stop=stop,authorized_binding=b))
            try:
                current=await wait_for(f.f.root,f.f.binary,lambda s:((s['latest_recorded'] or {}).get('workflow') or {}).get('phase')=='control_start_unavailable')
                before=current['latest_recorded']['recorded_collected']
                pending=await owner(f.f.root,f.f.binary,lambda s:s.flow.intake(s.scope,s.source,str(uuid4()),0,'independent-synthetic-unrecognized'))
                later=await wait_for(f.f.root,f.f.binary,lambda s:(s['latest_recorded'] or {}).get('recorded_collected',0)>before)
                self.assertEqual(later['latest_recorded']['workflow']['phase'],'control_start_unavailable')
                self.assertEqual((await owner(f.f.root,f.f.binary,lambda s:s.feedback(pending['observation_id'],1)))['status'],'awaiting_plan')
            finally:stop.set();await asyncio.wait_for(task,30)
        self.assertEqual(attempts,[1]);self.assertEqual(f.x.posts,[])

@unittest.skipUnless(SDK and runtime_binary() and LOCAL,'isolated real Temporal server and Rust')
class StandControlTemporalRealTests(unittest.IsolatedAsyncioTestCase):
    async def test_coordinator_restart_same_policy_and_independent_collection(self):
        from temporalio.client import Client
        f,b,lim,backend,_=make(self,poll_seconds=2)
        client=await Client.connect(ADDR,namespace=os.environ.get('TEMPORAL_NAMESPACE','default'))
        def launch(stop):return asyncio.create_task(run_control(root=f.f.root,runtime_binary=f.f.binary,client=client,poll_limits=PollLimits(1,32),control_limits=lim,stop=stop,authorized_binding=b))
        stop=asyncio.Event();t=launch(stop)
        try:
            first=await wait_for(f.f.root,f.f.binary,lambda s:s['supervisor']['phase']=='executing' and (s['latest_recorded'] or {}).get('workflow') is not None,timeout=60)
            first_id=first['latest_recorded']['run_id'];self.assertEqual(first['latest_recorded']['workflow']['id'],supervisor_workflow_id(b))
        finally:stop.set();await asyncio.wait_for(t,60)
        stop=asyncio.Event();t=launch(stop)
        try:
            final=await wait_for(f.f.root,f.f.binary,lambda s:((s['latest_recorded'] or {}).get('workflow') or {}).get('phase')=='completed' and s['latest_recorded']['run_id']!=first_id,timeout=300)
            self.assertEqual(final['supervisor']['phase'],'completed');self.assertEqual(len(f.x.posts),20);self.assertEqual(f.x.errors,[])
            self.assertEqual(final['latest_recorded']['workflow']['id'],supervisor_workflow_id(b))
            before=final['latest_recorded']['recorded_collected']
            # Terminal workflow does not stop independent hot intake recovery or K06 collection.
            pending=await owner(f.f.root,f.f.binary,lambda s:s.flow.intake(s.scope,s.source,str(uuid4()),0,'independent-unrecognized-synthetic-event'))
            later=await wait_for(f.f.root,f.f.binary,lambda s:(s['latest_recorded'] or {}).get('recorded_collected',0)>before)
            self.assertGreaterEqual(later['latest_recorded']['recorded_recovered_initial'],1)
            self.assertEqual(later['latest_recorded']['workflow']['phase'],'completed')
            self.assertEqual((await owner(f.f.root,f.f.binary,lambda s:s.feedback(pending['observation_id'],1)))['status'],'awaiting_plan')
        finally:stop.set();await asyncio.wait_for(t,60)
        with RuntimeStand.open(f.f.root,runtime_binary=f.f.binary) as s:
            sup=LearningSupervisor(s).status();self.assertEqual(sup['activation']['replay_proof']['attempt'],2);self.assertEqual(s.active_pin(),sup['activation']['target_pin'])
        self.assertEqual(len(f.x.posts),20)

NATS=os.environ.get('ARES_TEST_NATS_URL','')
NATS_LOCAL=bool(NATS and urlsplit(NATS).scheme=='nats' and urlsplit(NATS).hostname in ('127.0.0.1','localhost','nats','::1'))
@unittest.skipUnless(runtime_binary() and NATS_LOCAL,'isolated real local NATS and Rust')
class StandControlNATSRealTests(unittest.IsolatedAsyncioTestCase):
    async def test_control_outbox_only_and_no_provider(self):
        import nats
        f,b,lim,backend,_=make(self)
        with RuntimeStand.open(f.f.root,runtime_binary=f.f.binary) as s:
            self.assertEqual(LearningSupervisor(s).tick()['phase'],'executing')
            pending=s.session.list_wire_outbox();self.assertTrue(pending);expected=[row['envelope'] for row in pending]
            route=ScopedRoute(s.scope,'event',CHANNEL)
        policy=DeliveryPolicy();stop=asyncio.Event();task=asyncio.create_task(run_control(root=f.f.root,runtime_binary=f.f.binary,poll_limits=PollLimits(1,32,8),control_limits=lim,stop=stop,broker_policy=policy,broker_url=NATS))
        nc=None
        try:
            seen=await wait_for(f.f.root,f.f.binary,lambda s:(s['latest_recorded'] or {}).get('recorded_published',0)==len(expected))
            self.assertEqual(seen['latest_recorded']['provider_mode'],'local_provider_unconfigured');self.assertEqual(f.x.posts,[])
            nc=await nats.connect(servers=[NATS],allow_reconnect=False,connect_timeout=5,max_reconnect_attempts=0)
            js=nc.jetstream();info=await js.stream_info(route.stream);self.assertEqual(info.state.messages,len(expected))
            transport=JetStreamTransport(js,route,policy);sub=await transport.bind('control-test-verify');actual=[]
            for _ in expected:
                msg=(await sub.fetch(1,timeout=3))[0]
                for marker in (b'stand-teaching',b'private-blind',b'private-adaptive',b'local-one-off-test-key',b'chat/completions'):self.assertNotIn(marker,msg.data)
                actual.append(load_json(msg.data));await msg.ack_sync(timeout=3)
            self.assertEqual(actual,expected)
            self.assertEqual(await owner(f.f.root,f.f.binary,lambda s:s.session.list_wire_outbox()),[])
        finally:
            stop.set();await asyncio.wait_for(task,30)
            if nc is not None:
                for name in (route.stream,route.reject_stream):await nc.jetstream().delete_stream(name)
                await nc.close()
        self.assertEqual(f.x.posts,[])
