"""Persistent operator flow with real Rust; optional real local NATS and Temporal."""
import asyncio
from copy import deepcopy
from dataclasses import replace
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4

from ares_core.contracts import content_digest, load_json
from ares_core.domains import SOURCE, baseline_rules, baseline_examples, baseline_record, demo_rules, demo_examples, demo_record, RuleSet
from ares_core.f07_pilot import runtime_binary
from ares_core.research_reconcile import ReconcileError
from ares_core.runtime_flow import FlowError
from ares_core.runtime_stand import RuntimeStand, StandError, _DEFAULT, CHANNEL


def uid():
    return str(uuid4())


def examples(stand, template, prefix):
    return [{**e,"id":prefix+e["id"],"scope":stand.scope,"observation_id":uid()} for e in template()]


def provision(stand):
    suite=examples(stand,baseline_examples,"kv.")
    pin=stand.admit_native(baseline_rules(),suite)
    op=uid()
    assert stand.active_pin() is None
    assert stand.activate_native(pin["bundle_id"],None,op)==pin
    assert stand.activate_native(pin["bundle_id"],None,op)==pin
    return pin,suite


def controls_for_parser():
    def expected(raw, outcome):
        if outcome=="unknown_format":
            return {"outcome":outcome,"captures":None,"residual":raw}
        parsed=json.loads(raw)
        return {"outcome":outcome,"captures":{k:({"state":"present","path":"/"+k,"value":parsed[k]} if k in parsed
               else {"state":"missing","path":"/"+k}) for k in ("timestamp","user","op","object","bytes")},"residual":""}
    missing=json.loads(demo_record(bytes="0"));missing.pop("user")
    fixtures=[("p","positive",demo_record(user="held-check",bytes="12"),"unique_match"),
              ("b","boundary",json.dumps(missing,separators=(",",":")),"unique_match"),
              ("n","negative",demo_record(kind="other"),"unknown_format")]
    return [{"id":i,"category":category,"raw":raw,"expected":expected(raw,outcome)}
            for i,category,raw,outcome in fixtures]


def bind_parser(stand,unknown,raw):
    from ares_core.parser_research import ParserResearchDomain
    # Deliberate local operator approval and independently authored frozen cases.
    authorize=lambda signal: signal["observation_id"]==unknown["observation_id"] and signal["attempt"]==1
    actual=stand.read_failed_input(unknown["observation_id"],1,authorize_material=authorize)
    assert actual==raw
    d=ParserResearchDomain(stand.scope,source=SOURCE,rule_id=demo_rules().to_dict()["parsers"][0]["id"],
              training=[actual],controls=controls_for_parser(),competing_rules=baseline_rules().to_dict()["parsers"],
              synthetic_authorized=True,store_path=stand.root/"parser-private.db",
              owner_contract={"discriminator":"kind","optional":["user"]})
    task=stand.bind_parser(unknown["observation_id"],1,d,authorize_material=authorize)
    assert stand.bind_parser(unknown["observation_id"],1,d,authorize_material=authorize)["task_id"]==task["task_id"]
    ready=stand.ready_parser(task["task_id"],d)
    return d,ready


@unittest.skipUnless(runtime_binary(),"build actual Rust Runtime")
class RuntimeStandTests(unittest.TestCase):
    def test_native_admission_restart_bounded_ingest_pending_export_replay(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)/"stand"; upload=uid()
            policy=replace(_DEFAULT,max_observations=2,max_attempts_per_observation=2,max_output_operations=1)
            with RuntimeStand.create(root,SOURCE,policy=policy) as stand:
                initial=stand.status()
                self.assertIsNone(initial["active"])
                with self.assertRaises(StandError):
                    stand.ingest(upload,0,"before provisioning")
                pin0,suite=provision(stand)
                known=stand.ingest(upload,0,baseline_record())
                raw=demo_record(user="noncustomer-local-unknown",bytes="47")
                unknown=stand.ingest(upload,1,raw)
                self.assertEqual((known["outcome"],unknown["outcome"]),("complete","unknown_format"))
                self.assertEqual(known["availability"],"released_complete")
                self.assertEqual(stand.status()["runtime"]["retained_count"],1)
                self.assertEqual(stand.ingest(upload,2,baseline_record())["reason"],"storage.metadata_limit")
                receipts=stand.collect()
                self.assertEqual(len(receipts),1); self.assertEqual(receipts[0]["status"],"awaiting_plan")
                self.assertIsNone(receipts[0]["task_ref"])
                self.assertFalse(stand.session.list_wire_outbox())
                with self.assertRaises(StandError):
                    RuntimeStand.open(root)
            with RuntimeStand.open(root) as stand:
                self.assertEqual(stand.active_pin(),pin0)
                self.assertTrue(stand.ingest(upload,0,baseline_record())["duplicate"])
                self.assertEqual(stand.collect(),[])
                self.assertEqual(stand.pending()["pending"][0]["observation_id"],unknown["observation_id"])
                self.assertEqual(stand.read_failed_input(unknown["observation_id"],1,authorize_material=lambda i:True),raw)
                # Distinct predeclared native owner control suite, not a generated
                # answer or a K01 publication. Prior example IDs stay frozen.
                merged={k:baseline_rules().to_dict()[k]+demo_rules().to_dict()[k] for k in baseline_rules().to_dict()}
                mixed_examples=examples(stand,demo_examples,"mixed.json.")
                # F05 mixed-codec contract: parser.decode applies only to a
                # source consisting entirely of JSON grammars. This is a new
                # independently declared mixed-bundle control, not rewriting
                # the previously admitted KV regression corpus.
                next(e for e in mixed_examples if e["id"]=="mixed.json.trailing")["expected"]={
                    "outcome":"unknown_format","diagnostics":["parser.no_match"]}
                pin1=stand.admit_native(RuleSet.from_dict(merged),suite+mixed_examples,pin0["bundle_id"])
                self.assertEqual(stand.active_pin(),pin0)
                stand.activate_native(pin1["bundle_id"],pin0["bundle_id"],uid())
                # Unauthorized K06 closure cannot be invented by native admission.
                with self.assertRaises(ReconcileError):
                    stand.replay(unknown["observation_id"],1,pin=pin1,operation_id=uid())
                op=uid()
                replay=stand.replay_native(unknown["observation_id"],op,expected_pin=pin1)
                self.assertEqual((replay["outcome"],replay["attempt"],replay["observation_id"]),("complete",2,unknown["observation_id"]))
                self.assertFalse(replay["feedback_resolved"])
                self.assertEqual(stand.replay_native(unknown["observation_id"],op,expected_pin=pin1),replay)
                with self.assertRaisesRegex(FlowError,"replay_attempt_limit"):
                    stand.replay_native(unknown["observation_id"],uid(),expected_pin=pin1)
                self.assertEqual(stand.feedback(unknown["observation_id"],1)["status"],"awaiting_plan")
                out=uid()
                exported=stand.export(out)
                self.assertEqual(exported["status"],"confirmed")
                manifest,data=stand.confirmed_export(out)
                self.assertEqual(content_digest(load_json(data)),manifest["digest"])
                self.assertEqual(len(load_json(data)),2)
                self.assertEqual(stand.export(out),exported)
                with self.assertRaisesRegex(FlowError,"output_operation_limit"):
                    stand.export(uid())
            with RuntimeStand.open(root) as stand:
                self.assertEqual(stand.observation(unknown["observation_id"])["attempt"],2)
                self.assertEqual(stand.status()["runtime"]["retained_count"],0)
                self.assertEqual(stand.confirmed_export(out)[1],data)
                self.assertEqual(stand.status()["model_calls_added_by_command"],0)

    def test_explicit_policy_and_runtime_digest_fence(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)/"stand"
            with self.assertRaisesRegex(StandError,"stand.explicit_policy_required"):
                RuntimeStand.create(root,SOURCE)
            with RuntimeStand.create(root,SOURCE,demo_profile=True) as stand:
                self.assertEqual(len(stand.status()["runtime_sha256"]),64)
            bad=Path(tmp)/"not-authorized-runtime"
            bad.write_bytes(b"not the actual Rust executable")
            bad.chmod(0o755)
            with self.assertRaisesRegex(StandError,"stand.runtime_digest_mismatch"):
                RuntimeStand.open(root,runtime_binary=bad)

    def test_wrong_scope_and_gate_do_not_activate(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)/"stand"
            with RuntimeStand.create(root,SOURCE,demo_profile=True) as stand:
                good=examples(stand,baseline_examples,"kv.")
                bad=deepcopy(good); bad[0]["expected"]["core"]["subject"]="not-the-value"
                with self.assertRaises(Exception):
                    stand.admit_native(baseline_rules(),bad)
                self.assertIsNone(stand.active_pin())
                cross=deepcopy(good);cross[0]["scope"]["tenant_id"]=uid()
                with self.assertRaises(Exception):
                    stand.admit_native(baseline_rules(),cross)
                self.assertIsNone(stand.active_pin())


@unittest.skipUnless(runtime_binary() and os.getenv("ARES_TEST_NATS_URL"),"requires actual local JetStream and Rust")
class StandBrokerTests(unittest.TestCase):
    def test_real_control_only_outbox_and_restart(self):
        async def run():
            import nats
            from ares_core.nats_transport import ScopedRoute,JetStreamTransport
            from ares_core.runtime_stand import _BROKER_POLICY
            nc=await nats.connect(os.environ["ARES_TEST_NATS_URL"])
            try:
                with TemporaryDirectory() as tmp:
                    root=Path(tmp)/"stand"
                    with RuntimeStand.create(root,SOURCE,demo_profile=True) as stand:
                        provision(stand)
                        raw=demo_record(user="never-send-this-raw",bytes="47")
                        unknown=stand.ingest(uid(),0,raw)
                        stand.collect()
                        self.assertEqual((await stand.publish_outbox(nc.jetstream(),policy=_BROKER_POLICY))["published"],0)
                        domain,task=bind_parser(stand,unknown,raw)
                        domain.close()
                        report=await stand.publish_outbox(nc.jetstream(),policy=_BROKER_POLICY)
                        self.assertEqual(report["published"],2)
                        route=ScopedRoute(stand.scope,"event",CHANNEL)
                        transport=JetStreamTransport(nc.jetstream(),route,_BROKER_POLICY)
                        sub=await transport.bind("stand-verify")
                        received=[]
                        for _ in range(2):
                            msgs=await sub.fetch(1,timeout=3)
                            msg=msgs[0]
                            self.assertNotIn(b"never-send-this-raw",msg.data)
                            envelope=load_json(msg.data)
                            self.assertEqual(envelope["subject"]["id"],task["task_id"])
                            received.append(envelope["message_type"])
                            await msg.ack_sync(timeout=3)
                        self.assertEqual(received,["task.requested","task.state_changed"])
                    with RuntimeStand.open(root) as stand:
                        self.assertEqual(stand.session.get_task(task["task_id"])["state"],"READY")
                        self.assertEqual((await stand.publish_outbox(nc.jetstream(),policy=_BROKER_POLICY))["published"],0)
            finally:
                await nc.close()
        asyncio.run(run())


@unittest.skipUnless(runtime_binary() and os.getenv("TEMPORAL_ADDRESS"),"requires actual local Temporal and Rust")
class StandTemporalTests(unittest.TestCase):
    def test_actual_temporal_executes_only_explicit_bound_parser(self):
        async def run():
            from temporalio.client import Client
            from ares_core.engine import AgentEngine
            from ares_core.engine_types import Limits as EngineLimits
            from ares_core.gateway import ModelGateway,Limits,RoutePolicy
            from ares_core.knowledge_pilot import _Policy
            from ares_core.orchestration import LocalWorkflow
            from ares_core.research_gateway import ResearchBridge,ResearchScriptProvider
            from ares_core.research_material import ResearchMaterial
            from ares_core.scheduler import Scheduler
            from ares_core.temporal_adapter import Binding
            with TemporaryDirectory() as tmp:
                with RuntimeStand.create(Path(tmp)/"stand",SOURCE,demo_profile=True) as stand:
                    provision(stand); raw=demo_record(user="operator-authorized-local",bytes="51")
                    unknown=stand.ingest(uid(),0,raw);stand.collect()
                    domain,task=bind_parser(stand,unknown,raw)
                    task_ref={"scope":stand.scope,"kind":"task","id":task["task_id"]}
                    try:
                        with ResearchMaterial(stand.root/"turns.db",stand.scope) as material:
                            decisions=[]
                            def decide(view):
                                h=view["history"]; decisions.append(len(h))
                                if not h: return {"action":"tool","tool_id":"parser.probe","args":{"sample":0}}
                                if len(h)==1:
                                    self.assertEqual(h[0]["observation"]["material"]["sample"],raw)
                                    return {"action":"propose","tool_id":"parser.draft","args":{"slot":0},
                                            "rule":demo_rules().to_dict()["parsers"][0]}
                                if len(h)==2:
                                    return {"action":"tool","tool_id":"parser.evaluate","args":{"target":"draft","slot":0}}
                                self.assertTrue(h[-1]["observation"]["data"]["passed"])
                                return {"action":"finish","slot":0}
                            provider=ResearchScriptProvider(material,decide)
                            scheduler=Scheduler(stand.session,{"research":1})
                            gateway=ModelGateway(stand.session,scheduler,providers={"local":provider},context_access=provider.access,platform_admin=True)
                            limits=Limits(1,8,1000000,50000,{"currency":"USD","amount":"0"})
                            for dim,key in (("provider","local"),("payer","ares"),("tenant",stand.scope["tenant_id"])):
                                gateway.set_limits(dim,key,limits)
                            workflow=LocalWorkflow(stand.session,scheduler,gateway)
                            route=gateway.install_route(RoutePolicy(uid(),"parser","local",provider.config.model,provider.config.route_kind,provider.config.payer,("synthetic",),limits))
                            material.authorize_task(task_ref,route,"parser",synthetic_authorized=True)
                            worker_id=uid(); worker=stand.store.session(stand.scope,worker_id,roles=("worker","domain"),domain="parser")
                            policy=_Policy(task_ref,worker_id,stand.operator_id,route,domain)
                            def engine_for(current,admission):
                                bridge=ResearchBridge(workflow,material,domain,admission,route,provider,policy=policy)
                                return AgentEngine(worker,domain,bridge,policy=policy,limits=EngineLimits(max_model_calls=8,max_tool_calls=8,context_results=8))
                            client=await Client.connect(os.environ["TEMPORAL_ADDRESS"])
                            result=await stand.run_temporal_task(task["task_id"],Binding(workflow,engine_for,worker_id),client=client,wait_seconds=40)
                            self.assertFalse(result["wait_timed_out"]);self.assertEqual(result["task"]["state"],"SUCCEEDED")
                            self.assertEqual(decisions,[0,1,2,3])
                            ledger=workflow.reconcile(task["task_id"])["calls"]
                            self.assertTrue(all(c["state"]=="settled" for c in ledger))
                            self.assertEqual(len(ledger),4)
                            # No autonomous publication/activation/replay.
                            self.assertEqual(stand.observation(unknown["observation_id"])["outcome"],"unknown_format")
                            self.assertEqual(stand.feedback(unknown["observation_id"],1)["status"],"open")
                    finally:
                        domain.close()
        asyncio.run(run())
