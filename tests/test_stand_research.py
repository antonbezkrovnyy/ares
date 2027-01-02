"""Operator stand from actual retained unknown to independently gated Rust replay.

The HTTP peer is a finite local test script, not a real LLM. No external calls.
"""
import asyncio
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import asdict, replace
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from uuid import uuid4

from ares_core.contracts import canonical_json
from ares_core.domains import SOURCE, baseline_examples, baseline_rules, demo_rules
from ares_core.domains.rules import ref
from ares_core.downstream_research import document_catalog, document_cases
from ares_core.experiment_admission import ExperimentAdmission, OWNER_EVIDENCE, ProviderPlan
from ares_core.f07_pilot import runtime_binary
from ares_core.knowledge_pilot import _row, _wire, _captures, _parser_suite, _runtime_suite, _StageView
from ares_core.research_gateway import _script_rule
from ares_core.llm_provider import ProviderConfig
from ares_core.runtime_stand import RuntimeStand
from ares_core.stand_research import StandResearch, StandResearchError
from ares_core.study_route import StudyRoute

MODEL="local-stand-peer"
KEY="local-one-off-test-key"


def uid():return str(uuid4())
def wire(doc):
    raw=canonical_json(doc)
    return raw,hashlib.sha256(raw).hexdigest()


@contextmanager
def peer(mode="success"):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_POST(self):
            try:
                raw=self.rfile.read(int(self.headers["Content-Length"]))
                assert self.headers["Authorization"]=="Bearer "+KEY
                for secret in (b"private-blind",b"release-check",b"boundary-check",b"private-adaptive",b"unseen-negative"):
                    assert secret not in raw
                self.server.calls.append(1)
                if mode=="unknown":
                    self.send_response(503);self.end_headers();return
                request=json.loads(raw);view=json.loads(request["messages"][1]["content"]);h=view["history"]
                assert view["domain"]=="parser"
                if not h:
                    d={"action":"tool","tool_id":"parser.probe","args":{"sample":0}}
                elif len(h)==1:
                    teaching=json.loads(h[0]["observation"]["material"]["sample"])
                    assert teaching["user"]=="stand-teaching"
                    native=demo_rules().to_dict()["parsers"][0]
                    # Derive framing and keys from actual teaching observation.
                    native["id"]="operator.archive.parser"
                    native["discriminators"]={"family":teaching["family"]}
                    native["captures"]=[{"name":k,"key":k,"required":k!="user"} for k in teaching if k!="family"]
                    d={"action":"propose","tool_id":"parser.draft","args":{"slot":0},
                       "rule":_script_rule(native,{"view":{"domain":"parser"}})}
                elif len(h)==2:
                    d={"action":"tool","tool_id":"parser.evaluate","args":{"target":"draft","slot":0}}
                else:
                    assert h[-1]["observation"]["data"]["passed"]
                    d={"action":"finish","slot":0}
                response={"model":MODEL,"choices":[{"finish_reason":"stop","message":{"content":json.dumps({"decision":d})}}],
                          "usage":{"prompt_tokens":100,"completion_tokens":30,"total_tokens":130}}
                out=json.dumps(response).encode()
                self.send_response(200);self.send_header("Content-Length",str(len(out)));self.end_headers();self.wfile.write(out)
            except Exception as e:
                self.server.errors.append(type(e).__name__);self.send_error(400)
    s=ThreadingHTTPServer(("127.0.0.1",0),Handler);s.calls=[];s.errors=[]
    t=Thread(target=s.serve_forever,daemon=True);t.start()
    try:yield s
    finally:s.shutdown();s.server_close();t.join()


def route(server):
    cfg=ProviderConfig(f"http://127.0.0.1:{server.server_port}/chat/completions",MODEL,"ARES_STAND_KEY",
                       "customer_local","customer","USD","1","1",10,True)
    return StudyRoute(config=cfg,admission=ExperimentAdmission(ProviderPlan(1,120,138000,8192),8,100000,4096,90,10,0,OWNER_EVIDENCE),
        allowed_endpoint=cfg.endpoint,max_cost={"currency":"USD","amount":"10"},
        max_call_cost={"currency":"USD","amount":"1"},max_input_total=800000,max_output_total=32768,
        synthetic_authorized=True,customer_authorized=True,included_plan_authorized=False,
        owner_public_key=None,owner_fingerprint=None,credential=lambda:KEY,run_rate_gate=None)


def prepare(stand,research,*,bad_blind=False,model_material=True,do_prepare=True,ingress_class=None,input_root=None):
    base=[]
    for e in baseline_examples():
        base.append({**e,"scope":stand.scope,"id":"kv."+e["id"]})
    pin=stand.admit_native(baseline_rules(),base)
    stand.activate_native(pin["bundle_id"],None,uid())
    raw=_wire(_row(user="stand-teaching",bytes="711"))
    known=stand.ingest(uid(),0,baseline_examples()[0]["raw"])
    assert known["outcome"]=="complete"
    if ingress_class:
        from ares_core.fixture_ingress import FixtureIngress, FixtureApproval
        folder=stand.root.parent/"input" if input_root is None else Path(input_root);folder.mkdir()
        body=raw.encode()+b"\n";(folder/"events.txt").write_bytes(body)
        ingress=FixtureIngress(stand.root/"fixture-uploads.db",folder,stand.flow,scope=stand.scope,source=SOURCE,operator_id=stand.operator_id)
        approval=FixtureApproval(stand.scope,SOURCE,uid(),stand.operator_id,hashlib.sha256(body).hexdigest(),
                                 ingress_class,True,4096,1)
        receipt=ingress.ingest_file(approval,"events.txt")
        unknown=stand.observation(receipt["rows"][0]["observation_id"])
    else:
        unknown=stand.ingest(uid(),0,raw)
    assert unknown["outcome"]=="unknown_format"
    f=stand.collect()[0]
    adaptive=[{**x,"provenance":"owner_validation.independent"} for x in _parser_suite()]
    adaptive[0]["raw"]=_wire(_row(user="private-adaptive",bytes="31"))
    adaptive[0]["expected"]["captures"]=_captures(_row(user="private-adaptive",bytes="31"),"/")
    yes=_row(user="private-blind",bytes="319")
    boundary={k:v for k,v in _row(user="private-blind-boundary",bytes="77").items() if k!="user"}
    bad="unseen-negative independently invalid"
    blind=[{"id":"blind.positive","category":"positive","raw":_wire(yes),
            "expected":{"outcome":"unique_match","captures":_captures(yes,"/"),"residual":""}},
           {"id":"blind.boundary","category":"boundary","raw":_wire(boundary),
            "expected":{"outcome":"unique_match","captures":_captures(boundary,"/"),"residual":""}},
           {"id":"blind.negative","category":"negative","raw":bad,
            "expected":{"outcome":"unknown_format","captures":None,"residual":bad}}]
    if bad_blind:blind[0]["expected"]["captures"]["user"]["value"]="not-correct"
    blind=[{**x,"provenance":"owner_blind.final"} for x in blind]
    plan={"version":"ares.parser.owner-plan/1","scope":stand.scope,"source":SOURCE,
          "operator_id":stand.operator_id,"observation_id":unknown["observation_id"],"attempt":1,
          "feedback_ref":f["feedback_ref"],"runtime_pin":pin,
          "input_sha256":hashlib.sha256(raw.encode()).hexdigest(),"classification":"synthetic_fixture",
          "local_research_authorized":True,"target":{"rule_id":"operator.archive.parser","version":"1.0.0","capture_schema":"1.0.0"},
          "objective":"exact_parser_captures_and_full_consumption",
          "training":[{"id":"retained","raw":raw,"provenance":"retained_observation"}],
          "controls":adaptive,"blind_controls":blind,
          "owner_contract":{"goal":"Capture complete archive records","interface":"JSON object with literal family archive-read; timestamp,user,op,object,bytes, user optional"}}
    suite=base+_runtime_suite(stand.scope)
    call=[*wire(plan),*wire(suite)]
    result=research.prepare(*call,model_material_authorized=model_material) if do_prepare else None
    return result,unknown,raw,pin,call


def descendants(stand,svc,cid,parser_release):
    catalog={}
    for owner in ("normalization","taxonomy"):
        body={"scope":stand.scope,"source":SOURCE,"operator_id":stand.operator_id,"owner":owner,
              "catalog":[{k:v for k,v in a.items() if k!="domain"} for a in document_catalog() if a["domain"]==owner]}
        catalog[owner]=svc.publish_catalog(*wire(body))["published"]
    p=svc.reader.read(parser_release)["content"]
    n,t=(demo_rules().to_dict()[k][0] for k in ("normalizers","taxonomies"))
    n["id"]="operator.archive.normalization";n["parser"]=ref(p)
    training,frozen=document_cases("normalization",svc.reader.read(parser_release),_StageView(p).observe)
    def doc(owner,rule,up,training,frozen):
        return {"scope":stand.scope,"source":SOURCE,"operator_id":stand.operator_id,"case_id":cid,"owner":owner,"rule":rule,
                "controls":{"format":"ares.downstream.controls/1.0.0","scope":stand.scope,"target":{k:rule[k] for k in ("id","version")},
                            "owner":owner,"upstream_ref":up,"catalog_refs":catalog[owner],"training":training,"frozen":frozen}}
    ndoc=doc("normalization",n,parser_release,training,frozen)
    wrong=deepcopy(ndoc)
    wrong["controls"]["frozen"][0]["expected"]["fields"]["size_bytes"]["value"]=999
    with unittest.TestCase().assertRaises(Exception):
        svc.publish_descendant(cid,*wire(wrong))
    assert svc.reader.head("rule",n["id"],domain="normalization") is None
    nr=svc.publish_descendant(cid,*wire(ndoc))["release"]
    t["id"]="operator.archive.taxonomy";t["normalization"]=ref(n)
    training,frozen=document_cases("taxonomy",svc.reader.read(nr),_StageView(p,n).observe)
    tr=svc.publish_descendant(cid,*wire(doc("taxonomy",t,nr,training,frozen)))["release"]
    return [parser_release,nr,tr]


@unittest.skipUnless(runtime_binary(),"actual Rust Runtime required")
class StandResearchTests(unittest.TestCase):
    def exercise(self,temporal=False):
        with TemporaryDirectory() as folder,peer() as server:
            root=Path(folder)/"stand"
            with RuntimeStand.create(root,SOURCE,demo_profile=True) as stand,StandResearch(stand) as svc:
                initial,unknown,raw,old,call=prepare(stand,svc)
                cid=initial["case_id"]
                self.assertEqual(initial["task_state"],"REQUESTED")
                self.assertEqual(svc.prepare(*call,model_material_authorized=True),initial)
                self.assertEqual(server.calls,[])
                bad=deepcopy(json.loads(call[0]));bad["owner_contract"]["goal"]="different objective"
                with self.assertRaisesRegex(StandResearchError,"plan_conflict"):
                    svc.prepare(*wire(bad),*call[2:],model_material_authorized=True)
                self.assertNotIn(b"private-blind",(root/"state.db").read_bytes())
                with self.assertRaisesRegex(StandResearchError,"route_not_authorized"):
                    asyncio.run(svc.run(cid,route(server),authorize_route=False))
                self.assertEqual(server.calls,[])
            # Same private task and frozen suite across process-style reopen.
            with RuntimeStand.open(root) as stand,StandResearch(stand) as svc:
                async def run():
                    client=None
                    if temporal:
                        from temporalio.client import Client
                        client=await Client.connect(os.environ["TEMPORAL_ADDRESS"])
                    return await svc.run(cid,route(server),authorize_route=True,temporal_client=client)
                r=asyncio.run(run())
                self.assertEqual(server.errors,[])
                self.assertEqual(r["task_state"],"SUCCEEDED",r)
                self.assertEqual(len(server.calls),4)
                self.assertEqual(len(r["calls"]),4)
                self.assertEqual(r["run"]["accounting"]["settled_calls"],4)
                self.assertIsNone(r["parser_release"]);self.assertEqual(stand.active_pin(),old)
                self.assertEqual(stand.observation(unknown["observation_id"])["outcome"],"unknown_format")
            with RuntimeStand.open(root) as stand,StandResearch(stand) as svc:
                self.assertEqual(asyncio.run(svc.run(cid,route(server),authorize_route=True))["task_state"],"SUCCEEDED")
                self.assertEqual(len(server.calls),4) # restart cannot resubmit
                release=svc.publish_parser(cid)["parser_release"]
                self.assertEqual(svc.publish_parser(cid)["parser_release"],release)
                self.assertEqual(stand.active_pin(),old)
                with self.assertRaisesRegex(StandResearchError,"unresolved_descendants"):
                    svc.assemble(cid,[release])
                releases=descendants(stand,svc,cid,release)
                assembly=svc.assemble(cid,releases)["bundle"]
                new=assembly["pin"]
                self.assertEqual(stand.active_pin(),old)
                with self.assertRaises(Exception):
                    svc.replay(cid,new["bundle_id"],uid())
                self.assertEqual(stand.active_pin(),old)
                op=uid();svc.activate(cid,old["bundle_id"],op);svc.activate(cid,old["bundle_id"],op)
                replay_op=uid()
                out=svc.replay(cid,new["bundle_id"],replay_op)
                self.assertEqual((out["observation_id"],out["attempt"],out["outcome"]),(unknown["observation_id"],2,"complete"))
                self.assertEqual(out["feedback"]["status"],"resolved")
                self.assertEqual(svc.replay(cid,new["bundle_id"],replay_op),out)
                self.assertEqual(stand.flow.interpretation_versions(stand.scope,unknown["observation_id"],2)["parser"],
                                 ref(svc.reader.read(release)["content"]))
                follow=stand.ingest(uid(),0,raw)
                self.assertEqual(follow["outcome"],"complete")
                self.assertEqual(stand.status()["runtime"]["retained_count"],0)
                self.assertEqual(len(server.calls),4)
            with RuntimeStand.open(root) as stand,StandResearch(stand) as svc:
                self.assertEqual(svc.status(cid)["feedback"]["status"],"resolved")
                self.assertEqual(stand.active_pin(),new)

    def test_http_rust_full_explicit_research(self):
        self.exercise()

    @unittest.skipUnless(os.getenv("TEMPORAL_ADDRESS"),"actual Temporal service required")
    def test_http_temporal_rust_full_explicit_research(self):
        self.exercise(True)

    def test_cli_approval_and_local_egress_fence(self):
        with TemporaryDirectory() as folder,peer() as server:
            root=Path(folder)/"stand"; work=Path(folder)
            with RuntimeStand.create(root,SOURCE,demo_profile=True) as stand,StandResearch(stand) as svc:
                _,unknown,_,_,call=prepare(stand,svc,do_prepare=False)
                bad=json.loads(call[2]);bad.pop(0)
                with self.assertRaisesRegex(StandResearchError,"suite_regression_missing"):
                    svc.prepare(*call[:2],*wire(bad),model_material_authorized=True)
                self.assertEqual(stand.feedback(unknown["observation_id"],1)["status"],"awaiting_plan")
            def cli(*args):
                env=dict(os.environ);env["ARES_STAND_KEY"]=KEY
                proc=subprocess.run([sys.executable,"-m","ares_core.stand_research","--root",str(root),*args],
                                    env=env,capture_output=True,check=True)
                self.assertNotIn(b"private-blind",proc.stdout); self.assertNotIn(KEY.encode(),proc.stdout)
                return json.loads(proc.stdout)
            for name,body in (("plan",call[0]),("suite",call[2])):
                (work/name).write_bytes(body)
            initial=cli("prepare","--plan",str(work/"plan"),"--plan-sha256",call[1],
                       "--suite",str(work/"suite"),"--suite-sha256",call[3],"--allow-synthetic-model-material")
            cid=initial["case_id"]
            with RuntimeStand.open(root) as stand,StandResearch(stand) as svc:
                r=route(server)
                cfg=replace(r.config,endpoint="https://no-external-send.invalid/chat/completions",
                            route_kind="customer_provider",allow_loopback_http=False)
                external=replace(r,config=cfg,allowed_endpoint=cfg.endpoint,credential=None)
                with self.assertRaisesRegex(StandResearchError,"external_model_not_authorized"):
                    asyncio.run(svc.run(cid,external,authorize_route=True))
                with self.assertRaisesRegex(StandResearchError,"external_model_not_authorized"):
                    asyncio.run(svc.run(cid,replace(external,credential=lambda:KEY),authorize_route=True,
                                        authorize_external_model=True))
                with self.assertRaisesRegex(StandResearchError,"synthetic_origin_required"):
                    asyncio.run(svc.run(cid,external,authorize_route=True,authorize_external_model=True))
                self.assertIsNone(svc.status(cid)["run"])
                self.assertEqual(server.calls,[])
            r=route(server)
            doc={"config":asdict(r.config),"admission":asdict(r.admission),"max_cost":r.max_cost,
                 "max_call_cost":r.max_call_cost,"max_input_total":r.max_input_total,"max_output_total":r.max_output_total,
                 "customer_authorized":True}
            body,dig=wire(doc);(work/"route").write_bytes(body)
            final=cli("run","--case-id",cid,"--route",str(work/"route"),"--route-sha256",dig,"--authorize-route")
            self.assertEqual(final["task_state"],"SUCCEEDED")
            self.assertEqual(len(server.calls),4)
            released=cli("publish-parser","--case-id",cid)
            self.assertIsNotNone(released["parser_release"])
            self.assertEqual(cli("status","--case-id",cid)["parser_release"],released["parser_release"])
            self.assertEqual(len(server.calls),4)

    def test_exact_original_fixture_classification_not_relabelled(self):
        import sqlite3
        from ares_core.fixture_ingress import read_fixture_manifest
        for classification in ("synthetic_fixture","noncustomer_local_fixture"):
            with self.subTest(classification=classification),TemporaryDirectory() as folder,peer() as server:
                root=Path(folder)/"stand"
                with RuntimeStand.create(root,SOURCE,demo_profile=True) as stand,StandResearch(stand) as svc:
                    _,unknown,raw,pin,call=prepare(stand,svc,do_prepare=False,ingress_class=classification)
                    origin=stand.flow.ingress_origin(stand.scope,unknown["observation_id"])
                    self.assertEqual(origin["input_digest"],hashlib.sha256(raw.encode()).hexdigest())
                    self.assertNotIn("raw",origin)
                    r=read_fixture_manifest(root/"fixture-uploads.db",scope=stand.scope,source=SOURCE,
                        upload_id=origin["upload_id"],operator_id=stand.operator_id,runtime_stream_id=origin["runtime_stream_id"])
                    self.assertEqual(r["classification"],classification)
                    if classification=="noncustomer_local_fixture":
                        with self.assertRaisesRegex(StandResearchError,"synthetic_origin_required"):
                            svc.prepare(*call,model_material_authorized=True)
                        self.assertEqual(stand.feedback(unknown["observation_id"],1)["status"],"awaiting_plan")
                    else:
                        prepared=svc.prepare(*call,model_material_authorized=True);cid=prepared["case_id"]
                        self.assertEqual(len(svc._synthetic_origin(svc._case(cid))),64)
                        # Corrupt original receipt cannot grant external egress.
                        with sqlite3.connect(root/"fixture-uploads.db") as db:
                            db.execute("UPDATE fixture_uploads SET manifest=?",(b"{}",))
                        r=route(server)
                        cfg=replace(r.config,endpoint="https://no-external-send.invalid/chat/completions",
                                    route_kind="customer_provider",allow_loopback_http=False)
                        external=replace(r,config=cfg,allowed_endpoint=cfg.endpoint,credential=None)
                        with self.assertRaisesRegex(StandResearchError,"synthetic_origin_required"):
                            asyncio.run(svc.run(cid,external,authorize_route=True,authorize_external_model=True))
                        self.assertIsNone(svc.status(cid)["run"])
                    self.assertEqual(server.calls,[])

    def test_blind_failure_never_publishes(self):
        with TemporaryDirectory() as folder,peer() as server:
            with RuntimeStand.create(Path(folder)/"stand",SOURCE,demo_profile=True) as stand,StandResearch(stand) as svc:
                initial,unknown,_,old,_=prepare(stand,svc,bad_blind=True)
                r=asyncio.run(svc.run(initial["case_id"],route(server),authorize_route=True))
                self.assertEqual(r["task_state"],"SUCCEEDED")
                with self.assertRaisesRegex(StandResearchError,"independent_controls_failed"):
                    svc.publish_parser(initial["case_id"])
                self.assertIsNone(svc.status(initial["case_id"])["parser_release"])
                self.assertEqual(stand.active_pin(),old)
                self.assertEqual(stand.feedback(unknown["observation_id"],1)["status"],"open")

    def test_unknown_transport_no_retry(self):
        with TemporaryDirectory() as folder,peer("unknown") as server:
            root=Path(folder)/"stand"
            with RuntimeStand.create(root,SOURCE,demo_profile=True) as stand,StandResearch(stand) as svc:
                initial,unknown,_,old,_=prepare(stand,svc);cid=initial["case_id"]
                r=asyncio.run(svc.run(cid,route(server),authorize_route=True))
                self.assertNotEqual(r["task_state"],"SUCCEEDED")
                self.assertEqual(len(server.calls),1)
            with RuntimeStand.open(root) as stand,StandResearch(stand) as svc:
                r=asyncio.run(svc.run(cid,route(server),authorize_route=True))
                self.assertEqual(len(server.calls),1)
                self.assertIsNone(r["parser_release"])
                self.assertEqual(stand.active_pin(),old)
                self.assertEqual(stand.feedback(unknown["observation_id"],1)["status"],"open")
