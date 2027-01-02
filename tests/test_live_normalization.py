"""Actual Rust stage checks + real scoped owner control and research, local fake only."""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4
import unittest

from ares_core.compiler import compile_parser_preview
from ares_core.contracts import canonical_json, digest_bytes, content_digest, load_json
from ares_core.domains import baseline_rules, demo_rules, baseline_record, demo_record, demo_scope
from ares_core.domains.rules import ref
from ares_core.f07_pilot import runtime_binary, RustRuntime
from ares_core.knowledge_pilot import (_parser_suite, _parser_controls, _publish_parser, _scripted_host,
    _producer, _TeachingTarget, _PublicDescriptor, _RULE, _TAG, _row, _wire, _StageView)
from ares_core.downstream_examples import document_catalog, document_cases
from ares_core.normalization_native_preview import native_normalization_stage, compile_normalization_preview
from ares_core.parser_research import ParserResearchDomain
from ares_core.research_reconcile import TaskPlan
from ares_core.research_material import ResearchMaterial
from ares_core.runtime_stand import RuntimeStand
from ares_core.scheduler import Scheduler
from ares_core.stand_learning import now
from ares_core.stand_research import StandResearch
from ares_core.stand_live_normalization import run_live_normalization, read_normalization_handoff, FORMAT
from test_runtime_stand import provision, SOURCE

def uid():return str(uuid4())

def _native_rows(runtime,scope,p,raws):
    return runtime._call("parse-preview",compile_parser_preview([p]),
        [{"scope":scope,"source":p["source"],"observation_id":uid(),"raw":x} for x in raws])

@unittest.skipUnless(runtime_binary(),"build actual Rust Runtime")
class NativeNormalization(unittest.TestCase):
    def test_native_preview_two_codecs_and_exact_lineage(self):
        scope=demo_scope()
        runtime=RustRuntime(runtime_binary())
        for rules,raw in ((baseline_rules(),baseline_record()),(demo_rules(),demo_record())):
            data=rules.to_dict();p,n=data["parsers"][0],data["normalizers"][0]
            pin={"scope":scope,"domain":"parser","kind":"rule","id":p["id"],"version":p["version"],"digest":"a"*64}
            stage=_native_rows(runtime,scope,p,[raw])[0]
            env={"scope":scope,"upstream_ref":pin,"observation_id":uid(),"stage":stage}
            got,_=native_normalization_stage(runtime,scope,p,n,pin,[env])
            self.assertEqual(got[0]["outcome"],"normalized")
            self.assertTrue(all(v["lineage"]["parser"]==ref(p) and v["lineage"]["normalization"]==ref(n) for v in got[0]["values"].values()))
            artifact=compile_normalization_preview(scope,p,n)
            artifact["normalizer"]["fields"][0]["type"]="bogus"
            with self.assertRaises(RuntimeError):runtime._call("normalize-preview",artifact,[{"scope":scope,"source":p["source"],"observation_id":uid(),"stage":stage}])
            bad=deepcopy(env);bad["stage"]["capture_schema"]="2.0.0"
            with self.assertRaises(ValueError):native_normalization_stage(runtime,scope,p,n,pin,[bad])

    def test_actual_owner_pipeline_and_restart_receipt(self):
        self._owner_pipeline(live=False)

    def test_actual_derived_owner_pipeline_fake_tls(self):
        self._owner_pipeline(live=True)

    def test_actual_derived_unknown_handoff_no_retry(self):
        self._owner_pipeline(live=True,unknown=True)

    def _owner_pipeline(self,live,unknown=False):
        from unittest import mock
        import io
        from contextlib import ExitStack
        with TemporaryDirectory() as tmp:
            root=Path(tmp)/"stand"
            with RuntimeStand.create(root,SOURCE,demo_profile=True) as stand, StandResearch(stand) as svc:
                base,_=provision(stand)
                writer,pub=svc._actor("parser","researcher"),svc._actor("parser","publisher")
                class Gate:
                    def __init__(self):self.trusted=[]
                gate=Gate()
                base_rule=baseline_rules().to_dict()["parsers"][0]
                bproof=_parser_controls(writer,gate,base_rule["id"],_parser_suite(kv=True));svc._trust(bproof,"owner_controls")
                p0=_publish_parser(writer,pub,base_rule,bproof)
                raw=_wire(_row());ingested=stand.ingest(uid(),0,raw)
                self.assertEqual(ingested["outcome"],"unknown_format")
                [feedback]=stand.collect()
                controls=_parser_suite();proof=_parser_controls(writer,gate,_RULE,controls);svc._trust(proof,"owner_controls")
                domain=ParserResearchDomain(stand.scope,source=SOURCE,rule_id=_RULE,training=[raw],controls=controls,
                      catalog=writer,competing_rules=[base_rule],store_path=svc.root/"parser-test.db",search_tags=[_TAG],
                      synthetic_authorized=True,model_catalog_refs=[p0],owner_contract={"discriminator":"family","optional":["user"]})
                try:
                    t=stand.reconciler.related_task(feedback["feedback_ref"]["entity"]["id"],"parser",TaskPlan.for_domain(domain))
                    t=stand.session.transition_task(t["task_id"],"READY",expected_revision=t["revision"],operation_id=uid())
                    with ResearchMaterial(":memory:",stand.scope) as mat:
                        host=_scripted_host(stand.session,Scheduler(stand.session,{"research":1}),mat,stand.store,48,None)
                        t=host.research(t,domain)
                    p_rule=domain.rule_for_candidate(t["task_id"],t["result_refs"][0])
                    p_ref=_publish_parser(writer,pub,p_rule,proof)
                    stand.reconciler.bind_publication(t["task_id"],svc.reader,p_ref,read_validated_rule=domain.rule_for_candidate)
                finally:domain.close()
                doc={"scope":stand.scope,"source":stand.source,"operator_id":stand.operator_id,"owner":"normalization",
                     "catalog":[{k:v for k,v in x.items() if k!="domain"} for x in document_catalog() if x["domain"]=="normalization"]}
                body=canonical_json(doc);catalog=svc.publish_catalog(body,digest_bytes(body))["published"]
                runtime=stand.runtime
                def observe(row):return _native_rows(runtime,stand.scope,p_rule,[_wire(row)])[0]
                training,validation=document_cases("normalization",svc.reader.read(p_ref),observe)
                blind=deepcopy(validation)
                # Independent exact controls with distinct values, expected
                # semantics manually propagated for the renamed document.
                for i,x in enumerate(blind):
                    x["id"]="blind."+x["id"];x["upstream"]["observation_id"]=uid()
                    x["upstream"]["stage"]["captures"]["object"]["value"]="blind-doc-"+str(i)
                    if x["expected"]["outcome"]=="normalized":x["expected"]["fields"]["document"]["value"]="blind-doc-"+str(i)
                case=uid();plan={"format":FORMAT,"scope":stand.scope,"source":stand.source,"operator_id":stand.operator_id,
                     "case_id":case,"classification":"synthetic_fixture","feedback_ref":feedback["feedback_ref"],
                     "parser_task_id":t["task_id"],"parser_release_ref":p_ref,"catalog_refs":catalog,"normalizer_id":"archive.access.normalization","version":"1.0.0",
                     "training":training,"validation":validation,"blind":blind,"expires_at_epoch":now()+3600,"parent_policy_digest":None,
                     "budget":{"model_calls":12,"tool_calls":16,"max_steps":32,"max_input_tokens":65536,"max_output_tokens":2048,
                               "context_results":16,"context_evidence":16,"max_corrections":1,"lease_seconds":600}}
                calls=[];decide=_producer(_TeachingTarget(_PublicDescriptor("normalization"),plan["normalizer_id"],plan["version"]),calls)
                options={"synthetic_decide":decide}
                if live:
                    from ares_core.provider_egress_gate import ProviderEgressGate,FORMAT as EGRESS
                    from ares_core.provider_https_transport import approve_https,FORMAT as HTTPS
                    from ares_core.stand_downstream_https import approve_domain,FORMAT as DERIVED
                    from ares_core.stand_parser_round import ParserRound
                    from ares_core.stand_parser_round_https import draft_tenant_transition,approve_tenant_transition
                    from ares_core.live_raw_contract import CATEGORY
                    from ares_core.experiment_admission import CONFIRMED_CHAT_PLAN
                    from dataclasses import asdict
                    ident={k:plan[k] for k in ("scope","source","operator_id")}
                    expiry=now()+1800;account,secret=uid(),uid()
                    secrets=root/"fixture-secret";secrets.mkdir(mode=0o700)
                    k=secrets/(secret+".key");k.write_bytes(b"fixture-normalization-key\n");k.chmod(0o600)
                    raw={**ident,"runtime_stream_id":uid(),"generation_id":uid(),"classification":"synthetic_live_test","collector_config_sha256":"a"*64,"origin_policy_digest":"b"*64,"expires_at_epoch":expiry,"max_raw_ttl_seconds":60}
                    policy={**ident,"format":EGRESS,"account_id":account,"endpoint":"https://api.neuraldeep.ru/v1/chat/completions",
                            "model":"qwen4-unlim-xl","payer":"customer","route_kind":"customer_provider","classification":CATEGORY,
                            "raw_source":raw,"raw_teaching_authorized":True,"secret_version":secret,"expires_at_ms":expiry*1000,
                            "plan":asdict(CONFIRMED_CHAT_PLAN),"max_handoffs":24,"max_input_total":2_000_000,"max_output_total":100_000,
                            "max_cost":{"currency":"USD","amount":"0"},"max_call_cost":{"currency":"USD","amount":"0"},
                            "input_rate":"0","output_rate":"0","included_plan_authorized":True}
                    gate=ProviderEgressGate(stand.session,source=stand.source,operator_id=stand.operator_id,origin_reader=lambda *_:None,grant_reader=lambda *_:None,context_reader=lambda *_:None)
                    body=canonical_json(policy);gate.install(body,digest_bytes(body),authorize=True)
                    ha={k:policy[k] for k in ("scope","source","operator_id","account_id","endpoint","model","payer","route_kind","classification","secret_version","expires_at_ms")}
                    ha.update(format=HTTPS,policy_digest=content_digest(policy),streaming=True,temperature=0,completion_token_field="max_tokens",
                              timeout_seconds=5,max_response_wire_bytes=262144,max_key_bytes=128,supported_rule_formats=["ares.parser/1.0.0"],domain="parser")
                    body=canonical_json(ha);approved=approve_https(gate,body,digest_bytes(body),authorize=True)
                    da={**ident,"format":DERIVED,"domain":"normalization","parent_policy_digest":content_digest(policy),
                        "parent_https_digest":approved["approval_digest"],"expires_at_ms":expiry*1000,"supported_rule_formats":["ares.normalization/1.0.0"]}
                    body=canonical_json(da);auth=approve_domain(gate,body,digest_bytes(body),authorize=True)
                    rounds=ParserRound(stand);transition=draft_tenant_transition(rounds,policy);body=canonical_json(transition)
                    approve_tenant_transition(rounds,policy,body,digest_bytes(body),authorize=True)
                    options={"approval_digest":auth["approval_digest"],"secret_directory":secrets}
                    plan.update(classification="live_derived_teaching",parent_policy_digest=content_digest(policy),expires_at_epoch=expiry)
                    from ares_core.research_gateway import _script_rule
                    from test_provider_https_transport import wire,chunk,USAGE
                    def fake_connection(*args,**kwargs):
                        conn=mock.Mock();conn.sock=mock.Mock();conn.sock.fileno.return_value=1
                        def send(method,path,body,headers):
                            self.assertEqual(headers["Authorization"],"Bearer fixture-normalization-key")
                            self.assertEqual(method,"POST")
                            view=load_json(load_json(body)["messages"][1]["content"])
                            self.assertEqual(view["domain"],"normalization")
                            self.assertNotIn("blind-doc",str(view))
                            a=decide(view)
                            if a["action"]=="propose":a["rule"]=_script_rule(a["rule"],{"view":view,"authoring":None})
                            text=canonical_json({"decision":a}).decode()
                            rows=[chunk(policy["model"],delta={"role":"assistant","content":text}),chunk(policy["model"],finish="stop"),chunk(policy["model"],usage=USAGE,empty=True)]
                            reply=mock.Mock();reply.status=200;reply.length=0
                            reply.getheader.side_effect=lambda n,default=None:{"content-type":"text/event-stream; charset=utf-8"}.get(n.lower(),default)
                            reply.read1.side_effect=io.BytesIO(wire(rows,done=not unknown)).read;conn.getresponse.return_value=reply
                        conn.request.side_effect=send
                        return conn
                def run(plan,approved=True):
                    data=canonical_json(plan)
                    with ExitStack() as stack:
                        if live:
                            stack.enter_context(mock.patch("ares_core.provider_https_transport.http.client.HTTPSConnection",side_effect=fake_connection))
                            stack.enter_context(mock.patch("socket.socket",side_effect=AssertionError("no network")))
                        return run_live_normalization(stand,svc,plan_body=data,plan_sha256=digest_bytes(data),
                             authorize=True,current_plan=lambda p,sha:approved and p==plan and sha==digest_bytes(data),**options)
                with self.assertRaises(ValueError):run(plan,False)
                self.assertFalse(calls)
                overlap=deepcopy(plan);overlap["blind"]=deepcopy(overlap["validation"])
                with self.assertRaises(ValueError):run(overlap)
                self.assertFalse(calls)
                result=run(plan)
                if unknown:
                    self.assertEqual(result["state"],"needs_reconcile",result)
                    self.assertEqual(gate.status()["possible_handoffs"],1)
                    self.assertEqual(run(plan),result)
                    self.assertEqual(gate.status()["possible_handoffs"],1)
                    self.assertEqual(svc.reader.head("rule",plan["normalizer_id"],domain="normalization"),None)
                    self.assertEqual(stand.active_pin(),base)
                    return
                self.assertEqual(result["state"],"published",result)
                self.assertGreater(len(calls),0)
                if live:self.assertEqual(gate.status()["possible_handoffs"],len(calls))
                self.assertTrue(result["proof"]["validation"]["passed"])
                self.assertTrue(result["proof"]["blind"]["passed"])
                n_calls=len(calls);self.assertEqual(run(plan),result);self.assertEqual(len(calls),n_calls)
                handoff=read_normalization_handoff(stand,case,svc.reader)
                self.assertEqual(handoff["normalization_release_ref"],result["normalization_release_ref"])
                self.assertFalse(handoff["activation_authority"])
                self.assertEqual(stand.active_pin(),base)
            with RuntimeStand.open(root) as stand,StandResearch(stand,existing_knowledge=True) as svc:
                self.assertEqual(read_normalization_handoff(stand,case,svc.reader),handoff)
                self.assertEqual(stand.active_pin(),base)
