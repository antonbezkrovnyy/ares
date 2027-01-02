"""Actual Rust stage checks + real scoped owner control and research, local fake only."""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4
import unittest
import os

from ares_core.compiler import compile_parser_preview
from ares_core.contracts import canonical_json, digest_bytes, load_json, content_digest, content_digest, load_json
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

@unittest.skipUnless(runtime_binary(),"actual native Rust required")
class LiveFullChainTests(unittest.TestCase):
    def test_actual_complete_chain_restart_no_redispatch(self):
        self._complete_chain()
    @unittest.skipUnless(os.environ.get('TEMPORAL_ADDRESS','').rsplit(':',1)[0] in ('127.0.0.1','localhost','temporal','[::1]'),'isolated real Temporal service required')
    def test_real_temporal_control_history_no_private_payload(self):
        try:import temporalio
        except ImportError:self.skipTest('Temporal SDK missing')
        self._complete_chain(real_temporal=True)
    def _complete_chain(self,real_temporal=False):
        live=True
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
                original=_wire(_row());raw=original;unknown=stand.ingest(uid(),0,raw)
                self.assertEqual(unknown["outcome"],"unknown_format")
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
                            reply.read1.side_effect=io.BytesIO(wire(rows)).read;conn.getresponse.return_value=reply
                        conn.request.side_effect=send
                        return conn
                from ares_core.stand_live_chain import LiveFullChain,POLICY
                from ares_core.stand_live_taxonomy import FORMAT as TAXONOMY
                from ares_core.knowledge_pilot import _complete
                cid,taxid=uid(),uid();normal_body=canonical_json(plan)
                chain_plan={**ident,'format':POLICY,'case_id':cid,'normalization_case_id':case,'normalization_plan_sha256':digest_bytes(normal_body),'taxonomy_case_id':taxid,'parser_task_id':t['task_id'],'parser_release_ref':p_ref,'feedback_ref':feedback['feedback_ref'],'observation_id':unknown['observation_id'],'failed_attempt':1,'input_sha256':digest_bytes(original.encode()),'previous_pin':base,'expected':_complete(_row()),'expires_at_epoch':expiry}
                chain=LiveFullChain(stand);cb=canonical_json(chain_plan)
                with self.assertRaises(ValueError):chain.approve(cb,digest_bytes(cb),authorize=False)
                bad_expiry=canonical_json({**chain_plan,'expires_at_epoch':stand.observation(unknown['observation_id'])['expires']+1})
                with self.assertRaisesRegex(ValueError,'live_chain_retained'):chain.approve(bad_expiry,digest_bytes(bad_expiry),authorize=True)
                self.assertEqual(chain.approve(cb,digest_bytes(cb),authorize=True)['receipt']['state'],'normalization_ready');self.assertEqual(calls,[])
                with mock.patch('ares_core.provider_https_transport.http.client.HTTPSConnection',side_effect=fake_connection),mock.patch('socket.socket',side_effect=AssertionError('no external socket')):
                    r=chain.normalize(cid,normal_body,digest_bytes(normal_body),authorize=True,**options)
                self.assertEqual(r['receipt']['state'],'awaiting_taxonomy_evidence',r);self.assertGreater(len(calls),0)
                n_calls=len(calls);self.assertEqual(chain.normalize(cid,normal_body,digest_bytes(normal_body),authorize=True,**options),r);self.assertEqual(len(calls),n_calls);self.assertEqual(stand.active_pin(),base)
                hand=read_normalization_handoff(stand,case,svc.reader);nr=hand['normalization_release_ref'];n_rule=svc.reader.read(nr)['content']
                doc={'scope':stand.scope,'source':stand.source,'operator_id':stand.operator_id,'owner':'taxonomy','catalog':[ {k:v for k,v in x.items() if k!='domain'} for x in document_catalog() if x['domain']=='taxonomy']};b=canonical_json(doc);tc=svc.publish_catalog(b,digest_bytes(b))['published']
                da={**ident,'format':DERIVED,'domain':'taxonomy','parent_policy_digest':content_digest(policy),'parent_https_digest':approved['approval_digest'],'expires_at_ms':expiry*1000,'supported_rule_formats':['ares.taxonomy/1.0.0']};b=canonical_json(da);ta=approve_domain(gate,b,digest_bytes(b),authorize=True)
                def taxrow(name,category,size,actor,obj,action='read',teach=False):
                    row=_row(user=actor,object=obj,bytes=str(size),op=action);sample=_wire(row);oid=uid();stage=_native_rows(runtime,stand.scope,p_rule,[sample])[0]
                    stages,_=native_normalization_stage(runtime,stand.scope,p_rule,n_rule,p_ref,[{'scope':stand.scope,'upstream_ref':p_ref,'observation_id':oid,'stage':stage}]);env={'scope':stand.scope,'upstream_ref':nr,'observation_id':oid,'stage':stages[0]}
                    if teach:return {'raw':sample,'upstream':env}
                    expected={'outcome':'taxonomy_error','diagnostics':['taxonomy.no_class']} if action!='read' else {'outcome':'classified','diagnostics':[],'class_version':'1.0.0','core':_complete(row)['core'],'module':_complete(row)['modules'][0],'sources':{'core.class':'op','core.event_time':'timestamp','core.action':'op','core.subject':'user','core.object':'object','module.size':'bytes'}}
                    return {'id':name,'category':category,'raw':sample,'upstream':env,'expected':expected}
                taxplan={**ident,'format':TAXONOMY,'case_id':taxid,'parser_release_ref':p_ref,'normalization_release_ref':nr,'normalization_case_id':case,'normalization_proof_digest':hand['normalization_proof_digest'],'feedback_ref':feedback['feedback_ref'],'normalization_gate_digest':content_digest(svc.reader.release_receipt(nr)),'catalog_refs':tc,'base_pin':base,'rule_id':'archive.taxonomy.live','rule_version':'1.0.0','training':[taxrow('t','positive',42,'teach-tax','teach-tax-object',teach=True)],'validation':[taxrow('v1','positive',10,'validation-tax','validation-tax-object'),taxrow('v2','boundary',0,'validation-zero','validation-zero-object'),taxrow('v3','negative',11,'validation-negative','validation-negative-object','list')],'blind':[taxrow('b1','positive',12,'blind-tax','blind-tax-object'),taxrow('b2','boundary',0,'blind-zero','blind-zero-object'),taxrow('b3','negative',13,'blind-negative','blind-negative-object','list')],'upstream_examples':[{'id':'archive-normalization-negative','category':'negative','scope':stand.scope,'source':SOURCE,'observation_id':uid(),'raw':_wire(_row(bytes='abc')),'expected':{'outcome':'normalization_error','diagnostics':['normalization.size_bytes.invalid']}}],'budget':{'model_calls':10,'tool_calls':20,'max_steps':30,'max_input_tokens':65536,'max_output_tokens':2048,'context_results':16,'context_evidence':32,'max_corrections':1,'lease_seconds':90},'derived_approval_digest':ta['approval_digest'],'parent_policy_digest':content_digest(policy),'expires_at_ms':expiry*1000}
                bad={**taxplan,'normalization_proof_digest':'0'*64};b=canonical_json(bad)
                with self.assertRaises(ValueError):chain.approve_taxonomy(cid,b,digest_bytes(b),authorize=True)
                body=canonical_json(taxplan);self.assertEqual(chain.approve_taxonomy(cid,body,digest_bytes(body),authorize=True)['receipt']['state'],'taxonomy_ready')
                self.assertEqual(stand.active_pin(),base);taxposts=[]
                def taxpeer(*args,**kwargs):
                    conn=mock.Mock();conn.sock=mock.Mock();conn.sock.fileno.return_value=1
                    def send(method,path,body,headers):
                        self.assertEqual(headers['Authorization'],'Bearer fixture-normalization-key');self.assertNotIn(b'validation-tax-object',body);self.assertNotIn(b'blind-tax-object',body);self.assertNotIn(b'"raw"',body)
                        payload=load_json(body);view=load_json(payload['messages'][1]['content']);h=view['history'];taxposts.append(view['task_id'])
                        def tool(name,**args):return {'action':'tool','tool_id':'taxonomy.'+name,'args':args}
                        if not h:d=tool('inspect')
                        else:
                            last=h[-1]['tool_id'].split('.')[-1]
                            if last=='inspect':d=tool('catalog')
                            elif last=='catalog':
                                cat=h[-1]['observation']['material']['contracts'];cls,mod=cat['class'],cat['module'];d={'action':'propose','tool_id':'taxonomy.draft','args':{'slot':0},'rule':{'class_id':cls['id'],'class_version':cls['version'],'condition':cls['condition'],'core':cls['roles'],'module':{k:mod[k] for k in ('id','version','fields')}}}
                            elif last=='draft':d=tool('preview',slot=0)
                            elif last=='preview':d=tool('test',slot=0)
                            elif last=='test':d=tool('stage',slot=0)
                            else:d={'action':'finish','slot':0}
                        text=canonical_json({'decision':d}).decode();rows=[chunk(policy['model'],delta={'role':'assistant','content':text}),chunk(policy['model'],finish='stop'),chunk(policy['model'],usage=USAGE,empty=True)];reply=mock.Mock();reply.status=200;reply.length=0;reply.getheader.side_effect=lambda n,default=None:{'content-type':'text/event-stream; charset=utf-8'}.get(n.lower(),default);reply.read1.side_effect=io.BytesIO(wire(rows)).read;conn.getresponse.return_value=reply
                    conn.request.side_effect=send;return conn
                with mock.patch('ares_core.provider_https_transport.http.client.HTTPSConnection',side_effect=taxpeer),mock.patch('socket.socket',side_effect=AssertionError('no external socket')):
                    result=chain.taxonomy(cid,secrets,authorize=True);self.assertEqual(result['receipt']['state'],'taxonomy_staged',result);self.assertEqual(chain.taxonomy(cid,secrets,authorize=True),result)
                self.assertEqual(len(taxposts),7);self.assertEqual(gate.status()['possible_handoffs'],n_calls+len(taxposts));self.assertEqual(stand.active_pin(),base)
                self.assertEqual(chain.publish(cid,authorize=True)['receipt']['state'],'taxonomy_published')
                r=chain.assemble(cid,authorize=True);self.assertEqual(r['receipt']['state'],'assembled');target=r['receipt']['assembly']['pin'];self.assertNotEqual(base,target);self.assertEqual(stand.active_pin(),base);self.assertEqual(stand.observation(unknown['observation_id'])['attempt'],1)
            from ares_core.stand_live_chain_control import make_backend,FORMAT as CONTROL
            from ares_core.stand_control_backend import ControlLimits,_op
            from ares_core.stand_worker import _daemon_lock
            lim=ControlLimits(1,8,780)
            def backend(operations):
                doc={**ident,'format':CONTROL,'case_id':cid,'chain_policy_digest':content_digest(chain_plan),'control_id':uid(),'allowed_operations':operations,'normalization_plan_sha256':None,'normalization_approval_digest':None,'expires_at_epoch':expiry,'case_timeout_seconds':600};body=canonical_json(doc)
                with self.assertRaises(ValueError):make_backend(root,runtime_binary(),body,digest_bytes(body),lim,authorize=False)
                host=make_backend(root,runtime_binary(),body,digest_bytes(body),lim,authorize=True);base_req={'binding':host.binding,'limits_digest':host.limit_digest}
                return host,base_req,body
            paused,req,_=backend(['publish','assemble'])
            with _daemon_lock(root):
                self.assertEqual(paused.observe(req)['phase'],'awaiting_evidence');self.assertFalse(paused.observe(req)['enabled'])
            class Lost(BaseException):pass
            with RuntimeStand.open(root) as stand:
                chain=LiveFullChain(stand);save=chain._save
                with self.assertRaises(ValueError):chain.activate(cid,authorize=False)
                def lose_ack(p,v,**kw):
                    if kw.get('state')=='replaying':raise Lost()
                    return save(p,v,**kw)
                with mock.patch.object(chain,'_save',side_effect=lose_ack),self.assertRaises(Lost):chain.activate(cid,authorize=True)
                self.assertEqual(stand.active_pin(),target);self.assertEqual(chain.status(cid)['receipt']['state'],'activating')
            host,req,control_body=backend(['activate','replay'])
            if real_temporal:
                import asyncio
                from temporalio.client import Client
                from temporalio.worker import Replayer
                from ares_core.stand_control_temporal import notify_supervisor,SupervisorControlWorkflow
                from ares_core.stand_control_backend import supervisor_task_queue
                from ares_core.stand_live_chain_control import run_worker
                async def actual_worker():
                    client=await Client.connect(os.environ['TEMPORAL_ADDRESS'],namespace=os.environ.get('TEMPORAL_NAMESPACE','default'));stop=asyncio.Event();queue=supervisor_task_queue(host.binding)
                    worker=asyncio.create_task(run_worker(client,root,runtime_binary(),control_body,digest_bytes(control_body),lim,stop=stop,authorize=True))
                    try:
                        h=await notify_supervisor(client,host.binding,task_queue=queue,limits=lim);answer=await asyncio.wait_for(h.result(),timeout=300);self.assertEqual(answer['phase'],'completed')
                        history=await h.fetch_history();data=b''.join(event.SerializeToString() for event in history.events)
                        for forbidden in (b'fixture-normalization-key',b'blind-doc',b'validation-tax-object',b'chat/completions',b'archive.access'):self.assertNotIn(forbidden,data)
                        await Replayer(workflows=[SupervisorControlWorkflow]).replay_workflow(history)
                    finally:stop.set();await asyncio.wait_for(worker,timeout=60)
                asyncio.run(actual_worker())
                with RuntimeStand.open(root) as stand:
                    result=LiveFullChain(stand).status(cid);self.assertEqual(result['receipt']['state'],'completed');self.assertEqual(stand.active_pin(),target);self.assertEqual(len(stand.flow.history(stand.scope,unknown['observation_id'])),2)
                return
            first={**req,'sequence':1,'operation_id':_op(host.binding,1)}
            second={**req,'sequence':2,'operation_id':_op(host.binding,2)}
            with _daemon_lock(root):
                self.assertEqual(host.observe(req)['phase'],'activating');ack=host.tick(first);self.assertEqual(ack['phase'],'activating');self.assertEqual(host.tick(first),ack)
                # Restart scope-bound host adapter, not model or workflow identity.
                reopened=make_backend(root,runtime_binary(),control_body,digest_bytes(control_body),lim,authorize=True);self.assertEqual(reopened.tick_status(first),ack)
            with RuntimeStand.open(root) as stand:
                chain=LiveFullChain(stand);self.assertEqual(chain.status(cid)['receipt']['state'],'replaying');self.assertEqual(stand.active_pin(),target)
                save=chain._save
                def lose_replay(p,v,**kw):
                    if kw.get('state')=='completed':raise Lost()
                    return save(p,v,**kw)
                with mock.patch.object(chain,'_save',side_effect=lose_replay),self.assertRaises(Lost):chain.replay(cid,authorize=True)
                self.assertEqual(stand.observation(unknown['observation_id'])['attempt'],2)
            with _daemon_lock(root):
                ack2=reopened.tick(second);self.assertEqual(ack2['phase'],'completed');self.assertFalse(ack2['enabled']);self.assertEqual(reopened.tick(second),ack2);self.assertEqual(reopened.observe(req)['phase'],'completed')
                # Temporal request/receipt are opaque binding and closed aggregate, no source material/keys.
                for marker in ('fixture-normalization-key','blind-doc','validation-tax-object','chat/completions','archive.access'):
                    self.assertNotIn(marker,str(req)+str(first)+str(second)+str(ack)+str(ack2))
            with RuntimeStand.open(root) as stand:
                chain=LiveFullChain(stand);out=chain.status(cid);self.assertEqual(out['receipt']['state'],'completed',out);self.assertTrue(out['receipt']['replay_proof']['feedback_resolved']);self.assertEqual(chain.replay(cid,authorize=True),out)
                hist=stand.flow.history(stand.scope,unknown['observation_id']);self.assertEqual(len(hist),2);self.assertEqual(hist[-1]['outcome'],'complete');self.assertEqual(stand.ingest(uid(),0,original)['outcome'],'complete');self.assertEqual(stand.active_pin(),target)
