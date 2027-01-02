"""Owner CLI, real K01/F02/F03/F04, real Rust gate, fake NeuralDeep TLS only."""
import io,json,time,os
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase,mock,skipUnless
from contextlib import nullcontext,redirect_stdout
from uuid import uuid4
from ares_core.contracts import canonical_json,content_digest,digest_bytes,load_json
from ares_core.domains import baseline_rules,baseline_examples,normalize,parse
from ares_core.f07_pilot import RustRuntime,runtime_binary
from ares_core.compiler import compile_bundle
from ares_core.gateway import ModelGateway,Limits
from ares_core.scheduler import Scheduler
from ares_core.provider_egress_gate import ProviderEgressGate,FORMAT as EGRESS,resource
from ares_core.provider_https_transport import approve_https,FORMAT as HTTPS
from ares_core.stand_downstream_https import approve_domain,FORMAT as DHTTPS
from ares_core.stand_live_taxonomy import StandTaxonomy,FORMAT,main
from ares_core.live_raw_contract import CATEGORY as RAW
from test_provider_https_transport import wire,chunk
import test_downstream_research as helper

def uid():return str(uuid4())
@skipUnless(runtime_binary(),'actual native Rust required')
class LiveTaxonomyTests(TestCase):
    def setUp(self):
        h=helper.Research('test_multistep_owners_proof_and_deterministic_reuse');h.setUp();self.addCleanup(h.doCleanups);self.h=h
        nr=h.normalizer();self.nr=nr;source=h.p['source'];operator=h.state.principal_id;scope=h.scope
        base=baseline_rules();suite=baseline_examples();artifact=compile_bundle(base,suite);pin={'bundle_id':artifact['manifest']['bundle_id']};runtime=RustRuntime(runtime_binary())
        self.feedback={'entity':{'scope':scope,'kind':'feedback','id':uid()},'revision':1,'content_digest':'f'*64};self.norm_task=uid()
        def related(fid,owner,plan):
            self.assertEqual(fid,self.feedback['entity']['id']);return h.state.create_task(uid(),owner_domain=owner,kind=plan.kind,operation_id=uid(),trigger_ref=self.feedback,input_refs=list(plan.input_refs),goal_criteria=plan.goal_criteria)
        recon=SimpleNamespace(task_binding=lambda tid:{'source':source,'feedback_ref':self.feedback,'owner_domain':'normalization' if tid==self.norm_task else 'taxonomy'},related_task=related)
        self.stand=SimpleNamespace(session=h.state,store=h.db,root=h.path,scope=scope,source=source,operator_id=operator,runtime=runtime,active_pin=lambda:pin,bundles=SimpleNamespace(rules=lambda _:base.to_dict(),evidence=lambda _:{'examples':suite}),reconciler=recon)
        reader=h.k.session(scope,uid(),roles=('auditor',));self.reader=reader
        self.enterContext(mock.patch('ares_core.stand_live_taxonomy.StandResearch',side_effect=lambda *_a,**_k:nullcontext(SimpleNamespace(reader=reader,_actor=lambda owner,role:h.sessions[owner]))))
        self.enterContext(mock.patch('ares_core.stand_live_taxonomy.RuntimeStand.open',side_effect=lambda *_a,**_k:nullcontext(self.stand)))
        ident={'scope':scope,'source':source,'operator_id':operator};expiry=int(time.time())+600;account=uid();version=uid();keys=h.path/'keys';keys.mkdir(mode=0o700);f=keys/(version+'.key');f.write_bytes(b'fixture-taxonomy-key\n');f.chmod(0o600);self.keys=keys
        raw_source={**ident,'runtime_stream_id':uid(),'generation_id':uid(),'classification':'synthetic_live_test','collector_config_sha256':'a'*64,'origin_policy_digest':'b'*64,'expires_at_epoch':expiry,'max_raw_ttl_seconds':60};cost={'currency':'USD','amount':'0'}
        ep={**ident,'format':EGRESS,'account_id':account,'endpoint':'https://api.neuraldeep.ru/v1/chat/completions','model':'qwen4-unlim-xl','payer':'customer','route_kind':'customer_provider','classification':RAW,'raw_source':raw_source,'raw_teaching_authorized':True,'secret_version':version,'expires_at_ms':expiry*1000,'plan':{'max_concurrent':2,'requests_per_minute':120,'context_tokens':138000,'max_completion_tokens':16384},'max_handoffs':32,'max_input_total':32*65536,'max_output_total':32*2048,'max_cost':cost,'max_call_cost':cost,'input_rate':'0','output_rate':'0','included_plan_authorized':True}
        gate=ProviderEgressGate(h.state,source=source,operator_id=operator,origin_reader=lambda *_:None,grant_reader=lambda *_:None,context_reader=lambda *_:None);self.gate=gate
        b=canonical_json(ep);gate.install(b,digest_bytes(b),authorize=True)
        hp={**{k:ep[k] for k in ('scope','source','operator_id','account_id','endpoint','model','payer','route_kind','classification','secret_version','expires_at_ms')},'format':HTTPS,'policy_digest':content_digest(ep),'streaming':True,'temperature':0,'completion_token_field':'max_tokens','timeout_seconds':5,'max_response_wire_bytes':262144,'max_key_bytes':128,'supported_rule_formats':['ares.parser/1.0.0'],'domain':'parser'}
        b=canonical_json(hp);ha=approve_https(gate,b,digest_bytes(b),authorize=True)
        a={**ident,'format':DHTTPS,'domain':'taxonomy','parent_policy_digest':content_digest(ep),'parent_https_digest':ha['approval_digest'],'expires_at_ms':expiry*1000,'supported_rule_formats':['ares.taxonomy/1.0.0']};b=canonical_json(a);da=approve_domain(gate,b,digest_bytes(b),authorize=True)
        sch=Scheduler(h.state,{'research':2});g=ModelGateway(h.state,sch,platform_admin=True);lim=Limits(2,32,32*65536,32*2048,cost)
        for d,k in (('provider',resource(account)),('tenant',scope['tenant_id']),('payer','customer')):g.set_limits(d,k,lim)
        view=helper.View(h.p,h.n)
        def row(name,category,size,actor,obj,action='read',training=False):
            value={'family':'archive-read','timestamp':'2026-09-11T12:00:00+02:00','user':actor,'op':action,'object':obj,'bytes':str(size)};raw=canonical_json(value).decode();stage=normalize(view,parse(view,raw,source));envelope={'scope':scope,'upstream_ref':nr,'observation_id':uid(),'stage':stage}
            if training:return {'raw':raw,'upstream':envelope}
            expected={'outcome':'taxonomy_error','diagnostics':['taxonomy.no_class']} if action!='read' else {'outcome':'classified','diagnostics':[],'class_version':'1.0.0','core':{'class':'document.read','event_time':'2026-09-11T10:00:00Z','action':'read','subject':actor,'object':obj},'module':{'id':'document','version':'1.0.0','fields':{'size':size}},'sources':{'core.class':'op','core.event_time':'timestamp','core.action':'op','core.subject':'user','core.object':'object','module.size':'bytes'}}
            return {'id':name,'category':category,'raw':raw,'upstream':envelope,'expected':expected}
        self.p={**ident,'format':FORMAT,'case_id':uid(),'parser_release_ref':h.p_ref,'normalization_release_ref':nr,'normalization_case_id':uid(),'normalization_proof_digest':'e'*64,'feedback_ref':self.feedback,'normalization_gate_digest':content_digest(reader.release_receipt(nr)),'catalog_refs':h.catalogs['taxonomy'],'base_pin':pin,'rule_id':'archive.taxonomy.live','rule_version':'1.0.0','training':[row('t','positive',42,'teach','teach-object',training=True)],'validation':[row('v1','positive',10,'validation','validation-object'),row('v2','boundary',0,'validation-zero','validation-zero-object'),row('v3','negative',11,'validation-negative','validation-negative-object','list')],'blind':[row('b1','positive',12,'blind','blind-object'),row('b2','boundary',0,'blind-zero','blind-zero-object'),row('b3','negative',13,'blind-negative','blind-negative-object','list')],'upstream_examples':[{'id':'archive-normalization-negative','category':'negative','scope':scope,'source':source,'observation_id':uid(),'raw':canonical_json({'family':'archive-read','timestamp':'2026-09-11T12:00:00+02:00','user':'negative','op':'read','object':'bad-bytes','bytes':'abc'}).decode(),'expected':{'outcome':'normalization_error','diagnostics':['normalization.size_bytes.invalid']}}],'budget':{'model_calls':10,'tool_calls':20,'max_steps':30,'max_input_tokens':65536,'max_output_tokens':2048,'context_results':16,'context_evidence':32,'max_corrections':1,'lease_seconds':90},'derived_approval_digest':da['approval_digest'],'parent_policy_digest':content_digest(ep),'expires_at_ms':expiry*1000}
        self.file=h.path/'taxonomy-plan.json';self.posts=[]
        self.enterContext(mock.patch('ares_core.stand_live_normalization.read_normalization_handoff',return_value={'task_id':self.norm_task,'parser_release_ref':h.p_ref,'normalization_release_ref':nr,'normalization_proof_digest':'e'*64,'native_parity':True,'semantic_controls_verified':True,'activation_authority':False}))
    def cli(self,*args,code=0):
        out=io.StringIO()
        with redirect_stdout(out):self.assertEqual(main(['--root',str(self.h.path),*args]),code,out.getvalue())
        text=out.getvalue();self.assertNotIn('fixture-taxonomy-key',text);return json.loads(text) if text.startswith('{') else text
    def approve(self,p=None,code=0):
        body=canonical_json(self.p if p is None else p);self.file.write_bytes(body);self.file.chmod(0o600);return self.cli('approve','--plan',str(self.file),'--sha256',digest_bytes(body),'--approve-independent-taxonomy-controls',code=code)
    def run_case(self,code=0):return self.cli('run',self.p['case_id'],'--secret-directory',str(self.keys),'--approve-derived-neuraldeep',code=code)
    def peer(self,host,port,**kw):
        c=mock.Mock();c.sock=mock.Mock();c.sock.fileno.return_value=1;r=mock.Mock();r.status=200;r.length=0;r.getheader.side_effect=lambda n,default=None:{'content-type':'text/event-stream; charset=utf-8'}.get(n.lower(),default);c.getresponse.return_value=r
        def send(method,path,body,headers):
            self.assertEqual(headers['Authorization'],'Bearer fixture-taxonomy-key');self.assertNotIn(b'validation-object',body);self.assertNotIn(b'blind-object',body);self.assertNotIn(b'\"raw\"',body);payload=load_json(body);v=load_json(payload['messages'][1]['content']);h=v['history'];self.posts.append(v['task_id'])
            def tool(name,**args):return {'action':'tool','tool_id':'taxonomy.'+name,'args':args}
            if not h:d=tool('inspect')
            else:
                last=h[-1]['tool_id'].split('.')[-1]
                if last=='inspect':d={'action':'report_feedback','tool_id':'taxonomy.report_feedback','args':{'slot':0,'category':'evidence','problem':'insufficient_evidence','remedy':'supply_examples','blocking':False,'evidence':'observation'},'feedback':{'problem':'Only one approved teaching observation.','requested':'Review independent controls.'}}
                elif last=='report_feedback':d=tool('catalog')
                elif last=='catalog':
                    cat=h[-1]['observation']['material']['contracts'];cls,mod=cat['class'],cat['module'];d={'action':'propose','tool_id':'taxonomy.draft','args':{'slot':0},'rule':{'class_id':cls['id'],'class_version':cls['version'],'condition':cls['condition'],'core':cls['roles'],'module':{k:mod[k] for k in ('id','version','fields')}}}
                elif last=='draft':d=tool('preview',slot=0)
                elif last=='preview':d=tool('test',slot=0)
                elif last=='test':d=tool('stage',slot=0)
                else:d={'action':'finish','slot':0}
            model=payload['model'];r.read1.side_effect=io.BytesIO(wire([chunk(model,delta={'role':'assistant','content':canonical_json({'decision':d}).decode()}),chunk(model,finish='stop'),chunk(model,usage={'prompt_tokens':200,'completion_tokens':20,'total_tokens':220},empty=True)])).read
        c.request.side_effect=send;return c
    def test_real_task_registry_and_native_blind_gate_no_publication(self):
        self.assertEqual(self.approve()['state'],'approved');self.assertEqual(self.posts,[])
        with mock.patch('ares_core.provider_https_transport.http.client.HTTPSConnection',side_effect=self.peer),mock.patch('socket.socket',side_effect=AssertionError('no external socket')):
            x=self.run_case();self.assertEqual(x['state'],'staged');self.assertTrue(x['proof']['native']['passed']);self.assertTrue(x['proof']['blind']);self.assertFalse(x['publication_authority']);self.assertEqual(self.run_case(),x)
        self.assertEqual(len(self.posts),8);self.assertIn('taxonomy.report_feedback',[x['tool'] for x in x['trace']['tools']]);self.assertIsNone(self.h.sessions['taxonomy'].head('rule',self.p['rule_id']));self.assertEqual(self.h.state.get_task(x['task_id'])['state'],'SUCCEEDED')
        evidence=StandTaxonomy(self.stand).native_evidence(self.p['case_id'],authorize=True);self.assertEqual(evidence['proof'],x['proof']['native']);self.assertEqual(content_digest(evidence['examples']),x['proof']['native']['examples_digest'])
        # JSON framing is outside this XP class-filter subset. A native success
        # must not be presented as SDK-compatible XP.
        d=next(r for r in evidence['rules']['taxonomies'] if r['id']==self.p['rule_id']);from ares_core.domains.rules import ref
        mapping={'class_filter':{'taxonomy':ref(d)}};body=canonical_json(mapping);xp=StandTaxonomy(self.stand).compile_xp_candidate(self.p['case_id'],body,digest_bytes(body),authorize=True);self.assertEqual(xp['xp'],{'state':'unsupported_or_invalid','sdk_verified':False})
    def test_no_blind_control_or_stale_dependency_no_provider(self):
        bad={**self.p,'blind':[]};self.approve(bad,code=1);self.assertEqual(self.posts,[])
        bad={**self.p,'normalization_gate_digest':'0'*64};self.approve(bad,code=1);self.assertEqual(self.posts,[])

class TaxonomyXPSubsetTests(TestCase):
    def test_exact_native_class_candidate_lowers_in_existing_xp_supported_subset(self):
        from ares_core.asa106100_fixture import owner_rules
        from ares_core.mp_xp_demo import fixture_mapping
        from ares_core.mp_xp_export import MAPPING_FORMAT_EXTENDED
        from ares_core.stand_live_taxonomy import compile_taxonomy_xp
        from ares_core.domains.rules import ref
        rules=owner_rules('+05:30');t=rules.to_dict()['taxonomies'][0];m=fixture_mapping(rules);m['format']=MAPPING_FORMAT_EXTENDED;m['class_filter']={'taxonomy':ref(t),'class_id':t['class_id'],'class_version':t['class_version']}
        output=compile_taxonomy_xp(rules,t,m);self.assertIn('TEXT = ',output);self.assertIn('COND = ',output)
        # This is local compiler compatibility, never official SDK verification.
