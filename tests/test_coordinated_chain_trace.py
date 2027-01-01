"""Real K05 local Chat Completions peer; no external provider and no credentials."""
from contextlib import ExitStack
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from uuid import uuid4
import unittest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from ares_core.coordinated_chain_admission import (ChainExperiment,CoordinatedChainRoute,ChainManualAdmission,
    RoleBudget,ROLE_ORDER,ROLE_BY_NAME,REQUIRED_FORMATS,prepare_owner_manifest)
from ares_core.coordinated_chain_trace import (ChainTrace,VERSION,INDEX_VERSION,INDEX_FILE,OWNER_FILE,PUBLIC_FILE,
    validate_public_shard,public_shard,validate_public_index,_check_index,decrypt_owner_shard,prepare_upload,_usage)
from ares_core.contracts import canonical_json,content_digest,load_json
from ares_core.domains import demo_scope
from ares_core.experiment_admission import ProviderPlan,CaseClock
from ares_core.research_gateway import ResearchProviderConfig
from ares_core.research_material import ResearchMaterial
from ares_core.gateway import ModelGateway,RoutePolicy
from ares_core.state import SQLiteStateStore
from ares_core.scheduler import Scheduler
from ares_core.orchestration import LocalWorkflow
from ares_core.knowledge_registry import KnowledgeRegistry
from ares_core.parser_graph_research import GraphParserResearchDomain
from ares_core.research_reconcile import TaskPlan
from ares_core.knowledge_pilot import _Policy
from ares_core.engine import AgentEngine
from ares_core.study_route import _StudyBridge,_StudyHTTPProvider
from ares_core import diverse_chain_fixture as f
from test_parser_study_http import peer,KEY,MODEL

uid=lambda:str(uuid4())
class TraceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private=rsa.generate_private_key(public_exponent=65537,key_size=3072)
        key=cls.private.public_key();cls.pem=key.public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
        cls.fp=sha256(key.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()

    def admission(self,endpoint):
        cfg=ResearchProviderConfig(endpoint,MODEL,'NEVER_USE_REAL_KEY','customer_local','customer','USD','1','2',10,True,
                                    tuple(sorted(REQUIRED_FORMATS)))
        total={'currency':'USD','amount':'20'};per={'currency':'USD','amount':'1'};role={'currency':'USD','amount':'2'}
        a=ChainExperiment(ProviderPlan(12,120,138000,16384),40,65536,2048,120,10,1,
                          tuple(RoleBudget(n,4,12,4*65536,4*2048,role)for n in ROLE_ORDER))
        route=CoordinatedChainRoute(cfg,a,endpoint,total,per,40*65536,40*2048,True,True,False,self.pem,self.fp,lambda:KEY,None)
        md=content_digest(prepare_owner_manifest(route,'a'*64,'b'*64))
        return ChainManualAdmission(route,'a'*64,'b'*64,md,True,False)

    def read(self,path):return load_json(path.read_bytes())
    def run_role(self,root,server,admit):
        scope=demo_scope();route=admit.route;clock=CaseClock(route.admission)
        with ExitStack()as stack:
            state_store=stack.enter_context(SQLiteStateStore(root/'state.db'))
            state=state_store.session(scope,uid(),roles=('owner',));material=stack.enter_context(ResearchMaterial(root/'material.db',scope))
            scheduler=Scheduler(state,{'research':1});trace=ChainTrace(root,admit,run_id=uid(),case_id=uid())
            provider=_StudyHTTPProvider(route,material,clock,trace)
            gateway=ModelGateway(state,scheduler,providers={'chain-local':provider},context_access=provider.access,platform_admin=True)
            for dim,key in (('provider','chain-local'),('tenant',scope['tenant_id']),('payer','customer')):gateway.set_limits(dim,key,route.limits())
            flow=LocalWorkflow(state,scheduler,gateway)
            registry=KnowledgeRegistry(root/'knowledge.db');stack.callback(registry.close)
            writer=registry.session(scope,'writer.parser',roles=('researcher',),domain='parser')
            source=f.PlainKV();docs=source.graph_documents(scope)
            domain=GraphParserResearchDomain(writer,rule_id=source.rule_id('parser'),rule_version=f.VERSION,source=source.source,
                 purpose='Learn synthetic unordered key value records',limits=f.GRAPH_LIMITS,scan=f.SCAN,
                 training=docs['training'],controls=docs['controls'],state_path=root/'domain.db',synthetic_authorized=True)
            stack.callback(domain.close)
            plan=TaskPlan.for_domain(domain);task=state.create_task(uid(),owner_domain='parser',kind=plan.kind,
                   input_refs=list(plan.input_refs),goal_criteria=plan.goal_criteria,operation_id=uid())
            tid=task['task_id'];task=state.transition_task(tid,'READY',expected_revision=task['revision'],operation_id=uid())
            policy_ref=gateway.install_route(RoutePolicy(uid(),'parser','chain-local',route.config.model,route.config.route_kind,
                       route.config.payer,('synthetic',),route.role_limits('parser'),customer_authorized=True))
            task_ref={'scope':scope,'kind':'task','id':tid};material.authorize_task(task_ref,policy_ref,'parser',synthetic_authorized=True)
            worker_id=uid();worker=state_store.session(scope,worker_id,roles=('worker','domain'),domain='parser')
            policy=_Policy(task_ref,worker_id,state.principal_id,policy_ref,domain)
            lease=scheduler.start(tid,uid(),expected_revision=task['revision'],operation_id=uid(),ttl_seconds=180,executor_id=worker_id)
            def capture(d,t,r):return trace.capture('parser',state,material,d,t,r,flow,gateway)
            host=SimpleNamespace(clock=clock,route=route,capture=capture)
            bridge=_StudyBridge(flow,material,domain,lease,policy_ref,provider,policy=policy,max_input_tokens=65536,max_output_tokens=2048,host=host)
            flow.run_engine(AgentEngine(worker,domain,bridge,policy=policy,limits=route.engine_limits('parser')),tid,lease,max_steps=16)
            final=trace.capture('parser',state,material,domain,task_ref,policy_ref,flow,gateway)
            with self.assertRaises(ValueError):trace.record_owner_acceptance('parser','c'*64)
            with self.assertRaises(ValueError):trace.finalize('complete',final_owner_proof_digest='d'*64)
            # Actual stop, not a script-reported success. No caller supplied IDs
            # or usage totals; trace itself reads scope-wide durable F04 rows.
            index=trace.finalize('stopped');calls=flow.reconcile(tid)['calls']
            self.assertEqual(index['usage']['ledger_rows'],len(calls))
            self.assertEqual(provider.attempts,len(server.views))
            self.assertEqual(len(index['roles']),18);self.assertEqual(index['roles'][1]['status'],'not_run')
            self.assertEqual(registry.session(scope,'auditor',roles=('auditor',)).snapshot(),0)
            return index,final,docs

    def test_real_settled_trajectory_and_owner_envelope_with_no_hidden_material(self):
        def choose(view):
            # First actual graph inspect; then honest interruption. No fake
            # native gate and no choice derived from held-out controls.
            if len(server.views)==1:return {'action':'tool','tool_id':'parser.graph.inspect','args':{}}
            return {'action':'defer','reason':'insufficient_information'}
        with TemporaryDirectory()as tmp,peer(choose)as server:
            root=Path(tmp)/'owner';root.mkdir(mode=0o700)
            admit=self.admission(f'http://127.0.0.1:{server.server_port}/v1/chat/completions')
            index,shard,docs=self.run_role(root,server,admit)
            self.assertEqual(server.failures,[]);self.assertEqual(len(server.views),2)
            self.assertEqual(index['usage']['settled_rows'],2);self.assertTrue(index['usage']['accounting_complete'])
            self.assertEqual((index['usage']['actual_input_tokens'],index['usage']['actual_output_tokens']),(128,64))
            self.assertEqual(shard['task']['turns'][0]['decision']['tool_id'],'parser.graph.inspect')
            self.assertEqual(shard['task']['turns'][0]['receipt'],'success')
            self.assertEqual(shard['task']['turns'][1]['decision']['action'],'defer')
            self.assertEqual(validate_public_shard(shard),shard)
            self.assertEqual(validate_public_index(index,{'parser':shard}),index)
            path=root/'01';owner=decrypt_owner_shard(self.read(path/OWNER_FILE),shard,self.private)
            self.assertEqual(owner['public'],shard)
            wire=canonical_json([server.views,shard,index,owner])
            for row in (*docs['blind']['cases'],*docs['controls']['cases']):
                self.assertNotIn(row['raw'].encode(),wire)
            self.assertNotIn(KEY.encode(),wire)
            self.assertNotIn(b'actor-final',wire)
            (root/'private-unrelated.txt').write_text('DO NOT EXPORT')
            export=Path(tmp)/'upload';result=prepare_upload(root,export,admit)
            self.assertEqual(result,index)
            self.assertEqual({p.relative_to(export).as_posix()for p in export.rglob('*')if p.is_file()},
                             {INDEX_FILE,'01/'+PUBLIC_FILE,'01/'+OWNER_FILE})
            bad={**shard,'raw':'not allowed'}
            with self.assertRaises(ValueError):validate_public_shard(bad)
            other=replace(admit,runtime_sha256='c'*64,approved_manifest_digest=content_digest(prepare_owner_manifest(admit.route,'c'*64,'b'*64)))
            with self.assertRaises(ValueError):prepare_upload(root,Path(tmp)/'bad',other)

    def test_unknown_http_no_retry_and_null_actual(self):
        with TemporaryDirectory()as tmp,peer(lambda _:None,unknown=True)as server:
            root=Path(tmp)/'owner';root.mkdir(mode=0o700);admit=self.admission(f'http://127.0.0.1:{server.server_port}/v1/chat/completions')
            index,shard,_=self.run_role(root,server,admit)
            self.assertEqual(server.failures,[]);self.assertEqual(len(server.views),1)
            self.assertEqual(index['usage']['unsettled_rows'],1)
            self.assertFalse(index['usage']['accounting_complete']);self.assertIsNone(index['usage']['actual_input_tokens'])
            self.assertIsNone(index['usage']['confirmed_cost']);self.assertEqual(shard['task']['turns'][0]['state'],'unknown')
            self.assertNotIn(b'UNTRUSTED_MOCK_BODY',canonical_json([index,shard]))

    def test_two_same_domain_shards_strict_scope_duplicate_id_and_unknown_denominator(self):
        # Unit test of public projection only; synthetic rows are NOT proof of
        # execution. The preceding tests use actual durable F04 readback.
        aid=self.admission('http://127.0.0.1:1/v1/chat/completions');identity=aid.public_identity()
        bind={k:identity[k]for k in ('profile','manifest_digest','runtime_sha256','recipient_sha256','transport')};bind.update(run_id=uid(),case_id=uid())
        def shard(name,call,tid):
            role=ROLE_BY_NAME[name]
            return public_shard({'version':VERSION,**bind,'role':name,'ordinal':ROLE_ORDER.index(name)+1,
                'task_id':tid,'domain':role.domain,'task_kind':role.task_kind,'scope_digest':content_digest(demo_scope()),
                'route_digest':'a'*64,'task_binding_digest':'b'*64,'task':{'task_id':tid,'state':'SUCCEEDED','pending_effects':0,
                   'turns':[{'call_id':call,'state':'settled','receipt':'not_applicable','decision':{'action':'finish','slot':0},
                             'reserved_input_tokens':10,'reserved_output_tokens':5,'actual_input_tokens':5,'actual_output_tokens':2,
                             'estimated_max_cost':{'currency':'USD','amount':'0.01'},'actual_cost':{'currency':'USD','amount':'0.001'}}]}})
        names=ROLE_ORDER[:3];shards={n:shard(n,uid(),uid())for n in names}
        def index(values):
            rows=[]
            for i,n in enumerate(ROLE_ORDER,1):
                row={'role':n,'ordinal':i,'status':'not_run'}
                if n in values:row.update(status='owner_accepted',task_id=values[n]['task_id'],shard_digest=content_digest(values[n]),owner_acceptance_digest='f'*64)
                rows.append(row)
            return _check_index({'version':INDEX_VERSION,**bind,'status':'running','currency':'USD','rows_reconciled':False,
                                 'roles':rows,'final_owner_proof_digest':None},values)
        result=index(shards);self.assertEqual(result['usage']['ledger_rows'],3);self.assertIsNone(result['usage']['actual_input_tokens'])
        self.assertEqual(result['roles'][3]['status'],'not_run')
        self.assertEqual(shards[names[1]]['domain'],shards[names[2]]['domain'])
        dupe=shard(names[2],shards[names[1]]['task']['turns'][0]['call_id'],uid())
        with self.assertRaises(ValueError):index({**shards,names[2]:dupe})
        dupe=shard(names[2],uid(),shards[names[1]]['task_id'])
        with self.assertRaises(ValueError):index({**shards,names[2]:dupe})
        with self.assertRaises(ValueError):validate_public_index({**result,'status':'complete'},shards)
