from dataclasses import replace
from hashlib import sha256
from types import SimpleNamespace
import unittest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from ares_core.contracts import canonical_json,content_digest
from ares_core.coordinated_chain_admission import (ChainExperiment,RoleBudget,CoordinatedChainRoute,
    ChainManualAdmission,ROLE_ORDER,ROLE_SPECS,REQUIRED_FORMATS,MAX_CHAIN_CALLS,prepare_owner_manifest,
    verify_domain_role)
from ares_core.control_capacity import MAX_TASK_MODEL_CALLS,MAX_TASK_TOOL_CALLS
from ares_core.domains import demo_scope
from ares_core.experiment_admission import ExperimentAdmission,OWNER_EVIDENCE,ProviderPlan
from ares_core.research_gateway import ResearchProviderConfig
from ares_core.study_route import StudyRoute

class NoCredential:
    def __call__(self):raise AssertionError('preflight must not read credential')
class Rate:
    def remaining(self):raise AssertionError('preflight must not touch shared rate window')
    def before_intent(self,remaining):raise AssertionError('no dispatch in admission')
    def on_handoff(self):raise AssertionError('no dispatch in admission')
class AdmissionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        key=rsa.generate_private_key(public_exponent=65537,key_size=3072).public_key()
        cls.pem=key.public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
        cls.fp=sha256(key.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()
    def route(self,*,external=False,calls=500,cap=90):
        cfg=ResearchProviderConfig(endpoint='https://not-a-real-provider.invalid/v1/chat/completions' if external else 'http://127.0.0.1:1/v1/chat/completions',
            model='synthetic-provider',api_key_env='NEVER_READ_SYNTHETIC_KEY',route_kind='customer_provider' if external else 'customer_local',
            payer='customer',currency='RUB',input_rate='0',output_rate='0',timeout_seconds=30,
            allow_loopback_http=not external,supported_rule_formats=tuple(sorted(REQUIRED_FORMATS)))
        m={'currency':'RUB','amount':'0'}
        a=ChainExperiment(ProviderPlan(12,120,138000,16384),calls,120000,16384,3600,30,2,
              tuple(RoleBudget(n,cap,160,cap*120000,cap*16384,m)for n in ROLE_ORDER))
        return CoordinatedChainRoute(cfg,a,cfg.endpoint,m,m,calls*120000,calls*16384,True,True,external,self.pem,self.fp,
               NoCredential(),Rate() if external else None)
    def approved(self,route):
        manifest=prepare_owner_manifest(route,'a'*64,'b'*64)
        return ChainManualAdmission(route,'a'*64,'b'*64,content_digest(manifest),True,route.transport=='authorized-http-research')
    def test_separate_sharded_18_role_contract_and_large_owner_budget(self):
        route=self.route();a=route.admission;approval=self.approved(route)
        self.assertEqual(len(ROLE_SPECS),18);self.assertEqual(MAX_CHAIN_CALLS,18*MAX_TASK_MODEL_CALLS)
        self.assertEqual(a.calls,500);self.assertGreater(a.calls,360)
        self.assertEqual([r.role for r in a.roles],list(ROLE_ORDER))
        self.assertEqual(route.role_limits('normalization').max_calls,90)
        self.assertEqual(route.engine_limits('module').max_tool_calls,160)
        self.assertEqual(route.limits().max_concurrent,1)
        self.assertEqual(set(route.stage_limits()),{'parser','normalization','taxonomy'})
        public=approval.public_identity();private=approval.manifest()
        self.assertEqual(public['owner_corpus_digest'],content_digest(private['owner_corpus']))
        wire=canonical_json(public)
        for data in ('actor-final','actor-graph-blind','expected_runtime','http://','NEVER_READ_SYNTHETIC_KEY','synthetic-provider'):
            self.assertNotIn(data.encode(),wire)
        self.assertNotIn('owner_corpus',public)
    def test_legacy_study_representation_unchanged_and_no_type_substitution(self):
        r=self.route()
        def old(a):return StudyRoute(r.config,a,r.allowed_endpoint,r.max_cost,r.max_call_cost,r.max_input_total,r.max_output_total,
                                    True,True,False,r.owner_public_key,r.owner_fingerprint,r.credential,None)
        a=ExperimentAdmission(r.admission.plan,192,120000,16384,3600,30,2,OWNER_EVIDENCE,64,64)
        self.assertEqual(old(a).study_model_ceiling(),64)
        for changed in (replace(a,calls=193),replace(a,task_model_calls=65),replace(a,task_tool_calls=65),r.admission):
            with self.assertRaises(ValueError):old(changed)
        with self.assertRaises(ValueError):replace(r,admission=a)
    def test_route_content_and_synthetic_activation_consent_bound(self):
        r=self.route(external=True);approved=self.approved(r);md=approved.approved_manifest_digest
        self.assertEqual(approved.public_identity()['transport'],'authorized-http-research')
        with self.assertRaises(ValueError):replace(approved,external_synthetic_authorized=False)
        with self.assertRaises(ValueError):replace(approved,synthetic_activation_authorized=False)
        with self.assertRaises(ValueError):replace(approved,source_tree_digest='c'*64)
        with self.assertRaises(ValueError):replace(approved,runtime_sha256='c'*64)
        with self.assertRaises(ValueError):replace(approved,approved_manifest_digest='c'*64)
        with self.assertRaises(ValueError):replace(r,run_rate_gate=None)
        cfg=replace(r.config,model='different-model')
        with self.assertRaises(ValueError):replace(approved,route=replace(r,config=cfg))
        cfg=replace(r.config,supported_rule_formats=tuple(x for x in r.config.supported_rule_formats if x!='ares.parser/1.1.0'))
        with self.assertRaises(ValueError):replace(r,config=cfg)
        # Mutable cost documents cannot be changed behind frozen consent.
        approved.route.admission.roles[0].max_cost['amount']='1'
        with self.assertRaises(ValueError):approved.manifest()
    def test_bounds_and_exact_role_order(self):
        r=self.route();a=r.admission
        for roles in (a.roles[:-1],a.roles[::-1],a.roles[:-1]+(a.roles[0],)):
            with self.assertRaises(ValueError):replace(a,roles=roles)
        with self.assertRaises(ValueError):replace(a,calls=MAX_CHAIN_CALLS+1)
        with self.assertRaises(ValueError):replace(a,input_tokens=130000)
        with self.assertRaises(ValueError):replace(a.roles[0],tool_calls=MAX_TASK_TOOL_CALLS+1)
        with self.assertRaises(ValueError):replace(a.roles[0],model_calls=MAX_TASK_MODEL_CALLS+1)
        with self.assertRaises(ValueError):replace(r,max_input_total=200*120000)
        with self.assertRaises(ValueError):replace(r,max_cost={'currency':'USD','amount':'0'})
        with self.assertRaises(ValueError):replace(r,owner_fingerprint='f'*64)
    def test_bind_role_owner_kind_target_scope_and_exact_predicate(self):
        role=ROLE_SPECS[0];scope=demo_scope();d=SimpleNamespace(scope=scope,rule_id=role.target_id,version=role.target_version,rule_format=role.provider_format,
                    descriptor=SimpleNamespace(domain_id=role.domain,task_types=(role.task_kind,)),_bound=lambda task:True)
        task={'scope':scope,'owner_domain':role.domain,'kind':role.task_kind}
        self.assertEqual(verify_domain_role(role.role,d,task),role)
        with self.assertRaises(ValueError):verify_domain_role('normalization',d,task)
        with self.assertRaises(ValueError):verify_domain_role(role.role,d,{**task,'kind':'research_rule'})
        d.rule_id='wrong'
        with self.assertRaises(ValueError):verify_domain_role(role.role,d,task)
        d.rule_id=role.target_id;d._bound=lambda _:False
        with self.assertRaises(ValueError):verify_domain_role(role.role,d,task)

    def test_only_classified_confirmed_no_effect_can_use_correction(self):
        from ares_core.coordinated_chain_http import checked_chain_resolution
        from ares_core.decision_diagnostics import invalid
        from ares_core.engine_types import EngineError
        scope=demo_scope();ctx=SimpleNamespace(call_id='c',step_id='s')
        def bridge(action,binding=None,resolution=None):
            if binding is None:binding={'call':'c','step':'s'}
            if resolution is None:resolution={}
            return SimpleNamespace(task={'scope':scope},route={},store=SimpleNamespace(
                _settled=lambda *args:(binding,action),_resolution=lambda _:resolution))
        good=invalid('tool_arguments','invalid_shape',['decision','args'])
        entry={'accounting_status':'confirmed'}
        self.assertEqual(checked_chain_resolution(bridge(good),entry,ctx,{}),{})
        for bad in (invalid('decision_schema','invalid_shape',['decision','tool_id']),
                    {'action':'invalid','reason':'proposal.invalid_output'},
                    {'action':'report_feedback'}):
            with self.assertRaises(EngineError):checked_chain_resolution(bridge(bad),entry,ctx,{})
        with self.assertRaises(EngineError):checked_chain_resolution(bridge(good),{'accounting_status':'unknown'},ctx,{})
        with self.assertRaises(EngineError):checked_chain_resolution(bridge(good,binding={'call':'other','step':'s'}),entry,ctx,{})
        with self.assertRaises(EngineError):checked_chain_resolution(bridge(good,resolution={'already':'denied'}),entry,ctx,{})
