"""Manual CLI boundary tests: no external provider, no real credential."""
from copy import deepcopy
from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
import json,os,stat,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from ares_core import coordinated_chain_manual as cli
from ares_core.contracts import canonical_json,content_digest
from ares_core.coordinated_chain_trace import ChainTrace,INDEX_FILE
from ares_core.coordinated_chain_admission import ROLE_ORDER,PROFILE
from ares_core.study_live import _GH,KEY_ENV


def budget():
    n=4;cap=len(ROLE_ORDER)*n;inputs,outputs=120000,16384
    return {'case':{'max_calls':cap,'input_total':cap*inputs,'output_total':cap*outputs,'max_cost':'0','timeout_seconds':600},
          'per_call':{'max_input_tokens':inputs,'max_output_tokens':outputs,'max_cost':'0','io_seconds':30},'finish_corrections':1,
          'provider_plan':{'max_concurrent':12,'requests_per_minute':120,'context_tokens':138000,'max_completion_tokens':16384},
          'roles':[{'role':name,'model_calls':n,'tool_calls':8,'max_input_tokens':n*inputs,'max_output_tokens':n*outputs,'max_cost':'0'}for name in ROLE_ORDER]}

class ManualTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        key=rsa.generate_private_key(public_exponent=65537,key_size=3072).public_key()
        cls.pem=key.public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
        cls.fp=sha256(key.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup);self.root=Path(temp.name)
        # Not a Rust runtime. Preflight hashes the executable, never invokes it.
        # Real Rust+wire tests are separately exercised by the existing suite.
        self.binary=self.root/'never-execute';self.binary.write_text('#!/bin/sh\nexit 97\n');self.binary.chmod(0o700)
        self.public=self.root/'recipient.pem';self.public.write_bytes(self.pem);self.public.chmod(0o600)
        self.env={**_GH,'ARES_APPROVED_CHAT_BASE_URL':'https://example-provider.invalid/v1','ARES_APPROVED_CHAT_MODEL':'synthetic-fixture-model',KEY_ENV:'not-a-real-credential','UNRELATED_PRIVATE':'do-not-pass'}
        self.common=['--github-confirmed-chat-plan','--runtime',str(self.binary),'--trace-public-key',str(self.public),'--trace-key-sha256',self.fp,'--budget-json',json.dumps(budget())]
    def call(self,args,*,env=None,runner=None):
        buf=StringIO()
        with patch.dict(os.environ,self.env if env is None else env,clear=True),patch.object(cli,'run_http_chain',side_effect=runner or AssertionError('no provider execution allowed'))as mock,redirect_stdout(buf):
            rc=cli.main(args);remaining=dict(os.environ)
        return rc,json.loads(buf.getvalue()),mock.call_count,remaining
    def preregister(self):
        rc,public,n,env=self.call(['--prepare-manifest',*self.common,'--manifest-output',str(self.root/'manifest.json')]);self.assertEqual(rc,0);self.assertEqual(n,0);self.assertEqual(env[KEY_ENV],self.env[KEY_ENV])
        self.manifest=json.loads((self.root/'manifest.json').read_bytes());self.md=public['manifest_digest']
        self.assertEqual(self.md,content_digest(self.manifest));self.assertEqual(stat.S_IMODE((self.root/'manifest.json').stat().st_mode),0o600)
        self.assertEqual(public['profile'],PROFILE);self.assertEqual(public['planned_roles'],list(ROLE_ORDER));self.assertEqual(public['scope'],cli.SCOPE)
        for forbidden in ('owner_corpus','actor-final','example-provider.invalid','synthetic-fixture-model','not-a-real-credential'):
            self.assertNotIn(forbidden,canonical_json(public).decode()) if forbidden!='owner_corpus' else self.assertNotIn('"owner_corpus":',canonical_json(public).decode())
    def execute_args(self,approve=None):
        return ['--execute',*self.common,'--approve-manifest-digest',approve or self.md,'--state-dir',str(self.root/'run'),
                '--confirm-exclusive-provider-window','--confirm-synthetic-activation','--confirm-external-synthetic']
    def test_default_and_prepare_no_provider_key_access(self):
        rc,r,n,env=self.call([]);self.assertEqual((rc,n,r['http_handoffs']),(0,0,0));self.assertEqual(env[KEY_ENV],self.env[KEY_ENV]);self.preregister()
        # Separate prepare is deterministic even without any provider key.
        e={k:v for k,v in self.env.items()if k!=KEY_ENV};rc,r,n,_=self.call(['--prepare-manifest',*self.common],env=e)
        self.assertEqual((rc,n,r['manifest_digest']),(0,0,self.md));self.assertFalse((self.root/'run').exists())
    def test_manual_manifest_pins_feedback_source_and_exact_role_catalogs(self):
        # Independent recomputation of the package identity used by the
        # manual owner approval. Do not fetch a key or call a provider.
        from types import SimpleNamespace
        from ares_core.domains import demo_scope
        from ares_core.coordinated_chain_admission import ROLE_BY_NAME, verify_domain_role
        from ares_core.coordinated_chain_trace import _allowed_tools
        from ares_core.coordinated_research import ResearchCoordinator
        from ares_core.normalization_asset_research import _descriptor
        from ares_core.normalization_asset_wire import ASSET_FORMATS, tool_effects
        from ares_core.research_feedback import FEEDBACK_TOOLS
        self.preregister()
        package=Path(cli.__file__).resolve().parent
        files={p.relative_to(package).as_posix():sha256(p.read_bytes()).hexdigest()
               for p in package.rglob("*") if p.is_file() and p.suffix in (".py",".sql",".json")
               and "__pycache__" not in p.parts}
        for path in ("coordinated_chain_manual.py","coordinated_chain_trace.py",
                     "normalization_asset_research.py","normalization_asset_wire.py"):
            self.assertIn(path,files)
        source=content_digest([{"path":path,"sha256":files[path]} for path in sorted(files)])
        self.assertEqual(self.manifest["source_tree_digest"],source)
        self.assertEqual(self.manifest["runtime_sha256"],sha256(self.binary.read_bytes()).hexdigest())
        changed=deepcopy(self.manifest);changed["source_tree_digest"]="f"*64
        self.assertNotEqual(content_digest(changed),self.md)
        feedback={"normalization."+n for n in FEEDBACK_TOOLS};scope=demo_scope()
        for row in self.manifest["admission"]["roles"]:
            role=ROLE_BY_NAME[row["role"]]
            self.assertEqual((row["provider_format"],row["task_kind"]),(role.provider_format,role.task_kind))
            if role.provider_format not in ASSET_FORMATS:continue
            desc=_descriptor(scope,role.provider_format)
            tools={t.tool_id:t.effect_class for t in desc.tools}
            self.assertEqual(tools,tool_effects(role.provider_format))
            self.assertEqual(set(tools),_allowed_tools(role))
            self.assertTrue(feedback <= set(tools))
            goal={"criterion":"test-binder"};inputs=[desc.instruction_ref]
            def bound(t):
                return t["scope"]==scope and t["owner_domain"]==role.domain and t["kind"]==role.task_kind and t["input_refs"]==inputs and t["goal_criteria"]==goal
            domain=SimpleNamespace(scope=scope,rule_id=role.target_id,version=role.target_version,
                                   rule_format=role.provider_format,descriptor=desc,task_inputs=inputs,
                                   goal_criteria=goal,_bound=bound)
            task={"scope":scope,"owner_domain":role.domain,"kind":role.task_kind,
                  "input_refs":inputs,"goal_criteria":goal}
            self.assertEqual(verify_domain_role(role.role,domain,task),role)
            with self.assertRaises(ValueError):verify_domain_role("unrecognized-role",domain,task)
            plan=ResearchCoordinator._owner_plan(SimpleNamespace(scope=scope),domain,role.domain)
            self.assertEqual(plan["descriptor_refs"][0],desc.definition_ref)
            self.assertEqual(plan["descriptor_refs"][1],desc.instruction_ref)

    def test_missing_grants_manifest_mismatch_key_retained_no_send(self):
        self.preregister()
        for flag in ('--confirm-exclusive-provider-window','--confirm-synthetic-activation','--confirm-external-synthetic'):
            a=self.execute_args();a.remove(flag);rc,r,n,e=self.call(a);self.assertEqual((rc,n,r['http_handoffs']),(1,0,0));self.assertIn(KEY_ENV,e)
        rc,r,n,e=self.call(self.execute_args('f'*64));self.assertEqual((rc,n,r['http_handoffs']),(1,0,0));self.assertIn(KEY_ENV,e)
        self.assertFalse((self.root/'run').exists())
        env={**self.env,'GITHUB_ACTOR':'not-the-owner'};rc,r,n,e=self.call(self.execute_args(),env=env);self.assertEqual((rc,n,r['http_handoffs']),(1,0,0));self.assertIn(KEY_ENV,e)
    def test_budget_closed_and_exact_role_order(self):
        self.preregister()
        for mutate in (lambda b:b['roles'].reverse(),lambda b:b['case'].update(max_calls=1),lambda b:b['case'].update(max_cost='1'),lambda b:b['provider_plan'].update(requests_per_minute=999),lambda b:b['per_call'].update(max_input_tokens=130000),lambda b:b.update(raw_events=['x'])):
            x=budget();mutate(x);a=self.execute_args();a[a.index('--budget-json')+1]=json.dumps(x)
            rc,r,n,e=self.call(a);self.assertEqual((rc,n,r['http_handoffs']),(1,0,0));self.assertIn(KEY_ENV,e)
    def test_execution_exact_manifest_and_environment_then_unknown_no_retry(self):
        self.preregister();seen=[]
        def fixture_runner(binary,path,admission,*,external_execution_authorized):
            self.assertEqual(binary,self.binary.resolve());self.assertEqual(path,self.root/'run');self.assertTrue(external_execution_authorized)
            self.assertTrue(admission.external_synthetic_authorized);self.assertTrue(admission.synthetic_activation_authorized);self.assertEqual(admission.approved_manifest_digest,self.md)
            self.assertEqual(admission.route.credential(),self.env[KEY_ENV]);self.assertNotIn(KEY_ENV,os.environ);self.assertNotIn('UNRELATED_PRIVATE',os.environ)
            self.assertEqual(admission.route.config.endpoint,'https://example-provider.invalid/v1/chat/completions');self.assertFalse(admission.route.config.allow_loopback_http)
            seen.append(admission);path.mkdir(mode=0o700);raise RuntimeError('scripted failure, no provider')
        rc,r,n,_=self.call(self.execute_args(),runner=fixture_runner);self.assertEqual((rc,n),(1,1));self.assertIsNone(r['http_handoffs']);self.assertTrue(r['reconciliation_required']);self.assertFalse(r['automatic_retry']);self.assertNotIn('scripted failure',json.dumps(r))
        rc,r,n,e=self.call(self.execute_args(),runner=fixture_runner);self.assertEqual((rc,n),(1,0));self.assertIn(KEY_ENV,e);self.assertEqual(len(seen),1)
    def test_upload_exact_index_allowlist_no_network_no_key(self):
        self.preregister();run=self.root/'run';run.mkdir(mode=0o700);(run/'owner-manifest.json').write_bytes(canonical_json(self.manifest));(run/'owner-manifest.json').chmod(0o600)
        # Independently create a valid empty running index with exact bound
        # admission. This is diagnostic only; zero usage is not established.
        from types import SimpleNamespace
        from ares_core.coordinated_chain_manual import _manifest,_approved
        args=SimpleNamespace(github_confirmed_chat_plan=True,budget_json=json.dumps(budget()),runtime=self.binary,trace_public_key=self.public,trace_key_sha256=self.fp,approve_manifest_digest=self.md)
        with patch.dict(os.environ,self.env,clear=True):
            _,route,m=_manifest(args,lambda:None);adm=_approved(args,route,m)
        ChainTrace(run,adm,run_id=str(uuid4()),case_id=str(uuid4()))
        (run/'raw-private.txt').write_text('never upload')
        dest=self.root/'upload';e={k:v for k,v in self.env.items()if k!=KEY_ENV}
        a=['--prepare-upload',str(run),'--destination',str(dest),*self.common,'--approve-manifest-digest',self.md]
        rc,r,n,_=self.call(a,env=e);self.assertEqual((rc,n,r['trace_index_status']),(0,0,'running'));self.assertFalse(r['accounting_complete']);self.assertEqual({x.name for x in dest.iterdir()},{INDEX_FILE})
    def test_workflow_manual_scope_and_allowlisted_upload(self):
        p=Path(__file__).resolve().parents[1]/'.github/workflows/k20-gamma-chain-live.yml';s=p.read_text()
        self.assertIn('workflow_dispatch:',s);self.assertNotIn('  push:',s);self.assertIn('github.run_attempt == 1',s);self.assertIn('group: ares-k07-manual-research',s);self.assertIn('APPROVED_SOURCE',s);self.assertIn('approved_source_commit',s)
        self.assertEqual(s.count('secrets.PARSER_AI_API_KEY'),1);self.assertIn('gamma-upload/trace-index.json',s);self.assertNotIn('gamma-upload/owner-manifest.json',s)

if __name__=='__main__':unittest.main()
