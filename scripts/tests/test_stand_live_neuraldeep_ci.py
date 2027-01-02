"""Hosted real-provider harness unit/SQL fixture, never contacts provider or Docker."""
import importlib.util,json,os,sqlite3,subprocess,sys,tempfile,types,unittest
from pathlib import Path
from unittest.mock import patch
SCRIPT=Path(__file__).resolve().parents[1]/'stand-live-neuraldeep-ci.py'
spec=importlib.util.spec_from_file_location('real_live_ci',SCRIPT);C=importlib.util.module_from_spec(spec);spec.loader.exec_module(C)
class Tests(unittest.TestCase):
    def test_dry_run_and_owner_gate_no_provider(self):
        p=subprocess.run([sys.executable,str(SCRIPT),'dry-run'],capture_output=True,check=True);d=json.loads(p.stdout)
        self.assertEqual(d['real_provider_calls_in_dry_run'],0);self.assertEqual(d['initial_unknowns'],12);self.assertEqual(d['max_model_calls'],1440);self.assertEqual(d['max_possible_handoffs'],1440);self.assertFalse(d['normalization_taxonomy_learning_gate'])
        with patch.dict(os.environ,{},clear=True):
            with self.assertRaises(C.CIError):C.owner_context('a'*40)
        env={'GITHUB_SHA':'a'*40,'GITHUB_ACTIONS':'true','RUNNER_ENVIRONMENT':'github-hosted','GITHUB_REPOSITORY':C.REPO_NAME,'GITHUB_REF':C.BRANCH,'GITHUB_EVENT_NAME':'workflow_dispatch','GITHUB_RUN_ATTEMPT':'1','GITHUB_ACTOR':C.OWNER,'GITHUB_TRIGGERING_ACTOR':C.OWNER}
        with patch.dict(os.environ,env,clear=True):C.owner_context('a'*40)
        for k in ('GITHUB_RUN_ATTEMPT','GITHUB_ACTOR','GITHUB_TRIGGERING_ACTOR','GITHUB_REF','GITHUB_SHA','RUNNER_ENVIRONMENT'):
            with patch.dict(os.environ,{**env,k:'bad'},clear=True):
                with self.assertRaises(C.CIError):C.owner_context('a'*40)
        p=subprocess.run([sys.executable,str(SCRIPT),'execute','--workspace','/tmp/not-used','--expected-sha','a'*40],capture_output=True);self.assertEqual(p.returncode,2)
    def test_workflow_only_owner_exact_manual_secret_step(self):
        wf=(SCRIPT.parents[1]/'.github/workflows/stand-live-neuraldeep.yml').read_text()
        self.assertIn('workflow_dispatch:',wf);self.assertNotIn('\n  push:',wf);self.assertNotIn('\n  pull_request:',wf)
        for token in ('github.run_attempt == 1',"github.actor == 'antonbezkrovnyy'", "github.triggering_actor == 'antonbezkrovnyy'",'github.sha == inputs.approved_source_commit','confirm_synthetic_live_provider == true','confirm_campaign_budget == true'):
            self.assertIn(token,wf)
        prep,after=wf.split('      - name: Actual owner-authorized NeuralDeep synthetic live campaign',1)
        self.assertNotIn('secrets.',prep);self.assertEqual(after.count('secrets.'),3)
        self.assertIn('/aggregate.json',after);self.assertNotIn('state.db',after);self.assertNotIn('runtime.db',after)
    def test_fake_native_stdout_is_exact_single_aggregate(self):
        import contextlib,io
        sentinel='PRIVATE_E2E_TEST_NOISE'
        class LoudTest(unittest.TestCase):
            def runTest(self):
                print(json.dumps({'event':'heartbeat','noise':sentinel}))
                print(sentinel,file=sys.stderr)
        out=io.StringIO();err=io.StringIO()
        with patch.object(unittest.defaultTestLoader,'loadTestsFromNames',return_value=unittest.TestSuite([LoudTest()])),contextlib.redirect_stdout(out),contextlib.redirect_stderr(err):
            exec(compile(C.FAKE_NATIVE_PREFLIGHT,'<fake-native-preflight>','exec'),{})
        self.assertEqual(json.loads(out.getvalue()),{'fake_native_tests_passed':1});self.assertEqual(err.getvalue(),'');self.assertNotIn(sentinel,out.getvalue())
    def test_prepare_steps_closed_names(self):
        self.assertIn('fake_native_preflight',C.PREPARE_STEPS)
        self.assertTrue(all(__import__('re').fullmatch(r'[a-z0-9_]+',x) for x in C.PREPARE_STEPS))
    def test_actual_burst_pacing_duplicate_bytes_not_grouped(self):
        stamp=[0.0];sent=[]
        class Conn:
            def __enter__(self):return self
            def __exit__(self,*_):pass
            def sendall(self,b):sent.append((stamp[0],b))
        n=C.burst(12345,C.interleave(C.INITIAL),clock=lambda:stamp[0],sleep=lambda x:stamp.__setitem__(0,stamp[0]+x),connect=lambda address,timeout:Conn())
        self.assertEqual(n,12);self.assertEqual([x[1] for x in sent],[v+b'\n' for v in C.interleave(C.INITIAL)])
        self.assertTrue(all(abs(t-i/10)<1e-8 for i,(t,_) in enumerate(sent)));self.assertEqual(len(set(x[1] for x in sent)),2)
    def fixture(self):
        td=tempfile.TemporaryDirectory();self.addCleanup(td.cleanup);root=Path(td.name);scope={'installation_id':'i','tenant_id':'t','environment_id':'e'};sb=C.wire(scope);key=sb.decode();source=C.SOURCE;(root/'stand.json').write_bytes(C.wire({'scope':scope,'source':source}))
        rt=sqlite3.connect(root/'runtime.db');st=sqlite3.connect(root/'state.db');self.addCleanup(rt.close);self.addCleanup(st.close)
        rt.executescript('''CREATE TABLE obs(id,scope,source,digest,outcome,active_attempt); CREATE TABLE parser_preview_attempt(observation,state,body); CREATE TABLE parser_preview_active(scope,source); CREATE TABLE parser_preview_operation(scope,source);''')
        st.executescript('''CREATE TABLE k06_occurrences(scope,observation,revision,feedback); CREATE TABLE k06_work(scope,feedback,domain,task); CREATE TABLE stand_live_raw_candidate(scope,source,observation,attempt,receipt); CREATE TABLE stand_live_provisional(scope,source,observation,attempt,body); CREATE TABLE stand_live_parser_job(scope,source,state); CREATE TABLE f04_call(scope,call_id,task_id,state,request,result,operation_id); CREATE TABLE f02_history(scope,kind,id,revision,value); CREATE TABLE provider_egress_handoff(scope,call_id,recorded_at_ms); CREATE TABLE provider_egress_policy(scope,source,body); CREATE TABLE f04_limit(installation,dimension,bucket,body);''')
        d=C.digests()
        for family in range(2):
            for i in range(C.COPIES):
                oid=f'init{family}{i}';fid=f'feedback{family}{i}';tid=f'task{family}{i}';call=f'call{family}{i}';rt.execute('INSERT INTO obs VALUES(?,?,?,?,?,?)',(oid,sb,source,d['initial'][family],'unknown_format',1));st.execute('INSERT INTO k06_occurrences VALUES(?,?,?,?)',(key,oid,1,fid));st.execute('INSERT INTO k06_work VALUES(?,?,?,?)',(key,fid,'parser',tid))
                receipt={'state':'staged' if i==0 else 'blocked','proof':{'capture_semantics_verified':False},'trace':{'witness_verified':True,'tool_calls_recorded':2,'feedback_count':1}};st.execute('INSERT INTO stand_live_raw_candidate VALUES(?,?,?,?,?)',(key,source,oid,1,json.dumps(receipt)))
                if i==0:st.execute('INSERT INTO stand_live_provisional VALUES(?,?,?,?,?)',(key,source,oid,1,json.dumps({'state':'provisional_published','parser':{'id':str(family)},'capture_semantics_verified':False,'independent_controls_passed':False})))
                req={'data_categories':['live_raw_teaching'],'estimated_input_tokens':100,'estimated_output_tokens':100,'requested_model':'qwen4-unlim-xl'};res={'actual_input_tokens':70,'actual_output_tokens':40};st.execute('INSERT INTO f04_call VALUES(?,?,?,?,?,?,?)',(key,call,tid,'settled',json.dumps(req),json.dumps(res),'op'+call));st.execute('INSERT INTO provider_egress_handoff VALUES(?,?,?)',(key,call,1000+i*100))
                oid=f'repeat{family}{i}';rt.execute('INSERT INTO obs VALUES(?,?,?,?,?,?)',(oid,sb,source,d['repeat'][family],'unknown_format',1));rt.execute('INSERT INTO parser_preview_attempt VALUES(?,?,?)',(oid,'unique_match','{"present_captures":2}'))
            rt.execute('INSERT INTO obs VALUES(?,?,?,?,?,?)',(f'known{family}',sb,source,d['known'][family],'complete',1));rt.execute('INSERT INTO parser_preview_operation VALUES(?,?)',(sb,source))
        rt.execute('INSERT INTO parser_preview_active VALUES(?,?)',(sb,source));st.execute('INSERT INTO provider_egress_policy VALUES(?,?,?)',(key,source,json.dumps({'plan':C.ACCOUNT,'account_id':'a','max_handoffs':1440,'max_input_total':1440*121616,'max_output_total':1440*16384})));st.execute('INSERT INTO f04_limit VALUES(?,?,?,?)',('i','provider','egress.a','{"max_concurrent":12,"max_calls":1440}'));rt.commit();st.commit();return root,rt,st,key
    def aggregate(self,root):
        # Execute the actual read-only SQL probe against a disposable authored
        # schema fixture, not a provider or a production database.
        package=types.ModuleType('ares_core');contracts=types.ModuleType('ares_core.contracts');contracts.canonical_json=C.wire
        import io,contextlib
        provenance=types.ModuleType('ares_core.transport_provenance')
        source=SCRIPT.parents[1]/'src/ares_core/transport_provenance.py'
        exec(compile(source.read_text(),str(source),'exec'),provenance.__dict__)
        out=io.StringIO();inp=io.StringIO(json.dumps(C.digests()))
        code=C.READBACK.replace("Path('/var/lib/ares')",'Path('+repr(str(root))+')')
        with patch.dict(sys.modules,{'ares_core':package,'ares_core.contracts':contracts,'ares_core.transport_provenance':provenance}),patch.object(sys,'stdin',inp),contextlib.redirect_stdout(out):exec(compile(code,'<synthetic-readback>','exec'),{})
        return json.loads(out.getvalue())
    def test_readonly_exact_probe_and_closed_acceptance(self):
        root,rt,st,key=self.fixture();v=self.aggregate(root)
        self.assertEqual(v['observations'],26);self.assertEqual(v['distinct_feedback'],12);self.assertEqual(v['distinct_parser_tasks'],12);self.assertEqual(v['published_per_format'],[1,1]);self.assertEqual(v['repeat_hot_unique'],[6,6]);self.assertEqual(v['known_complete'],[1,1]);self.assertTrue(C.terminal_ready(v));self.assertTrue(C.repeat_ready(v,v));self.assertFalse(v['semantic_claim']);self.assertNotIn('PRIVATE_E2E_',json.dumps(v));self.assertNotIn('task00',json.dumps(v))
        st.execute("UPDATE f04_call SET state='unknown' WHERE task_id='task00'")
        effect={'state':'UNKNOWN','task_id':'task00','effect_id':'opcall00','request':{'call_id':'call00'},'evidence':{'reason_code':'effect.unknown','transport_provenance':{'stage':'response_headers','handoff':'possible','category':'http_status_non200','status_class':'4xx'}}}
        st.execute('INSERT INTO f02_history VALUES(?,?,?,?,?)',(key,'effect','opcall00',1,json.dumps(effect)));st.commit();v2=self.aggregate(root)
        self.assertEqual(v2['unknown_transport_categories'],{'response_headers:http_status_non200:4xx':1});self.assertEqual(v2['unknown_without_provenance'],0)
        effect['evidence']['transport_provenance']['category']='PRIVATE_E2E_SECRET';st.execute('INSERT INTO f02_history VALUES(?,?,?,?,?)',(key,'effect','opcall00',2,json.dumps(effect)));st.commit();v3=self.aggregate(root)
        self.assertEqual(v3['unknown_transport_categories'],{});self.assertEqual(v3['unknown_without_provenance'],1);self.assertNotIn('PRIVATE_E2E_SECRET',json.dumps(v3))
        with self.assertRaisesRegex(C.CIError,'uncertain_provider_effect_no_retry'):C.terminal_ready(v2)
    def test_acceptance_rejects_rate_grouping_and_semantic_substitution(self):
        root,rt,st,key=self.fixture();v=self.aggregate(root)
        for field,value in [('distinct_parser_tasks',11),('rolling_possible_handoffs_60s',121),('provider_slot_cap',13),('campaign_handoff_cap',1441),('ledger_call_cap',1441),('handoffs_exact_settled',False),('tasks_with_calls',11),('request_budgets_valid',False),('semantic_claim',True)]:
            with self.assertRaises(C.CIError):C.terminal_ready({**v,field:value})
        self.assertFalse(C.terminal_ready({**v,'published_per_format':[2,0]}));self.assertFalse(C.repeat_ready({**v,'repeat_hot_unique':[6,5]},v))
        with self.assertRaisesRegex(C.CIError,'repeat_dispatched_model'):C.repeat_ready({**v,'possible_handoffs':13},v)
if __name__=='__main__':unittest.main()
