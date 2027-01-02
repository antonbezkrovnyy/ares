"""Hosted real campaign host harness contract tests; no Docker, network or secrets."""
import importlib.util,json,os,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
P=Path(__file__).resolve().parents[1]/'stand-pg-real-campaign.py'
spec=importlib.util.spec_from_file_location('campaign_test',P);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class CampaignTests(unittest.TestCase):
    def test_exact_gate_and_fake_preflight_no_provider(self):
        sha='a'*40
        with patch.dict(os.environ,{},clear=True):
            with self.assertRaises(RuntimeError):m.owner_gate(sha)
            self.assertEqual(m.main(['dry-run']),0)
        env={'GITHUB_REPOSITORY':'antonbezkrovnyy/ares','GITHUB_REF':'refs/heads/integration/next-acceptance','GITHUB_EVENT_NAME':'workflow_dispatch','GITHUB_ACTOR':'antonbezkrovnyy','GITHUB_TRIGGERING_ACTOR':'antonbezkrovnyy','GITHUB_RUN_ATTEMPT':'1','RUNNER_ENVIRONMENT':'github-hosted','GITHUB_ACTIONS':'true','APPROVED_SHA':sha,'PG_REAL_SYNTHETIC_APPROVAL':'true','PG_REAL_INCLUDED_APPROVAL':'true','PG_REAL_BUDGET_APPROVAL':'true','GITHUB_SHA':sha,'GITHUB_RUN_ID':'123'}
        with patch.dict(os.environ,env,clear=True),patch.object(m,'call',side_effect=[(sha+'\n').encode(),b'']):self.assertEqual(m.owner_gate(sha),{'sha':sha,'run':'123'})
        with patch.dict(os.environ,{**env,'GITHUB_RUN_ATTEMPT':'2'},clear=True),patch.object(m,'call') as call:
            with self.assertRaises(RuntimeError):m.owner_gate(sha)
            call.assert_not_called()
    def test_two_distinct_formats_six_frames_no_real_corpus(self):
        values=[m.sample('json' if i%2==0 else 'kv',i) for i in range(m.MAX_FRAMES)]
        self.assertEqual(len(set(values)),6);self.assertEqual(m.MAX_HANDOFFS,6*8)
        for i,v in enumerate(values):
            self.assertNotIn(b'\n',v);self.assertLess(len(v),4096);self.assertIn((m.MARKER+str(i)).encode(),v)
            if i%2==0:self.assertEqual(json.loads(v)['kind'],'exercise-document-observation')
            else:self.assertTrue(v.startswith(b'exercise-route '))
    def test_initial_publication_precedes_heldout_and_draft_distinct(self):
        c=m.Campaign(Path('/private-test'),{});sent=[]
        first={'accepted_lifetime':2,'publication_states':{'provisional_published':2},'exports':{'exported':2},'candidates':2}
        final={'accepted_lifetime':6,'independent_observations':4,'independent_proposers':2,'queue':{'staged':2},'candidates':2,'f04_states':{'settled':100},'review_states':{'reviewed':2},'review_verdicts':{'agree':1,'disagree':1},'normalization_states':{'drafted':1},'taxonomy_states':None,'chain_generations':1}
        def wait(predicate,until,reason):
            out=first if len(sent)==2 else ({**final,'accepted_lifetime':4,'independent_observations':2} if len(sent)==4 else final);self.assertTrue(predicate(out));return out
        with patch.object(c,'initialize'),patch.object(c,'send',side_effect=lambda f,i:sent.append((f,i))),patch.object(c,'wait',side_effect=wait),patch.object(c,'worker_health'),patch.object(c,'snapshot',return_value={**final,'accepted_lifetime':4,'independent_observations':2}):
            result=c.run(b'fixture');self.assertEqual(len(sent),6);self.assertEqual(sent[:2],[('json',0),('kv',1)]);self.assertTrue(result['downstream_settled']);self.assertTrue(c.parser_heldout_verified)
        aggregate=m.aggregate('parser_heldout_verified',{**final,'raw':'never','secret':'never'},6)
        self.assertNotIn('raw',aggregate);self.assertNotIn('secret',aggregate);self.assertFalse(aggregate['semantic_release_verified']);self.assertFalse(aggregate['automatic_retry'])
    def test_send_count_consumed_before_transport_failure(self):
        c=m.Campaign(Path('/private-test'),{});c.port=1
        with patch.object(m.socket,'create_connection',side_effect=OSError('synthetic')) as conn:
            with self.assertRaises(OSError):c.send('json',0)
            self.assertEqual(c.sent,1);self.assertEqual(conn.call_count,1)
        c.sent=m.MAX_FRAMES
        with patch.object(m.socket,'create_connection') as conn:
            with self.assertRaises(RuntimeError):c.send('kv',1)
            conn.assert_not_called()

    def test_exact_prior_installed_ci_not_skipped_or_wrong_sha(self):
        sha='b'*40
        run={'head_sha':sha,'head_branch':'integration/next-acceptance','status':'completed','path':'.github/workflows/stand-smoke.yml@refs/heads/integration/next-acceptance','id':123,'conclusion':'failure'}
        job={'name':'fresh-postgres-pilot','status':'completed','conclusion':'success','id':456,'started_at':'2027-01-02T10:00:00Z','completed_at':'2027-01-02T10:09:59Z','steps':[{'name':'Actual pinned Vector, native Rust, PostgreSQL and fake local TLS parser worker','conclusion':'success'}]}
        with patch.object(m,'actions_get',side_effect=[{'workflow_runs':[run]},{'jobs':[job]}]) as get:
            self.assertEqual(m.exact_installed_ci(sha),{'run_id':123,'job_id':456});self.assertEqual(get.call_count,2)
        for bad in ({**run,'head_sha':'a'*40},{**run,'head_branch':'main'},{**run,'status':'in_progress'}):
            with patch.object(m,'actions_get',return_value={'workflow_runs':[bad]}) as get:
                with self.assertRaises(RuntimeError):m.exact_installed_ci(sha)
                self.assertEqual(get.call_count,1)
        for bad in ({**job,'conclusion':'skipped'},{**job,'completed_at':'2027-01-02T10:10:01Z'}):
            with patch.object(m,'actions_get',side_effect=[{'workflow_runs':[run]},{'jobs':[bad]}]):
                with self.assertRaises(RuntimeError):m.exact_installed_ci(sha)
    def test_shared_wall_and_no_provider_or_subprocess_after_cutoff(self):
        with patch.dict(os.environ,{'PG_REAL_JOB_START_EPOCH':'1000'},clear=True),patch.object(m,'JOB_START',None),patch.object(m,'JOB_MONOTONIC_START',None),patch.object(m,'ACTIVE_END',None),patch.object(m.time,'time',return_value=1400),patch.object(m.time,'monotonic',return_value=2000):
            m.set_clock('execute');self.assertEqual(m.remaining(),100)
            with self.assertRaises(m.BudgetExhausted):m.enough(130)
            with patch.object(m.time,'monotonic',return_value=2101),patch.object(m.subprocess,'Popen') as popen:
                with self.assertRaises(m.BudgetExhausted):m.call(['provider-must-not-start'])
                popen.assert_not_called()
            with patch.object(m.time,'time',return_value=1490),patch.object(m.time,'monotonic',return_value=2100):
                m.set_clock('cleanup');self.assertEqual(m.remaining(),60)
        c=m.Campaign(Path('/private-test'),{});c.port=1
        with patch.object(m,'remaining',return_value=74),patch.object(m.socket,'create_connection') as connect:
            with self.assertRaises(m.BudgetExhausted):c.send('json',0)
            connect.assert_not_called();self.assertEqual(c.sent,0)
    def test_partial_provider_result_never_claims_learning_complete(self):
        c=m.Campaign(Path('/private-test'),{});c.last={'f04_states':{'settled':1},'candidates':0}
        with patch.object(c,'initialize'),patch.object(c,'send'),patch.object(c,'wait',return_value=None):
            self.assertEqual(c.run(b'fixture'),c.last);self.assertFalse(c.parser_heldout_verified);self.assertFalse(c.downstream_settled)
        a=m.aggregate('provider_verified_learning_incomplete',c.last,2,phase='initial_parser')
        self.assertFalse(a['semantic_release_verified']);self.assertEqual(a['test_wall_limit_seconds'],600)
