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
    def test_two_distinct_formats_12_frames_no_real_corpus(self):
        values=[m.sample('json' if i%2==0 else 'kv',i) for i in range(12)]
        self.assertEqual(len(set(values)),12);self.assertEqual(m.MAX_HANDOFFS,12*120)
        for i,v in enumerate(values):
            self.assertNotIn(b'\n',v);self.assertLess(len(v),4096);self.assertIn((m.MARKER+str(i)).encode(),v)
            if i%2==0:self.assertEqual(json.loads(v)['kind'],'exercise-document-observation')
            else:self.assertTrue(v.startswith(b'exercise-route '))
    def test_initial_publication_precedes_heldout_and_draft_distinct(self):
        c=m.Campaign(Path('/private-test'),{});sent=[]
        first={'accepted_lifetime':2,'publication_states':{'provisional_published':2},'exports':{'exported':2},'candidates':2}
        final={'accepted_lifetime':12,'independent_observations':10,'independent_proposers':2,'queue':{'staged':2},'candidates':2,'f04_states':{'settled':100},'review_states':{'reviewed':2},'review_verdicts':{'agree':1,'disagree':1},'normalization_states':{'drafted':1},'taxonomy_states':None,'chain_generations':1}
        def wait(predicate,until,reason):
            out=first if len(sent)==2 else ({**final,'accepted_lifetime':8,'independent_observations':6} if len(sent)==8 else final);self.assertTrue(predicate(out));return out
        with patch.object(c,'initialize'),patch.object(c,'send',side_effect=lambda f,i:sent.append((f,i))),patch.object(c,'wait',side_effect=wait),patch.object(c,'worker_health'),patch.object(c,'snapshot',return_value={**final,'accepted_lifetime':8,'independent_observations':6}):
            result=c.run(b'fixture');self.assertEqual(len(sent),12);self.assertEqual(sent[:2],[('json',0),('kv',1)]);self.assertTrue(result['downstream_settled'])
        aggregate=m.aggregate('parser_heldout_verified',{**final,'raw':'never','secret':'never'},12)
        self.assertNotIn('raw',aggregate);self.assertNotIn('secret',aggregate);self.assertFalse(aggregate['semantic_release_verified']);self.assertFalse(aggregate['automatic_retry'])
    def test_send_count_consumed_before_transport_failure(self):
        c=m.Campaign(Path('/private-test'),{});c.port=1
        with patch.object(m.socket,'create_connection',side_effect=OSError('synthetic')) as conn:
            with self.assertRaises(OSError):c.send('json',0)
            self.assertEqual(c.sent,1);self.assertEqual(conn.call_count,1)
        c.sent=12
        with patch.object(m.socket,'create_connection') as conn:
            with self.assertRaises(RuntimeError):c.send('kv',1)
            conn.assert_not_called()
