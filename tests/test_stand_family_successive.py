"""Fresh observations after an actual learned activation preserve the prior closure."""
import json
from unittest import TestCase,skipUnless
from ares_core.contracts import canonical_json,content_digest
from ares_core.f07_pilot import runtime_binary
from ares_core.stand_family_evidence import FamilyEvidenceJournal,_decode
from ares_core.stand_family_parser import FamilyParserBridge
from ares_core.stand_family_publication import FamilyPublication
from ares_core.stand_family_semantic import expected_normalization,expected_taxonomy,expected_full
from ares_core.stand_research import StandResearch
from ares_core.stand_learning import LearningError
from test_stand_family_evidence import uid,wire
import test_stand_family_publication as fixture

@skipUnless(runtime_binary(),'actual native Rust required')
class SuccessiveFamilyTests(TestCase):
    def test_second_learned_bundle_retains_first_exact_closure(self):
        x=fixture.FamilyPublicationTests('test_real_publication_crash_readback_cas_and_bounded_replay')
        try:
            x.setUp(max_families=4,shared_calls=8);f=x.f
            x.test_real_publication_crash_readback_cas_and_bounded_replay()
            with f.open() as s:
                first=FamilyPublication(s).status(x.family)['receipt'];first_pin=s.active_pin();self.assertEqual(first['state'],'completed')
                first_rules=s.bundles.rules(first_pin);first_examples=s.bundles.evidence(first_pin)['examples']
                self.assertEqual(len(first_examples),20)
                name='new-'+uid();other='other-'+uid();j=FamilyEvidenceJournal(s)
                old_identity=j._family(f.policy,content_digest(f.policy),x.pin,name)
                # New producer material deliberately arrives only after CAS.
                f.upload(s,f.frames(name)+f.frames(other))
                st=j.tick(limit=64);self.assertEqual(st['counters']['classified'],48,st)
                target=j._family(f.policy,content_digest(f.policy),first_pin,name);self.assertNotEqual(target,old_identity)
                frozen=j.freeze(target,authorize=True);self.assertEqual(frozen['state'],'frozen',frozen);md=frozen['manifest_digest']
                b=FamilyParserBridge(s);b.prepare(target,md,f.budget(),authorize=True)
                staged=b.run(target,md,f.parser_script,authorize=True);self.assertEqual(staged['receipt']['state'],'staged',staged)
                self.assertEqual(staged['receipt']['proof']['peer_regression_rows'],20)
                self.assertEqual(len(f.parser_calls),8);self.assertEqual(s.active_pin(),first_pin)
                candidate=staged['receipt']['candidate_digest']
            policy,scratch_refs,literal=x.candidate_policy(target,md,candidate,'second-publication-scratch')
            self.assertEqual(literal,name);self.assertEqual(policy['artifact']['previous_pin'],first_pin)
            with f.open() as s:
                pub=FamilyPublication(s);approval=pub.approve(*wire(policy),authorize=True);self.assertEqual(approval['receipt']['prior_assembly'],first['assembly'])
                for _ in range(4):result=pub.publish(target,authorize=True)
                second=result['receipt'];self.assertEqual(second['state'],'assembled',result);self.assertEqual(s.active_pin(),first_pin)
                self.assertEqual(len(second['assembly']['rule_refs']),6)
                self.assertTrue(set(map(content_digest,first['assembly']['closure']))<=set(map(content_digest,second['assembly']['closure'])))
                self.assertNotEqual(second['releases']['parser'],scratch_refs['parser'])
                self.assertEqual(s.bundles.evidence(second['assembly']['pin'])['examples'][:20],first_examples)
                self.assertEqual(len(s.bundles.evidence(second['assembly']['pin'])['examples']),28)
                rules=s.bundles.rules(second['assembly']['pin'])
                for group,prior in first_rules.items():
                    for rule in prior:self.assertIn(rule,rules[group])
                with StandResearch(s) as svc:
                    for r in first['releases'].values():self.assertEqual(svc.reader.head('rule',r['id'],domain=r['domain']),r)
                self.assertEqual(pub.activate(target,authorize=True)['receipt']['state'],'activated')
            with f.open() as s:
                pub=FamilyPublication(s);final=pub.replay(target,limit=3,authorize=True)['receipt'];self.assertEqual(final['state'],'completed',final)
                self.assertEqual(s.active_pin(),second['assembly']['pin'])
                self.assertEqual([r['state'] for r in final['replays']],['complete_K06_bound','complete_without_K06_binding','complete_without_K06_binding'])
                self.assertTrue(all(s.observation(r['sample']['observation_id'])['attempt']==2 for r in final['replays']))
                # Fresh later records from both learned protocols; independent
                # oracle establishes core/module, actual F07 handles them.
                for name_,catalog in ((x.family_literal,f.semantic_policy(x.family,'x','y')['catalog']),(literal,f.semantic_policy(target,'x','y')['catalog'])):
                    raw=canonical_json({'family':name_,'timestamp':'2026-09-11T12:00:00+02:00','user':'new-actor-'+uid(),'op':'read','object':'new-object-'+uid(),'bytes':'77','nonce':'new-'+uid()}).decode()
                    norm=expected_normalization(_decode(raw,f.policy)[2]['captures'],catalog);expected=expected_full(norm,expected_taxonomy(norm,catalog))
                    out=s.ingest(uid(),0,raw);self.assertEqual(out['outcome'],'complete');self.assertEqual(out['attempt'],1)
                    event=s.flow.history(s.scope,out['observation_id'])[0]['event'];self.assertEqual(event['core'],expected['core']);self.assertEqual(event['modules'],expected['modules'])
                with s.session.atomic() as db:self.assertEqual(db.execute('SELECT count(*) FROM f04_call').fetchone()[0],8)
                self.assertEqual(pub.status(x.family)['receipt'],first)
                self.assertEqual(pub.replay(target,limit=3,authorize=True)['receipt'],final)
        finally:x.doCleanups()
