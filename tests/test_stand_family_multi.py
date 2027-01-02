"""Two independent observed families share one cumulative scripted F04 account."""
from unittest import TestCase,skipUnless
from ares_core.contracts import content_digest,load_json
from ares_core.f07_pilot import runtime_binary
from ares_core.gateway import Limits
from ares_core.stand_family_evidence import FamilyEvidenceJournal
from ares_core.stand_family_parser import FamilyParserBridge
from ares_core.stand_family_semantic import FamilySemanticEvidence
from ares_core.stand_learning import LearningError
import test_stand_family_semantic as fixture
from test_stand_family_evidence import uid,wire

@skipUnless(runtime_binary(),'actual native Rust required')
class MultiFamilyTests(TestCase):
    def test_two_families_one_cumulative_account_and_explicit_semantic_template(self):
        f=fixture.FamilySemanticTests('test_owner_semantics_actual_downstream_and_native_gate')
        try:
            f.setUp();f.parser_calls=[]
            f.policy['required_fields']={k:'string' for k in ('timestamp','user','op','object','bytes','nonce')}
            f.policy['max_families']=3
            names=['family-'+uid() for _ in range(3)];ids=[];manifests=[];candidates=[]
            quota=Limits(1,8,8*65536,8*2048,{'currency':'USD','amount':'0'})
            with f.open() as stand:
                f.approve(stand);j=FamilyEvidenceJournal(stand);f.upload(stand,[r for name in names for r in f.frames(name)])
                self.assertEqual(j.tick(limit=64)['counters']['classified'],36)
                for name in names:
                    family=j._family(f.policy,content_digest(f.policy),f.pin,name)
                    frozen=j.freeze(family,authorize=True);self.assertEqual(frozen['state'],'frozen');ids.append(family);manifests.append(frozen['manifest_digest'])
                b=FamilyParserBridge(stand)
                with self.assertRaises(LearningError):b.configure_scripted_quota(quota,authorize=False)
                b.configure_scripted_quota(quota,authorize=True)
            for i,(family,md) in enumerate(zip(ids[:2],manifests[:2])):
                with f.open() as stand:
                    b=FamilyParserBridge(stand);b.configure_scripted_quota(quota,authorize=True)
                    b.prepare(family,md,f.budget(),authorize=True)
                    result=b.run(family,md,f.parser_script,authorize=True);self.assertEqual(result['receipt']['state'],'staged',result)
                    candidates.append(result['receipt']['candidate_digest']);self.assertEqual(len(f.parser_calls),4*(i+1))
                    with stand.session.atomic() as db:
                        self.assertEqual(db.execute("SELECT count(*) FROM f04_call WHERE state='settled'").fetchone()[0],4*(i+1))
                        rows=db.execute("SELECT revision,body FROM f04_limit WHERE dimension IN ('provider','tenant','payer')").fetchall()
                        self.assertEqual(len(rows),3);self.assertTrue(all(r[0]==1 and load_json(r[1])['max_calls']==8 for r in rows))
                    self.assertEqual(stand.active_pin(),f.pin)
            self.assertNotEqual(candidates[0],candidates[1]);self.assertEqual(len(set(f.parser_calls)),2)
            p=f.semantic_policy(ids[0],manifests[0],candidates[0]);template={k:v for k,v in p.items() if k not in ('format','family','manifest_digest','parser_candidate_digest')}
            template.update(format='ares.local.stand.family-semantic.template/1.0.0',family_policy_digest=content_digest(f.policy),families=ids[:2])
            for family,md in zip(ids[:2],manifests[:2]):
                with f.open() as stand:
                    bridge=FamilySemanticEvidence(stand)
                    self.assertEqual(bridge.prepare(family,md,authorize=True)['state'],'awaiting_authoritative_mapping')
                    with self.assertRaises(LearningError):bridge.prepare_from_template(family,md,*wire(template),authorize=False)
                    with self.assertRaises(LearningError):bridge.prepare_from_template(family,md,*wire({**template,'families':[x for x in ids if x!=family]}),authorize=True)
                    out=bridge.prepare_from_template(family,md,*wire(template),authorize=True);self.assertEqual((out['state'],out['rows']),('frozen',14),out)
                    self.assertEqual(bridge.prepare_from_template(family,md,*wire(template),authorize=True),out)
                    material=bridge.materialize(family,out['manifest_digest'],authorize=True)
                    self.assertEqual(material['policy']['family'],family);self.assertEqual(material['policy']['parser_candidate_digest'],candidates[ids.index(family)])
                    with self.assertRaises(LearningError):FamilyParserBridge(stand).configure_scripted_quota(Limits(1,9,8*65536,8*2048,quota.max_cost),authorize=True)
                    self.assertEqual(stand.active_pin(),f.pin)
            with f.open() as stand:
                b=FamilyParserBridge(stand);b.prepare(ids[2],manifests[2],f.budget(),authorize=True)
                exhausted=b.run(ids[2],manifests[2],f.parser_script,authorize=True)
                self.assertNotEqual(exhausted['receipt']['state'],'staged',exhausted)
                self.assertEqual(len(f.parser_calls),8)
                with stand.session.atomic() as db:
                    self.assertEqual(db.execute('SELECT count(*) FROM f04_call').fetchone()[0],8)
                    self.assertEqual(db.execute('SELECT count(*) FROM f04_route').fetchone()[0],3)
                    self.assertEqual(db.execute('SELECT count(*) FROM stand_family_semantic_template').fetchone()[0],2)
                self.assertFalse((stand.root/'research'/'knowledge.db').exists())
        finally:f.doCleanups()
