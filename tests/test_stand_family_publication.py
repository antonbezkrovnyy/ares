import json
from copy import deepcopy
from unittest import TestCase,skipUnless
from unittest.mock import patch
from ares_core.contracts import canonical_json,content_digest
from ares_core.f07_pilot import runtime_binary
from ares_core.runtime_stand import RuntimeStand
from ares_core.stand_family_semantic import FamilySemanticEvidence
from ares_core.stand_family_semantic_fixture import run_semantic_fixture
from ares_core.stand_family_publication import FamilyPublication,POLICY
from ares_core.stand_learning import LearningError
from ares_core.stand_research import StandResearch
from ares_core.stand_learning_execution import wire
import test_stand_family_semantic as fixture
class Lost(BaseException):pass

@skipUnless(runtime_binary(),'actual native Rust required')
class FamilyPublicationTests(TestCase):
    def setUp(self,*,max_families=2,shared_calls=None):
        f=fixture.FamilySemanticTests('test_owner_semantics_actual_downstream_and_native_gate')
        f.setUp();self.addCleanup(f.doCleanups);self.f=f
        f.policy['max_families']=max_families
        if shared_calls is not None:
            from ares_core.gateway import Limits
            from ares_core.stand_family_parser import FamilyParserBridge
            with f.open() as s:FamilyParserBridge(s).configure_scripted_quota(Limits(1,shared_calls,shared_calls*65536,shared_calls*2048,{'currency':'USD','amount':'0'}),authorize=True)
        target,md,candidate=f.prepare_family();self.family=target
        self.policy,self.scratch_refs,self.family_literal=self.candidate_policy(target,md,candidate,'publication-scratch')
        with f.open() as s:
            self.pin=s.active_pin();self.assertFalse((s.root/'research'/'knowledge.db').exists())
    def candidate_policy(self,target,md,candidate,scratch_name):
        f=self.f;policy=f.semantic_policy(target,md,candidate)
        calls={o:[] for o in ('normalization','taxonomy')};artifacts=[]
        with f.open() as s:
            evidence=FamilySemanticEvidence(s);receipt=evidence.prepare(target,md,*wire(policy),authorize=True)
            self.assertEqual(receipt['state'],'frozen',receipt);semantic_md=receipt['manifest_digest']
            frozen=evidence.materialize(target,semantic_md,authorize=True)
            withheld={o:[json.loads(x['raw'])['object'] for lane in ('validation','blind') for x in frozen['lanes'][o][lane]] for o in calls}
            def decide(owner,view):
                self.assertTrue(all(x.encode() not in canonical_json(view) for x in withheld[owner]))
                calls[owner].append(view['task_id']);h=view['history']
                def tool(n,**args):return {'action':'tool','tool_id':owner+'.'+n,'args':args}
                if not h:return tool('inspect')
                last=h[-1]['tool_id'].split('.')[-1]
                if last=='inspect':return tool('catalog')
                if last=='catalog':
                    catalog=h[-1]['observation']['material']['contracts']
                    if owner=='normalization':rule={'fields':[{k:f[k] for k in ('name','capture','operation','unit','required')}|{'mapping':[{'key':k,'value':v} for k,v in f['mapping'].items()]} for f in catalog['capabilities']['fields']]}
                    else:
                        cls,mod=catalog['class'],catalog['module'];rule={'class_id':cls['id'],'class_version':cls['version'],'condition':cls['condition'],'core':cls['roles'],'module':{k:mod[k] for k in ('id','version','fields')}}
                    return {'action':'propose','tool_id':owner+'.draft','args':{'slot':0},'rule':rule}
                if last=='draft':return tool('preview',slot=0)
                if last=='preview':return tool('test',slot=0)
                if last=='test':return tool('stage',slot=0)
                self.assertEqual(last,'stage');return {'action':'finish','slot':0}
            result=run_semantic_fixture(evidence,target,semantic_md,f.folder/scratch_name,decide,{o:f.budget() for o in calls},authorize=True,candidate_sink=artifacts.append)
            self.assertEqual(result['state'],'verified_scratch_only',result);self.assertEqual(len(artifacts),1)
            self.assertEqual([len(calls[o]) for o in calls],[7,7])
            literal=frozen['parser_rule']['discriminators']['family']
            approved={'format':POLICY,**{k:policy[k] for k in ('scope','source','operator_id')},'artifact':artifacts[0],'expires_at_epoch':policy['expires_at_epoch'],'max_replays':3}
            return approved,result['sandbox_dependencies'],literal
    def test_real_publication_crash_readback_cas_and_bounded_replay(self):
        f=self.f;family=self.family
        with f.open() as s:
            pub=FamilyPublication(s)
            with self.assertRaises(LearningError):pub.approve(*wire(self.policy),authorize=False)
            initial=pub.approve(*wire(self.policy),authorize=True);self.assertEqual(initial['receipt']['state'],'approved')
            self.assertEqual(s.active_pin(),self.pin)
            self.assertFalse((s.root/'research'/'knowledge.db').exists())
            with self.assertRaises(LearningError):pub.publish(family,authorize=False)
            self.assertEqual(pub.status(family),initial)
            original=pub._save
            def lose(p,v,**kw):
                if 'parser' in kw.get('releases',{}):raise Lost()
                return original(p,v,**kw)
            with patch.object(pub,'_save',side_effect=lose),self.assertRaises(Lost):pub.publish(family,authorize=True)
            with StandResearch(s) as svc:
                r=svc.reader.head('rule','family.'+family,domain='parser');self.assertIsNotNone(r)
            self.assertEqual(s.active_pin(),self.pin)
        with f.open() as s:
            pub=FamilyPublication(s)
            for _ in range(4):result=pub.publish(family,authorize=True)
            v=result['receipt'];self.assertEqual(v['state'],'assembled',result);self.assertEqual(set(v['releases']),{'parser','normalization','taxonomy'});self.assertEqual(s.active_pin(),self.pin)
            with StandResearch(s) as svc:
                self.assertEqual(svc.reader.head('rule','family.'+family,domain='parser'),v['releases']['parser'])
                self.assertEqual(svc.reader.read(v['releases']['normalization'])['content'],self.policy['artifact']['normalization_rule'])
                self.assertEqual(svc.reader.read(v['releases']['taxonomy'])['content'],self.policy['artifact']['taxonomy_rule'])
            self.assertEqual(v['assembly']['pin']['bundle_id'],self.policy['artifact']['native_gate']['bundle_id'])
            self.assertNotEqual(v['releases']['parser'],self.scratch_refs['parser'])
            self.assertNotEqual(v['releases']['normalization'],self.scratch_refs['normalization'])
            with self.assertRaises(LearningError):pub.activate(family,authorize=False)
            self.assertEqual(s.active_pin(),self.pin)
            original=pub._save
            def lose(p,v,**kw):
                if kw.get('state')=='activated':raise Lost()
                return original(p,v,**kw)
            with patch.object(pub,'_save',side_effect=lose),self.assertRaises(Lost):pub.activate(family,authorize=True)
            target=s.active_pin();self.assertNotEqual(target,self.pin)
        with f.open() as s:
            pub=FamilyPublication(s);r=pub.activate(family,authorize=True);self.assertEqual(r['receipt']['state'],'activated',r)
            self.assertEqual(s.active_pin(),target)
            plans=r['receipt']['replays'];self.assertEqual(len(plans),3)
            self.assertIsNotNone(plans[0]['bound_parser_task_id']);self.assertTrue(all(x['bound_parser_task_id'] is None for x in plans[1:]))
            self.assertTrue(all(s.observation(x['sample']['observation_id'])['attempt']==1 for x in plans))
            with self.assertRaises(LearningError):pub.replay(family,limit=1,authorize=False)
            self.assertEqual(pub.status(family),r)
            original=pub._save
            def lose(p,v,**kw):
                if any(x['state']=='complete_K06_bound' for x in kw.get('replays',[])):raise Lost()
                return original(p,v,**kw)
            with patch.object(pub,'_save',side_effect=lose),self.assertRaises(Lost):pub.replay(family,limit=1,authorize=True)
            self.assertEqual(s.observation(plans[0]['sample']['observation_id'])['attempt'],2)
        with f.open() as s:
            pub=FamilyPublication(s);r=pub.replay(family,limit=1,authorize=True);self.assertEqual(r['receipt']['replays'][0]['state'],'complete_K06_bound',r)
            final=pub.replay(family,limit=2,authorize=True);self.assertEqual(final['receipt']['state'],'completed',final)
            rows=final['receipt']['replays'];self.assertEqual([x['state'] for x in rows],['complete_K06_bound','complete_without_K06_binding','complete_without_K06_binding'])
            for i,x in enumerate(rows):
                oid=x['sample']['observation_id'];self.assertEqual(s.observation(oid)['attempt'],2)
                self.assertEqual(len(s.flow.history(s.scope,oid)),2)
                self.assertEqual(s.feedback(oid,1)['status'],'resolved' if i==0 else 'awaiting_plan')
            with s.session.atomic() as db:self.assertEqual(db.execute('SELECT count(*) FROM f04_call').fetchone()[0],4)
            self.assertEqual(pub.replay(family,limit=2,authorize=True),final)
    def test_changed_candidate_refused_before_real_K01(self):
        bad=deepcopy(self.policy);rule=bad['artifact']['normalization_rule'];next(x for x in rule['fields'] if x['operation']=='enum')['mapping']['read']='list';bad['artifact']['normalization_digest']=content_digest(rule)
        with self.f.open() as s:
            pub=FamilyPublication(s)
            with self.assertRaises((LearningError,ValueError)):pub.approve(*wire(bad),authorize=True)
            self.assertEqual(s.active_pin(),self.pin)
            self.assertFalse((s.root/'research'/'knowledge.db').exists())
