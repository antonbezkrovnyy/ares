"""Finite synthetic controller: two learned bundles with restart between phases."""
import json
from unittest import TestCase,skipUnless,mock
from ares_core.contracts import canonical_json,content_digest
from ares_core.f07_pilot import runtime_binary
from ares_core.stand_family_controller import FamilyController,POLICY,scratch_identity
from ares_core.stand_family_evidence import FamilyEvidenceJournal,_decode
from ares_core.stand_family_semantic import expected_normalization,expected_taxonomy,expected_full
from ares_core.stand_family_publication import FamilyPublication
from ares_core.stand_learning import LearningError
from test_stand_family_evidence import uid,wire
import test_stand_family_semantic as fixture
class Lost(BaseException):pass

@skipUnless(runtime_binary(),'actual native Rust required')
class FamilyControllerTests(TestCase):
    def setUp(self):
        f=fixture.FamilySemanticTests('test_owner_semantics_actual_downstream_and_native_gate');f.setUp();self.addCleanup(f.doCleanups);self.f=f
        f.parser_calls=[];f.policy['max_families']=4;f.policy['required_fields']={k:'string' for k in ('timestamp','user','op','object','bytes','nonce')}
        self.names=['family-'+uid(),'family-'+uid()];self.calls={'parser':[],'normalization':[],'taxonomy':[]}
        self.scratch=f.folder/'controller-scratch';self.scratch.mkdir(mode=0o700)
        mapping=f.semantic_policy('unused','unused','unused')
        self.policy={'format':POLICY,**{k:f.policy[k] for k in ('scope','source','operator_id')},'family_policy_digest':content_digest(f.policy),'initial_pin':f.pin,'scratch_identity':scratch_identity(self.scratch),'expires_at_epoch':f.policy['expires_at_epoch'],'family_literals':self.names,**{k:mapping[k] for k in ('catalog','unused_captures','quotas')},'parser_budget':f.budget(),'downstream_budgets':{n:f.budget() for n in ('normalization','taxonomy')},'shared_quota':{'max_concurrent':1,'max_calls':8,'max_input_tokens':8*65536,'max_output_tokens':8*2048,'max_cost':{'currency':'USD','amount':'0'}},'scan_limit':64,'max_replays':3,'replay_limit':2,'authorize_chain':True}
        with f.open() as s:f.approve(s)
    def controller(self,s):return FamilyController(s,self.scratch)
    def decide(self,owner,view):
        self.calls[owner].append(view['task_id']);h=view['history']
        if owner=='parser':return self.f.parser_script(view)
        def tool(n,**args):return {'action':'tool','tool_id':owner+'.'+n,'args':args}
        if not h:return tool('inspect')
        last=h[-1]['tool_id'].split('.')[-1]
        if last=='inspect':return tool('catalog')
        if last=='catalog':
            c=h[-1]['observation']['material']['contracts']
            if owner=='normalization':rule={'fields':[{k:f[k] for k in ('name','capture','operation','unit','required')}|{'mapping':[{'key':k,'value':v} for k,v in f['mapping'].items()]} for f in c['capabilities']['fields']]}
            else:
                cls,mod=c['class'],c['module'];rule={'class_id':cls['id'],'class_version':cls['version'],'condition':cls['condition'],'core':cls['roles'],'module':{k:mod[k] for k in ('id','version','fields')}}
            return {'action':'propose','tool_id':owner+'.draft','args':{'slot':0},'rule':rule}
        if last=='draft':return tool('preview',slot=0)
        if last=='preview':return tool('test',slot=0)
        if last=='test':return tool('stage',slot=0)
        self.assertEqual(last,'stage');return {'action':'finish','slot':0}
    def test_two_successive_bundles_restart_and_explicit_authority(self):
        f=self.f
        with f.open() as s:
            c=self.controller(s);self.assertIsNone(c.tick(self.decide)['receipt']);self.assertEqual(sum(map(len,self.calls.values())),0)
            with self.assertRaises(LearningError):c.approve(*wire(self.policy),authorize=False)
            with self.assertRaises(LearningError):c.approve(*wire({**self.policy,'authorize_chain':False}),authorize=True)
            initial=c.approve(*wire(self.policy),authorize=True);self.assertEqual(initial['receipt']['phase'],'collect')
            f.upload(s,f.frames(self.names[0])+f.frames('sister-'+uid()))
        lost=False
        for i in range(2):
            for _ in range(24):
                with f.open() as s:
                    c=self.controller(s);before=c.status()['receipt'];self.assertNotIn(before['phase'],('blocked','needs_reconcile','expired'),before)
                    # Lose controller acknowledgement after actual first CAS.
                    if i==0 and not lost and before['phase']=='activate':
                        lost=True
                        original=c._save
                        def lose(p,r,**kw):
                            if kw.get('phase')=='replay':raise Lost()
                            return original(p,r,**kw)
                        with mock.patch.object(c,'_save',side_effect=lose),self.assertRaises(Lost):c.tick(self.decide)
                        self.assertNotEqual(s.active_pin(),f.pin)
                        continue
                    after=c.tick(self.decide)['receipt'];self.assertNotIn(after['phase'],('blocked','needs_reconcile','expired'),after)
                    if len(after['finished'])==i+1:break
            else:self.fail('controller did not finish bounded case')
            self.assertEqual([len(self.calls[n]) for n in ('parser','normalization','taxonomy')],[4*(i+1),7*(i+1),7*(i+1)])
            if i==0:
                first=after['finished'][0]
                with f.open() as s:
                    self.assertEqual(s.active_pin(),first['pin']);self.assertEqual(self.controller(s).tick(self.decide)['receipt'],after)
                    f.upload(s,f.frames(self.names[1])+f.frames('sister-'+uid()))
        self.assertEqual(after['phase'],'completed');first,second=after['finished'];self.assertEqual(second['previous_pin'],first['pin'])
        with f.open() as s:
            c=self.controller(s);self.assertEqual(c.tick(self.decide)['receipt'],after)
            self.assertEqual(s.active_pin(),second['pin']);self.assertEqual(len(s.bundles.evidence(second['pin'])['examples']),28)
            prior=FamilyPublication(s).status(first['family'])['receipt'];last=FamilyPublication(s).status(second['family'])['receipt']
            self.assertEqual(len(last['assembly']['rule_refs']),6);self.assertTrue(set(map(content_digest,prior['assembly']['closure']))<=set(map(content_digest,last['assembly']['closure'])))
            for name in self.names:
                raw=canonical_json({'family':name,'timestamp':'2026-09-11T12:00:00+02:00','user':'new-'+uid(),'op':'read','object':'new-'+uid(),'bytes':'77','nonce':'new-'+uid()}).decode()
                norm=expected_normalization(_decode(raw,f.policy)[2]['captures'],self.policy['catalog']);exp=expected_full(norm,expected_taxonomy(norm,self.policy['catalog']));out=s.ingest(uid(),0,raw)
                self.assertEqual(out['outcome'],'complete');history=s.flow.history(s.scope,out['observation_id']);self.assertEqual(history[0]['event']['core'],exp['core']);self.assertEqual(history[0]['event']['modules'],exp['modules'])
            with s.session.atomic() as db:self.assertEqual(db.execute('SELECT count(*) FROM f04_call').fetchone()[0],8)
            self.assertEqual([len(self.calls[n]) for n in ('parser','normalization','taxonomy')],[8,14,14]);self.assertTrue(all(name.encode() not in canonical_json(c.status()) for name in self.names))
    def test_revocation_prevents_all_dispatch(self):
        with self.f.open() as s:
            c=self.controller(s);c.approve(*wire(self.policy),authorize=True);c.revoke(authorize=True)
            self.assertEqual(c.tick(self.decide)['receipt']['phase'],'revoked');self.assertEqual(sum(map(len,self.calls.values())),0);self.assertEqual(s.active_pin(),self.f.pin)
    def test_scratch_loss_is_not_redispatched(self):
        f=self.f
        with f.open() as s:
            self.controller(s).approve(*wire(self.policy),authorize=True)
            f.upload(s,f.frames(self.names[0])+f.frames('sister-'+uid()))
        for _ in range(8):
            with f.open() as s:
                c=self.controller(s);r=c.tick(self.decide)['receipt']
                if r['phase']=='scratch':break
        else:self.fail('scratch phase not reached')
        with f.open() as s:
            def lose(owner,view):
                self.assertEqual(owner,'normalization');self.calls[owner].append(view['task_id']);raise Lost()
            with self.assertRaises(Lost):self.controller(s).tick(lose)
        with f.open() as s:
            c=self.controller(s);self.assertEqual(c.status()['receipt']['phase'],'scratch_started')
            self.assertEqual(c.tick(self.decide)['receipt']['phase'],'needs_reconcile')
            self.assertEqual(c.tick(self.decide)['receipt']['phase'],'needs_reconcile')
            self.assertEqual([len(self.calls[n]) for n in ('parser','normalization','taxonomy')],[4,1,0]);self.assertEqual(s.active_pin(),f.pin)
            self.assertFalse((s.root/'research'/'knowledge.db').exists())
    def test_expired_or_incomplete_owner_policy_never_dispatches(self):
        with self.f.open() as s:
            c=self.controller(s)
            with self.assertRaises(LearningError):c.approve(*wire({**self.policy,'unused_captures':['detail']}),authorize=True)
            self.assertIsNone(c.status()['receipt'])
            c.approve(*wire(self.policy),authorize=True)
            with mock.patch('ares_core.stand_family_controller.now',return_value=self.policy['expires_at_epoch']+1):
                out=c.tick(self.decide);self.assertEqual(out['receipt']['phase'],'expired');self.assertEqual(out['authority'],'none')
            self.assertEqual(sum(map(len,self.calls.values())),0);self.assertEqual(s.active_pin(),self.f.pin)
    def test_actual_shared_quota_exhaustion_stops_without_source_publication(self):
        f=self.f;p={**self.policy,'shared_quota':{**self.policy['shared_quota'],'max_calls':1}}
        with f.open() as s:
            self.controller(s).approve(*wire(p),authorize=True);f.upload(s,f.frames(self.names[0])+f.frames('sister-'+uid()))
        for _ in range(8):
            with f.open() as s:
                c=self.controller(s);r=c.tick(self.decide)['receipt']
                if r['phase'] in ('blocked','needs_reconcile'):break
        else:self.fail('quota did not stop the controller')
        with f.open() as s:
            c=self.controller(s);self.assertEqual(c.tick(self.decide)['receipt'],r)
            self.assertEqual([len(self.calls[n]) for n in ('parser','normalization','taxonomy')],[1,0,0]);self.assertEqual(s.active_pin(),f.pin)
            self.assertFalse((s.root/'research'/'knowledge.db').exists())
            with s.session.atomic() as db:self.assertEqual(db.execute("SELECT count(*) FROM f04_call WHERE state='settled'").fetchone()[0],1)
