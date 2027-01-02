"""Actual synthetic unknown family -> parser -> semantic evidence -> K04/F07 proof."""
import json
from unittest import TestCase,skipUnless
from ares_core.contracts import canonical_json,content_digest,digest_bytes
from ares_core.f07_pilot import runtime_binary
from ares_core.stand_family_evidence import FamilyEvidenceJournal,_lane,QUOTAS
from ares_core.stand_family_parser import FamilyParserBridge
from ares_core.stand_family_semantic import FamilySemanticEvidence,POLICY
from ares_core.stand_family_semantic_fixture import run_semantic_fixture
import test_stand_family_evidence as fixture
from test_stand_family_evidence import uid,wire


@skipUnless(runtime_binary(),'actual native Rust required')
class FamilySemanticTests(TestCase):
    setUp=fixture.FamilyEvidenceTests.setUp;open=fixture.FamilyEvidenceTests.open;approve=fixture.FamilyEvidenceTests.approve;upload=fixture.FamilyEvidenceTests.upload
    def budget(self):
        return {'model_calls':12,'tool_calls':16,'max_steps':24,'max_input_tokens':65536,'max_output_tokens':2048,
                'context_results':16,'context_evidence':32,'max_corrections':1,'lease_seconds':300}
    def frames(self,family,*,include_norm_negative=True):
        rows=[];i=0
        for lane in ('training','validation','blind'):
            for variant in ('success','boundary','norm-negative','tax-negative'):
                if variant=='norm-negative' and not include_norm_negative:continue
                while True:
                    i+=1
                    obj={'family':family,'timestamp':'2026-09-11T12:00:00+02:00','user':'actor-'+family+'-'+str(i),
                         'op':'list' if variant=='tax-negative' else 'read','object':'object-'+family+'-'+str(i),
                         'bytes':'bad' if variant=='norm-negative' else '0' if variant=='boundary' else '17',
                         'nonce':'nonce-'+family+'-'+str(i)}
                    if variant!='boundary':obj['detail']='optional-detail'
                    raw=canonical_json(obj).decode()
                    if _lane(self.policy,digest_bytes(raw.encode()))==lane:break
                rows.append(raw)
        return rows
    def parser_script(self,view):
        self.parser_calls.append(view['task_id']);h=view['history']
        if not h:return {'action':'tool','tool_id':'parser.probe','args':{'sample':0}}
        if h[-1]['tool_id']=='parser.probe':
            m=h[-1]['observation']['material'];sample=json.loads(m['sample']);contract=m['owner_contract'];d=contract['discriminator_key']
            fields=contract['required_fields']|contract['optional_fields']
            rule={'codec':'json-object','max_bytes':4096,'discriminators':[{'key':d,'value':sample[d]}],
                  'captures':[{'name':k,'key':k,'required':k in contract['required_fields']} for k in sorted(fields)]}
            return {'action':'propose','tool_id':'parser.draft','args':{'slot':0},'rule':rule}
        if h[-1]['tool_id']=='parser.draft':return {'action':'tool','tool_id':'parser.evaluate','args':{'target':'draft','slot':0}}
        self.assertTrue(h[-1]['observation']['data']['passed'])
        return {'action':'finish','slot':0}
    def prepare_family(self,*,include_norm_negative=True):
        family='event-'+uid();other='other-'+uid();self.parser_calls=[]
        self.policy['required_fields']={k:'string' for k in ('timestamp','user','op','object','bytes','nonce')}
        with self.open() as s:
            self.approve(s);f=FamilyEvidenceJournal(s);self.upload(s,self.frames(family,include_norm_negative=include_norm_negative)+self.frames(other,include_norm_negative=include_norm_negative))
            st=f.tick(limit=64);self.assertEqual(st['counters']['classified'],24 if include_norm_negative else 18,st)
            target=f._family(self.policy,content_digest(self.policy),self.pin,family);frozen=f.freeze(target,authorize=True);self.assertEqual(frozen['state'],'frozen',frozen)
            md=frozen['manifest_digest'];b=FamilyParserBridge(s);b.prepare(target,md,self.budget(),authorize=True)
            parser=b.run(target,md,self.parser_script,authorize=True);self.assertEqual(parser['receipt']['state'],'staged',parser)
            self.assertEqual(len(self.parser_calls),4);self.assertEqual(s.active_pin(),self.pin)
            return target,md,parser['receipt']['candidate_digest']
    def semantic_policy(self,target,md,candidate):
        def field(name,capture,typ,operation,unit=None,mapping=None):
            return {'name':name,'capture':capture,'type':typ,'operation':operation,'unit':unit,'required':True,'mapping':mapping or {}}
        catalogs={
            'capabilities':{'format':'ares.research.capability/1.0.0','family':'capabilities','fields':[
                field('event_time','timestamp','timestamp','utc-timestamp'),
                field('actor','user','string','nonempty-string'),
                field('action','op','string','enum',mapping={'read':'read','list':'list'}),
                field('document','object','string','nonempty-string'),
                field('size_bytes','bytes','integer','uint-bytes','bytes')]},
            'enum':{'format':'ares.research.dictionary/1.0.0','family':'enum','field':'action','mapping':{'read':'read','list':'list'}},
            'class':{'format':'ares.research.dictionary/1.0.0','family':'class','id':'document.read','version':'1.0.0','condition':{'field':'action','equals':'read'},
                     'roles':{'event_time':'event_time','action':'action','subject':'actor','object':'document'}},
            'module':{'format':'ares.research.dictionary/1.0.0','family':'module','id':'document','version':'1.0.0',
                      'fields':[{'name':'size','field':'size_bytes','type':'integer','unit':'bytes','required':True}]}
        }
        return {'format':POLICY,**{k:self.policy[k] for k in ('scope','source','operator_id')},'family':target,'manifest_digest':md,
                'parser_candidate_digest':candidate,'expires_at_epoch':self.policy['expires_at_epoch'],'catalog':catalogs,
                'unused_captures':['detail','nonce'],'quotas':dict.fromkeys(QUOTAS,1)}
    def test_owner_semantics_actual_downstream_and_native_gate(self):
        target,md,candidate=self.prepare_family();policy=self.semantic_policy(target,md,candidate)
        with self.open() as s:
            bridge=FamilySemanticEvidence(s)
            absent=bridge.prepare(target,md,authorize=True)
            self.assertEqual(absent['state'],'awaiting_authoritative_mapping')
            incomplete={**policy,'unused_captures':['detail']}
            self.assertEqual(bridge.prepare(target,md,*wire(incomplete),authorize=True)['state'],'awaiting_authoritative_mapping')
            receipt=bridge.prepare(target,md,*wire(policy),authorize=True)
            self.assertEqual((receipt['state'],receipt['rows']),('frozen',14),receipt);semantic_md=receipt['manifest_digest']
            with s.session.atomic() as db:
                row=db.execute('SELECT policy,manifest FROM stand_family_semantic').fetchone()
                self.assertNotIn('actor-event-',row[0]+row[1]);self.assertNotIn('object-event-',row[0]+row[1])
            self.assertFalse((s.root/'research'/'knowledge.db').exists())
        calls={o:[] for o in ('normalization','taxonomy')}
        with self.open() as s:
            bridge=FamilySemanticEvidence(s)
            self.assertEqual(bridge.prepare(target,md,*wire(policy),authorize=True)['manifest_digest'],semantic_md)
            frozen=bridge.materialize(target,semantic_md,authorize=True)
            withheld={o:[json.loads(x['raw'])['object'] for lane in ('validation','blind') for x in frozen['lanes'][o][lane]]
                      for o in calls}
            for owner in calls:
                self.assertEqual({x['category'] for x in frozen['lanes'][owner]['validation']},{'positive','boundary','negative'})
                self.assertEqual({x['category'] for x in frozen['lanes'][owner]['blind']},{'positive','boundary','negative'})
            def decide(owner,view):
                # Existing model-facing tools supply the scope-pinned source
                # and owner catalog; exact held-out expectations are absent.
                encoded=canonical_json(view)
                self.assertTrue(all(x.encode() not in encoded for x in withheld[owner]))
                calls[owner].append(view['task_id']);h=view['history']
                def tool(n,**args):return {'action':'tool','tool_id':owner+'.'+n,'args':args}
                if not h:return tool('inspect')
                last=h[-1]['tool_id'].split('.')[-1]
                if last=='inspect':return tool('catalog')
                if last=='catalog':
                    observed=h[-2]['observation']['material'];catalog=h[-1]['observation']['material']['contracts']
                    self.assertTrue(observed['training'])
                    if owner=='normalization':
                        self.assertTrue({f['capture'] for f in catalog['capabilities']['fields']}<={f['name'] for f in observed['source_rule']['captures']})
                        rule={'fields':[{k:f[k] for k in ('name','capture','operation','unit','required')}|{'mapping':[{'key':k,'value':v} for k,v in f['mapping'].items()]} for f in catalog['capabilities']['fields']]}
                    else:
                        cls,mod=catalog['class'],catalog['module']
                        self.assertTrue(set(cls['roles'].values())<={f['name'] for f in observed['source_rule']['fields']})
                        rule={'class_id':cls['id'],'class_version':cls['version'],'condition':cls['condition'],'core':cls['roles'],
                              'module':{k:mod[k] for k in ('id','version','fields')}}
                    return {'action':'propose','tool_id':owner+'.draft','args':{'slot':0},'rule':rule}
                if last=='draft':return tool('preview',slot=0)
                if last=='preview':return tool('test',slot=0)
                if last=='test':
                    self.assertTrue(h[-1]['observation']['data']['passed'])
                    return tool('stage',slot=0)
                self.assertEqual(last,'stage')
                return {'action':'finish','slot':0}
            artifacts=[]
            result=run_semantic_fixture(bridge,target,semantic_md,self.folder/'semantic-scratch',decide,
                                        {o:self.budget() for o in calls},authorize=True,candidate_sink=artifacts.append)
            self.assertEqual(len(artifacts),1);handoff=artifacts[0]
            self.assertEqual(handoff['semantic_manifest_digest'],semantic_md)
            self.assertEqual(handoff['previous_pin'],self.pin)
            self.assertEqual(handoff['normalization_digest'],content_digest(handoff['normalization_rule']))
            self.assertEqual(handoff['taxonomy_digest'],content_digest(handoff['taxonomy_rule']))
            self.assertEqual(handoff['native_gate']['bundle_id'],result['native_gate']['bundle_id'])
            self.assertNotIn('sandbox_dependencies',handoff)
            self.assertNotIn('actor-event-',json.dumps(handoff))
            self.assertNotIn('object-event-',json.dumps(handoff))
            self.assertEqual(result['state'],'verified_scratch_only',result)
            self.assertEqual([len(calls[o]) for o in calls],[7,7])
            self.assertTrue(all(result['owners'][o]['validation'] and result['owners'][o]['blind'] for o in calls))
            self.assertTrue(result['native_gate']['passed']);self.assertEqual(result['native_gate']['new_rows'],8);self.assertEqual(result['native_gate']['rows'],len(frozen['baseline_examples'])+8)
            self.assertFalse(result['taxonomy_published']);self.assertFalse(result['production_publication']);self.assertFalse(result['activation'])
            self.assertEqual(result['external_model_calls'],0);self.assertEqual(s.active_pin(),self.pin)
            self.assertFalse((s.root/'research'/'knowledge.db').exists())

    def test_missing_independent_semantic_negative_defers_without_guessing(self):
        target,md,candidate=self.prepare_family(include_norm_negative=False)
        policy=self.semantic_policy(target,md,candidate)
        with self.open() as s:
            bridge=FamilySemanticEvidence(s)
            result=bridge.prepare(target,md,*wire(policy),authorize=True)
            self.assertEqual(result['state'],'awaiting_evidence',result)
            self.assertIn('normalization.validation_negative',result['missing_roles'])
            self.assertIn('normalization.blind_negative',result['missing_roles'])
            with s.session.atomic() as db:
                self.assertEqual(db.execute('SELECT count(*) FROM stand_family_semantic').fetchone()[0],0)
            self.assertFalse((s.root/'research'/'knowledge.db').exists())

    def test_revoked_parent_policy_prevents_sandbox_or_script(self):
        from ares_core.stand_learning import LearningError
        target,md,candidate=self.prepare_family();policy=self.semantic_policy(target,md,candidate)
        root=self.folder/'not-created'
        with self.open() as s:
            bridge=FamilySemanticEvidence(s);receipt=bridge.prepare(target,md,*wire(policy),authorize=True)
            FamilyEvidenceJournal(s).revoke(authorize=True)
            def unexpected(*_):self.fail('script must not run')
            with self.assertRaises(LearningError):
                run_semantic_fixture(bridge,target,receipt['manifest_digest'],root,unexpected,{o:self.budget() for o in ('normalization','taxonomy')},authorize=True)
            self.assertFalse(root.exists())
            self.assertEqual(s.active_pin(),self.pin)
