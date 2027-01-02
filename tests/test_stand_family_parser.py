import json
from unittest import TestCase,skipUnless,mock
from ares_core.contracts import canonical_json,content_digest,digest_bytes
from ares_core.f07_pilot import runtime_binary,RustRuntime
from ares_core.compiler import compile_parser_preview
from ares_core.stand_family_evidence import FamilyEvidenceJournal,_lane,_decode
from ares_core.stand_family_parser import FamilyParserBridge
from ares_core.stand_learning import LearningError
import test_stand_family_evidence as fixture
from test_stand_family_evidence import uid
class Lost(BaseException):pass
@skipUnless(runtime_binary(),'actual native Rust required')
class FamilyParserTests(TestCase):
    setUp=fixture.FamilyEvidenceTests.setUp;open=fixture.FamilyEvidenceTests.open;approve=fixture.FamilyEvidenceTests.approve;upload=fixture.FamilyEvidenceTests.upload
    def generate(self,family,*,long_blind=False):
        rows=[];i=0
        for lane in ('training','validation','blind'):
            for boundary in (False,True):
                while True:
                    obj={'family':family,'reading':i,'marker':'common-marker','nonce':'nonce.'+family+'.'+f'{i:08d}'+('x'*256 if long_blind and lane=='blind' else '')};i+=1
                    if not boundary:obj['detail']=None if lane=='blind' else 'detail'
                    raw=canonical_json(obj).decode()
                    if _lane(self.policy,digest_bytes(raw.encode()))==lane:break
                rows.append(raw)
        return rows
    def frozen(self,*,long_blind=False):
        self.policy['required_fields']['nonce']='string';family='new-'+uid();other='other-'+uid()
        with self.open() as s:
            self.approve(s);j=FamilyEvidenceJournal(s);self.upload(s,self.generate(family,long_blind=long_blind)+self.generate(other,long_blind=long_blind));j.tick(limit=64)
            target=j._family(self.policy,content_digest(self.policy),self.pin,family);frozen=j.freeze(target,authorize=True);self.assertEqual(frozen['state'],'frozen',frozen)
            md=frozen['manifest_digest'];material=j.materialize(target,md,authorize=True)
        return family,target,md,material
    def budget(self):return {'model_calls':12,'tool_calls':16,'max_steps':16,'max_input_tokens':65536,'max_output_tokens':2048,'context_results':16,'context_evidence':32,'max_corrections':1,'lease_seconds':300}
    def peer(self,material,calls):
        withheld_nonces=[json.loads(r['raw'])['nonce'] for r in material['controls']+material['blind_controls']]
        def decide(view):
            encoded=canonical_json(view)
            self.assertTrue(all(n.encode() not in encoded for n in withheld_nonces),'withheld sample nonce leaked')
            calls.append(view['task_id']);h=view['history']
            def tool(name,**args):return {'action':'tool','tool_id':'parser.'+name,'args':args}
            if not h:return tool('probe',sample=0)
            probe=next(x for x in h if x.get('tool_id')=='parser.probe')['observation']['material']
            obj=json.loads(probe['sample']);contract=probe['owner_contract'];family_key=contract['discriminator_key'];req=contract['required_fields'];opt=contract['optional_fields']
            def propose(broad):
                # Broad valid JSON candidate uses shared observed lexical key as discrimination and captures actual family instead.
                disc=next(k for k in sorted(req) if k!='nonce' and type(obj[k]) is str) if broad else family_key
                keys=(set(req)|set(opt)|{family_key})-{disc}
                rule={'codec':'json-object','max_bytes':4096,'discriminators':[{'key':disc,'value':obj[disc]}],'captures':[{'name':k,'key':k,'required':k in req or k==family_key} for k in sorted(keys)]}
                return {'action':'propose','tool_id':'parser.draft' if broad else 'parser.repair','args':{'slot':0} if broad else {'slot':1,'base':0},'rule':rule}
            last=h[-1]['tool_id']
            if last=='parser.probe':return propose(True)
            if last=='parser.draft':return tool('evaluate',target='draft',slot=0)
            if last=='parser.repair':return tool('evaluate',target='draft',slot=1)
            if last=='parser.evaluate':
                data=h[-1]['observation']['data']
                if h[-1]['args']['slot']==0:
                    self.assertFalse(data['negative']);self.assertFalse(data['passed']);return propose(False)
                self.assertTrue(data['negative']);self.assertTrue(data['passed']);return {'action':'finish','slot':1}
            raise AssertionError('unexpected scripted step')
        return decide
    def test_dynamic_family_actual_f03_peer_repair_native_blind(self):
        family,target,md,material=self.frozen();calls=[];budget=self.budget()
        with self.open() as s:
            b=FamilyParserBridge(s);self.assertIsNone(b.status(target)['receipt'])
            with self.assertRaises(LearningError):b.prepare(target,md,budget,authorize=False)
            prepared=b.prepare(target,md,budget,authorize=True);r=prepared['receipt'];self.assertEqual(r['state'],'prepared',r);tid=r['task_id'];self.assertEqual(s.session.get_task(tid)['state'],'REQUESTED');self.assertEqual(calls,[])
            self.assertEqual(s.active_pin(),self.pin)
        with self.open() as s:
            b=FamilyParserBridge(s);self.assertEqual(b.prepare(target,md,budget,authorize=True)['receipt']['task_id'],tid)
            with self.assertRaises(LearningError):b.run(target,md,self.peer(material,calls),authorize=False)
            final=b.run(target,md,self.peer(material,calls),authorize=True);r=final['receipt'];self.assertEqual(r['state'],'staged',r);self.assertEqual(set(calls),{tid});self.assertEqual(len(calls),6)
            self.assertTrue(r['proof']['passed']);self.assertTrue(r['proof']['blind']['native_passed']);self.assertTrue(r['proof']['peer_regression_passed'])
            evaluations=[x['data'] for x in r['trace']['tools'] if x['tool']=='parser.evaluate'];self.assertEqual([x['negative'] for x in evaluations],[False,True]);self.assertEqual(s.session.get_task(tid)['state'],'SUCCEEDED')
            self.assertFalse(final['publication_authority']);self.assertFalse(final['activation_authority']);self.assertFalse(final['semantic_authority']);self.assertEqual(s.active_pin(),self.pin)
            self.assertEqual(r['trace']['scripted_calls'],6);self.assertEqual(final['external_model_calls'],0)
            self.assertFalse((s.root/'research'/'knowledge.db').exists())
            bind,data,peers,contract=b._frozen(target,md)
            self.assertEqual(s.observation(bind['representative']['observation_id'])['outcome'],'unknown_format')
            import sqlite3
            with sqlite3.connect(s.root/'family-parser-material.db') as db:
                grant=db.execute('SELECT active,binding FROM k05_grant WHERE task=?',(tid,)).fetchone()
                self.assertEqual(grant[0],0)
                self.assertIsNotNone(json.loads(grant[1])['available_until'])
            with b._domain(bind,data,peers,contract) as domain:
                rule=domain.rule_for_candidate(tid,r['candidate_ref'])
                broad=domain.rule_for_candidate(tid,domain.candidate_for_slot(tid,0))
            negative=next(c['raw'] for c in data['controls'] if c['category']=='negative')
            inputs=[{'raw':negative,'scope':s.scope,'source':s.source,'observation_id':uid()}]
            native=RustRuntime(s.runtime.binary,isolated_environment=True)
            self.assertEqual(native._call('parse-preview',compile_parser_preview([broad]),inputs)[0]['outcome'],'unique_match')
            self.assertEqual(native._call('parse-preview',compile_parser_preview([rule]),inputs)[0]['outcome'],'unknown_format')
            # Status is digest/aggregate-only even though existing private K03
            # stores retain the authorized teaching and draft material.
            encoded=canonical_json(final)
            self.assertNotIn(family.encode(),encoded)
            self.assertTrue(all(json.loads(raw)['nonce'].encode() not in encoded for raw in data['training']+[c['raw'] for c in data['controls']+data['blind_controls']]))
            later=canonical_json({'family':family,'reading':123456,'marker':'common-marker','nonce':'never-seen-'+uid()}).decode()
            self.assertNotIn(later,material['training']);expected=_decode(later,self.policy)[2]
            got=RustRuntime(s.runtime.binary,isolated_environment=True)._call('parse-preview',compile_parser_preview([*peers,rule]),[{'raw':later,'scope':s.scope,'source':s.source,'observation_id':uid()}])[0]
            self.assertEqual(got['outcome'],'unique_match');self.assertEqual(got['captures'],expected['captures']);self.assertEqual(s.active_pin(),self.pin)
        with self.open() as s:
            b=FamilyParserBridge(s);self.assertEqual(b.run(target,md,self.peer(material,calls),authorize=True)['receipt'],r);self.assertEqual(len(calls),6)
    def test_lost_prepare_receipt_reuses_exact_task_no_dispatch(self):
        _,target,md,material=self.frozen();budget=self.budget()
        with self.open() as s:
            b=FamilyParserBridge(s);original=b._save
            def lose(p,v,**kw):
                if kw.get('state')=='prepared':raise Lost()
                return original(p,v,**kw)
            with mock.patch.object(b,'_save',side_effect=lose),self.assertRaises(Lost):b.prepare(target,md,budget,authorize=True)
            with s.session.atomic() as db:task=db.execute('SELECT task FROM k06_work WHERE scope=?',(s.session.scope_key,)).fetchone()[0]
        with self.open() as s:
            b=FamilyParserBridge(s);got=b.prepare(target,md,budget,authorize=True);self.assertEqual(got['receipt']['task_id'],task)
            self.assertEqual(s.session.get_task(task)['state'],'REQUESTED');self.assertEqual(s.active_pin(),self.pin)
            with s.session.atomic() as db:
                table=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='f04_call'").fetchone();self.assertTrue(table is None or db.execute('SELECT count(*) FROM f04_call').fetchone()[0]==0)
    def test_lost_terminal_receipt_does_not_dispatch_again(self):
        _,target,md,material=self.frozen();calls=[]
        with self.open() as s:
            b=FamilyParserBridge(s);prepared=b.prepare(target,md,self.budget(),authorize=True);tid=prepared['receipt']['task_id']
            original=b._save
            def lose(p,v,**kw):
                if kw.get('state')=='staged':raise Lost()
                return original(p,v,**kw)
            with mock.patch.object(b,'_save',side_effect=lose),self.assertRaises(Lost):
                b.run(target,md,self.peer(material,calls),authorize=True)
            self.assertEqual(s.session.get_task(tid)['state'],'SUCCEEDED')
            self.assertEqual(len(calls),6)
        with self.open() as s:
            b=FamilyParserBridge(s);receipt=b.run(target,md,self.peer(material,calls),authorize=True)
            self.assertEqual(receipt['receipt']['state'],'started');self.assertTrue(receipt['reconciliation_required'])
            self.assertEqual(receipt['task_state'],'SUCCEEDED');self.assertEqual(len(calls),6)
            self.assertEqual(s.active_pin(),self.pin)
    def test_terminal_validation_pass_is_not_independent_blind_acceptance(self):
        _,target,md,material=self.frozen(long_blind=True);calls=[]
        def narrow_peer(view):
            calls.append(view['task_id']);h=view['history']
            if not h:return {'action':'tool','tool_id':'parser.probe','args':{'sample':0}}
            probed=h[0]['observation']['material'];sample=probed['sample'];obj=json.loads(sample);contract=probed['owner_contract']
            if len(h)==1:
                key=contract['discriminator_key'];required=contract['required_fields'];optional=contract['optional_fields']
                # This legitimate grammar is too narrowly sized from teaching
                # only. None of the actual longer blind values is supplied.
                rule={'codec':'json-object','max_bytes':len(sample.encode())+32,'discriminators':[{'key':key,'value':obj[key]}],
                      'captures':[{'name':k,'key':k,'required':k in required} for k in sorted(set(required)|set(optional))]}
                return {'action':'propose','tool_id':'parser.draft','args':{'slot':0},'rule':rule}
            if len(h)==2:return {'action':'tool','tool_id':'parser.evaluate','args':{'target':'draft','slot':0}}
            self.assertTrue(h[-1]['observation']['data']['passed'])
            return {'action':'finish','slot':0}
        with self.open() as s:
            b=FamilyParserBridge(s);b.prepare(target,md,self.budget(),authorize=True)
            result=b.run(target,md,narrow_peer,authorize=True);r=result['receipt']
            self.assertEqual(result['task_state'],'SUCCEEDED')
            self.assertEqual(r['state'],'blocked',r);self.assertEqual(r['reason'],'independent_parser_failed')
            self.assertTrue(r['proof']['validation']['owner_passed']);self.assertTrue(r['proof']['validation']['native_passed'])
            self.assertFalse(r['proof']['blind']['owner_passed']);self.assertFalse(r['proof']['blind']['native_passed']);self.assertFalse(r['proof']['passed'])
            self.assertEqual(len(calls),4);self.assertEqual(s.active_pin(),self.pin)
            self.assertEqual(b.run(target,md,narrow_peer,authorize=True)['receipt'],r);self.assertEqual(len(calls),4)

    def test_revoked_family_policy_prevents_script_dispatch(self):
        _,target,md,material=self.frozen();calls=[]
        with self.open() as s:
            b=FamilyParserBridge(s);prepared=b.prepare(target,md,self.budget(),authorize=True)
            FamilyEvidenceJournal(s).revoke(authorize=True)
            with self.assertRaisesRegex(LearningError,'family_policy_inactive'):
                b.run(target,md,self.peer(material,calls),authorize=True)
            self.assertEqual(b.status(target)['receipt'],prepared['receipt'])
            self.assertEqual(calls,[])
