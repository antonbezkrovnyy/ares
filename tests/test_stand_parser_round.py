"""Parser-only Cisco-shaped synthetic rounds using real F03, K01 and Rust IR."""
import re
from unittest import TestCase,skipUnless,mock
from ares_core.contracts import canonical_json,content_digest,digest_bytes
from ares_core.f07_pilot import runtime_binary
from ares_core.stand_parser_round import ParserRound,POLICY
from ares_core.stand_learning import LearningError
from ares_core.stand_research import StandResearch
import test_stand_family_evidence as fixture
from test_stand_family_evidence import uid,wire
class Lost(BaseException):pass

@skipUnless(runtime_binary(),'actual native Rust required')
class ParserRoundTests(TestCase):
    setUp=fixture.FamilyEvidenceTests.setUp;open=fixture.FamilyEvidenceTests.open;upload=fixture.FamilyEvidenceTests.upload
    def row(self,code,idx,category='positive'):
        prefix='%ASA-4-106023: Deny tcp' if code==106023 else '%ASA-6-106100: Permit udp'
        values={'src_ip':f'192.0.2.{idx}','dst_ip':f'198.51.100.{idx}','count':str(idx),'label':'owner-'+str(idx)}
        raw=f"{prefix} src {values['src_ip']} dst {values['dst_ip']} count {values['count']} label {values['label']} end"
        return {'id':f'c.{code}.{idx}','category':category,'raw':raw,'expected':{'outcome':'unique_match','captures':{k:{'state':'present','path':'template:'+k,'value':v} for k,v in values.items()},'residual':''}}
    def negative(self,id,raw,*,cross=False):return {'id':id,'category':'negative','raw':raw,'expected':{'outcome':'candidate_rejected' if cross else 'unknown_format','captures':None,'residual':raw}}
    def plan(self,s,code,other,*,bad_blind=False,training_index=11):
        train=self.row(code,training_index)['raw'];upload=self.upload(s,[train]);oid=upload['rows'][0]['observation_id'];s.collect();f=s.feedback(oid,1)
        controls=[self.row(code,12),self.row(code,13,'boundary'),self.negative('cross',self.row(other,50)['raw'],cross=True),self.negative('trailing',self.row(code,14)['raw']+' junk')]
        blind=[self.row(code,21),self.row(code,22,'boundary'),self.negative('blind-cross',self.row(other,51)['raw'],cross=True),self.negative('invalid',self.row(code,23)['raw'].replace('count 23','count bad'))]
        if bad_blind:blind[0]['expected']['captures']['count']['value']='999'
        return {'format':POLICY,'scope':s.scope,'source':s.source,'operator_id':s.operator_id,'classification':'synthetic_fixture','previous_pin':ParserRound(s).active_parser_pin(),'representative':{'observation_id':oid,'attempt':1,'input_sha256':digest_bytes(train.encode()),'feedback_ref':f['feedback_ref']},'rule_id':'synthetic.asa.'+str(code),'training':[train],'controls':controls,'blind_controls':blind,'owner_contract':{'capture_meanings':{'src_ip':'IPv4','dst_ip':'IPv4','count':'unsigned integer','label':'token'},'goal':'full record consumption'},'budget':{'model_calls':8,'tool_calls':16,'max_steps':16,'max_input_tokens':65536,'max_output_tokens':2048,'context_results':16,'context_evidence':32,'max_corrections':1,'lease_seconds':300},'shared_quota':{'max_concurrent':1,'max_calls':8,'max_input_tokens':8*65536,'max_output_tokens':8*2048,'max_cost':{'currency':'USD','amount':'0'}},'expires_at_epoch':self.policy_['expires_at_epoch']}
    def peer(self,p,calls):
        def decide(view):
            encoded=canonical_json(view)
            self.assertTrue(all(canonical_json(x['raw']) not in encoded for x in p['controls']+p['blind_controls']))
            calls.append(view['task_id']);h=view['history']
            if not h:return {'action':'tool','tool_id':'parser.probe','args':{'sample':0}}
            if h[-1]['tool_id']=='parser.probe':
                material=h[-1]['observation']['material'];raw=material['sample'];keys=material['owner_contract']['capture_meanings']
                m=re.fullmatch(r'(.+? src )(\S+)( dst )(\S+)( count )(\d+)( label )(\S+)( end)',raw);self.assertIsNotNone(m)
                parts=[{'literal':m.group(i),'key':k,'mode':mode,'words':1} for i,k,mode in zip((1,3,5,7),('src_ip','dst_ip','count','label'),('ipv4','ipv4','uint','token'))]
                self.assertEqual(set(keys),{x['key'] for x in parts})
                rule={'codec':'literal-template','max_bytes':4096,'discriminators':[],'captures':[{'name':x['key'],'key':x['key'],'required':True} for x in parts],'template':{'parts':parts,'suffix':m.group(9)}}
                return {'action':'propose','tool_id':'parser.draft','args':{'slot':0},'rule':rule}
            if h[-1]['tool_id']=='parser.draft':return {'action':'tool','tool_id':'parser.evaluate','args':{'target':'draft','slot':0}}
            self.assertTrue(h[-1]['observation']['data']['passed']);return {'action':'finish','slot':0}
        return decide
    def test_two_parser_only_rounds_prior_controls_and_native_readback(self):
        self.policy_=self.policy;calls=[];done=[]
        with self.open() as s:old_pin=ParserRound(s).active_parser_pin()
        for i,(code,other) in enumerate(((106023,106100),(106100,106023))):
            with self.open() as s:
                service=ParserRound(s);p=self.plan(s,code,other)
                with self.assertRaises(LearningError):service.approve(*wire(p),authorize=False)
                a=service.approve(*wire(p),authorize=True)['receipt'];rid=a['round_id'];self.assertEqual(a['state'],'approved')
                service.prepare(rid,authorize=True)
            with self.open() as s:
                service=ParserRound(s);r=service.run(rid,self.peer(p,calls),authorize=True)['receipt'];self.assertEqual(r['state'],'staged',r)
                self.assertEqual(r['proof']['prior_parser_controls']['rows'],8*i);self.assertTrue(r['proof']['passed']);self.assertEqual(service.active_parser_pin(),old_pin);self.assertEqual(s.active_pin(),self.pin)
                # Simulate lost publication acknowledgement after actual source
                # K01 and independent merged F07 admission.
                original=service._save
                def lose(p_,v,**kw):
                    if kw.get('state')=='assembled':raise Lost()
                    return original(p_,v,**kw)
                with mock.patch.object(service,'_save',side_effect=lose),self.assertRaises(Lost):service.publish(rid,authorize=True)
                self.assertEqual(service.active_parser_pin(),old_pin);self.assertEqual(s.active_pin(),self.pin)
            with self.open() as s:
                service=ParserRound(s);r=service.publish(rid,authorize=True)['receipt'];self.assertEqual(r['state'],'assembled',r);self.assertEqual(service.active_parser_pin(),old_pin);self.assertEqual(s.active_pin(),self.pin)
                if done:self.assertTrue(set(map(content_digest,done[-1]['assembly']['closure']))<=set(map(content_digest,r['assembly']['closure'])))
                self.assertEqual(len(r['assembly']['rule_refs']),i+1)
                original=service._save
                def lose(p_,v,**kw):
                    if kw.get('state')=='active':raise Lost()
                    return original(p_,v,**kw)
                with mock.patch.object(service,'_save',side_effect=lose),self.assertRaises(Lost):service.activate(rid,authorize=True)
                self.assertNotEqual(service.active_parser_pin(),old_pin);self.assertEqual(s.active_pin(),self.pin)
            with self.open() as s:
                service=ParserRound(s);r=service.activate(rid,authorize=True)['receipt'];self.assertEqual(r['state'],'active');old_pin=service.active_parser_pin();done.append(r)
                self.assertEqual(service.run(rid,self.peer(p,calls),authorize=True)['receipt'],r)
                self.assertNotEqual(s.feedback(p['representative']['observation_id'],1)['status'],'resolved')
                self.assertEqual(s.observation(p['representative']['observation_id'])['attempt'],1)
        with self.open() as s:
            service=ParserRound(s);wanted=[self.row(106023,99),self.row(106100,98),self.negative('unknown','unrecognized synthetic syslog')]
            result=service.parse_active([{'scope':s.scope,'source':s.source,'observation_id':uid(),'raw':x['raw']} for x in wanted]);self.assertEqual(result['pin'],old_pin)
            self.assertEqual([x['outcome'] for x in result['rows']],['unique_match','unique_match','unknown_format'])
            for want,got in zip(wanted[:2],result['rows']):self.assertEqual(got['captures'],want['expected']['captures'])
            # Full F07 pipeline remains on the original baseline pin;
            # parser-only overlay must not shadow normal ingress.
            out=s.ingest(uid(),0,wanted[0]['raw']);self.assertEqual(out['outcome'],'unknown_format');self.assertEqual(s.active_pin(),self.pin)
            with StandResearch(s) as svc:
                for r in done:self.assertEqual(svc.reader.head('rule',r['release_ref']['id'],domain='parser'),r['release_ref'])
            with s.session.atomic() as db:self.assertEqual(db.execute('SELECT count(*) FROM f04_call').fetchone()[0],8)
            self.assertEqual(len(calls),8)
    def test_wrong_independent_blind_is_blocked_without_source_k01(self):
        self.policy_=self.policy;calls=[]
        with self.open() as s:
            service=ParserRound(s);p=self.plan(s,106023,106100,bad_blind=True);rid=service.approve(*wire(p),authorize=True)['receipt']['round_id'];service.prepare(rid,authorize=True)
            r=service.run(rid,self.peer(p,calls),authorize=True)['receipt'];self.assertEqual(r['state'],'blocked',r);self.assertFalse(r['proof']['blind']['native_passed'])
            self.assertEqual(service.publish(rid,authorize=True)['receipt'],r);self.assertEqual(service.activate(rid,authorize=True)['receipt'],r);self.assertEqual(s.active_pin(),self.pin)
            self.assertFalse((s.root/'research'/'knowledge.db').exists());self.assertEqual(len(calls),4)

    def test_two_independent_staged_candidates_reuse_latest(self):
        self.policy_=self.policy;calls=[]
        with self.open() as s:
            service=ParserRound(s);plans=[self.plan(s,106023,106100),self.plan(s,106023,106100,training_index=31)]
            plans[1]['rule_id']='synthetic.duplicate.asa'
            ids=[]
            for plan in plans:
                rid=service.approve(*wire(plan),authorize=True)['receipt']['round_id'];ids.append(rid);service.prepare(rid,authorize=True)
                self.assertEqual(service.run(rid,self.peer(plan,calls),authorize=True)['receipt']['state'],'staged')
            first=service.publish(ids[0],authorize=True)['receipt'];self.assertEqual(first['state'],'assembled')
            self.assertEqual(service.publish(ids[1],authorize=True)['receipt']['state'],'staged')
            self.assertEqual(service.activate(ids[0],authorize=True)['receipt']['state'],'active');pin=service.active_parser_pin()
        with self.open() as s:
            service=ParserRound(s);r=service.publish(ids[1],authorize=True)['receipt'];self.assertEqual(r['state'],'reused',r)
            self.assertEqual(r['reuse']['release_ref'],first['release_ref']);self.assertEqual(service.active_parser_pin(),pin)
            with StandResearch(s) as svc:self.assertIsNone(svc.reader.head('rule',plans[1]['rule_id'],domain='parser'))
            self.assertEqual(service.publish(ids[1],authorize=True)['receipt'],r)
            self.assertEqual(service.activate(ids[1],authorize=True)['receipt'],r)
            self.assertEqual(service.run(ids[1],self.peer(plans[1],calls),authorize=True)['receipt'],r)
            self.assertEqual(len(calls),8)
    def test_two_independent_staged_candidates_rebase_distinct_formats(self):
        self.policy_=self.policy;calls=[]
        with self.open() as s:
            service=ParserRound(s);plans=[self.plan(s,106023,106100),self.plan(s,106100,106023)];ids=[]
            for plan in plans:
                rid=service.approve(*wire(plan),authorize=True)['receipt']['round_id'];ids.append(rid);service.prepare(rid,authorize=True)
                self.assertEqual(service.run(rid,self.peer(plan,calls),authorize=True)['receipt']['state'],'staged')
            self.assertEqual(service.publish(ids[0],authorize=True)['receipt']['state'],'assembled')
            self.assertEqual(service.activate(ids[0],authorize=True)['receipt']['state'],'active');pin=service.active_parser_pin()
        with self.open() as s:
            service=ParserRound(s);r=service.publish(ids[1],authorize=True)['receipt'];self.assertEqual(r['state'],'assembled',r)
            self.assertEqual(r['assembly']['previous_pin'],pin)
            self.assertEqual(r['publication_basis']['proof']['prior_parser_controls']['rows'],8)
            self.assertEqual(service.activate(ids[1],authorize=True)['receipt']['state'],'active')
            self.assertEqual(len(calls),8)
            rows=[self.row(106023,99),self.row(106100,98)]
            out=service.parse_active([{'scope':s.scope,'source':s.source,'observation_id':uid(),'raw':x['raw']} for x in rows])['rows']
            self.assertEqual([x['captures'] for x in out],[x['expected']['captures'] for x in rows])
    def test_incompatible_staged_candidate_blocked_at_latest_pin(self):
        self.policy_=self.policy;calls=[]
        with self.open() as s:
            service=ParserRound(s);plans=[self.plan(s,106023,106100),self.plan(s,106023,106100,training_index=31)]
            second=plans[1];second['rule_id']='synthetic.conflicting.asa';second['owner_contract']['capture_meanings']['other_count']=second['owner_contract']['capture_meanings'].pop('count')
            for row in second['controls']+second['blind_controls']:
                caps=row['expected']['captures']
                if caps: caps['other_count']={**caps.pop('count'),'path':'template:other_count'}
            def competing(view):
                # Same full-consumption syntax, different independently asserted capture schema.
                altered=__import__('copy').deepcopy(view)
                for history in altered['history']:
                    if history['tool_id']=='parser.probe':
                        keys=history['observation']['material']['owner_contract']['capture_meanings'];keys['count']=keys.pop('other_count')
                decision=self.peer(plans[0],calls)(altered)
                if decision.get('action')=='propose':
                    for c in decision['rule']['captures']:
                        if c['key']=='count':c.update(name='other_count',key='other_count')
                    for part in decision['rule']['template']['parts']:
                        if part['key']=='count':part['key']='other_count'
                return decision
            ids=[]
            for idx,plan in enumerate(plans):
                rid=service.approve(*wire(plan),authorize=True)['receipt']['round_id'];ids.append(rid);service.prepare(rid,authorize=True)
                self.assertEqual(service.run(rid,self.peer(plan,calls) if idx==0 else competing,authorize=True)['receipt']['state'],'staged')
            self.assertEqual(service.publish(ids[0],authorize=True)['receipt']['state'],'assembled')
            self.assertEqual(service.activate(ids[0],authorize=True)['receipt']['state'],'active');pin=service.active_parser_pin()
            r=service.publish(ids[1],authorize=True)['receipt'];self.assertEqual(r['state'],'blocked',r);self.assertEqual(r['reason'],'parser_round_competing_semantics')
            self.assertEqual(service.active_parser_pin(),pin)
            with StandResearch(s) as svc:self.assertIsNone(svc.reader.head('rule',second['rule_id'],domain='parser'))
