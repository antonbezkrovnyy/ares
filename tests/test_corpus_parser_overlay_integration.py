"""Actual two-stage synthetic corpus replay via owner-reviewed parser overlay."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import time
import unittest
from ares_core.contracts import canonical_json,digest_bytes
from ares_core.corpus_parser_rounds import Corpus,Proposal,run_rounds,sha
from ares_core.domains import SOURCE,baseline_record
from ares_core.f07_pilot import runtime_binary
from ares_core.runtime_stand import RuntimeStand
from test_runtime_stand import provision
HAS_OVERLAY=importlib.util.find_spec('ares_core.stand_parser_round') is not None
if HAS_OVERLAY:
    from ares_core.stand_parser_round import ParserRound,POLICY

def raw(code,n):return f'%ASA-6-{code}: status online host router-{n}'

def positive(code,n,category='positive'):
    return {'id':f'control.{code}.{n}','category':category,'raw':raw(code,n),
            'expected':{'outcome':'unique_match','captures':{'host':{'state':'present','path':'template:host','value':'router-'+str(n)}},'residual':''}}

def negative(name,value,*,cross=False):
    return {'id':name,'category':'negative','raw':value,
            'expected':{'outcome':'candidate_rejected' if cross else 'unknown_format','captures':None,'residual':value}}

@unittest.skipUnless(HAS_OVERLAY and runtime_binary(),'requires separate parser-only lifecycle and actual Rust')
class CorpusOverlayIntegrationTests(unittest.TestCase):
    def test_two_actual_validated_parser_activations_no_rust_rebuild_or_f07_change(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)/'stand';bin=runtime_binary()
            with RuntimeStand.create(root,SOURCE,demo_profile=True,runtime_binary=bin) as s:
                baseline,_=provision(s)
                service=ParserRound(s);old=service.active_parser_pin();binary=s.runtime_sha256
                frames=[raw(code,n).encode() for code in (199001,199002) for n in range(1,41)]
                frames.extend((frames[0],baseline_record().encode()))
                data=b'\n'.join(frames)+b'\n'
                corpus=Corpus.from_bytes(data,source=SOURCE,expected_sha256=sha(data),
                                         salt=b'synthetic-test-salt-not-owner-secret',synthetic=True)
                hidden={r.raw for r,lane in zip(corpus.records,corpus.lanes) if lane!='train'}
                calls=[];receipts=[];expires=int(time.time())+600
                def propose(req):
                    code=int(req.family.split('.')[1]);other=199002 if code==199001 else 199001
                    obs=req.representative_observation_id;f=s.feedback(obs,1)
                    controls=[positive(code,100),positive(code,101,'boundary'),
                              negative('cross',raw(other,102),cross=True),
                              negative('trailing',raw(code,103)+' extra')]
                    blind=[positive(code,110),positive(code,111,'boundary'),
                           negative('blind-cross',raw(other,112),cross=True),
                           negative('blind-invalid',raw(code,113)+' extra')]
                    p={'format':POLICY,'scope':s.scope,'source':s.source,'operator_id':s.operator_id,
                       'classification':'synthetic_fixture','previous_pin':req.pin,'representative':{
                           'observation_id':obs,'attempt':1,'input_sha256':digest_bytes(req.samples[0].encode()),'feedback_ref':f['feedback_ref']},
                       'rule_id':'synthetic.asa.'+str(code),'training':list(req.samples),'controls':controls,'blind_controls':blind,
                       'owner_contract':{'capture_meanings':{'host':'token'},'goal':'full record consumption'},
                       'budget':{'model_calls':8,'tool_calls':16,'max_steps':16,'max_input_tokens':65536,'max_output_tokens':2048,
                                 'context_results':16,'context_evidence':32,'max_corrections':1,'lease_seconds':300},
                       'shared_quota':{'max_concurrent':1,'max_calls':8,'max_input_tokens':8*65536,
                                       'max_output_tokens':8*2048,'max_cost':{'currency':'USD','amount':'0'}},
                       'expires_at_epoch':expires}
                    def decide(view):
                        encoded=canonical_json(view)
                        self.assertTrue(all(canonical_json(x.decode()) not in encoded for x in hidden))
                        self.assertTrue(all(canonical_json(x['raw']) not in encoded for x in controls+blind))
                        calls.append(view['task_id']);h=view['history']
                        if not h:return {'action':'tool','tool_id':'parser.probe','args':{'sample':0}}
                        if h[-1]['tool_id']=='parser.probe':
                            material=h[-1]['observation']['material'];sample=material['sample']
                            literal,_,host=sample.rpartition(' ')
                            self.assertTrue(host.startswith('router-'))
                            rule={'codec':'literal-template','max_bytes':4096,'discriminators':[],
                                  'captures':[{'name':'host','key':'host','required':True}],
                                  'template':{'parts':[{'literal':literal+' ','key':'host','mode':'token','words':1}],'suffix':''}}
                            return {'action':'propose','tool_id':'parser.draft','args':{'slot':0},'rule':rule}
                        if h[-1]['tool_id']=='parser.draft':return {'action':'tool','tool_id':'parser.evaluate','args':{'target':'draft','slot':0}}
                        self.assertTrue(h[-1]['observation']['data']['passed']);return {'action':'finish','slot':0}
                    b=canonical_json(p)
                    rid=service.approve(b,hashlib.sha256(b).hexdigest(),authorize=True)['receipt']['round_id']
                    self.assertEqual(service.prepare(rid,authorize=True)['receipt']['state'],'prepared')
                    result=service.run(rid,decide,authorize=True)['receipt'];self.assertEqual(result['state'],'staged',result)
                    return Proposal(service.candidate_rules(rid),rid)
                def activate(p,expected):
                    self.assertEqual(service.active_parser_pin(),expected)
                    result=service.publish(p.token,authorize=True)['receipt'];self.assertEqual(result['state'],'assembled',result)
                    result=service.activate(p.token,authorize=True)
                    self.assertEqual(result['receipt']['state'],'active',result)
                    self.assertEqual(result['f07_active_pin'],baseline)
                    receipts.append(result['receipt']);return result['active_pin']
                result=run_rounds(s,corpus,max_rounds=3,batch_rows=8,max_training_per_family=2,
                                  negative_controls=(b'unrelated benign synthetic log',raw(199001,200).encode()+b' extra',
                                                     raw(199002,200).encode()+b' extra'),
                                  propose=propose,activate=activate,parser_port=service,authorize=True)
                self.assertEqual(result['stop_reason'],'all_rows_unique_match_observed',result)
                self.assertEqual(len(result['rounds']),3);self.assertEqual(len(receipts),2)
                self.assertEqual(result['rounds'][0]['measurement']['outcomes']['unique_match'],1)
                self.assertEqual(result['rounds'][-1]['measurement']['outcomes']['unique_match'],len(frames))
                self.assertEqual(result['rounds'][-1]['measurement']['unique_outcomes']['unique_match'],len(set(frames)))
                self.assertEqual(s.runtime_sha256,binary);self.assertEqual(s.active_pin(),baseline)
                self.assertEqual(service.active_parser_pin()['baseline_pin'],baseline)
                self.assertNotEqual(service.active_parser_pin(),old);final=service.active_parser_pin()
                self.assertEqual(len(calls),8);self.assertNotIn('router-',json.dumps(result))
                self.assertEqual(s.status()['runtime']['accepted'],4) # bounded training only, not holdout
                # Full F07 still cannot parse this event: only overlay changed.
                out=s.ingest('7f1bc037-3c88-4cd7-97d9-341547de0203',0,raw(199001,900))
                self.assertEqual(out['outcome'],'unknown_format')
            with RuntimeStand.open(root,runtime_binary=bin) as s:
                service=ParserRound(s)
                self.assertEqual(service.active_parser_pin(),final)
                self.assertEqual(s.active_pin(),baseline)
                again=run_rounds(s,corpus,max_rounds=1,batch_rows=8,max_training_per_family=1,
                                 negative_controls=(),parser_port=service,authorize=True)
                self.assertEqual(again['stop_reason'],'all_rows_unique_match_observed')
