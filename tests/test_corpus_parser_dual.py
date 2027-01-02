"""Dual-corpus isolation and real parser-only lifecycle on synthetic Cisco shapes."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from ares_core.contracts import canonical_json,digest_bytes
from ares_core.corpus_parser_rounds import Corpus,Proposal,ReplayError,sha
from ares_core.corpus_benchmark import CISCO,Record
from ares_core.domains import SOURCE,baseline_record
from ares_core.f07_pilot import runtime_binary
from ares_core.runtime_stand import RuntimeStand
from test_runtime_stand import provision
AVAILABLE=all(importlib.util.find_spec(x) is not None for x in ('ares_core.stand_parser_round','ares_core.cisco_teaching_projection'))
if AVAILABLE:
    from ares_core.stand_parser_round import ParserRound,POLICY
    from ares_core.cisco_teaching_projection import FORMAT as PF,generate,write_output,shape
    from ares_core.corpus_parser_dual import FORMAT_CONTROLS,read_projected,read_controls,run_dual_rounds
SALT=b'synthetic-test-salt-not-owner-secret'
def fixture(v,n,*,control=False):
    tag='OWNER' if control else 'ORIGINAL'
    vals={'pri':'132','event_time':'Feb 12 2023 13:00:30','host':f'203.0.113.{n}','severity':'4','protocol':'tcp',
          'src_zone':f'{tag}-src-{n}','src_ip':f'192.0.2.{n}','src_port':str(40000+n),
          'dst_zone':f'{tag}-dst-{n}','dst_ip':f'198.51.100.{n}','dst_port':'443','acl':f'{tag}-acl-{n}'}
    if v=='ASA':vals.update(hash1='0x1234abcd',hash2='0x0')
    tail=' [{hash1}, {hash2}]' if v=='ASA' else ''
    raw=('<{pri}>{event_time} {host} : %'+v+'-{severity}-106023: Deny {protocol} src {src_zone}:{src_ip}/{src_port} dst {dst_zone}:{dst_ip}/{dst_port} by access-group "{acl}"'+tail).format(**vals)
    caps={k:{'state':'present','path':'template:'+k,'value':value} for k,value in vals.items()}
    return raw,caps
def control(v,n,category='positive'):
    raw,caps=fixture(v,n,control=True);return {'id':f'control.{v.lower()}.{n}','category':category,'raw':raw,
        'expected':{'outcome':'unique_match','captures':caps,'residual':''}}
def negative(name,value,*,cross=False):
    return {'id':name,'category':'negative','raw':value,'expected':{'outcome':'candidate_rejected' if cross else 'unknown_format','captures':None,'residual':value}}
def rule_for(v):
    parts=[('<','pri','uint',1),('>','event_time','words',4),(' ','host','ipv4',1),(' : %'+v+'-','severity','uint',1),
           ('-106023: Deny ','protocol','token',1),(' src ','src_zone','token',1),(':','src_ip','ipv4',1),('/','src_port','uint',1),
           (' dst ','dst_zone','token',1),(':','dst_ip','ipv4',1),('/','dst_port','uint',1),(' by access-group "','acl','token',1)]
    if v=='ASA':parts.extend([('" [','hash1','hex',1),(', ','hash2','hex',1)])
    return {'codec':'literal-template','max_bytes':4096,'discriminators':[],
            'captures':[{'name':k,'key':k,'required':True} for _,k,_,_ in parts],
            'template':{'parts':[{'literal':x,'key':k,'mode':m,'words':w} for x,k,m,w in parts],'suffix':']' if v=='ASA' else '"'}}
def private_file(path,body):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'wb') as f:f.write(body)
    return sha(body)

@unittest.skipUnless(AVAILABLE and runtime_binary(),'requires projection, parser overlay and actual Rust')
class DualCorpusTests(unittest.TestCase):
    def test_exact_dual_rounds_no_raw_intake_or_model_exposure(self):
        frames=[fixture(v,n)[0].encode() for v in ('ASA','PIX') for n in range(1,41)]+[baseline_record().encode()]
        data=b'\n'.join(frames)+b'\n'
        corpus=Corpus.from_bytes(data,source=SOURCE,expected_sha256=sha(data),salt=SALT,synthetic=True)
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);projection_root=root/'projection'
            rows=[Record(CISCO,r.line,r.raw,r.prior_exposure,r.block_size) for r in corpus.records]
            values,counts=generate(rows,list(corpus.lanes),SALT)
            m={'format':PF,'corpus_commit':None,'source':corpus.manifest['filename'],'source_blob':None,
               'source_sha256':corpus.manifest['sha256'],'split':corpus.manifest['partition'],'classification':'generated_synthetic_fixture_candidates',
               'owner_egress_approval':False,'original_values_or_row_mapping_emitted':False,'report':counts}
            write_output(projection_root,values,m)
            pd=sha((projection_root/'manifest.json').read_bytes())
            with self.assertRaisesRegex(ReplayError,'projection_manifest_digest'):
                read_projected(projection_root,corpus,expected_sha256='0'*64,authorize=True)
            generated=read_projected(projection_root,corpus,expected_sha256=pd,authorize=True)
            # Even a new self-consistent manifest/byte SHA cannot label original
            # input as synthetic: the approved projection must reproduce exactly.
            first_family=next(iter(values))
            forged={k:list(v) for k,v in values.items()}
            forged[first_family][0]=next(x for x in frames[:-1] if shape(x)[0]==first_family)
            badroot=root/'forged';write_output(badroot,forged,m)
            with self.assertRaisesRegex(ReplayError,'projection_file_count_or_reproduction'):
                read_projected(badroot,corpus,expected_sha256=sha((badroot/'manifest.json').read_bytes()),authorize=True)
            control_map={}
            for v,other in (('ASA','PIX'),('PIX','ASA')):
                family=v.lower()+'-106023-ports-host'
                control_map[family]={'validation':[control(v,100),control(v,101,'boundary'),
                    negative('cross',fixture(other,102,control=True)[0],cross=True),
                    negative('trailing',fixture(v,103,control=True)[0]+' EXTRA')],
                    'blind':[control(v,110),control(v,111,'boundary'),
                    negative('blind-cross',fixture(other,112,control=True)[0],cross=True),
                    negative('blind-invalid',fixture(v,113,control=True)[0]+' EXTRA')]}
            body=canonical_json({'format':FORMAT_CONTROLS,'projection_sha256':pd,'families':control_map})
            cp=root/'controls.json';cd=private_file(cp,body)
            controls=read_controls(cp,corpus,generated,expected_sha256=cd,authorize=True)
            with RuntimeStand.create(root/'stand',SOURCE,demo_profile=True,runtime_binary=runtime_binary()) as s:
                baseline,_=provision(s);service=ParserRound(s);calls=[];receipts=[];expires=int(time.time())+600
                def propose(req):
                    self.assertTrue(all(x.encode() not in set(frames) for x in req.samples))
                    self.assertTrue(all(x.encode() in generated.files[req.family] for x in req.samples))
                    obs=req.representative_observation_id;f=s.feedback(obs,1);v=req.family.split('-')[0].upper();doc=control_map[req.family]
                    p={'format':POLICY,'scope':s.scope,'source':s.source,'operator_id':s.operator_id,'classification':'synthetic_fixture',
                       'previous_pin':req.pin,'representative':{'observation_id':obs,'attempt':1,'input_sha256':digest_bytes(req.samples[0].encode()),'feedback_ref':f['feedback_ref']},
                       'rule_id':'synthetic.'+req.family,'training':list(req.samples),'controls':doc['validation'],'blind_controls':doc['blind'],
                       'owner_contract':{'capture_meanings':{x['key']:'lexical field' for x in rule_for(v)['template']['parts']},'goal':'full record consumption'},
                       'budget':{'model_calls':8,'tool_calls':16,'max_steps':16,'max_input_tokens':65536,'max_output_tokens':2048,'context_results':16,
                                 'context_evidence':32,'max_corrections':1,'lease_seconds':300},
                       'shared_quota':{'max_concurrent':1,'max_calls':8,'max_input_tokens':8*65536,'max_output_tokens':8*2048,'max_cost':{'currency':'USD','amount':'0'}},
                       'expires_at_epoch':expires}
                    def decide(view):
                        encoded=canonical_json(view);self.assertNotIn(b'ORIGINAL-',encoded)
                        self.assertTrue(all(canonical_json(x['raw']) not in encoded for lane in doc.values() for x in lane))
                        calls.append(view['task_id']);h=view['history']
                        if not h:return {'action':'tool','tool_id':'parser.probe','args':{'sample':0}}
                        if h[-1]['tool_id']=='parser.probe':
                            sample=h[-1]['observation']['material']['sample']
                            self.assertEqual(shape(sample.encode())[0],req.family)
                            return {'action':'propose','tool_id':'parser.draft','args':{'slot':0},'rule':rule_for(v)}
                        if h[-1]['tool_id']=='parser.draft':return {'action':'tool','tool_id':'parser.evaluate','args':{'target':'draft','slot':0}}
                        self.assertTrue(h[-1]['observation']['data']['passed']);return {'action':'finish','slot':0}
                    b=canonical_json(p);rid=service.approve(b,sha(b),authorize=True)['receipt']['round_id']
                    self.assertEqual(service.prepare(rid,authorize=True)['receipt']['state'],'prepared')
                    result=service.run(rid,decide,authorize=True)['receipt'];self.assertEqual(result['state'],'staged',result)
                    return Proposal(service.candidate_rules(rid),rid)
                def activate(p,expected):
                    self.assertEqual(service.active_parser_pin(),expected)
                    self.assertEqual(service.publish(p.token,authorize=True)['receipt']['state'],'assembled')
                    result=service.activate(p.token,authorize=True);self.assertEqual(result['receipt']['state'],'active')
                    receipts.append(result['receipt']);return result['active_pin']
                result=run_dual_rounds(s,corpus,generated,controls,parser_port=service,max_rounds=3,batch_rows=8,
                                       max_training_per_family=2,propose=propose,activate=activate,authorize=True)
                self.assertEqual(result['stop_reason'],'all_rows_unique_match_observed',result)
                self.assertEqual(len(result['rounds']),3);self.assertEqual(len(receipts),2);self.assertEqual(len(calls),8)
                self.assertEqual(result['rounds'][-1]['raw_measurement']['outcomes']['unique_match'],len(frames))
                self.assertEqual(result['raw_corpus_rows_ingested'],0);self.assertEqual(s.active_pin(),baseline)
                self.assertEqual(s.status()['runtime']['accepted'],4) # synthetic projection only
                self.assertNotIn('ORIGINAL-',json.dumps(result))
