"""Actual native preview and F07/K06 queue; synthetic Cisco-shaped events only."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ares_core.contracts import canonical_json
from ares_core.corpus_parser_rounds import Corpus,Proposal,ReplayError,run_rounds,read_cisco,sha
from ares_core.corpus_benchmark import CORPUS
from ares_core.domains import SOURCE,baseline_record
from ares_core.f07_pilot import runtime_binary,RustRuntime
from ares_core.runtime_stand import RuntimeStand
from test_runtime_stand import provision

SALT=b'synthetic-test-salt-not-owner-secret'
def raw(n):return f'%ASA-6-199001: status online host router-{n}'.encode()
NEG=b'%ASA-6-199999: unrelated control'

def make_corpus():
    rows=[raw(i) for i in range(40)]+[raw(0),baseline_record().encode()]
    data=b'\n'.join(rows)+b'\n'
    return Corpus.from_bytes(data,source=SOURCE,expected_sha256=sha(data),salt=SALT,synthetic=True)

def candidate(stand,*,broad=False):
    old=stand.bundles.rules(stand.active_pin())
    rule={'format':'ares.parser/1.0.0','id':'synthetic.asa.status','version':'1.0.0',
          'source':SOURCE,'capture_schema':'1.0.0','codec':'literal-template','max_bytes':4096,
          'discriminators':{},'captures':[{'name':'host','key':'host','required':True}],
          'template':{'parts':[{'literal':'%ASA-6-199001: status online host ','key':'host','mode':'token','words':1}],'suffix':''}}
    if broad:
        rule['template']={'parts':[{'literal':'%ASA-6-','key':'host','mode':'words','words':5}],'suffix':''}
    return Proposal({**old,'parsers':[*old['parsers'],rule]},'test-only-fixture')

class CorpusManifestTests(unittest.TestCase):
    def test_exact_pinned_object_and_digest_refusal(self):
        with patch('ares_core.corpus_parser_rounds.git',return_value=b'wrong-blob'):
            with self.assertRaisesRegex(ReplayError,'corpus_blob'):read_cisco(Path('.'),source=SOURCE,salt=SALT,authorize=True)
        with patch('ares_core.corpus_parser_rounds.git',side_effect=[CORPUS[0][1].encode(),b'bad\n']):
            with self.assertRaisesRegex(ReplayError,'corpus_digest_or_framing'):read_cisco(Path('.'),source=SOURCE,salt=SALT,authorize=True)
        with self.assertRaisesRegex(ReplayError,'corpus_approval'):read_cisco(Path('.'),source=SOURCE,salt=SALT,authorize=False)

@unittest.skipUnless(runtime_binary(),'requires actual Rust')
class CorpusRoundTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.s=RuntimeStand.create(Path(tmp.name)/'stand',SOURCE,demo_profile=True,runtime_binary=runtime_binary())
        self.addCleanup(self.s.close)
        self.pin,self.examples=provision(self.s);self.corpus=make_corpus()
    def run_rounds(self,**kw):
        return run_rounds(self.s,self.corpus,max_rounds=2,batch_rows=8,max_training_per_family=2,
                          negative_controls=(NEG,),authorize=True,**kw)
    def test_measurement_actual_all_rows_and_no_raw_report(self):
        r=self.run_rounds();m=r['rounds'][0]['measurement']
        self.assertEqual((m['records'],m['unique_exact']),(42,41))
        self.assertEqual(m['outcomes'],{'unique_match':1,'unknown_format':41,'ambiguous_parser':0,'parser_error':0})
        self.assertEqual(m['unique_outcomes']['unknown_format'],40)
        self.assertEqual(m['unknown_families']['asa.199001']['records'],41)
        self.assertEqual(r['stop_reason'],'measurement_only')
        self.assertNotIn('router-',json.dumps(r));self.assertNotIn(baseline_record(),json.dumps(r))
        self.assertEqual(self.s.status()['runtime']['accepted'],0)
    def test_actual_deduplicated_training_queue_and_stable_repeat(self):
        requests=[]
        def propose(req):requests.append(req);return None
        for _ in range(2):
            r=self.run_rounds(propose=propose,activate=lambda *_:self.fail('activation without candidate'))
            self.assertEqual(r['stop_reason'],'no_candidate_progress')
            self.assertEqual(r['rounds'][0]['learning']['unique_training_queued'],2)
        self.assertEqual(requests[0].sample_observation_ids,requests[1].sample_observation_ids)
        teach={r.raw.decode() for r,s in zip(self.corpus.records,self.corpus.lanes) if s=='train'}
        held={r.raw.decode() for r,s in zip(self.corpus.records,self.corpus.lanes) if s!='train'}
        self.assertTrue(set(requests[0].samples)<=teach);self.assertFalse(set(requests[0].samples)&held)
        for oid in requests[0].sample_observation_ids:
            self.assertEqual(self.s.observation(oid)['outcome'],'unknown_format')
            self.assertEqual(self.s.feedback(oid,1)['owner_domain'],'parser')
        self.assertEqual(self.s.status()['runtime']['accepted'],2)
        self.assertEqual(self.s.active_pin(),self.pin)
    def test_independent_negative_rejects_candidate_before_activation(self):
        # Deliberately use a too-broad literal rule matching this exact
        # unrelated family owner control; no validation or activation effect.
        wrong=NEG.replace(b'199999',b'199001')
        # Control is not any training row and deliberately malformed relative
        # to intended exact target. Broad candidate accepts it where it should not.
        p=candidate(self.s);p.rules['parsers'][-1]['template']['parts'][0]['literal']='%ASA-6-199001: '
        p.rules['parsers'][-1]['template']['parts'][0]['mode']='words'
        p.rules['parsers'][-1]['template']['parts'][0]['words']=2
        r=run_rounds(self.s,self.corpus,max_rounds=2,batch_rows=8,max_training_per_family=2,
                     negative_controls=(wrong,),propose=lambda req:p,
                     activate=lambda *_:self.fail('negative violation reached activation'),authorize=True)
        self.assertEqual(r['stop_reason'],'candidate_regression_or_negative')
        self.assertFalse(r['rounds'][0]['learning']['negative_checks_passed'])
        self.assertEqual(self.s.active_pin(),self.pin)
    def test_exact_prep_gate_cannot_activate_ordinary_f07_pointer(self):
        # Even a well-shaped candidate must not alter the full F07 pin.
        with self.assertRaisesRegex(ReplayError,'parser_overlay_required'):
            self.run_rounds(propose=lambda req:candidate(self.s),
                            activate=lambda *_:self.fail('ordinary F07 activation'))
        self.assertEqual(self.s.active_pin(),self.pin)
    def test_manifest_tamper_and_training_negative_overlap_fail_closed(self):
        self.corpus.manifest['records']=0
        with self.assertRaisesRegex(ReplayError,'manifest_integrity'):self.run_rounds()
        self.corpus=make_corpus();train=next(r.raw for r,s in zip(self.corpus.records,self.corpus.lanes) if s=='train')
        with self.assertRaisesRegex(ReplayError,'negative_control_exposure'):
            run_rounds(self.s,self.corpus,max_rounds=2,batch_rows=8,max_training_per_family=2,
                       negative_controls=(train,),propose=lambda _:None,activate=lambda *_:None,authorize=True)
        self.assertEqual(self.s.status()['runtime']['accepted'],0)
