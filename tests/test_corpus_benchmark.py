"""Synthetic-only unit tests; owner corpus never becomes test input or fixture."""
from collections import Counter
from pathlib import Path
import unittest
from unittest.mock import patch

from ares_core.corpus_benchmark import (
    Record, CorpusBenchmarkError, group_split, partition_counts, synthetic_controls,
    read_corpus, native_matches_reference, summary, digest_id, SOURCE,
)
from ares_core.asa106100_multimodule_fixture import owner_multimodule_rules
from ares_core.compiler import compile_bundle, validate_bundle_examples


SALT=b'synthetic-test-salt-not-owner-secret'


class CorpusBenchmarkTests(unittest.TestCase):
    def test_exact_duplicates_and_prior_exposure_force_connected_group_to_train(self):
        rows=[Record('one.log',1,b'repeat',True,4),Record('one.log',4,b'near',False,4),
              Record('two.log',25,b'repeat',False,4),Record('two.log',28,b'related',False,4),
              Record('two.log',32,b'unrelated',False,4)]
        split,stats=group_split(rows,SALT)
        self.assertEqual(split[:4],['train']*4)
        self.assertEqual(stats['forced_train_records'],4)
        self.assertEqual(stats['global_unique_exact'],4)
        self.assertEqual(stats['exact_duplicate_cross_split'],0)
        self.assertEqual(group_split(rows,SALT),(split,stats))
        self.assertNotIn('repeat',str(stats))
        reverse,again=group_split(rows[::-1],SALT)
        self.assertEqual(reverse[::-1],split)
        self.assertEqual(again,stats)

    def test_audit_serials_stay_together_and_salt_is_stable(self):
        rows=[Record('audit.log',1,b'type=A msg=audit(171.01:12): A',True),
              Record('audit.log',123,b'type=B msg=audit(171.01:12): B'),
              Record('audit.log',124,b'type=B msg=audit(171.02:13): C')]
        split,stats=group_split(rows,SALT)
        self.assertEqual(split[:2],['train','train'])
        self.assertEqual(stats['groups'],2)
        for bad in (b'',b'123',b'x'*257,'plaintext'):
            with self.assertRaisesRegex(CorpusBenchmarkError,'corpus.split_salt'):
                group_split(rows,bad)

    def test_missing_partition_explicit_never_reseeded(self):
        rows=[Record('small.log',1,b'test',True,4),Record('small.log',2,b'near',False,4)]
        split,_=group_split(rows,SALT);inv={'small.log':{}}
        partition_counts(rows,split,inv)
        self.assertEqual(inv['small.log']['split_records'],{'train':2,'control':0,'holdout':0})
        self.assertFalse(inv['small.log']['eligible_three_way'])

    def test_blob_or_exact_sha_mismatch_stops_before_raw_use(self):
        with patch('ares_core.corpus_benchmark.git',return_value=b'wrong-blob'):
            with self.assertRaisesRegex(CorpusBenchmarkError,'corpus.blob_mismatch'):
                read_corpus(Path('.'))
        from ares_core.corpus_benchmark import CORPUS
        with patch('ares_core.corpus_benchmark.git',side_effect=[CORPUS[0][1].encode(),b'wrong-bytes\n']):
            with self.assertRaisesRegex(CorpusBenchmarkError,'corpus.content_mismatch'):
                read_corpus(Path('.'))

    def test_independent_synthetic_controls_compile_and_no_unattested_timestamp(self):
        scope={k:digest_id(k.encode()) for k in ('installation_id','tenant_id','environment_id')}
        controls=synthetic_controls(scope)
        self.assertEqual(Counter(x['category'] for x in controls),{'positive':1,'boundary':1,'negative':5})
        self.assertTrue(all(x['source']==SOURCE for x in controls))
        bundle=compile_bundle(owner_multimodule_rules('+00:00'),controls)
        self.assertTrue(validate_bundle_examples(bundle,controls)['passed'])
        from ares_core.domains.rules import DomainError
        with self.assertRaises(DomainError):compile_bundle(owner_multimodule_rules(None),controls)

    def test_native_reference_parity_requires_exact_bundle_and_all_remaining_fields(self):
        ref={'outcome':'complete','diagnostics':[],'event':{'core':{'class':'test'},'lineage':{'field':{'capture':'x'}}}}
        native={**ref,'event':{**ref['event'],'bundle_id':'expected'}}
        self.assertTrue(native_matches_reference(native,ref,'expected'))
        self.assertFalse(native_matches_reference(native,ref,'different'))
        self.assertFalse(native_matches_reference(ref,ref,'expected'))
        bad={**native,'event':{**native['event'],'lineage':{}}}
        self.assertFalse(native_matches_reference(bad,ref,'expected'))
        failed={'outcome':'unknown_format','diagnostics':['parser.no_match'],'event':None}
        self.assertTrue(native_matches_reference(failed,failed,'expected'))
        stats=summary([ref,failed],['holdout','train'])
        self.assertEqual(stats['complete'],1);self.assertEqual(stats['unique_parsed'],1)
        self.assertNotIn('lineage',str(stats))


if __name__=='__main__':unittest.main()
