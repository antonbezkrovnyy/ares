"""Deterministic complete acceptance partition and no-skip receipt contract."""
from collections import Counter
import contextlib
import io
import json
import unittest
from unittest import mock
from ares_core import acceptance


def cases(module, n, *, skipped=False):
    def run(self):
        if skipped:self.skipTest('synthetic skip')
    cls=type('Fixture',(unittest.TestCase,),{'__module__':module,**{f'test_{i}':run for i in range(n)}})
    return [cls(f'test_{i}') for i in range(n)]


class PartitionTests(unittest.TestCase):
    def test_exact_union_no_id_overlap_module_affinity_and_duplicates(self):
        a=cases('alpha',7);b=cases('beta',4);c=cases('gamma',3);d=cases('delta',2);e=cases('epsilon',1)
        # Exact imported-class duplicate removed; no unique case is lost.
        duplicate=type(a[0])('test_0');rows=[*a,*b,*c,*d,*e,duplicate]
        suites=unittest.TestSuite([unittest.TestSuite(rows[:8]),unittest.TestSuite(rows[8:])])
        plan,shards=acceptance.partition(suites,3)
        self.assertEqual(plan['discovered_total'],18);self.assertEqual(plan['total'],17);self.assertEqual(plan['unique_ids'],17);self.assertEqual(plan['duplicate_occurrences'],1)
        self.assertEqual(set(t.id() for t in rows),{t.id() for s in shards for t in s});self.assertTrue(all(n==1 for n in Counter(t.id() for s in shards for t in s).values()));seen=set();modules=set()
        for shard in shards:
            ids={t.id() for t in shard};m={type(t).__module__ for t in shard};self.assertFalse(seen&ids);self.assertFalse(modules&m);seen|=ids;modules|=m
            self.assertEqual([t.id() for t in shard],list(dict.fromkeys(t.id() for t in rows if type(t).__module__ in m)))
        self.assertEqual(plan,acceptance.partition(suites,3)[0]);self.assertEqual(sum(r['count'] for r in plan['shards']),17)
        self.assertLessEqual(max(r['count'] for r in plan['shards'])-min(r['count'] for r in plan['shards']),len(a)+1)
    def test_ambiguous_duplicate_not_silently_removed(self):
        a=cases('alpha',1);b=cases('alpha',1);c=cases('beta',1)
        with self.assertRaisesRegex(ValueError,'ambiguous_duplicate_test_id'):
            acceptance.partition(unittest.TestSuite(a+b+c),2)
    def test_bad_shard_count_rejected(self):
        suite=unittest.TestSuite(cases('a',1)+cases('b',1))
        for count in (0,1,3,True):
            with self.assertRaises(ValueError):acceptance.partition(suite,count)
    def test_successful_report_and_skip_refusal(self):
        for skipped in (False,True):
            rows=cases('a',2,skipped=skipped)+cases('b',1)
            with mock.patch.object(unittest.TestLoader,'discover',return_value=unittest.TestSuite(rows)),contextlib.redirect_stdout(io.StringIO()) as out,contextlib.redirect_stderr(io.StringIO()):
                result=acceptance.main(['--shard-count','2','--shard-index','0'])
            if skipped:
                self.assertEqual(result,1);self.assertNotIn(acceptance.REPORT_PREFIX,out.getvalue())
            else:
                self.assertEqual(result,0);report=json.loads(out.getvalue().split(acceptance.REPORT_PREFIX,1)[1]);self.assertEqual(report['planned'],report['tests_run']);self.assertEqual(report['skipped'],0);self.assertEqual(report['shard_counts'],[2,1]);self.assertEqual(report['total'],3)
    def test_default_and_explicit_pattern_count_unchanged(self):
        rows=cases('a',2)+cases('b',1)
        with mock.patch.object(unittest.TestLoader,'discover',return_value=unittest.TestSuite(rows)) as discover,contextlib.redirect_stdout(io.StringIO()) as out,contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(acceptance.main(['--pattern','exact.py','--expect-count','3']),0)
        discover.assert_called_once_with('tests',pattern='exact.py');self.assertNotIn(acceptance.REPORT_PREFIX,out.getvalue())

    def test_explicit_class_split_preserves_count(self):
        a=cases('alpha',2);b=cases('beta',1);b[0].__class__.__name__='OtherFixture'
        with mock.patch.object(unittest.TestLoader,'discover',return_value=unittest.TestSuite(a+b)),contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(acceptance.main(['--pattern','extended.py','--class','OtherFixture','--expect-count','1']),0)

    def test_historical_weight_balancing_and_new_module_fallback(self):
        rows=cases('alpha',1)+cases('beta',5)+cases('gamma',2)+cases('delta',2)
        timing={'format':'ares.acceptance.historical-timing/1','fallback_per_case_ms':10,'modules':{'alpha':{'cases':1,'duration_ms':100},'beta':{'cases':5,'duration_ms':5},'gamma':{'cases':1,'duration_ms':20}}}
        p,shards=acceptance.partition(unittest.TestSuite(rows),2,timing=timing)
        self.assertIsNotNone(p['timing_digest']);self.assertEqual(sum(r['estimated_ms'] for r in p['shards']),165)
        self.assertEqual(p['shards'][0]['modules'],['alpha']);self.assertEqual(set(p['shards'][1]['modules']),{'beta','gamma','delta'})
        self.assertEqual({t.id() for t in rows},{t.id() for s in shards for t in s})
