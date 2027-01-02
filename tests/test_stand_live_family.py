"""Local family grouping on actual native synthetic-live intake; no publication/models."""
from copy import deepcopy
from unittest import TestCase,skipUnless
from unittest.mock import patch
import time,hashlib,hmac
from ares_core.contracts import canonical_json,content_digest
from ares_core.f07_pilot import runtime_binary
from ares_core.runtime_stand import RuntimeStand
from ares_core.runtime_ingress_stand import RuntimeIngressStand
from ares_core import runtime_live_origin as origin
from ares_core import stand_live_family as family
import test_stand_live_origin as fixture

def wire(p):
    data=canonical_json(p);return data,hashlib.sha256(data).hexdigest()
CLASSIFIER={'kind':'strict-json-v1','token_kind':'ascii_token','max_token_bytes':32,'discriminator_key':'family',
            'required_fields':{'message':'string'},'optional_fields':{'password':'string'}}

class ClassifierTests(TestCase):
    def test_strict_json_and_marker_fail_closed(self):
        self.assertEqual(family.classify('{"family":"alpha","message":"one"}',CLASSIFIER),('alpha',None))
        for raw in ('{"family":"alpha","family":"beta","message":"one"}','{"family":"alpha","message":1}',
                    '{"family":"alpha","message":"one","extra":false}','{"family":"alpha","message":NaN}'):
            self.assertEqual(family.classify(raw,CLASSIFIER),(None,'unsupported_schema'))
        self.assertEqual(family.classify('{"family":"sk-fakekey123","message":"one"}',CLASSIFIER),(None,'protected_blocked'))
        c={'kind':'literal-marker-token-v1','token_kind':'decimal','max_token_bytes':10,
           'marker':'%CODE=','terminator':' ','max_scan_bytes':128}
        self.assertEqual(family.classify('before %CODE=123 after',c),('123',None))
        self.assertEqual(family.classify('%CODE=1 %CODE=2 end',c),(None,'ambiguous'))
        self.assertEqual(family.classify('%CODE=no end',c),(None,'unsupported_schema'))

@skipUnless(runtime_binary(),'actual native runtime required')
class LiveFamilyTests(TestCase):
    def setUp(self):
        f=fixture.LiveOriginTests('test_native_http_origin_duplicate_revocation_never_fixture_relabel')
        f.setUp();self.addCleanup(f.doCleanups);self.f=f
        f.approve()
        self.policy={'format':family.POLICY,**{k:f.policy[k] for k in ('scope','source','operator_id','runtime_stream_id')},
            'origin_policy_digest':f.pd,'expires_at_epoch':int(time.time())+500,'local_classification_authorized':True,
            'classifier':CLASSIFIER,'max_decisions':10,'max_families':2,'protected_refs_authorized':True,
            'max_refs_per_family':1,'max_total_refs':2,'sample_max_age_seconds':10}

    def ingest(self,raws):
        f=self.f
        rows=[fixture.event(fixture.now(),r.encode()) for r in raws]
        with fixture.receiver(f.root,f.pd,'a'*64) as (port,logs):
            for r in rows:
                self.assertEqual(fixture.http(port,fixture.wire([r]),path='/v2/events')[0],200)
            self.assertEqual(fixture.http(port,fixture.wire([rows[0]]),path='/v2/events')[1]['duplicates'],1)
        return rows

    def journal(self):
        return RuntimeStand.open(self.f.root,runtime_binary=runtime_binary())

    def test_local_hmac_counts_ref_cap_dlp_restart_no_tasks(self):
        raw=['{"family":"family-alpha-private","message":"one"}',
             '{"family":"family-alpha-private","message":"two"}',
             '{"family":"family-beta-private","message":"two"}',
             '{"family":"family-alpha-private","message":"three","password":"synthetic-secret-value"}',
             '{"family":"family-gamma-private","message":"cap"}',
             '{"family":"bad","family":"dup","message":"bad"}']
        self.ingest(raw)
        with self.journal() as s:
            j=family.LiveFamilyJournal(s);self.assertFalse(j.status()['enabled'])
            with self.assertRaises(family.LiveFamilyError):j.install(*wire(self.policy),authorize=False)
            j.install(*wire(self.policy),authorize=True)
            out=j.tick(limit=16)
            self.assertEqual(out['family_count'],2,out)
            self.assertEqual(out['counts']['classified'],4,out)
            self.assertEqual(out['counts']['protected_blocked'],1,out)
            self.assertEqual(out['counts']['family_capacity'],1,out)
            self.assertEqual(out['counts']['sample_capacity'],1,out)
            self.assertEqual(out['counts']['unsupported_schema'],1,out)
            self.assertEqual(out['stored_refs'],2,out)
            with s.session.atomic() as db:
                rows=db.execute('SELECT family,pin_digest,occurrences FROM stand_live_family_group').fetchall()
                self.assertEqual(sorted(r['occurrences'] for r in rows),[1,3])
                self.assertTrue(all(len(r['family'])==64 for r in rows))
                refs=db.execute('SELECT * FROM stand_live_family_sample').fetchall()
                self.assertTrue(all(r['attempt']==1 and r['expires']<=int(time.time())+10 and len(r['origin_digest'])==64 for r in refs))
                self.assertEqual(db.execute("SELECT count(*) FROM f02_history WHERE kind='task'").fetchone()[0],0)
                data=str([tuple(x) for x in rows+refs])+str(out)
                for marker in ('family-alpha-private','family-beta-private','synthetic-secret-value'):self.assertNotIn(marker,data)
            self.assertFalse((s.root/'fixture-uploads.db').exists())
        with self.journal() as s:
            j=family.LiveFamilyJournal(s);self.assertEqual(j.tick(limit=16),out)
            origin.revoke(s.flow,s.scope,s.source,operator_id=s.operator_id,authorize=True)
            with patch.object(s,'read_failed_input',side_effect=AssertionError('no RAW after revoke')):
                self.assertFalse(j.tick(limit=16)['enabled'])
            # Explicit inactive tick can prune metadata without reading RAW.
            with patch.object(family,'now',return_value=int(time.time())+30):
                later=j.tick(limit=16);self.assertEqual(later['stored_refs'],0)
                self.assertEqual(later['counts']['sample_refs_expired_removed'],2)
            self.assertEqual(j.status()['family_count'],2)

    def test_explicit_sampling_off_and_decision_capacity(self):
        self.ingest(['{"family":"a","message":"1"}','{"family":"b","message":"2"}'])
        p={**self.policy,'max_decisions':1,'protected_refs_authorized':False,
           'max_refs_per_family':0,'max_total_refs':0,'sample_max_age_seconds':0}
        with self.journal() as s:
            j=family.LiveFamilyJournal(s);j.install(*wire(p),authorize=True)
            out=j.tick(limit=16)
            self.assertEqual(out['family_count'],1);self.assertTrue(out['decision_capacity_reached'])
            self.assertEqual(out['stored_refs'],0);self.assertEqual(j.tick(limit=16),out)
