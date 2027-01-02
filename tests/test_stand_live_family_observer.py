"""Actual readonly dashboard live-family projection, no raw/key or mutations."""
import json,sqlite3
from contextlib import closing
from unittest import TestCase,skipUnless
from unittest.mock import patch
from ares_core.f07_pilot import runtime_binary
from ares_core.stand_observability import snapshot
from ares_core import stand_live_family as family
from test_stand_observability import hashes
import test_stand_live_family as fixture

@skipUnless(runtime_binary(),'actual native runtime required')
class LiveFamilyObserverTests(TestCase):
    def setUp(self):
        f=fixture.LiveFamilyTests('test_local_hmac_counts_ref_cap_dlp_restart_no_tasks')
        f.setUp();self.addCleanup(f.doCleanups);self.f=f
    def view(self):
        return snapshot(self.f.f.root,runtime_binary=runtime_binary(),details_limit=16)['dashboard_details']['live_family']
    def test_scoped_safe_counts_without_secret_or_raw(self):
        f=self.f
        before=hashes(f.f.root)
        st=self.view();self.assertTrue(st['available']);self.assertFalse(st['family_configured'])
        self.assertEqual(st['hot_attested_observations'],0);self.assertEqual(hashes(f.f.root),before)
        f.ingest(['{"family":"dashboard-opaque-private","message":"secret marker"}',
                  '{"family":"dashboard-opaque-private","message":"another marker"}'])
        with f.journal() as s:
            j=family.LiveFamilyJournal(s);j.install(*fixture.wire(f.policy),authorize=True)
            out=j.tick(limit=16)
            with s.session.atomic() as db:
                fid=db.execute('SELECT family FROM stand_live_family_group').fetchone()[0]
                oid=db.execute('SELECT observation_id FROM stand_live_family_sample').fetchone()[0]
        before=hashes(f.f.root)
        with patch.object(family.LiveFamilyJournal,'_key_bytes',side_effect=AssertionError('dashboard cannot read key')):
            st=self.view()
        self.assertEqual((st['hot_attested_observations'],st['family_count'],st['counts']['classified'],st['stored_refs']),(2,1,2,1))
        self.assertEqual(st['hmac_key'],'not_probed');self.assertFalse(st['external_model_authorized'])
        for bad in (fid,oid,'dashboard-opaque-private','secret marker','another marker',out['policy_digest']):
            self.assertNotIn(bad,json.dumps(st))
        self.assertEqual(hashes(f.f.root),before)
        with closing(sqlite3.connect(f.f.root/'state.db')) as db:
            db.execute("UPDATE stand_live_family_policy SET digest=?",('0'*64,));db.commit()
        before=hashes(f.f.root)
        self.assertEqual(self.view(),{'available':False,'reason':'live_family_metadata_unavailable'})
        self.assertEqual(hashes(f.f.root),before)

    def test_unconfigured_legacy_projection_omits_panel(self):
        import test_stand_live_origin as origin_fixture
        f=origin_fixture.LiveOriginTests('test_existing_unattested_v2_cannot_be_relabelled')
        f.setUp();self.addCleanup(f.doCleanups)
        before=hashes(f.root)
        st=snapshot(f.root,runtime_binary=runtime_binary(),details_limit=16)
        self.assertNotIn('live_family',st['dashboard_details'])
        self.assertEqual(hashes(f.root),before)
