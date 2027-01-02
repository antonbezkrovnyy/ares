"""One actual attested live delivery -> one feedback/task, no content grouping."""
import sqlite3
from unittest import TestCase,skipUnless
from ares_core.contracts import canonical_json,content_digest,load_json
from ares_core.f07_pilot import runtime_binary
from ares_core.runtime_stand import RuntimeStand
from ares_core.research_reconcile import TaskPlan,ReconcileError
import test_stand_live_origin as fixture
from test_stand_live_origin import receiver,event,now,http,wire,uid

@skipUnless(runtime_binary(),'actual native Rust required')
class LiveOccurrenceTests(TestCase):
    def setUp(self):
        f=fixture.LiveOriginTests('test_native_http_origin_duplicate_revocation_never_fixture_relabel');f.setUp();self.addCleanup(f.doCleanups);self.f=f
    def ingest(self):
        f=self.f;raw=b'private synthetic repeated exact unknown occurrence';rows=[event(now(),raw),event(now(),raw)]
        with receiver(f.root,f.pd,'a'*64) as (port,logs):
            for row in rows:self.assertEqual(http(port,wire([row]),path='/v2/events')[0],200)
            self.assertEqual(http(port,wire([rows[0]]),path='/v2/events')[1]['duplicates'],1)
        return raw.decode()
    def test_exact_distinct_feedback_tasks_restart_and_old_collector_fence(self):
        f=self.f
        got=f.cli('approve','--policy',str(f.path),'--sha256',f.sha,'--approve-local-live-origin','--approve-per-occurrence-research')
        self.assertEqual(got['research_identity_mode'],'per_occurrence_v1');raw=self.ingest()
        with RuntimeStand.open(f.root,runtime_binary=runtime_binary()) as s:
            mode=s.reconciler.occurrence_mode(s.source);self.assertEqual(mode['identity_mode'],'per_occurrence_v1');self.assertEqual(mode['origin_policy_digest'],f.pd)
            a=s.collect(limit=1)[0];self.assertEqual(a['status'],'awaiting_plan');ta=s.reconciler.related_task(a['feedback_ref']['entity']['id'],'parser',TaskPlan('parser_research'));self.assertEqual(s.reconciler.related_task(a['feedback_ref']['entity']['id'],'parser',TaskPlan('parser_research')),ta)
        with RuntimeStand.open(f.root,runtime_binary=runtime_binary()) as s:
            self.assertEqual(s.reconciler.occurrence_mode(s.source),mode)
            b=s.collect(limit=1)[0];tb=s.reconciler.related_task(b['feedback_ref']['entity']['id'],'parser',TaskPlan('parser_research'))
            self.assertNotEqual(a['observation_id'],b['observation_id']);self.assertNotEqual(a['feedback_ref'],b['feedback_ref']);self.assertNotEqual(ta['task_id'],tb['task_id']);self.assertEqual(s.collect(limit=10),[])
            for item in (a,b):
                fref=item['feedback_ref'];self.assertEqual(s.read_failed_input(item['observation_id'],1,authorize_material=lambda x:x['feedback_ref']==fref),raw)
            with s.session.atomic() as db:
                rows=db.execute('SELECT id,fingerprint,origin FROM k06_feedback ORDER BY id').fetchall();self.assertEqual(len(rows),2)
                origins=[load_json(x['origin']) for x in rows];self.assertEqual(origins[0]['input_digest'],origins[1]['input_digest']);self.assertNotEqual(rows[0]['fingerprint'],rows[1]['fingerprint'])
                self.assertTrue(all(x['identity_mode']=='per_occurrence_v1' and x['mode_digest']==content_digest(mode) for x in origins))
                self.assertNotIn(raw,str([tuple(x) for x in rows]));self.assertEqual(db.execute('SELECT count(*) FROM k06_work').fetchone()[0],2)
                # Simulate the exact earlier grouped writer shape under same source.
                old={k:v for k,v in origins[0].items() if k not in ('identity_mode','mode_digest')};fp=content_digest({k:v for k,v in old.items() if k not in ('observation_id','attempt')})
                with self.assertRaisesRegex(sqlite3.IntegrityError,'occurrence_mode_required'):db.execute('INSERT INTO k06_feedback VALUES(?,?,?,?)',(s.session.scope_key,uid(),fp,canonical_json(old).decode()))
                with self.assertRaisesRegex(sqlite3.IntegrityError,'occurrence_mode_immutable'):db.execute('DELETE FROM k06_source_mode WHERE scope=?',(s.session.scope_key,))
            self.assertEqual(s.reconciler.configure_live_occurrence_mode(s.source,s.operator_id,f.pd,authorize=True),mode)
            self.assertEqual(s.reconciler.recover_pending(s.source,limit=10)['pending'],[])
    def test_legacy_source_preserves_grouping_and_cannot_rewrite_cursor(self):
        f=self.f;f.approve();self.ingest()
        with RuntimeStand.open(f.root,runtime_binary=runtime_binary()) as s:
            self.assertIsNone(s.reconciler.occurrence_mode(s.source));a,b=s.collect(limit=10);self.assertEqual(a['feedback_ref'],b['feedback_ref'])
            with self.assertRaisesRegex(ReconcileError,'occurrence_mode_fresh_required'):s.reconciler.configure_live_occurrence_mode(s.source,s.operator_id,f.pd,authorize=True)
            self.assertEqual(a['feedback_ref'],s.feedback(a['observation_id'],1)['feedback_ref'])
