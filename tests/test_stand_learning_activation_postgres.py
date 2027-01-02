"""Actual K01 PostgreSQL + independent activation/replay after three-owner K18."""
from unittest import TestCase,skipUnless
from ares_core.coordinated_research import DOMAINS
from ares_core.f07_pilot import runtime_binary
from ares_core.knowledge_registry import PostgreSQLKnowledgeRegistry
from ares_core.runtime_stand import RuntimeStand
from ares_core.stand_research import StandResearch
import test_stand_knowledge_postgres as pg_fixture
import test_stand_learning_activation as fixture


@skipUnless(pg_fixture.DSN and runtime_binary(),"actual PostgreSQL and Rust required")
class LearningActivationPostgresTests(TestCase):
    def test_exact_published_knowledge_restart_activation_replay_and_new_event(self):
        with pg_fixture._schema() as schema:
            f=fixture.LearningActivationTests("test_explicit_approval_shadow_and_crash_fenced_cas_replay")
            try:
                f.setUp(postgres_schema=schema)
                f.test_explicit_approval_shadow_and_crash_fenced_cas_replay()
                r=f.x.cli("status")["receipt"]
                refs=[r["last_observed"][n]["release_ref"] for n in DOMAINS]
                self.assertEqual(len(f.x.posts),20)
                with RuntimeStand.open(f.f.root,runtime_binary=f.f.binary) as stand,StandResearch(stand,existing_knowledge=True) as svc:
                    self.assertIsInstance(svc.registry,PostgreSQLKnowledgeRegistry)
                    self.assertEqual(stand.active_pin(),r["bundle_pin"])
                    for ref in refs:
                        self.assertEqual(svc.reader.read(ref)["ref"],ref)
                        self.assertTrue(svc.reader.release_receipt(ref)["passed"])
                    self.assertEqual(stand.observation(f.f.unknown["observation_id"])["outcome"],"complete")
                for suffix in ("","-wal","-shm","-journal"):
                    path=f.f.root/"research"/("knowledge.db"+suffix)
                    self.assertFalse(path.exists() or path.is_symlink())
                self.assertEqual(len(f.x.posts),20)
            finally:
                f.doCleanups()
