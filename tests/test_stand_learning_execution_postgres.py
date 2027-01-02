"""Actual three-owner autonomous K18 through a fresh K01 PostgreSQL binding."""
from unittest import TestCase,skipUnless

from ares_core.contracts import canonical_json
from ares_core.coordinated_research import DOMAINS
from ares_core.f07_pilot import runtime_binary
from ares_core.knowledge_registry import PostgreSQLKnowledgeRegistry
from ares_core.runtime_stand import RuntimeStand
from ares_core.stand_research import StandResearch
import test_stand_knowledge_postgres as pg_fixture
import test_stand_learning_execution as execution_fixture


@skipUnless(pg_fixture.DSN and runtime_binary(),"actual PostgreSQL and Rust required")
class LearningExecutionPostgresTests(TestCase):
    def test_auto_three_owners_persist_exact_releases_with_no_local_fallback(self):
        import psycopg
        from psycopg import sql

        with pg_fixture._schema() as schema:
            f=execution_fixture.LearningExecutionTests("test_auto_three_owners_and_independent_native_gate_no_activation")
            try:
                f.setUp(postgres_schema=schema)
                # Same actual CLI, loopback provider, independent controls and
                # native F07 gate as the local authority test; only K01 differs.
                f.test_auto_three_owners_and_independent_native_gate_no_activation()
                receipt=f.cli("status")["receipt"]
                refs=[receipt["last_observed"][n]["release_ref"] for n in DOMAINS]
                self.assertEqual({r["domain"] for r in refs},set(DOMAINS))
                self.assertTrue(all(r["kind"]=="rule" for r in refs))
                self.assertEqual(len(f.posts),20)
                with RuntimeStand.open(f.f.root,runtime_binary=f.f.binary) as stand,StandResearch(stand,existing_knowledge=True) as svc:
                    self.assertIsInstance(svc.registry,PostgreSQLKnowledgeRegistry)
                    scope=stand.scope
                    for r in refs:
                        self.assertEqual(svc.reader.read(r)["ref"],r)
                        gate=svc.reader.release_receipt(r)
                        self.assertTrue(gate["passed"])
                        self.assertEqual(gate["candidate_digest"],r["digest"])
                        self.assertTrue(all(x is True for x in gate["checks"].values()))
                    self.assertEqual(stand.active_pin(),f.f.pin)
                    self.assertEqual(stand.observation(f.f.unknown["observation_id"])["outcome"],"unknown_format")
                for suffix in ("","-wal","-shm","-journal"):
                    path=f.f.root/"research"/("knowledge.db"+suffix)
                    self.assertFalse(path.exists() or path.is_symlink())
                with psycopg.connect(pg_fixture.DSN) as db:
                    binding=db.execute(sql.SQL("SELECT count(*) FROM {} WHERE scope=%s").format(
                        sql.Identifier(schema,"k01_stand_binding")),(canonical_json(scope).decode(),)).fetchone()[0]
                    self.assertEqual(binding,1)
                    for r in refs:
                        stored=db.execute(sql.SQL("SELECT digest FROM {} WHERE scope=%s AND domain=%s AND kind=%s AND entity_id=%s AND version=%s").format(
                            sql.Identifier(schema,"k01_releases")),
                            (canonical_json(scope).decode(),r["domain"],r["kind"],r["id"],r["version"])).fetchall()
                        self.assertEqual(stored,[(r["digest"],)])
                self.assertEqual(f.cli("tick")["latest_recorded_status"]["receipt"],receipt)
                self.assertEqual(len(f.posts),20)
            finally:
                f.doCleanups()
