"""Actual dynamic-family source publication through explicit PostgreSQL K01."""
from unittest import TestCase,skipUnless

from ares_core.contracts import canonical_json
from ares_core.f07_pilot import runtime_binary
from ares_core.knowledge_registry import PostgreSQLKnowledgeRegistry
from ares_core.stand_family_publication import FamilyPublication
from ares_core.stand_knowledge_backend import configure_postgres
from ares_core.stand_research import StandResearch
import test_stand_family_publication as publication_fixture
import test_stand_knowledge_postgres as pg_fixture


@skipUnless(pg_fixture.DSN and runtime_binary(),"actual PostgreSQL and Rust required")
class FamilyPublicationPostgresTests(TestCase):
    def test_dynamic_family_real_postgres_publication_activation_replay(self):
        import psycopg
        from psycopg import sql

        f=publication_fixture.FamilyPublicationTests("test_real_publication_crash_readback_cas_and_bounded_replay")
        try:
            # Scratch evidence and its test-only SQLite releases remain separate.
            f.setUp()
            with pg_fixture._schema() as schema:
                with f.f.open() as stand:
                    self.assertFalse((stand.root/"research"/"knowledge.db").exists())
                    self.assertEqual(configure_postgres(stand,schema)["state"],"active")
                    with StandResearch(stand) as svc:
                        self.assertIsInstance(svc.registry,PostgreSQLKnowledgeRegistry)
                        self.assertTrue(all(not svc.reader.history(domain=n) for n in ("parser","normalization","taxonomy")))
                # Identical real source lifecycle, loss/readback tests and
                # independent native gates; only the source K01 storage differs.
                f.test_real_publication_crash_readback_cas_and_bounded_replay()
                with f.f.open() as stand,StandResearch(stand,existing_knowledge=True) as svc:
                    self.assertIsInstance(svc.registry,PostgreSQLKnowledgeRegistry)
                    scope=stand.scope
                    receipt=FamilyPublication(stand).status(f.family)["receipt"]
                    self.assertEqual(receipt["state"],"completed")
                    refs=list(receipt["releases"].values())
                    self.assertEqual({r["domain"] for r in refs},{"parser","normalization","taxonomy"})
                    self.assertEqual(stand.active_pin(),receipt["assembly"]["pin"])
                    for r in refs:
                        self.assertEqual(svc.reader.read(r)["ref"],r)
                        gate=svc.reader.release_receipt(r)
                        self.assertTrue(gate["passed"])
                        self.assertEqual(gate["candidate_digest"],r["digest"])
                        self.assertTrue(all(x is True for x in gate["checks"].values()))
                    self.assertEqual([x["state"] for x in receipt["replays"]],["complete_K06_bound","complete_without_K06_binding","complete_without_K06_binding"])
                    self.assertTrue(all(stand.observation(x["sample"]["observation_id"])["attempt"]==2 for x in receipt["replays"]))
                for suffix in ("","-wal","-shm","-journal"):
                    path=f.f.root/"research"/("knowledge.db"+suffix)
                    self.assertFalse(path.exists() or path.is_symlink())
                with psycopg.connect(pg_fixture.DSN) as db:
                    binding=db.execute(sql.SQL("SELECT count(*) FROM {} WHERE scope=%s").format(sql.Identifier(schema,"k01_stand_binding")),(canonical_json(scope).decode(),)).fetchone()[0]
                    self.assertEqual(binding,1)
                    for r in refs:
                        stored=db.execute(sql.SQL("SELECT digest FROM {} WHERE scope=%s AND domain=%s AND kind=%s AND entity_id=%s AND version=%s").format(sql.Identifier(schema,"k01_releases")),(canonical_json(scope).decode(),r["domain"],r["kind"],r["id"],r["version"])).fetchall()
                        self.assertEqual(stored,[(r["digest"],)])
        finally:
            f.doCleanups()
