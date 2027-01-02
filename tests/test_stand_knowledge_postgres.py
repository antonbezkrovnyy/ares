import asyncio
import os
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase,skipUnless
from unittest.mock import patch
from uuid import uuid4

from ares_core.contracts import canonical_json
from ares_core.domains import SOURCE
from ares_core.f07_pilot import runtime_binary
from ares_core.knowledge_registry import KnowledgeError,KnowledgeRegistry,PostgreSQLKnowledgeRegistry,migrate_knowledge_postgres
from ares_core.runtime_stand import RuntimeStand
from ares_core.stand_knowledge_backend import configure_postgres,KnowledgeBackendError,DSN_ENV
from ares_core.stand_research import StandResearch
import test_stand_research as reference

DSN=os.getenv("ARES_TEST_POSTGRES_DSN")


def _uid():
    return str(uuid4())


@contextmanager
def _schema():
    import psycopg
    from psycopg import sql
    name="stand_k01_"+uuid4().hex
    migrate_knowledge_postgres(DSN,schema=name)
    try:
        with patch.dict(os.environ,{DSN_ENV:DSN}):
            yield name
    finally:
        with psycopg.connect(DSN,autocommit=True) as db:
            db.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(name)))


@skipUnless(runtime_binary(),"actual Rust required")
class StandKnowledgeLocalTests(TestCase):
    def test_explicit_backend_and_no_local_fallback(self):
        with TemporaryDirectory() as folder,patch.dict(os.environ):
            os.environ.pop(DSN_ENV,None)
            root=Path(folder)/"stand"
            with RuntimeStand.create(root,SOURCE,demo_profile=True) as stand:
                with self.assertRaisesRegex(KnowledgeBackendError,"dsn_required"):
                    configure_postgres(stand,"ares_knowledge")
                self.assertFalse((root/"research"/"knowledge.db").exists())
                with patch.dict(os.environ,{DSN_ENV:"not-a-configured-dsn"}):
                    with self.assertRaisesRegex(KnowledgeBackendError,"backend_not_configured"):
                        StandResearch(stand)
                with StandResearch(stand) as svc:
                    self.assertIsInstance(svc.registry,KnowledgeRegistry)
                with self.assertRaisesRegex(KnowledgeBackendError,"existing_local_registry"):
                    configure_postgres(stand,"ares_knowledge")

    def test_local_v1_migration_preserves_existing_evidence(self):
        import sqlite3
        with TemporaryDirectory() as folder:
            root=Path(folder)/"stand"
            with patch.dict(os.environ):
                os.environ.pop(DSN_ENV,None)
                with RuntimeStand.create(root,SOURCE,demo_profile=True) as stand,StandResearch(stand) as svc:
                    scope=stand.scope
                    actor=stand.operator_id
                    content={"scope":scope,"test":True}
                    ref=svc.registry.session(scope,actor,roles=("owner",),domain="parser").record_evidence(
                        _uid(),kind="research",content=content,operation_id=_uid())
                path=root/"research"/"knowledge.db"
                with sqlite3.connect(path) as db:
                    old=db.execute("SELECT checksum FROM k01_migrations WHERE version=1").fetchone()[0]
                    db.execute("DROP TABLE k01_stand_binding")
                    db.execute("DELETE FROM k01_migrations WHERE version=2")
                with RuntimeStand.open(root) as stand,StandResearch(stand) as svc:
                    self.assertEqual(svc.reader.read_evidence(ref),{"ref":ref,"content":content})
                with sqlite3.connect(path) as db:
                    self.assertEqual(db.execute("SELECT checksum FROM k01_migrations WHERE version=1").fetchone()[0],old)
                    self.assertEqual(db.execute("SELECT count(*) FROM k01_stand_binding").fetchone()[0],0)


@skipUnless(DSN and runtime_binary(),"actual PostgreSQL and Rust required")
class StandKnowledgePostgresTests(TestCase):
    def test_real_full_research_reopen_and_binding_not_knowledge(self):
        import psycopg
        from psycopg import sql
        with _schema() as schema,TemporaryDirectory() as folder,reference.peer() as server:
            root=Path(folder)/"stand"
            with RuntimeStand.create(root,SOURCE,demo_profile=True) as stand:
                self.assertEqual(configure_postgres(stand,schema)["state"],"active")
                self.assertEqual(configure_postgres(stand,schema)["state"],"active")
                scope=stand.scope
                with StandResearch(stand) as svc:
                    self.assertIsInstance(svc.registry,PostgreSQLKnowledgeRegistry)
                    for d in ("parser","normalization","taxonomy"):
                        self.assertEqual(svc.reader.history(domain=d),[])
                    initial,unknown,raw,old,_=reference.prepare(stand,svc)
                    cid=initial["case_id"]
            with RuntimeStand.open(root) as stand,StandResearch(stand) as svc:
                result=asyncio.run(svc.run(cid,reference.route(server),authorize_route=True))
                self.assertEqual(result["task_state"],"SUCCEEDED",result)
                self.assertEqual(len(server.calls),4)
                self.assertEqual(server.errors,[])
            with RuntimeStand.open(root) as stand,StandResearch(stand) as svc:
                self.assertEqual(asyncio.run(svc.run(cid,reference.route(server),authorize_route=True))["task_state"],"SUCCEEDED")
                self.assertEqual(len(server.calls),4)
                release=svc.publish_parser(cid)["parser_release"]
                releases=reference.descendants(stand,svc,cid,release)
                new=svc.assemble(cid,releases)["bundle"]["pin"]
                svc.activate(cid,old["bundle_id"],_uid())
                out=svc.replay(cid,new["bundle_id"],_uid())
                self.assertEqual((out["observation_id"],out["attempt"],out["outcome"]),(unknown["observation_id"],2,"complete"))
                self.assertEqual(out["feedback"]["status"],"resolved")
                self.assertEqual(stand.ingest(_uid(),0,raw)["outcome"],"complete")
                self.assertEqual(len(server.calls),4)
            with RuntimeStand.open(root) as stand,StandResearch(stand,existing_knowledge=True) as svc:
                self.assertEqual(stand.active_pin(),new)
                for r in releases:
                    self.assertEqual(svc.reader.read(r)["ref"],r)
            self.assertFalse((root/"research"/"knowledge.db").exists())
            with psycopg.connect(DSN) as db:
                for table,minimum in (("k01_stand_binding",1),("k01_releases",3)):
                    n=db.execute(sql.SQL("SELECT count(*) FROM {}.{} WHERE scope=%s").format(sql.Identifier(schema),sql.Identifier(table)),
                                 (canonical_json(scope).decode(),)).fetchone()[0]
                    self.assertGreaterEqual(n,minimum)

    def test_no_fallback_missing_config_wrong_db_and_empty_replacement(self):
        import psycopg
        from psycopg import sql
        from psycopg.conninfo import make_conninfo
        with _schema() as schema,TemporaryDirectory() as folder:
            root=Path(folder)/"stand"
            with RuntimeStand.create(root,SOURCE,demo_profile=True) as stand:
                with self.assertRaisesRegex(KnowledgeBackendError,"backend_not_configured"):
                    StandResearch(stand)
                configure_postgres(stand,schema)
            with patch.dict(os.environ):
                del os.environ[DSN_ENV]
                with RuntimeStand.open(root) as stand,self.assertRaisesRegex(KnowledgeBackendError,"dsn_required"):
                    StandResearch(stand)
            with patch.dict(os.environ,{DSN_ENV:make_conninfo(DSN,dbname="missing_"+uuid4().hex)}):
                with RuntimeStand.open(root) as stand,self.assertRaises(KnowledgeError):
                    StandResearch(stand)
            backup="stand_k01_bak_"+uuid4().hex
            with psycopg.connect(DSN,autocommit=True) as db:
                db.execute(sql.SQL("ALTER SCHEMA {} RENAME TO {}").format(sql.Identifier(schema),sql.Identifier(backup)))
            try:
                migrate_knowledge_postgres(DSN,schema=schema)
                with RuntimeStand.open(root) as stand,self.assertRaisesRegex(KnowledgeError,"binding_mismatch"):
                    StandResearch(stand)
                self.assertFalse((root/"research"/"knowledge.db").exists())
            finally:
                with psycopg.connect(DSN,autocommit=True) as db:
                    db.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))
                    db.execute(sql.SQL("ALTER SCHEMA {} RENAME TO {}").format(sql.Identifier(backup),sql.Identifier(schema)))
            with RuntimeStand.open(root) as stand,StandResearch(stand) as svc:
                self.assertIsInstance(svc.registry,PostgreSQLKnowledgeRegistry)

    def test_refuses_existing_local_and_remote_material(self):
        with _schema() as schema,TemporaryDirectory() as folder:
            root=Path(folder)/"local"
            with patch.dict(os.environ):
                del os.environ[DSN_ENV]
                with RuntimeStand.create(root,SOURCE,demo_profile=True) as stand,StandResearch(stand):
                    pass
            with RuntimeStand.open(root) as stand,self.assertRaisesRegex(KnowledgeBackendError,"existing_local_registry"):
                configure_postgres(stand,schema)
            self.assertTrue((root/"research"/"knowledge.db").is_file())
            root=Path(folder)/"remote"
            with RuntimeStand.create(root,SOURCE,demo_profile=True) as stand:
                registry=PostgreSQLKnowledgeRegistry(DSN,schema=schema)
                owner=registry.session(stand.scope,stand.operator_id,roles=("owner",),domain="parser")
                owner.record_evidence(_uid(),kind="research",content={"scope":stand.scope,"test":True},operation_id=_uid())
                registry.close()
                with self.assertRaisesRegex(KnowledgeError,"binding_scope_not_fresh"):
                    configure_postgres(stand,schema)
                with self.assertRaisesRegex(KnowledgeBackendError,"provisioning_incomplete"):
                    StandResearch(stand)
            self.assertFalse((root/"research"/"knowledge.db").exists())

    def test_actual_v1_upgrade_preserves_existing_evidence(self):
        import psycopg
        from psycopg import sql
        with _schema() as schema,TemporaryDirectory() as folder:
            root=Path(folder)/"stand"
            with RuntimeStand.create(root,SOURCE,demo_profile=True) as stand:
                scope=stand.scope
                actor=stand.operator_id
            registry=PostgreSQLKnowledgeRegistry(DSN,schema=schema)
            content={"scope":scope,"test":True}
            ref=registry.session(scope,actor,roles=("owner",),domain="parser").record_evidence(
                _uid(),kind="research",content=content,operation_id=_uid())
            registry.close()
            with psycopg.connect(DSN,autocommit=True) as db:
                mig=sql.Identifier(schema,"k01_migrations")
                old=db.execute(sql.SQL("SELECT checksum FROM {} WHERE version=1").format(mig)).fetchone()[0]
                db.execute(sql.SQL("DROP TABLE {}").format(sql.Identifier(schema,"k01_stand_binding")))
                db.execute(sql.SQL("DELETE FROM {} WHERE version=2").format(mig))
            with self.assertRaisesRegex(KnowledgeError,"migration_mismatch"):
                PostgreSQLKnowledgeRegistry(DSN,schema=schema)
            migrate_knowledge_postgres(DSN,schema=schema)
            registry=PostgreSQLKnowledgeRegistry(DSN,schema=schema)
            self.assertEqual(registry.session(scope,actor,roles=("auditor",)).read_evidence(ref),{"ref":ref,"content":content})
            registry.close()
            with psycopg.connect(DSN) as db:
                self.assertEqual(db.execute(sql.SQL("SELECT checksum FROM {} WHERE version=1").format(mig)).fetchone()[0],old)
                self.assertEqual(db.execute(sql.SQL("SELECT count(*) FROM {}").format(sql.Identifier(schema,"k01_stand_binding"))).fetchone()[0],0)
