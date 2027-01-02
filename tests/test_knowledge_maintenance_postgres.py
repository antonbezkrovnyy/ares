"""K15 parity on explicit isolated PG; no fallback."""
import os,unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4
import test_knowledge_maintenance as k15
from ares_core.knowledge_maintenance_postgres import PostgreSQLKnowledgeMaintenance,migrate_maintenance_postgres
from ares_core.knowledge_registry import PostgreSQLKnowledgeRegistry,migrate_knowledge_postgres
from ares_core.domains import demo_scope
DSN=os.getenv("ARES_TEST_POSTGRES_DSN")
@unittest.skipUnless(DSN,"isolated PostgreSQL DSN")
class MaintenancePG(k15.Maintenance):
    def setUp(self):
        import psycopg
        from psycopg import sql
        self.ks,self.ms="test_"+uuid4().hex,"test_"+uuid4().hex
        def clean():
            with psycopg.connect(DSN,autocommit=True) as c:
                for schema in (self.ks,self.ms):c.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))
        self.addCleanup(clean);migrate_knowledge_postgres(DSN,schema=self.ks);migrate_maintenance_postgres(DSN,schema=self.ms)
        self.scope=demo_scope();self.other={**self.scope,"tenant_id":str(uuid4())};self.k_policy=lambda *_:True;self.a_policy=lambda *_:True
        self.k=PostgreSQLKnowledgeRegistry(DSN,schema=self.ks,gate=k15.verdict,policy=lambda *a:self.k_policy(*a));self.addCleanup(self.k.close)
        self.now=k15.datetime(2027,1,1,tzinfo=k15.timezone.utc);self.m=self.open();self.owner=self.advisory();self.writer=self.session();self.researcher=self.advisory("researcher","researcher")
    def open(self):
        m=PostgreSQLKnowledgeMaintenance(self.k,DSN,schema=self.ms,policy=lambda *a:self.a_policy(*a),now=lambda:self.now)
        self.addCleanup(m.close);return m
    def test_store_unsafe(self):
        from ares_core.knowledge_maintenance import MaintenanceError
        with self.assertRaises(MaintenanceError):PostgreSQLKnowledgeMaintenance(self.k,DSN,schema=self.ks,policy=lambda *_:True)

import test_knowledge_maintenance_worker as k16
from unittest.mock import patch
from ares_core.postgres import PostgreSQLStateStore,migrate_postgres

@unittest.skipUnless(DSN,"isolated PostgreSQL DSN")
class WorkerPG(k16.Worker):
    """Run the exact local worker scenarios on real F02 and K01 PostgreSQL."""
    def setUp(self):
        import psycopg
        from psycopg import sql
        ks,ms,fs=("test_"+uuid4().hex for _ in range(3))
        def clean():
            with psycopg.connect(DSN,autocommit=True) as c:
                for schema in (ks,ms,fs):
                    c.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))
        self.addCleanup(clean)
        migrate_knowledge_postgres(DSN,schema=ks)
        migrate_maintenance_postgres(DSN,schema=ms)
        migrate_postgres(DSN,schema=fs)
        self.enterContext(patch.object(k16,"KnowledgeRegistry",lambda _,**kw:PostgreSQLKnowledgeRegistry(DSN,schema=ks,**kw)))
        self.enterContext(patch.object(k16,"KnowledgeMaintenance",lambda reg,_,**kw:PostgreSQLKnowledgeMaintenance(reg,DSN,schema=ms,**kw)))
        self.enterContext(patch.object(k16,"SQLiteStateStore",lambda _,**kw:PostgreSQLStateStore(DSN,schema=fs,**kw)))
        super().setUp()
