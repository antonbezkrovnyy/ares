"""K15 same advisory transaction port on explicitly migrated PostgreSQL."""
from contextlib import contextmanager
from datetime import datetime,timezone
from hashlib import sha256
import re
from .knowledge_maintenance import KnowledgeMaintenance,MaintenanceError,_SCHEMA,_digest,_need
_NAME=re.compile(r"[a-z_][a-z0-9_]{0,62}\Z")
_PG_SCHEMA=_SCHEMA.replace("revision INTEGER NOT NULL","revision BIGINT NOT NULL")
_TABLES={"k15_schema","k15_documents","k15_decisions","k15_operations","k15_audience"}

def _schema(name):
    _need(type(name) is str and _NAME.fullmatch(name) is not None and not name.startswith("pg_") and name not in {"public","information_schema"},"maintenance.schema");return name
def _driver():
    try:
        import psycopg
        from psycopg import sql
        return psycopg,sql
    except ImportError:raise MaintenanceError("maintenance.driver_missing") from None
class _Statements:
    def __init__(self,c):self.c=c
    def execute(self,s,args=()):return self.c.execute(s.replace("?","%s"),args)
@contextmanager
def _transaction(dsn,schema,*,write=False,install=False):
    driver,sql=_driver()
    try:
        with driver.connect(dsn,autocommit=True) as c,c.transaction():
            if write:
                c.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                c.execute("SET LOCAL synchronous_commit TO 'on'")
                key=int.from_bytes(sha256(("ares-k15:"+schema).encode()).digest()[:8],"big",signed=True)
                c.execute("SELECT pg_catalog.pg_advisory_xact_lock(%s)",(key,))
            else:c.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            if install:c.execute(sql.SQL("CREATE SCHEMA IF NOT EXISTS {}").format(sql.Identifier(schema)))
            c.execute(sql.SQL("SET LOCAL search_path TO {}, pg_catalog, pg_temp").format(sql.Identifier(schema)))
            yield _Statements(c)
    except driver.Error:raise MaintenanceError("maintenance.storage_unavailable") from None
def _tables(db,schema):return {r[0] for r in db.execute("SELECT tablename FROM pg_catalog.pg_tables WHERE schemaname=?",(schema,))}
def _verify(db,schema):
    _need(_tables(db,schema)==_TABLES,"maintenance.schema")
    _need(db.execute("SELECT version,digest FROM k15_schema").fetchall()==[(1,_digest({"schema":_PG_SCHEMA}))],"maintenance.schema")
def migrate_maintenance_postgres(dsn,*,schema="ares_maintenance"):
    schema=_schema(schema)
    with _transaction(dsn,schema,write=True,install=True) as db:
        if not _tables(db,schema):
            for stmt in _PG_SCHEMA.split(";"):
                if stmt.strip():db.execute(stmt)
            db.execute("CREATE TABLE k15_schema(version INTEGER PRIMARY KEY,digest TEXT NOT NULL)")
            db.execute("INSERT INTO k15_schema VALUES(1,?)",(_digest({"schema":_PG_SCHEMA}),))
        _verify(db,schema)
class PostgreSQLKnowledgeMaintenance(KnowledgeMaintenance):
    def __init__(self,registry,dsn,*,schema="ares_maintenance",policy,now=None):
        _need(callable(policy) and callable(getattr(registry,"session",None)),"maintenance.policy_required")
        self._registry,self._policy,self._dsn,self._schema=registry,policy,dsn,_schema(schema)
        self._now=now or (lambda:datetime.now(timezone.utc));_need(callable(self._now))
        with self._tx() as db:_verify(db,self._schema)
    def _tx(self,*,write=False):return _transaction(self._dsn,self._schema,write=write)
    def close(self):pass
