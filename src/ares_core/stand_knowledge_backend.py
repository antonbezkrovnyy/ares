"""Explicit fresh-install-only K01 PostgreSQL binding; hot F02 stays local."""
from __future__ import annotations

import os
import re
from uuid import UUID, uuid4

from .contracts import canonical_json, load_json
from .knowledge_registry import KnowledgeRegistry, PostgreSQLKnowledgeRegistry
from .runtime_stand import _private_dir, _owned_file

DSN_ENV = "ARES_STAND_K01_POSTGRES_DSN"
FORMAT = "ares.stand.k01-backend/1"
SCHEMA = re.compile(r"[a-z_][a-z0-9_]{0,62}\Z")


class KnowledgeBackendError(ValueError):
    pass


def need(ok,reason):
    if not ok:
        raise KnowledgeBackendError("stand_knowledge."+reason)


def _json(value):
    return canonical_json(value).decode()


def _identity(stand):
    return {"scope": stand.scope, "source": stand.source, "operator_id": stand.operator_id}


def _schema(value):
    need(type(value) is str and SCHEMA.fullmatch(value) is not None
         and not value.startswith("pg_") and value not in {"public","information_schema"},"schema_invalid")
    return value


def _policy(stand):
    with stand.session.atomic() as db:
        db.execute("CREATE TABLE IF NOT EXISTS stand_k01_backend(singleton INTEGER PRIMARY KEY CHECK(singleton=1), body TEXT NOT NULL)")
        rows=db.execute("SELECT singleton,body FROM stand_k01_backend").fetchall()
    if not rows:
        return None
    need(len(rows)==1 and rows[0][0]==1,"binding_invalid")
    try:
        p=load_json(rows[0][1])
        b=UUID(p["binding_id"])
        need(type(p) is dict and set(p)=={"format","scope","source","operator_id","schema","binding_id","state"}
             and p["format"]==FORMAT and all(p[k]==v for k,v in _identity(stand).items())
             and p["state"] in {"pending","active"} and b.version==4 and str(b)==p["binding_id"],"binding_invalid")
        _schema(p["schema"])
        return p
    except (ValueError,TypeError,KeyError,AttributeError):
        raise KnowledgeBackendError("stand_knowledge.binding_invalid") from None


def _local_absent(stand):
    parent=stand.root/"research"
    if parent.exists() or parent.is_symlink():
        _private_dir(parent)
    for suffix in ("","-wal","-shm","-journal"):
        path=parent/("knowledge.db"+suffix)
        need(not path.exists() and not path.is_symlink(),"existing_local_registry")


def _fresh_case_state(stand):
    with stand.session.atomic() as db:
        for table in ("stand_research_cases","stand_research_approved","stand_worker_jobs"):
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",(table,)).fetchone():
                need(db.execute("SELECT 1 FROM "+table+" LIMIT 1").fetchone() is None,"existing_case_state")


def _pg(policy,gate=None):
    dsn=os.environ.get(DSN_ENV)
    need(type(dsn) is str and bool(dsn.strip()),"dsn_required")
    return PostgreSQLKnowledgeRegistry(dsn,schema=policy["schema"],gate=gate)


def _binding(stand,p):
    return {"format":FORMAT,**_identity(stand),"schema":p["schema"],"binding_id":p["binding_id"]}


def configure_postgres(stand,schema):
    """Called under exclusive stand lock. No DDL in remote application role."""
    schema=_schema(schema)
    _local_absent(stand)
    p=_policy(stand)
    if p is not None:
        need(p["schema"]==schema,"backend_immutable")
    if p is None:
        _fresh_case_state(stand)
        p={"format":FORMAT,**_identity(stand),"schema":schema,"binding_id":str(uuid4()),"state":"pending"}
        registry=_pg(p)
        registry.close()
        with stand.session.atomic() as db:
            db.execute("INSERT INTO stand_k01_backend VALUES(1,?)",(_json(p),))
    registry=_pg(p)
    try:
        if p["state"]=="pending":
            _fresh_case_state(stand)
            registry._stand_binding(_binding(stand,p),create=True)
            active={**p,"state":"active"}
            with stand.session.atomic() as db:
                db.execute("UPDATE stand_k01_backend SET body=? WHERE singleton=1 AND body=?",(_json(active),_json(p)))
                need(db.execute("SELECT body FROM stand_k01_backend WHERE singleton=1").fetchone()[0]==_json(active),"binding_conflict")
            p=active
        else:
            registry._stand_binding(_binding(stand,p))
        return {"backend":"postgres","state":p["state"],**_identity(stand)}
    finally:
        registry.close()


def open_registry(stand,gate,*,require_existing=False):
    p=_policy(stand)
    if p is None:
        need(DSN_ENV not in os.environ,"backend_not_configured")
        if require_existing:
            from .sqlite_file_identity import private_sqlite_stat
            private_sqlite_stat(stand.root/"research"/"knowledge.db")
        return KnowledgeRegistry(stand.root/"research"/"knowledge.db",gate=gate)
    _local_absent(stand)
    need(p["state"]=="active","provisioning_incomplete")
    registry=_pg(p,gate)
    try:
        registry._stand_binding(_binding(stand,p))
    except BaseException:
        registry.close()
        raise
    return registry
