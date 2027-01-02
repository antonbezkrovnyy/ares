"""Private PostgreSQL authority projections; no HTTP/database credential bridge.

Use only within already-authorized owner-local private PG command environments.
Transactions are REPEATABLE READ READ ONLY, schema fixed by verified local
binding. No SQLite business fallback and no provider probe or raw output.
"""
from pathlib import Path
import os,time

from .contracts import canonical_json,content_digest,load_json,validate_id
from .runtime_stand import CONFIG,_decode_config,_private_dir,_read_json
from .stand_observability import _readonly
from .stand_dashboard_data import _enum,_integer,_identifier,_timestamp,_page
from .stand_owner_results import registry_view,k01_policy,_call_rows,need,_bound_limit,DOMAINS
from .contracts_schema import TASK_STATES
from .stand_observability import _REASON,_OUTCOMES
from .knowledge_registry import _pg_tx,_verify_migration
from .postgres_control_binding import local_marker
from .postgres_occurrence_queue import digest

def _identity(root):
    root=_private_dir(Path(root));scope,source,operator,_,_=_decode_config(_read_json(root/CONFIG,32768,private=True))
    return root,{"scope":scope,"source":source,"operator_id":operator}

def k01_results(root,dsn,*,limit=25):
    """Actual current published rule heads from pinned K01 PostgreSQL authority."""
    _bound_limit(limit)
    root,identity=_identity(root)
    with _readonly(root,"state.db") as state:
        p=k01_policy(state,identity["scope"],identity["source"],identity["operator_id"])
    need(p is not None and p["state"]=="active")
    need(not os.path.lexists(root/"research"/"knowledge.db"))
    key=canonical_json(identity["scope"]).decode()
    expected={k:v for k,v in p.items() if k!="state"}
    with _pg_tx(dsn,p["schema"],write=False) as db:
        db.execute("SET LOCAL statement_timeout TO '5000ms'")
        _verify_migration(db)
        row=db.execute("SELECT digest,body FROM k01_stand_binding WHERE scope=?",(key,)).fetchone()
        need(row is not None and tuple(row)==(content_digest(expected),canonical_json(expected).decode()))
        result=registry_view(db,identity["scope"],limit)
    with _readonly(root,"state.db") as state:need(k01_policy(state,identity["scope"],identity["source"],identity["operator_id"])==p)
    need(_identity(root)[1]==identity)
    return {**result,"backend":"postgres","binding":"verified","scope":identity["scope"],"source":identity["source"],
            "observed_at_epoch":int(time.time()),"read_only":True}

def _task_rows(db,key,limit):
    rows=db.execute("""WITH latest AS (
      SELECT h.id,h.revision,h.value::jsonb AS body FROM f02_history h WHERE h.scope=? AND h.kind='task'
      AND NOT EXISTS(SELECT 1 FROM f02_history n WHERE n.scope=h.scope AND n.kind=h.kind AND n.id=h.id AND n.revision>h.revision))
      SELECT id,revision,body->>'owner_domain',body->>'kind',body->>'state',body->>'reason_code',body->>'updated_at'
      FROM latest ORDER BY body->>'updated_at' DESC,id DESC LIMIT ?""",(key,limit+1)).fetchall()
    return _page([{"task_id":_identifier(x[0]),"revision":_integer(x[1]),"owner_domain":_enum(x[2],DOMAINS),
                   "kind":_enum(x[3],("research_parser","research_rule","research_normalization_profile","research_module_definition","research_parser_component","research_parser_graph","research_normalization_asset","research_class_definition")),
                   "state":_enum(x[4],TASK_STATES),"reason":_enum(x[5],_REASON) if x[5] else None,"updated_at":_timestamp(x[6])}
                  for x in rows],limit)

def _feedback_rows(db,key,stream,source,limit):
    rows=db.execute("""SELECT f.id,o.observation,o.revision,f.origin::jsonb->>'outcome',
         w.domain,w.task,CASE WHEN o.resolution IS NOT NULL THEN 'resolved' WHEN w.task IS NULL THEN 'awaiting_plan' ELSE 'open' END
         FROM k06_feedback f JOIN k06_occurrences o ON o.scope=f.scope AND o.feedback=f.id
         LEFT JOIN k06_work w ON w.scope=f.scope AND w.feedback=f.id
         WHERE f.scope=? AND o.stream=? AND f.origin::jsonb->>'source'=?
         ORDER BY o.observation DESC,o.revision DESC,w.domain LIMIT ?""",(key,stream,source,limit+1)).fetchall()
    return _page([{"feedback_id":_identifier(r[0]),"observation_id":_identifier(r[1]),"attempt":_integer(r[2]),"outcome":_enum(r[3],_OUTCOMES),
                   "owner_domain":_enum(r[4],DOMAINS) if r[4] else None,"task_id":_identifier(r[5]),"state":r[6]} for r in rows],limit)

def control_results(root,dsn,*,limit=25,observer_schema=None):
    """Actual P2/PostgreSQL F02 and F04 (including optional P3 egress) metadata."""
    _bound_limit(limit)
    root,identity=_identity(root);marker=local_marker(root)
    need(all(marker[k]==v for k,v in identity.items()))
    with _readonly(root,"runtime.db") as runtime:
        stream,=runtime.execute("SELECT id FROM research_stream").fetchall()
    need(stream[0]==marker["runtime_stream_id"])
    config=_read_json(root/CONFIG,32768,private=True)
    need(content_digest(config)==marker["config_digest"])
    key=canonical_json(identity["scope"]).decode()
    q=(key,marker["runtime_stream_id"],identity["source"],identity["operator_id"])
    # Observer schema is supplied only by the private publisher; marker
    # still binds the authoritative source. SQL views are scope-literal.
    schema=marker["schema"] if observer_schema is None else observer_schema
    with _pg_tx(dsn,schema,write=False) as db:
        db.execute("SET LOCAL statement_timeout TO '5000ms'")
        from .postgres import _verify_versions
        _verify_versions(db.db)
        row=db.execute("SELECT binding_id,body,digest FROM p2_control_binding WHERE scope=? AND stream=? AND source=? AND operator_id=?",q).fetchone()
        need(row is not None and tuple(row)==(marker["binding_id"],canonical_json(marker).decode(),content_digest(marker)))
        qr=db.execute("SELECT body,digest,cursor,revoked FROM p1_queue WHERE scope=? AND stream=? AND source=? AND operator_id=?",q).fetchone()
        need(qr is not None)
        cfg=load_json(qr[0]);need(content_digest(cfg)==qr[1] and cfg["queue_policy_digest"]==content_digest(marker))
        counts=dict(db.execute("SELECT state,count(*) FROM p1_job WHERE scope=? AND stream=? AND source=? AND operator_id=? GROUP BY state",q).fetchall())
        raw=db.execute("""SELECT j.observation,j.attempt,j.first_seq,j.expires,j.revision,j.state,j.body,j.digest,j.lease_until,p.task
            FROM p1_job j LEFT JOIN p2_claim_task p ON p.scope=j.scope AND p.stream=j.stream AND p.source=j.source AND p.operator_id=j.operator_id AND p.observation=j.observation AND p.attempt=j.attempt
            WHERE j.scope=? AND j.stream=? AND j.source=? AND j.operator_id=? ORDER BY j.first_seq DESC LIMIT ?""",(*q,limit+1)).fetchall()
        recent=[]
        for r in raw:
            ob,attempt,seq,expires,revision,st,body,dig,lease,task=r
            b=load_json(body);need(content_digest(b)==dig and
                    (b["observation"],b["attempt"],b["first_seq"],b["expires"],b["revision"],b["state"],b["lease_until"])==(ob,attempt,seq,expires,revision,st,lease))
            recent.append({"observation_id":_identifier(ob),"attempt":_integer(attempt),"sequence":_integer(seq),"state":_enum(st,("queued","claimed","expired","blocked","needs_reconcile","staged","reused_lexical")),
                           "reason":_enum(b.get("reason"),("claim_requires_review","expired","policy_revoked","manifest_expired")) if b.get("reason") else None,
                           "task_id":_identifier(task),"expires_at_epoch":_integer(expires)})
        has_egress=db.execute("SELECT to_regclass('provider_egress_handoff') IS NOT NULL").fetchone()[0]
        calls=_call_rows(db,identity["scope"],limit,pg=True,has_egress=has_egress)
        result={"available":True,"backend":"postgres_control","binding":"verified","scope":identity["scope"],"source":identity["source"],
                "observed_at_epoch":int(time.time()),"read_only":True,"queue":{"policy_revoked":qr[3],
                "queue_policy_recorded_not_expired":not qr[3] and int(time.time())<cfg["expires"],"cursor":qr[2],"counts":counts,"recent":_page(recent,limit)},
                "tasks":_task_rows(db,key,limit),"calls":calls,"feedback":_feedback_rows(db,key,q[1],q[2],limit),
                "knowledge":{"available":False,"reason":"separate_k01_authority"}}
    need(_identity(root)[1]==identity and local_marker(root)==marker)
    return result
