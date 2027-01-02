"""Read-only, closed-category projection of durable learning journals.

This is recorded metadata, not a provider, workflow or process health probe.
No rule body, policy, fixture, candidate, raw event, scope from other rows or
opaque receipt contents are returned.
"""
from .contracts import load_json,content_digest
from .stand_observability import _table,_buckets,_count


def _closed_groups(db,table,column,allowed,key):
    if not _table(db,table):return None
    # All identifiers and SQL expressions are internal literals below.
    return _buckets(db.execute(f"SELECT {column},count(*) FROM {table} WHERE scope=? AND source=? AND operator_id=? GROUP BY {column}",key),allowed)


def _receipt_state(db,table,allowed,key):
    if not _table(db,table):return "not_recorded"
    row=db.execute(f"SELECT receipt,receipt_digest FROM {table} WHERE scope=? AND source=? AND operator_id=?",key).fetchone()
    if row is None:return "not_recorded"
    v=load_json(row[0]);state=v.get("state") if isinstance(v,dict) else None
    if content_digest(v)!=row[1] or state not in allowed:return "unavailable"
    return state


def _supervisor(db,key):
    if not _table(db,"stand_learning_supervisor"):return "not_recorded"
    row=db.execute("SELECT binding,binding_digest,revoked FROM stand_learning_supervisor WHERE scope=? AND source=? AND operator_id=?",key).fetchone()
    if row is None:return "not_recorded"
    v=load_json(row[0]);identity=(load_json(key[0]),key[1],key[2])
    if not isinstance(v,dict) or content_digest(v)!=row[1] or tuple(v.get(k) for k in ("scope","source","operator_id"))!=identity or row[2] not in (0,1):return "unavailable"
    return "revoked" if row[2] else "approval_recorded"


def projection(db,scope_key,source,operator_id):
    k=(scope_key,source,operator_id)
    family_count=None if not _table(db,"stand_family_semantic") else _count(db,"SELECT count(*) FROM stand_family_semantic WHERE scope=? AND source=? AND operator_id=?",k)
    bound=None if not _table(db,"stand_supervisor_temporal_binding") else _count(db,"SELECT count(*) FROM stand_supervisor_temporal_binding WHERE scope=? AND source=? AND operator_id=?",k)
    return {"available":True,"observation":"durable_recorded_metadata_only","liveness":"not_probed",
        "supervisor_authority":_supervisor(db,k),
        "learning_work":_closed_groups(db,"stand_learning_work","state",("pending","awaiting_evidence","prepared","blocked","needs_reconcile"),k),
        "execution":_receipt_state(db,"stand_learning_execution",("approved","claimed","assembled","blocked","needs_reconcile","revoked"),k),
        "activation":_receipt_state(db,"stand_learning_activation",("approved","activating","replaying","rolling_back","completed","rolled_back","blocked","needs_reconcile","revoked"),k),
        "family_evidence":_closed_groups(db,"stand_family_generation","state",("collecting","frozen"),k),
        "family_parser":_closed_groups(db,"stand_family_parser","CASE WHEN json_valid(receipt) THEN json_extract(receipt,'$.state') ELSE NULL END",("intent","prepared","started","staged","blocked","needs_reconcile"),k),
        "semantic_manifests":family_count,"temporal_policy_bindings":bound,
        "temporal_ticks":_closed_groups(db,"stand_supervisor_temporal_ticks","state",("claimed","completed","uncertain"),k)}
