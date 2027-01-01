"""Bounded owner-local dashboard metadata from the existing snapshot transaction.

No raw event/diagnostic content, rules, tool arguments, private trace or
feedback narrative is selected. All SQL selectors are fixed, scope-filtered.
"""
from datetime import datetime, timezone
import sqlite3
from .contracts import validate_id
from .contracts_schema import TASK_STATES, MAX_INT
from .domains.rules import token, version
from .stand_observability import _OUTCOMES, _AVAIL, _DOMAIN, _REASON, _HEX, _EFFECT, _LATEST, _one, _count, _table

FORMAT = "ares.local.dashboard.details/1.0.0"
_STEP_KINDS = ("model", "tool", "validate", "publish", "wait")
_STEP_STATES = ("planned", "running", "settled", "unknown")
_TASK_KINDS = frozenset(("research_parser", "research_rule", "research_parser_component",
                         "research_parser_graph", "research_normalization_profile",
                         "research_module_definition", "research_class_definition", "research_normalization_asset"))
_GROUPS = ("parsers", "normalizers", "taxonomies", "parser_components", "module_definitions")


def _enum(value, choices):
    return value if isinstance(value, str) and value in choices else "other"


def _integer(value):
    return value if type(value) is int and 0 <= value <= MAX_INT else None


def _identifier(value):
    try:
        return validate_id(value)
    except (ValueError, TypeError):
        return None


def _digest(value):
    return value if type(value) is str and _HEX.fullmatch(value) else None


def _timestamp(value):
    if type(value) is not str or len(value) > 40:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None or parsed.utcoffset().total_seconds() != 0:
            return None
        return parsed.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    except (ValueError, TypeError, OverflowError):
        return None


def _page(rows, limit):
    return {"available": True, "rows": rows[:limit], "limit": limit, "more": len(rows) > limit}


def _runtime_rows(db, sb, source, now, limit, failures=False):
    where = " AND o.outcome NOT IN ('received','complete')" if failures else ""
    rows = db.execute("""SELECT o.id, o.received, o.size, o.expires, o.availability, o.outcome,
           o.active_attempt, o.duplicates, o.raw IS NOT NULL AS physically_retained,
           json_extract(a.pin,'$.bundle_id') AS bundle_id
         FROM obs o LEFT JOIN attempts a ON a.observation=o.id AND a.revision=o.active_attempt
         WHERE o.scope=? AND o.source=?""" + where + """
         ORDER BY o.received DESC,o.id DESC LIMIT ?""", (sb, source, limit + 1))
    out = []
    for r in rows:
        expires = _integer(r["expires"])
        retained = bool(r["physically_retained"])
        out.append({"observation_id": _identifier(r["id"]), "received_at_epoch": _integer(r["received"]),
                    "size_bytes": _integer(r["size"]), "expires_at_epoch": expires,
                    "availability": _enum(r["availability"], _AVAIL), "outcome": _enum(r["outcome"], _OUTCOMES),
                    "active_attempt": _integer(r["active_attempt"]), "duplicate_deliveries": _integer(r["duplicates"]),
                    "physically_retained": retained,
                    "recoverable_by_retention": retained and expires > now if expires is not None else None,
                    "bundle_id": _digest(r["bundle_id"])})
    return _page(out, limit)


def _task_rows(db, key, limit):
    rows = db.execute("""SELECT h.id,h.revision,
           json_extract(h.value,'$.owner_domain') owner_domain,
           json_extract(h.value,'$.kind') task_kind,json_extract(h.value,'$.state') state,
           json_extract(h.value,'$.reason_code') reason_code,
           json_extract(h.value,'$.created_at') created_at,json_extract(h.value,'$.updated_at') updated_at,
           json_extract(h.value,'$.current_epoch') current_epoch,
           c.revision checkpoint_revision,json_extract(c.value,'$.epoch') checkpoint_epoch,
           json_extract(c.value,'$.checkpoint.model_calls') checkpoint_model_calls,
           json_extract(c.value,'$.checkpoint.tool_calls') checkpoint_tool_calls
        FROM f02_history h LEFT JOIN f02_history c
          ON c.scope=h.scope AND c.kind='checkpoint' AND c.id=h.id
          AND NOT EXISTS(SELECT 1 FROM f02_history n WHERE n.scope=c.scope AND n.kind=c.kind AND n.id=c.id AND n.revision>c.revision)
          AND json_extract(c.value,'$.scope')=h.scope
        WHERE h.scope=? AND h.kind='task' AND json_extract(h.value,'$.scope')=h.scope
          AND NOT EXISTS(SELECT 1 FROM f02_history n WHERE n.scope=h.scope AND n.kind=h.kind AND n.id=h.id AND n.revision>h.revision)
        ORDER BY json_extract(h.value,'$.updated_at') DESC,h.id DESC LIMIT ?""", (key, limit + 1))
    out = []
    for r in rows:
        reason = r["reason_code"]
        out.append({"task_id": _identifier(r["id"]), "revision": _integer(r["revision"]),
                    "domain": _enum(r["owner_domain"], _DOMAIN), "kind": _enum(r["task_kind"], _TASK_KINDS),
                    "state": _enum(r["state"], TASK_STATES),
                    "reason": _enum(reason, _REASON) if reason is not None else None,
                    "created_at": _timestamp(r["created_at"]), "updated_at": _timestamp(r["updated_at"]),
                    "current_epoch": _integer(r["current_epoch"]),
                    "checkpoint_revision": _integer(r["checkpoint_revision"]), "checkpoint_epoch": _integer(r["checkpoint_epoch"]),
                    "checkpoint_model_calls": _integer(r["checkpoint_model_calls"]),
                    "checkpoint_tool_calls": _integer(r["checkpoint_tool_calls"])})
    return {**_page(out, limit), "scope_kind": "installation_tenant_environment",
            "counter_semantics": "latest_recorded_checkpoint_per_task_not_cumulative"}


def _feedback_rows(runtime, state, key, source, limit):
    if not (_table(runtime, "research_stream") and
            all(_table(state, t) for t in ("k06_feedback", "k06_occurrences", "k06_work"))):
        return {"available": False, "reason": "not_provisioned"}
    stream = _count(runtime, "SELECT id FROM research_stream")
    rows = state.execute("""WITH scoped AS (
          SELECT f.id,json_extract(f.origin,'$.outcome') outcome,
          CASE json_extract(f.origin,'$.outcome')
            WHEN 'unknown_format' THEN 'parser' WHEN 'ambiguous_parser' THEN 'parser' WHEN 'parser_error' THEN 'parser'
            WHEN 'normalization_error' THEN 'normalization' WHEN 'taxonomy_error' THEN 'taxonomy' ELSE NULL END domain
          FROM k06_feedback f WHERE f.scope=? AND json_extract(f.origin,'$.source')=?)
        SELECT o.observation,o.revision,s.id,s.outcome,s.domain,w.task,
          CASE WHEN o.resolution IS NOT NULL THEN 'resolved' WHEN s.domain IS NULL THEN 'blocked'
            WHEN w.task IS NULL THEN 'awaiting_plan' ELSE 'open' END status
        FROM scoped s JOIN k06_occurrences o ON o.scope=? AND o.stream=? AND o.feedback=s.id
        LEFT JOIN k06_work w ON w.scope=? AND w.feedback=s.id AND w.domain=s.domain
        ORDER BY o.rowid DESC LIMIT ?""", (key, source, key, stream, key, limit + 1))
    return _page([{"observation_id": _identifier(r["observation"]), "attempt": _integer(r["revision"]),
                   "feedback_id": _identifier(r["id"]), "outcome": _enum(r["outcome"], _OUTCOMES),
                   "owner_domain": _enum(r["domain"], _DOMAIN) if r["domain"] is not None else None,
                   "task_id": _identifier(r["task"]), "status": _enum(r["status"], ("resolved","blocked","awaiting_plan","open"))}
                  for r in rows], limit)


def _steps(db, key):
    counts = {k: dict.fromkeys((*_STEP_STATES, "other"), 0) for k in (*_STEP_KINDS, "other")}
    for kind, state, n in db.execute(_LATEST + "SELECT json_extract(value,'$.kind'),json_extract(value,'$.state'),count(*) FROM latest GROUP BY 1,2", (key, "step")):
        counts[_enum(kind, _STEP_KINDS)][_enum(state, _STEP_STATES)] += n
    return {"available": True, "scope_kind": "installation_tenant_environment",
            "semantics": "latest_state_each_durable_f02_step", "by_kind": counts}


def _tool_effects(db,key):
    counts=dict.fromkeys((*_EFFECT,"other"),0)
    # F03 journals actual owner tool invocations as F02 effects. This checks
    # only the closed request's structural marker; never selects request values.
    for state,n in db.execute(_LATEST+"""SELECT json_extract(value,'$.state'),count(*) FROM latest
        WHERE json_type(value,'$.request.tool_ref')='object' AND json_type(value,'$.request.invocation_id')='text'
        GROUP BY 1""",(key,"effect")):
        counts[_enum(state,_EFFECT)]+=n
    return {"available":True,"scope_kind":"installation_tenant_environment",
            "semantics":"latest_durable_f02_effect_state_per_tool_invocation","counts":counts}


def _versions(db, key, source, bundle, limit):
    active = bundle.get("active")
    if active is None:
        return {"available": False, "reason": "no_verified_active_bundle"}
    pin = active["bundle_id"]
    result = {}
    for group in _GROUPS:
        path = "$.bundle.artifact." + group
        total = _count(db, "SELECT coalesce(json_array_length(body,?),0) FROM bundles WHERE scope=? AND source=? AND id=?",
                       (path, key, source, pin))
        rows = db.execute("""SELECT json_extract(j.value,'$.ref.id') id,
                 json_extract(j.value,'$.ref.version') version,json_extract(j.value,'$.ref.digest') digest
            FROM bundles b,json_each(b.body,?) j WHERE b.scope=? AND b.source=? AND b.id=?
            ORDER BY json_extract(j.value,'$.ref.id') LIMIT ?""", (path, key, source, pin, limit + 1))
        out = []
        for r in rows:
            if not (token(r["id"]) and version(r["version"]) and _digest(r["digest"])):
                return {"available": False, "reason": "active_version_metadata_invalid"}
            out.append({"id": r["id"], "version": r["version"], "digest": r["digest"]})
        result[group] = {**_page(out, limit), "total": total}
    return {"available": True, "bundle_id": pin, "groups": result}


def dashboard_details(runtime, state, bundles, sb, key, source, now, bundle, *, limit):
    """Run inside the existing private immutable snapshot's database contexts."""
    if type(limit) is not int or not 1 <= limit <= 50:
        raise ValueError("observe.dashboard_limit")
    def safe(fn,*args,**kw):
        try:return fn(*args,**kw)
        except (sqlite3.Error,ValueError,TypeError,KeyError,OverflowError):
            return {"available":False,"reason":"detail_unavailable"}
    return {"format": FORMAT, "recent_observations": safe(_runtime_rows,runtime,sb,source,now,limit),
            "recent_noncomplete": safe(_runtime_rows,runtime,sb,source,now,limit,failures=True),
            "recent_tasks": safe(_task_rows,state,key,limit), "recent_feedback": safe(_feedback_rows,runtime,state,key,source,limit),
            "step_counts": safe(_steps,state,key), "tool_effects":safe(_tool_effects,state,key), "active_versions": safe(_versions,bundles,key,source,bundle,limit),
            "private_tool_feedback": {"available": False, "reason": "private_owner_material_not_read"}}
