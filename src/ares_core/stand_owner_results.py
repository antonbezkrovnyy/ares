"""Bounded owner-local results, not a rule export or execution interface.

Technical identities and closed metadata only. Every state read is scoped;
no query selects raw events, provider requests/responses or free-text feedback.
Registry manifests, gate receipts and the owner-local parser overlay artifact
are integrity checked; rule contents and descriptive text are never exposed. K01 and runtime activation differ.
"""
from pathlib import Path
import os
import sqlite3

from .contracts import canonical_json,content_digest,load_json,validate_id
from .domains.rules import token,version
from .stand_dashboard_data import _enum,_integer,_identifier,_digest,_timestamp,_page
from .stand_observability import _readonly,_table,_CALL,_DOMAIN,_REASON
from .transport_provenance import checked_provenance
from .stand_live_inspect import view as occurrence_view,JOB_STATES,CANDIDATE_STATES,PUB_STATES

DOMAINS=("parser","normalization","taxonomy")
KINDS=("rule","component","dictionary","capability","module","class","profile")
# Only names from installed F03 descriptors. Unknown owner data never becomes a label.
TOOL_NAMES=frozenset(d+"."+n for d in DOMAINS for n in (
    "search","read","run","probe","draft","repair","evaluate","inspect","catalog","catalog_get",
    "operation_preview","preview","test","stage","case_status","propose_requirement","report_feedback",
    "list_open_feedback","get_feedback","web_search","semantic_search","profile_get","profile_check","profile_materialize"))
TOOL_NAMES|=frozenset(prefix+"."+n for prefix in ("parser.component","parser.graph","normalization.asset","taxonomy.module","taxonomy.class")
                      for n in ("search","read","inspect","catalog","draft","repair","preview","test","stage",
                                "report_feedback","list_open_feedback","get_feedback","find","get"))
TOOL_STATES=("success","rejected","confirmed","succeeded")
FEEDBACK_CATEGORIES=("knowledge","capability","tool","policy","evidence","runtime","other")
CHAIN_STATES=("normalization_ready","normalization_running","awaiting_taxonomy_evidence","taxonomy_ready",
              "taxonomy_running","taxonomy_staged","taxonomy_publishing","taxonomy_published","assembled",
              "activating","replaying","completed","blocked","needs_reconcile","revoked")
SEMANTIC_REASONS=tuple(set(_REASON)|{"uncertain_prior_attempt","owner_research_incomplete","owner_research_unconfirmed","normalization_independent_controls_failed","lost_or_unconfirmed_task","taxonomy_not_proved_or_unconfirmed","operator_revoked_pointer_not_changed","live_chain_replay_not_proved","normalization_unconfirmed","normalization_not_proved_or_unconfirmed","taxonomy_independent_controls_failed"})
NORM_STATES=("intent","started","blocked","needs_reconcile","published")
TAX_STATES=("approved","running","started","staged","publishing","published","blocked","needs_reconcile","revoked")

def need(ok):
    if not ok:raise ValueError("owner_results.integrity")

def unavailable(reason):return {"available":False,"reason":reason}

def _bound_limit(limit):
    need(type(limit) is int and 1<=limit<=50);return limit

def _safe(fn,*args):
    try:return fn(*args)
    except (sqlite3.Error,OSError,ValueError,TypeError,KeyError,AttributeError,OverflowError):return unavailable("metadata_unavailable")

def _ref(x,scope):
    need(type(x) is dict and x.get("scope")==scope and x.get("domain") in DOMAINS and
         x.get("kind") in KINDS and token(x.get("id")) and version(x.get("version")) and _digest(x.get("digest")))
    return {k:x[k] for k in ("domain","kind","id","version","digest")}

def registry_view(db,scope,limit):
    """Same fixed K01 SQL through SQLite readonly or PG read-only transaction."""
    _bound_limit(limit)
    key=canonical_json(scope).decode()
    q="""SELECT h.domain,h.kind,h.entity_id,r.version,h.digest,r.ordinal,c.manifest,r.gate_receipt
         FROM k01_heads h JOIN k01_releases r ON h.scope=r.scope AND h.digest=r.digest
         JOIN k01_candidates c ON h.scope=c.scope AND h.digest=c.digest
         WHERE h.scope=? AND h.domain=? AND h.kind='rule'
         ORDER BY r.ordinal DESC,h.entity_id LIMIT ?"""
    groups={}
    for domain in DOMAINS:
        rows=db.execute(q,(key,domain,limit+1)).fetchall();out=[]
        for row in rows:
            d,k,i,v,dig,ordinal,mraw,graw=tuple(row)
            manifest=load_json(mraw);gate=load_json(graw)
            identity={"scope":scope,"domain":d,"kind":k,"id":i,"version":v}
            pin=_ref({**identity,"digest":dig},scope)
            checks=gate["checks"]
            need(content_digest(manifest)==dig and manifest["identity"]==identity and _digest(manifest["content_digest"])
                 and gate["candidate_digest"]==dig and content_digest(gate["inputs"])==gate["context_digest"]
                 and gate["passed"] is True and type(checks) is dict and bool(checks) and all(x is True for x in checks.values()))
            out.append({**pin,"native_digest":manifest["content_digest"],"published_ordinal":_integer(ordinal),
                        "gate_passed":True,"gate_checks":len(checks),"dependency_count":len(manifest["dependencies"])})
        total=db.execute("SELECT count(*) FROM k01_heads WHERE scope=? AND domain=? AND kind='rule'",(key,domain)).fetchone()[0]
        staged=db.execute("""SELECT count(*) FROM k01_candidates c WHERE c.scope=? AND c.domain=? AND c.kind='rule'
                   AND NOT EXISTS(SELECT 1 FROM k01_releases r WHERE r.scope=c.scope AND r.digest=c.digest)""",(key,domain)).fetchone()[0]
        groups[domain]={**_page(out,limit),"total":total,"unpublished_candidates":staged}
    return {"available":True,"authority":"current_published_k01_heads_not_runtime_activation","groups":groups}

def k01_policy(state,scope,source,operator):
    if not _table(state,"stand_k01_backend"):return None
    rows=state.execute("SELECT singleton,body FROM stand_k01_backend").fetchall()
    if not rows:return None
    need(len(rows)==1 and rows[0][0]==1)
    p=load_json(rows[0][1])
    need(type(p) is dict and set(p)=={"format","scope","source","operator_id","schema","binding_id","state"} and
         p["format"]=="ares.stand.k01-backend/1" and (p["scope"],p["source"],p["operator_id"])==(scope,source,operator)
         and p["state"] in ("pending","active"))
    validate_id(p["binding_id"])
    from .stand_knowledge_backend import _schema
    _schema(p["schema"])
    return p

def local_registry(root,state,scope,source,operator,limit):
    p=k01_policy(state,scope,source,operator)
    if p is not None:
        return {**unavailable("postgres_k01_results_required"),"backend":"postgres","binding_state":p["state"]}
    parent=Path(root)/"research"
    if not os.path.lexists(parent/"knowledge.db"):return {**unavailable("not_provisioned"),"backend":"sqlite"}
    from .runtime_stand import _private_dir
    _private_dir(parent)
    with _readonly(parent,"knowledge.db") as db:
        return {**registry_view(db,scope,limit),"backend":"sqlite"}

def _tool_trace(trace):
    if type(trace) is not dict or trace.get("witness_verified") is not True:
        return []
    out=[]
    for row in (trace.get("tools") or [])[:50]:
        if type(row) is not dict:continue
        tool=_enum(row.get("tool"),TOOL_NAMES);status=_enum(row.get("status"),TOOL_STATES)
        item={"tool":tool,"status":status,"reason":_enum(row.get("reason"),_REASON) if row.get("reason") else None}
        # Never pass free-form problem/remedy, argument values or evidence.
        # The closed classification codes are useful even when text is hidden.
        feedback=row.get("feedback")
        if type(feedback) is dict:
            item["feedback"]={"category":_enum(feedback.get("category"),FEEDBACK_CATEGORIES),"blocking":feedback.get("blocking") is True}
        out.append(item)
    return out

def _queue(state,scope,source,operator,limit,at):
    result=occurrence_view(state,scope,source,operator,limit=limit,now=at)
    if not result.get("configured") or not result.get("available"):return result
    key=canonical_json(scope).decode()
    if not _table(state,"stand_live_raw_candidate"):return result
    stream=state.execute("SELECT stream FROM stand_live_parser_queue WHERE scope=? AND source=? AND operator_id=?",(key,source,operator)).fetchone()[0]
    validate_id(stream)
    for item in result["recent"]:
        c=state.execute("""SELECT receipt,digest FROM stand_live_raw_candidate
            WHERE scope=? AND stream=? AND source=? AND operator_id=? AND observation=? AND attempt=?""",
            (key,stream,source,operator,item["observation_id"],item["attempt"])).fetchall()
        need(len(c)<=1)
        if c:
            v=load_json(c[0][0]);need(content_digest(v)==c[0][1] and v["scope"]==scope and v["source"]==source and
                                      v["operator_id"]==operator and v["runtime_stream_id"]==stream and v["observation_id"]==item["observation_id"] and
                                      v["attempt"]==item["attempt"] and item["candidate"] is not None)
            candidate=item["candidate"]
            candidate["native_digest"]=_digest(v.get("candidate_digest"))
            candidate["tool_trace"]=_tool_trace(v.get("trace"))
            # Rule body never selected. Metadata only, exact native body digest
            # checked inside SQLite before exposing identity of a staged rule.
            if v.get("candidate_digest") and v["state"]=="staged":
                from hashlib import sha256
                state.create_function("ares_rule_sha256",1,lambda s:sha256(s.encode()).hexdigest() if type(s) is str else None,deterministic=True)
                meta=state.execute("""SELECT json_extract(rule,'$.id'),json_extract(rule,'$.version'),
                    json_extract(rule,'$.codec'),ares_rule_sha256(rule) FROM stand_live_raw_candidate
                    WHERE scope=? AND stream=? AND source=? AND operator_id=? AND observation=? AND attempt=?""",
                    (key,stream,source,operator,item["observation_id"],item["attempt"])).fetchone()
                if meta and meta[3]==v["candidate_digest"] and token(meta[0]) and version(meta[1]):
                    candidate["rule"]={"id":meta[0],"version":meta[1],"codec":_enum(meta[2],("json-object","ordered-kv","literal-template","component-graph"))}
    return result

def _call_rows(db,scope,limit,*,pg=False,has_egress=False):
    key=canonical_json(scope).decode()
    cast=lambda expr,path: ("("+expr+"::jsonb #>> '{"+",".join(path.split("."))+"}')" if pg else f"json_extract({expr},'$.{path}')")
    # Select only accounting scalars and the exact closed transport observation.
    select=f"""SELECT c.call_id,c.task_id,c.operation_id,c.created_at,c.state,c.reason,
       {cast("c.request","route_kind")} route_kind,
       {cast("c.result","actual_input_tokens")} actual_in,{cast("c.result","actual_output_tokens")} actual_out,
       {cast("e.value","evidence.transport_provenance.stage")} stage,
       {cast("e.value","evidence.transport_provenance.handoff")} handoff,
       {cast("e.value","evidence.transport_provenance.category")} category,
       {cast("e.value","evidence.transport_provenance.status_class")} status_class,
       {cast("e.value","state")} effect_state,
       {cast("e.value","task_id")} effect_task,
       {cast("e.value","request.call_id")} effect_call,
       {cast("e.value","request.request_digest")} effect_digest,c.request_digest,
       """+("EXISTS(SELECT 1 FROM provider_egress_handoff p WHERE p.scope=c.scope AND p.call_id=c.call_id)" if has_egress else "NULL")+""" handoff_receipt
       FROM f04_call c LEFT JOIN f02_history e ON e.scope=c.scope AND e.kind='effect' AND e.id=c.operation_id
       AND NOT EXISTS(SELECT 1 FROM f02_history n WHERE n.scope=e.scope AND n.kind=e.kind AND n.id=e.id AND n.revision>e.revision)
       WHERE c.scope=? ORDER BY c.created_at DESC,c.call_id DESC LIMIT ?"""
    rows=db.execute(select,(key,limit+1)).fetchall()
    out=[]
    for r in rows:
        call,task,op,at,state,reason,kind,tin,tout,stage,handoff,cat,status,es,et,ec,ed,req,recorded=tuple(r)
        p={"stage":stage,"handoff":handoff,"category":cat}
        if status is not None:p["status_class"]=status
        observed=checked_provenance(p) if state=="unknown" and es=="UNKNOWN" and et==task and ec==call and ed==req else None
        def number(x):
            if pg and type(x) is str and x.isascii() and x.isdigit() and len(x)<=16:x=int(x)
            return _integer(x)
        out.append({"call_id":_identifier(call),"task_id":_identifier(task),"created_at":_timestamp(at),
                    "state":_enum(state,_CALL),"reason":_enum(reason,_REASON) if reason else None,
                    "route_kind":_enum(kind,("community_hosted","customer_provider","customer_local")),
                    "settled_input_tokens":number(tin) if state=="settled" else None,
                    "settled_output_tokens":number(tout) if state=="settled" else None,
                    "possible_handoff_receipt":bool(recorded) if recorded is not None else None,
                    "transport_observation":observed})
    return _page(out,limit)

def _semantic(state,scope,source,operator,limit):
    key=canonical_json(scope).decode()
    groups={}
    for owner,table,body,digest,allowed in (
        ("normalization","stand_live_normalization","body","digest",NORM_STATES),
        ("taxonomy","stand_live_taxonomy_case","receipt","receipt_digest",TAX_STATES),
        ("chain","stand_live_full_chain","receipt","receipt_digest",CHAIN_STATES)):
        if not _table(state,table):groups[owner]=unavailable("not_provisioned");continue
        rows=state.execute(f"SELECT case_id,{body},{digest} FROM {table} WHERE scope=? AND source=? AND operator_id=? ORDER BY rowid DESC LIMIT ?",
                           (key,source,operator,limit+1)).fetchall()
        out=[]
        for cid,raw,dig in rows:
            v=load_json(raw)
            need(content_digest(v)==dig and _identifier(cid) is not None)
            if owner=="normalization":need(v["case_id"]==cid and v["scope"]==scope and v["source"]==source and v["operator_id"]==operator)
            need(v["state"] in allowed)
            proof=v.get("proof") or {}
            r=v.get("normalization_release_ref") or v.get("release_ref") or v.get("taxonomy_release_ref")
            out.append({"case_id":_identifier(cid),"task_id":_identifier(v.get("task_id")),"state":v["state"],
                "reason":_enum(v.get("reason"),SEMANTIC_REASONS) if v.get("reason") else None,
                "release":_ref(r,scope) if r else None,
                "validation_passed":((proof.get("validation") or {}).get("passed") if type(proof.get("validation")) is dict else proof.get("validation")) is True,
                "blind_passed":((proof.get("blind") or {}).get("passed") if type(proof.get("blind")) is dict else proof.get("blind")) is True,
                "replay_completed":v["state"]=="completed",
                "tool_trace":_tool_trace({**(v.get("trace") or proof.get("tool_trace") or {}),"witness_verified":True}) if (v.get("trace") or proof.get("tool_trace")) else []})
        groups[owner]=_page(out,limit)
    return {"available":True,"groups":groups}

def _overlay(state,scope,source,operator,limit):
    if not (_table(state,"stand_parser_overlay_active") and _table(state,"stand_parser_overlays")):
        return unavailable("not_provisioned")
    key=canonical_json(scope).decode()
    row=state.execute("""SELECT o.overlay_id,o.body,o.digest FROM stand_parser_overlay_active a
        JOIN stand_parser_overlays o ON a.scope=o.scope AND a.source=o.source AND a.operator_id=o.operator_id AND a.overlay_id=o.overlay_id
        WHERE a.scope=? AND a.source=? AND a.operator_id=?""",(key,source,operator)).fetchone()
    if row is None:return unavailable("no_active_overlay")
    # Read the canonical overlay artifact only to verify its stored digest.
    # Return typed rule identities and codec, never discriminators/captures.
    from .domains.rules import ref
    raw=load_json(row[1]);need(content_digest(raw)==row[2] and raw["pin"]["overlay_id"]==row[0] and raw["pin"]["scope"]==scope and raw["pin"]["source_id"]==source)
    rules=raw["rules"]["parsers"];provisional=raw.get("provisional_rules",[])
    provisional_digests={x["parser"]["digest"] for x in provisional if isinstance(x,dict) and isinstance(x.get("parser"),dict) and _digest(x["parser"].get("digest"))}
    # Provisional records may be opaque native refs; don't mislabel a mixed
    # overlay as semantic authority just because a specific identity is absent.
    out=[]
    for rule in rules[:limit+1]:
        pin=ref(rule);need(token(pin["id"]) and version(pin["version"]) and _digest(pin["digest"]))
        out.append({**pin,"codec":_enum(rule.get("codec"),("json-object","ordered-kv","literal-template","component-graph")),
                    "authority":"provisional_lexical" if pin["digest"] in provisional_digests else "parser_preview_only"})
    return {**_page(out,limit),"overlay_id":row[0],"includes_provisional":bool(provisional),"total":len(rules),"authority":"parser_preview_only_not_full_runtime"}

def local_view(root,state,scope,source,operator,limit,at):
    _bound_limit(limit)
    if os.path.lexists(Path(root)/"postgres-control.json"):
        return unavailable("postgres_control_results_required")
    return {"available":True,"backend":"sqlite_control","knowledge":_safe(local_registry,root,state,scope,source,operator,limit),
            "queue":_safe(_queue,state,scope,source,operator,limit,at),"overlay":_safe(_overlay,state,scope,source,operator,limit),
            "calls":_safe(lambda:_call_rows(state,scope,limit,has_egress=_table(state,"provider_egress_handoff"))) if _table(state,"f04_call") else unavailable("not_provisioned"),
            "semantic":_safe(_semantic,state,scope,source,operator,limit)}


def observe(root,expected_identity,limit,*,now=None):
    """Independent WAL-aware metadata read, no stand writer lock or recovery.

    The private config identity and PG marker are checked both before and after;
    this is a per-database read transaction, never a cross-DB atomic assertion.
    """
    import time
    from .runtime_stand import CONFIG,_decode_config,_private_dir,_read_json
    from .stand_observability import ObservationError
    root=_private_dir(Path(root))
    def identity():
        scope,source,operator,_,_=_decode_config(_read_json(root/CONFIG,32768,private=True))
        return {"scope":scope,"source":source,"operator_id":operator}
    def fence():
        if identity()!=expected_identity:raise ObservationError("observe.scope_changed")
        if os.path.lexists(root/"postgres-control.json"):raise ObservationError("observe.postgres_control_authoritative")
    if os.path.lexists(root/"postgres-control.json"):
        from .stand_pg_results_publisher import read_snapshot
        return read_snapshot(root,expected_identity)
    fence()
    at=int(time.time()) if now is None else now
    need(type(at) is int and at>=0)
    with _readonly(root,"state.db") as state:
        started=time.monotonic()
        state.set_progress_handler(lambda: int(time.monotonic()-started>3),2000)
        result=local_view(root,state,expected_identity["scope"],expected_identity["source"],expected_identity["operator_id"],limit,at)
    fence()
    return {**result,"observed_at_epoch":at,"identity":expected_identity,
            "consistency":"per_database_read_transaction_not_cross_database_atomic"}
