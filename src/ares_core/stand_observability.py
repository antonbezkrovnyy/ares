"""Read-only owner-local operational snapshot; no sweeps or live probes."""
from contextlib import contextmanager,ExitStack
from datetime import datetime,timezone
from fractions import Fraction
import hashlib
import os
from pathlib import Path
import re
import sqlite3
import time
from .contracts import canonical_json,validate_contract
from .contracts_schema import TASK_STATES,ERRORS

FORMAT="ares.local.stand.observation/1.0.0"
_OUTCOMES=("received","complete","unknown_format","ambiguous_parser","parser_error","normalization_error",
           "taxonomy_error","missing_capability","invalid","incomplete","runtime_failure","lost")
_AVAIL=("retained","released_complete","expired","evicted","rejected_size","rejected_encoding")
_REQ=("REQUESTED","ACCEPTED","IN_PROGRESS","WAITING_DEPENDENCY","VERIFICATION","SATISFIED","BLOCKED","REJECTED","CANCELLED")
_EFFECT=("INTENT","DISPATCHED","UNKNOWN","CONFIRMED","REJECTED")
_CALL=("reserved","dispatched","unknown","settled","released")
_ADMISSION=("granted","released","revoked","expired")
_DOMAIN=("parser","normalization","taxonomy","other")
_REASON=tuple(sorted(set(ERRORS)|{"requirement.requester_withdrawn","requirement.unsupported","requirement.evidence_unavailable",
    "requirement.plan_conflict","state.transition","model.not_dispatched","effect.not_applied","tool.rejected",
    "tool.budget_exhausted","model.budget_exhausted"}))
_HEX=re.compile(r"[a-f0-9]{64}\Z")
_VERSION=re.compile(r"[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}\Z")
class ObservationError(ValueError):pass
def _one(db,sql,params=()):return db.execute(sql,params).fetchone()
def _count(db,sql,params=()):return _one(db,sql,params)[0]
def _table(db,name):return bool(_one(db,"SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",(name,)))
def _buckets(rows,allowed):
    out=dict.fromkeys((*allowed,"other"),0)
    for k,n in rows:out[k if k in allowed else "other"]+=n
    return out
def _age(now,stamp):
    if stamp is None:return None
    if isinstance(stamp,str):stamp=int(datetime.fromisoformat(stamp.replace("Z","+00:00")).timestamp())
    return now-int(stamp) if int(stamp)<=now else None
def _timestamp(now):return datetime.fromtimestamp(now,timezone.utc).isoformat(timespec="microseconds").replace("+00:00","Z")

@contextmanager
def _readonly(root,name):
    """SQLite read transaction: never ignore WAL or assume a live DB immutable."""
    from .sqlite_file_identity import private_sqlite_stat
    p=root/name;private_sqlite_stat(p);sides={};db=None
    try:
        for suffix in ("-wal","-shm","-journal"):
            side=root/(name+suffix)
            if side.exists() or side.is_symlink():
                try:sides[suffix]=private_sqlite_stat(side).st_size
                except FileNotFoundError:raise ObservationError("observe.uncheckpointed_state") from None
        # A nonempty rollback journal or WAL without a readable index may
        # require recovery. This observer never performs recovery.
        if sides.get("-journal",0) or (sides.get("-wal",0) and "-shm" not in sides):
            raise ObservationError("observe.uncheckpointed_state")
        db=sqlite3.connect(p.absolute().as_uri()+"?mode=ro",uri=True,timeout=1,isolation_level=None)
        db.row_factory=sqlite3.Row;db.execute("PRAGMA query_only=ON");db.execute("BEGIN")
        db.execute("SELECT count(*) FROM sqlite_master").fetchone()
        yield db
    except sqlite3.Error as exc:
        code=getattr(exc,"sqlite_errorcode",0)&255
        if code in (sqlite3.SQLITE_BUSY,sqlite3.SQLITE_LOCKED,sqlite3.SQLITE_READONLY,sqlite3.SQLITE_CANTOPEN) or getattr(exc,"sqlite_errorname","") in {"SQLITE_IOERR_SHMOPEN","SQLITE_IOERR_SHMLOCK","SQLITE_IOERR_SHMMAP"}:
            raise ObservationError("observe.uncheckpointed_state") from None
        raise
    finally:
        if db is not None:db.close()

def _runtime(db,scope,source,now,stream_mode=None):
    q=(scope,source)
    row=_one(db,"""SELECT count(*) accepted,coalesce(sum(duplicates),0) duplicates,min(received) first_received,
        max(received) last_received,count(CASE WHEN raw IS NOT NULL THEN 1 END) retained,
        coalesce(sum(CASE WHEN raw IS NOT NULL THEN size ELSE 0 END),0) retained_bytes,
        count(CASE WHEN raw IS NOT NULL AND expires<=? THEN 1 END) expired_unswept,
        coalesce(sum(CASE WHEN raw IS NOT NULL AND expires<=? THEN size ELSE 0 END),0) expired_unswept_bytes,
        count(CASE WHEN raw IS NOT NULL AND expires>? THEN 1 END) recoverable,
        min(CASE WHEN raw IS NOT NULL AND expires>? THEN received END) oldest_recoverable,
        count(CASE WHEN outcome='received' THEN 1 END) received_pending,
        count(CASE WHEN outcome='received' AND raw IS NOT NULL AND expires>? THEN 1 END) processable,
        min(CASE WHEN outcome='received' AND raw IS NOT NULL AND expires>? THEN received END) oldest_processable
        FROM obs WHERE scope=? AND source=?""",(now,)*6+q)
    outcomes=_buckets(db.execute("SELECT outcome,count(*) FROM obs WHERE scope=? AND source=? GROUP BY outcome",q),_OUTCOMES)
    availability=_buckets(db.execute("SELECT availability,count(*) FROM obs WHERE scope=? AND source=? GROUP BY availability",q),_AVAIL)
    attempts=_buckets(db.execute("""SELECT a.outcome,count(*) FROM attempts a JOIN obs o ON o.id=a.observation
        WHERE o.scope=? AND o.source=? GROUP BY a.outcome""",q),_OUTCOMES)
    timing=_one(db,"""SELECT count(*) attempts,count(CASE WHEN a.revision>1 THEN 1 END) replays,max(a.completed) latest_completed,
        count(CASE WHEN a.revision=1 AND a.completed>=o.received THEN 1 END) first_completed,
        coalesce(sum(CASE WHEN a.revision=1 AND a.completed>=o.received THEN a.completed-o.received ELSE 0 END),0) first_time_sum,
        max(CASE WHEN a.revision=1 AND a.completed>=o.received THEN a.completed-o.received END) first_time_max,
        count(CASE WHEN a.revision=1 AND a.completed<o.received THEN 1 END) clock_invalid
        FROM attempts a JOIN obs o ON o.id=a.observation WHERE o.scope=? AND o.source=?""",q)
    ops=_buckets(db.execute("SELECT status,count(*) FROM outputs WHERE scope=? AND source=? GROUP BY status",q),("pending","failed","confirmed"))
    output=_one(db,"""WITH current AS (SELECT o.id observation,max(a.revision) revision FROM obs o JOIN attempts a ON a.observation=o.id
        WHERE o.scope=? AND o.source=? AND a.outcome='complete' GROUP BY o.id), delivered AS
        (SELECT DISTINCT json_extract(j.value,'$[0]') observation,json_extract(j.value,'$[1]') revision
        FROM outputs x,json_each(x.refs) j WHERE x.scope=? AND x.source=? AND x.status='confirmed')
        SELECT count(*) current_count,count(delivered.observation) confirmed FROM current LEFT JOIN delivered
        ON delivered.observation=current.observation AND delivered.revision=current.revision""",q+q)
    oldest=_count(db,"SELECT min(json_extract(manifest,'$.created_at')) FROM outputs WHERE scope=? AND source=? AND status='pending'",q)
    result = {"accepted_observations":row["accepted"],"accepted_duplicate_deliveries":row["duplicates"],
        "accepted_deliveries":row["accepted"]+row["duplicates"],"refused_deliveries":None,
        "first_received_age_seconds":_age(now,row["first_received"]),"last_received_age_seconds":_age(now,row["last_received"]),
        "latest_outcomes":outcomes,"availability":availability,"attempt_outcomes":attempts,"attempts":timing["attempts"],
        "replay_attempts":timing["replays"],"last_completed_age_seconds":_age(now,timing["latest_completed"]),
        "first_attempt_elapsed_seconds":{"samples":timing["first_completed"],"sum":timing["first_time_sum"],"max":timing["first_time_max"],"invalid_clock_samples":timing["clock_invalid"]},
        "buffer":{"physically_retained_count":row["retained"],"physically_retained_bytes":row["retained_bytes"],
                  "expired_unswept_count":row["expired_unswept"],"expired_unswept_bytes":row["expired_unswept_bytes"],
                  "recoverable_by_retention_count":row["recoverable"],"recoverable_by_retention_bytes":row["retained_bytes"]-row["expired_unswept_bytes"],
                  "oldest_recoverable_age_seconds":_age(now,row["oldest_recoverable"])},
        "backlog":{"recorded_received_pending":row["received_pending"],"processable_by_retention":row["processable"],
                   "oldest_processable_age_seconds":_age(now,row["oldest_processable"])},
        "export":{"operations":ops,"oldest_pending_age_seconds":_age(now,oldest),"current_interpretations":output["current_count"],
                  "confirmed_current_interpretations":output["confirmed"],"unconfirmed_current_interpretations":output["current_count"]-output["confirmed"]}}
    if _table(db,"retirement_policy"):
        from .runtime_retention import status
        r=status(db,scope,source)
        if r is not None:
            result['retirement']={**r,'accepted_lifetime':result['accepted_observations']+r['retired_complete']+r.get('retired_pg_unknown',0),
                'duplicate_deliveries_lifetime':result['accepted_duplicate_deliveries']+r['retired_duplicate_deliveries']+r.get('retired_pg_unknown_duplicates',0)}
    if _table(db,"live_delivery_policy"):
        from .runtime_delivery_horizon import status
        h=status(db,scope,source)
        if h is not None:result['delivery_horizon']=h
    if stream_mode is not None or _table(db,"runtime_stream_mode"):
        from . import runtime_stream_guard as guard
        try:
            guard.verify_open(db,stream_mode)
            r=guard.status(db,scope,source)
            if r['mode']!='cold':result['runtime_stream']=r
        except guard.StreamGuardError:
            result['runtime_stream']={'mode':'prepared_stream' if stream_mode is not None else 'unavailable',
                                      'configured':False,'quarantined':None,'reason':'runtime.stream_mode_mismatch'}
    return result

def _feedback(runtime,state,sb,key,source):
    if not (_table(runtime,"research_failures") and _table(runtime,"research_stream") and
            all(_table(state,t) for t in ("k06_cursors","k06_feedback","k06_occurrences","k06_work"))):
        return {"available":False,"reason":"not_provisioned"}
    stream=_count(runtime,"SELECT id FROM research_stream")
    cursor=_one(state,"SELECT seq FROM k06_cursors WHERE scope=? AND stream=? AND source=?",(key,stream,source))
    seq=cursor[0] if cursor else 0
    total=_count(runtime,"SELECT count(*) FROM research_failures WHERE scope=? AND source=?",(sb,source))
    pending=_count(runtime,"SELECT count(*) FROM research_failures WHERE scope=? AND source=? AND seq>?",(sb,source,seq))
    rows=state.execute("""WITH scoped AS (SELECT f.id,CASE json_extract(f.origin,'$.outcome')
        WHEN 'unknown_format' THEN 'parser' WHEN 'ambiguous_parser' THEN 'parser' WHEN 'parser_error' THEN 'parser'
        WHEN 'normalization_error' THEN 'normalization' WHEN 'taxonomy_error' THEN 'taxonomy' ELSE NULL END domain
        FROM k06_feedback f WHERE f.scope=? AND json_extract(f.origin,'$.source')=?)
        SELECT CASE WHEN o.resolution IS NOT NULL THEN 'resolved' WHEN s.domain IS NULL THEN 'blocked'
        WHEN w.task IS NULL THEN 'awaiting_plan' ELSE 'open' END status,count(*)
        FROM scoped s JOIN k06_occurrences o ON o.scope=? AND o.stream=? AND o.feedback=s.id
        LEFT JOIN k06_work w ON w.scope=? AND w.feedback=s.id AND w.domain=s.domain GROUP BY status""",(key,source,key,stream,key))
    return {"available":True,"failure_journal_entries":total,"unconsumed_failure_journal_entries":pending,
            "occurrences":_buckets(rows,("resolved","blocked","awaiting_plan","open"))}

_LATEST="""WITH latest AS (SELECT h.value FROM f02_history h WHERE h.scope=? AND h.kind=? AND NOT EXISTS
    (SELECT 1 FROM f02_history n WHERE n.scope=h.scope AND n.kind=h.kind AND n.id=h.id AND n.revision>h.revision)) """
def _control(db,key,now):
    def states(kind,allowed):
        return _buckets(db.execute(_LATEST+"SELECT json_extract(value,'$.state'),count(*) FROM latest GROUP BY 1",(key,kind)),allowed)
    tasks=states("task",TASK_STATES);per_domain={d:dict.fromkeys((*TASK_STATES,"other"),0) for d in _DOMAIN}
    for domain,state,n in db.execute(_LATEST+"SELECT json_extract(value,'$.owner_domain'),json_extract(value,'$.state'),count(*) FROM latest GROUP BY 1,2",(key,"task")):
        per_domain[domain if domain in _DOMAIN else "other"][state if state in TASK_STATES else "other"]+=n
    reasons={}
    for reason,n in db.execute(_LATEST+"""SELECT json_extract(value,'$.reason_code'),count(*) FROM latest WHERE
        json_extract(value,'$.state') IN ('BLOCKED','WAIT_INPUT','WAIT_RESOURCE','WAIT_RETRY','WAIT_DEPENDENCY','FAILED','REJECTED') GROUP BY 1""",(key,"task")):
        label=reason if reason in _REASON else "not_recorded" if reason is None else "other";reasons[label]=reasons.get(label,0)+n
    oldest=_count(db,_LATEST+"""SELECT min(json_extract(value,'$.created_at')) FROM latest WHERE json_extract(value,'$.state')
        NOT IN ('SUCCEEDED','FAILED','REJECTED','CANCELLED')""",(key,"task"))
    pending_effect=_count(db,_LATEST+"""SELECT min(json_extract(value,'$.created_at')) FROM latest
        WHERE json_extract(value,'$.state') IN ('INTENT','DISPATCHED','UNKNOWN')""",(key,"effect"))
    out=_one(db,"""SELECT count(*) all_events,count(CASE WHEN published=1 THEN 1 END) published,
        count(CASE WHEN published=0 AND envelope IS NOT NULL THEN 1 END) pending_wire,
        count(CASE WHEN published=0 AND envelope IS NULL THEN 1 END) pending_internal,
        min(CASE WHEN published=0 AND envelope IS NOT NULL THEN created_at END) oldest_wire FROM f02_outbox WHERE scope=?""",(key,))
    return {"scope_kind":"installation_tenant_environment","task_states":tasks,"task_states_by_domain":per_domain,
            "waiting_or_terminal_failure_reasons":dict(sorted(reasons.items())),"oldest_nonterminal_task_age_seconds":_age(now,oldest),
            "requirements":states("requirement",_REQ),"effects":states("effect",_EFFECT),"oldest_pending_effect_age_seconds":_age(now,pending_effect),
            "operation_receipts":_count(db,"SELECT count(*) FROM f02_operations WHERE scope=?",(key,)),
            "inbox_receipts":_count(db,"SELECT count(*) FROM f02_inbox WHERE scope=?",(key,)),
            "outbox":{"events":out["all_events"],"published_receipts":out["published"],"pending_wire":out["pending_wire"],
                      "pending_internal":out["pending_internal"],"oldest_pending_wire_age_seconds":_age(now,out["oldest_wire"])}}
def _admissions(db,key,now):
    if not _table(db,"f04_admission"):return {"available":False,"reason":"not_provisioned"}
    states=_buckets(db.execute("SELECT state,count(*) FROM f04_admission WHERE scope=? GROUP BY state",(key,)),_ADMISSION)
    expired=_count(db,"SELECT count(*) FROM f04_admission WHERE scope=? AND state='granted' AND expires<=?",(key,_timestamp(now)))
    return {"available":True,"states":states,"granted_deadline_passed":expired,"granted_not_deadline_passed":states["granted"]-expired}
def _decimal_text(v):
    den=v.denominator;a=b=0
    while den%2==0:den//=2;a+=1
    while den%5==0:den//=5;b+=1
    if den!=1:raise ObservationError("observe.model_accounting_invalid")
    scale=max(a,b);digits=str(v.numerator*2**(scale-a)*5**(scale-b))
    if not scale:return digits
    digits=digits.zfill(scale+1);return digits[:-scale]+"."+digits[-scale:]
def _accounting(db,key):
    if not _table(db,"f04_call"):return {"available":False,"reason":"not_provisioned"}
    rows=db.execute("""SELECT state,payer,json_extract(request,'$.route_kind') route_kind,
        json_extract(request,'$.estimated_input_tokens') estimate_in,json_extract(request,'$.estimated_output_tokens') estimate_out,
        json_extract(request,'$.estimated_max_cost.currency') estimated_currency,json_extract(request,'$.estimated_max_cost.amount') estimated_amount,
        json_extract(result,'$.actual_input_tokens') actual_in,json_extract(result,'$.actual_output_tokens') actual_out,
        json_extract(result,'$.actual_cost.currency') actual_currency,json_extract(result,'$.actual_cost.amount') actual_amount
        FROM f04_call WHERE scope=?""",(key,))
    states=dict.fromkeys((*_CALL,"other"),0);routes={k:dict.fromkeys((*_CALL,"other"),0) for k in ("community_hosted","customer_provider","customer_local","other")}
    reserves=[0,0];outstanding=[0,0];settled=[0,0];money={}
    def cost(amount,currency):return Fraction(validate_contract("Money",{"currency":currency,"amount":amount})["amount"])
    def pair(row,prefix):
        v=[row[prefix+"_in"],row[prefix+"_out"]]
        if not all(type(n) is int and n>=0 for n in v):raise ObservationError("observe.model_accounting_invalid")
        return v
    for row in rows:
        state=row["state"] if row["state"] in _CALL else "other";route=row["route_kind"] if row["route_kind"] in routes else "other"
        payer=row["payer"] if row["payer"] in ("ares","customer") else "other";states[state]+=1;routes[route][state]+=1
        est=pair(row,"estimate");c=row["estimated_currency"];amount=cost(row["estimated_amount"],c)
        bucket=money.setdefault((payer,c),[Fraction(0),Fraction(0)]);reserves=[a+b for a,b in zip(reserves,est)]
        if state=="settled":
            if row["actual_currency"]!=c:raise ObservationError("observe.model_accounting_invalid")
            settled=[a+b for a,b in zip(settled,pair(row,"actual"))];bucket[0]+=cost(row["actual_amount"],c)
        elif state!="released":
            outstanding=[a+b for a,b in zip(outstanding,est)];bucket[1]+=amount
    unresolved=sum(states[k] for k in ("reserved","dispatched","unknown","other"));complete=unresolved==0
    return {"available":True,"calls":sum(states.values()),"call_states":states,"call_states_by_route_kind":routes,"accounting_complete":complete,
        "unsettled_calls":unresolved,"known_settled_input_tokens":settled[0],"known_settled_output_tokens":settled[1],
        "actual_input_tokens":settled[0] if complete else None,"actual_output_tokens":settled[1] if complete else None,
        "reserved_input_tokens_all_calls":reserves[0],"reserved_output_tokens_all_calls":reserves[1],
        "outstanding_reserved_input_tokens":outstanding[0],"outstanding_reserved_output_tokens":outstanding[1],
        "costs_by_payer_currency":[{"payer":p,"currency":c,"known_settled":_decimal_text(v[0]),
             "outstanding_max_reserved":_decimal_text(v[1]),"actual":_decimal_text(v[0]) if complete else None} for (p,c),v in sorted(money.items())],
        "not_dispatched_tombstones":_count(db,"SELECT count(*) FROM f04_retired_call WHERE scope=?",(key,)) if _table(db,"f04_retired_call") else None}
def _bundle(db,key,source,binary):
    params=(key,source)
    base={"admitted_records":_count(db,"SELECT count(*) FROM bundles WHERE scope=? AND source=?",params),
          "activation_operations":_buckets(db.execute("SELECT kind,count(*) FROM operations WHERE scope=? AND source=? GROUP BY kind",params),("activate","rollback")),
          "executable":binary,"runtime_live_probe":"not_run","gate_reexecution":"not_run","active":None,"readiness":"no_active_bundle"}
    active=_one(db,"SELECT id FROM active WHERE scope=? AND source=?",params)
    if not active:return base
    db.create_function("ares_sha256",1,lambda s:hashlib.sha256(s.encode()).hexdigest() if type(s) is str else None,deterministic=True)
    try:
        row=_one(db,"""SELECT ares_sha256(body)=digest record_integrity,
          ares_sha256(json_extract(body,'$.bundle.artifact'))=json_extract(body,'$.bundle.manifest.artifact_digest') artifact_integrity,
          ares_sha256(json_extract(body,'$.rules'))=json_extract(body,'$.bundle.manifest.rules_digest') rules_integrity,
          json_extract(body,'$.bundle.manifest.bundle_id') bundle_id,json_extract(body,'$.bundle.manifest.artifact_digest') artifact_digest,
          json_extract(body,'$.bundle.manifest.runtime_version') runtime_version,json_extract(body,'$.bundle.manifest.examples_digest') examples_digest,
          json_extract(body,'$.gate.passed') gate_passed,json_extract(body,'$.gate.bundle_id') gate_bundle,
          json_extract(body,'$.gate.artifact_digest') gate_artifact,json_extract(body,'$.gate.examples_digest') gate_examples,
          json_extract(body,'$.gate.runtime_version') gate_runtime,json_array_length(body,'$.gate.checks') gate_count,
          (SELECT count(*) FROM json_each(body,'$.gate.checks') WHERE json_extract(value,'$.category')='positive' AND json_extract(value,'$.passed')=1) positive,
          (SELECT count(*) FROM json_each(body,'$.gate.checks') WHERE json_extract(value,'$.category')='negative' AND json_extract(value,'$.passed')=1) negative,
          (SELECT count(*) FROM json_each(body,'$.gate.checks') WHERE json_extract(value,'$.category')='boundary' AND json_extract(value,'$.passed')=1) boundary
          FROM bundles WHERE scope=? AND source=? AND id=?""",params+(active["id"],))
    except sqlite3.Error:return {**base,"readiness":"active_record_unreadable"}
    if not row or not row["record_integrity"] or not row["artifact_integrity"] or not row["rules_integrity"]:
        return {**base,"readiness":"active_record_integrity_failed"}
    if not (all(type(row[k]) is str and _HEX.fullmatch(row[k]) for k in ("bundle_id","artifact_digest","examples_digest")) and
            row["bundle_id"]==active["id"] and type(row["runtime_version"]) is str and _VERSION.fullmatch(row["runtime_version"]) and
            row["gate_passed"]==1 and row["gate_bundle"]==row["bundle_id"] and row["gate_artifact"]==row["artifact_digest"] and
            row["gate_examples"]==row["examples_digest"] and row["gate_runtime"]==row["runtime_version"] and
            all(row[k]>0 for k in ("positive","negative","boundary")) and row["gate_count"]==sum(row[k] for k in ("positive","negative","boundary"))):
        return {**base,"readiness":"active_gate_metadata_invalid"}
    suite=bool(_one(db,"SELECT 1 FROM suites WHERE scope=? AND source=? AND digest=?",params+(row["examples_digest"],)))
    return {**base,"active":{"bundle_id":row["bundle_id"],"artifact_digest":row["artifact_digest"],"runtime_version":row["runtime_version"],
        "gate_receipt_passed":True,"gate_examples_count":row["gate_count"],"record_hash_verified":True,"artifact_hash_verified":True,
        "rules_hash_verified":True,"gate_passed_examples_by_category":{k:row[k] for k in ("positive","negative","boundary")},
        "frozen_suite_record_present":suite},"readiness":"frozen_suite_record_missing" if not suite else
        "local_metadata_consistent" if binary=="matches_config" else binary}

_PARSER_PREVIEW_STATES=("pending","baseline_mismatch","not_retained","unique_match","unknown_format","ambiguous_parser","parser_error","preview_failed","not_evaluated")
_CHAIN_PREVIEW_STATES=("pending","baseline_mismatch","not_retained","parser_nonmatch","no_chain_for_parser","provisional_normalization_error","provisional_normalized","provisional_taxonomy_error","provisional_classified","preview_failed","not_evaluated")

def _closed_runtime_preview(p,*,chain=False):
    """Project only fixed metadata even if a future cache returns extra data."""
    if p is None or p.get("configured") is not True:
        return {"configured":False,"reason":"not_provisioned"}
    def need(ok):
        if not ok:raise ObservationError("observe.preview_metadata_invalid")
    def count(n):return type(n) is int and 0<=n<=2**53-1
    def digest(v):return type(v) is str and _HEX.fullmatch(v) is not None
    states=p["hot_attempts_by_state"];allowed=_CHAIN_PREVIEW_STATES if chain else _PARSER_PREVIEW_STATES
    need(type(states) is dict and all(k in allowed and count(v) for k,v in states.items()))
    if chain:
        need(p["provisional"] is True and p["normalization_authority"] is False and p["taxonomy_authority"] is False and
             p["semantic_ground_truth_verified"] is False and digest(p["cache_digest"]) and digest(p["parser_overlay_id"]) and
             count(p["generation"]) and count(p["chain_count"]))
        keys=("configured","provisional","normalization_authority","taxonomy_authority","semantic_ground_truth_verified",
              "cache_digest","generation","parser_overlay_id","chain_count","hot_attempts_by_state")
    else:
        need(p["parser_only"] is True and p["normalization_authority"] is False and type(p["provisional"]) is bool and digest(p["overlay_id"]))
        keys=("configured","parser_only","normalization_authority","provisional","overlay_id","hot_attempts_by_state")
    return {k:p[k] for k in keys}

def snapshot(root,*,runtime_binary=None,now=None,details_limit=None,expected_identity=None):
    from .runtime_stand import _private_dir,_lock,_read_json,_decode_config,_binary_digest,CONFIG,discover_runtime,StandError
    root=_private_dir(Path(root));fd=_lock(root,writable=False)
    try:
        at=int(time.time()) if now is None else now
        if type(at) is not int or at<0:raise ObservationError("observe.invalid_clock")
        config=_read_json(root/CONFIG,32*1024,private=True)
        scope,source,operator,policy,digest=_decode_config(config)
        # Optional pin for a long-lived read-only local admin console. Every
        # observation reauthorizes the same private root and exact identity.
        if expected_identity is not None and expected_identity!={"scope":scope,"source":source,"operator_id":operator}:
            raise ObservationError("observe.scope_changed")
        pg_bound=os.path.lexists(root/"postgres-control.json")
        sb=canonical_json(scope);key=sb.decode();binary=discover_runtime(runtime_binary);binary_state="binary_unavailable"
        if binary is not None and binary.is_file() and os.access(binary,os.X_OK):
            try:binary_state="matches_config" if _binary_digest(binary)==digest else "binary_mismatch"
            except OSError:pass
        if pg_bound:
            from .stand_dashboard_data import _runtime_rows,_versions
            # Only F07 and native bundle state remain authoritative locally.
            # Never open SQLite state.db or synthesize control counters.
            with _readonly(root,"runtime.db") as runtime,_readonly(root,"bundles.db") as bundles:
                unavailable={"available":False,"reason":"postgres_authoritative_results"}
                b=_bundle(bundles,key,source,binary_state)
                result={"format":FORMAT,"observed_at_epoch":at,"scope":scope,"source":source,
                    "observation_mode":"owner_local_runtime_only_postgres_control","consistency":"per_database_read_transaction_not_cross_database_atomic",
                    "runtime":_runtime(runtime,sb,source,at,config.get("runtime_stream")),
                    "configured_capacity":{"source_buffer_count":policy.source.count,"source_buffer_bytes":policy.source.bytes,
                      "ttl_seconds":policy.ttl_seconds,"installation_observation_limit":policy.max_observations,
                      "max_attempts_per_observation":policy.max_attempts_per_observation,"max_output_operations":policy.max_output_operations},
                    "control":unavailable,"feedback":unavailable,"scheduler":unavailable,"model_accounting":unavailable,
                    "bundle":b,"external_observations":{"source_delivery":"not_measured","nats":"not_probed","temporal":"not_probed","runtime_process":"not_probed","provider":"not_probed","distributed_health":"unavailable"}}
                if details_limit is not None:
                    result["dashboard_details"]={"recent_observations":_runtime_rows(runtime,sb,source,at,details_limit),
                        "recent_noncomplete":_runtime_rows(runtime,sb,source,at,details_limit,failures=True),
                        "active_versions":_versions(bundles,key,source,b,details_limit)}
                    # Local Rust preview receipts are distinct from PG rule
                    # publication and from complete runtime event authority.
                    d=result["dashboard_details"]
                    try:
                        from .runtime_parser_overlay import projection as parser_projection
                        preview=parser_projection(runtime,sb,source)
                        d["parser_preview"]=_closed_runtime_preview(preview)
                    except (ImportError,sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,ArithmeticError):
                        d["parser_preview"]={"configured":False,"reason":"parser_preview_metadata_unavailable"}
                    try:
                        from .runtime_pg_chain_cache import projection as chain_projection
                        preview=chain_projection(runtime,sb,source)
                        d["pg_chain_preview"]=_closed_runtime_preview(preview,chain=True)
                    except (ImportError,sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,ArithmeticError):
                        d["pg_chain_preview"]={"configured":False,"reason":"provisional_chain_preview_metadata_unavailable"}
                canonical_json(result);return result
        with ExitStack() as stack:
            runtime=stack.enter_context(_readonly(root,"runtime.db"));state=stack.enter_context(_readonly(root,"state.db"))
            bundles=stack.enter_context(_readonly(root,"bundles.db"))
            try:accounting=_accounting(state,key)
            except (sqlite3.Error,ValueError,ArithmeticError):accounting={"available":False,"reason":"accounting_unreadable"}
            try:admissions=_admissions(state,key,at)
            except (sqlite3.Error,ValueError):admissions={"available":False,"reason":"admission_unreadable"}
            result={"format":FORMAT,"observed_at_epoch":at,"scope":scope,"source":source,"observation_mode":"owner_local_read_only","consistency":"per_database_read_transaction_not_cross_database_atomic",
                "runtime":_runtime(runtime,sb,source,at,config.get("runtime_stream")),"configured_capacity":{"source_buffer_count":policy.source.count,
                  "source_buffer_bytes":policy.source.bytes,"ttl_seconds":policy.ttl_seconds,"installation_observation_limit":policy.max_observations,
                  "max_attempts_per_observation":policy.max_attempts_per_observation,"max_output_operations":policy.max_output_operations},
                "feedback":_feedback(runtime,state,sb,key,source),"control":_control(state,key,at),"scheduler":admissions,
                "model_accounting":accounting,"bundle":_bundle(bundles,key,source,binary_state),
                "external_observations":{"source_delivery":"not_measured","nats":"not_probed","temporal":"not_probed",
                  "runtime_process":"not_probed","provider":"not_probed","distributed_health":"unavailable"}}
            if details_limit is not None:
                from .stand_dashboard_data import dashboard_details
                result["dashboard_details"]=dashboard_details(runtime,state,bundles,sb,key,source,at,result["bundle"],limit=details_limit)
                from .stand_worker import worker_projection,_lock_observation
                try:
                    result["dashboard_details"]["stand_worker"]={**worker_projection(state,{"scope":scope,"source":source,"operator_id":operator},limit=details_limit),
                        "daemon_lock":_lock_observation(root)}
                except (sqlite3.Error,ValueError,KeyError,TypeError,OSError):
                    result["dashboard_details"]["stand_worker"]={"available":False,"reason":"worker_metadata_unavailable","liveness":"not_probed"}
                from .stand_learning_observer import projection
                try:result["dashboard_details"]["learning"]=projection(state,key,source,operator)
                except (sqlite3.Error,ValueError,KeyError,TypeError):
                    result["dashboard_details"]["learning"]={"available":False,"reason":"learning_metadata_unavailable","liveness":"not_probed"}
                if _table(state,'stand_live_parser_queue'):
                    try:
                        counts=lambda table,column:dict(state.execute(f"SELECT {column},count(*) FROM {table} WHERE scope=? AND source=? AND operator_id=? GROUP BY 1",(key,source,operator)).fetchall())
                        result["dashboard_details"]["live_occurrence_learning"]={"available":True,"queue":counts("stand_live_parser_job","state"),"candidates":counts("stand_live_raw_candidate","json_extract(receipt,'$.state')") if _table(state,"stand_live_raw_candidate") else {},"publication":counts("stand_live_provisional","json_extract(body,'$.state')") if _table(state,"stand_live_provisional") else {},"grouping_required":False,"semantic_validation_claim":False}
                    except (sqlite3.Error,ValueError,TypeError):
                        result["dashboard_details"]["live_occurrence_learning"]={"available":False,"reason":"live_occurrence_metadata_unavailable"}
                from .runtime_parser_overlay import projection as parser_preview_projection
                try:
                    preview=parser_preview_projection(runtime,sb,source)
                    if preview is not None:result["dashboard_details"]["parser_preview"]=preview
                except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,ArithmeticError):
                    result["dashboard_details"]["parser_preview"]={"available":False,"reason":"parser_preview_metadata_unavailable"}
                from .stand_live_family_observer import projection as live_family_projection
                try:
                    live=live_family_projection(runtime,state,scope,source,operator,at)
                    if live is not None:result["dashboard_details"]["live_family"]=live
                except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,ArithmeticError):
                    result["dashboard_details"]["live_family"]={"available":False,"reason":"live_family_metadata_unavailable"}
            canonical_json(result);return result
    except (StandError,ObservationError):raise
    except Exception:raise ObservationError("observe.unavailable") from None
    finally:os.close(fd)

def prometheus(report):
    """Closed labels, no IDs or mixed-currency totals; unknown samples omitted."""
    if report.get("format")!=FORMAT:raise ObservationError("observe.invalid_report")
    if report.get("observation_mode")=="owner_local_runtime_only_postgres_control":raise ObservationError("observe.postgres_control_authoritative")
    lines=[]
    def family(name,help,values):
        samples=[]
        for label,value in values:
            if value is None:continue
            if isinstance(value,bool):value=int(value)
            if type(value) is not int or value<0:raise ObservationError("observe.invalid_report")
            samples.append("ares_"+name+label+" "+str(value))
        if samples:lines.extend(["# HELP ares_"+name+" "+help,"# TYPE ares_"+name+" gauge",*samples])
    def plain(name,value):family(name,"Durable local observation.",[("",value)])
    def numbers(prefix,doc,keys):
        for k in keys:plain(prefix+k,doc.get(k))
    def buckets(name,doc,allowed,label="state"):
        family(name,"Durable local counts by closed category.",[('{'+label+'="'+k+'"}',doc.get(k,0)) for k in (*allowed,"other")])
    r,c,f,m,s,b=(report[k] for k in ("runtime","control","feedback","model_accounting","scheduler","bundle"))
    plain("observed_unixtime_seconds",report["observed_at_epoch"])
    numbers("runtime_",r,("accepted_observations","accepted_duplicate_deliveries","accepted_deliveries","attempts","replay_attempts","refused_deliveries","last_received_age_seconds","last_completed_age_seconds"))
    if "retirement" in r:
        numbers("runtime_retirement_",r["retirement"],("tombstones","tombstones_installation","tombstone_limit","tombstones_remaining","retired_complete","retired_duplicate_deliveries","accepted_lifetime","duplicate_deliveries_lifetime"))
    if "delivery_horizon" in r:
        numbers("runtime_delivery_horizon_",r["delivery_horizon"],("horizon_seconds","clock_skew_seconds","highwater_epoch_ms","stale_delivery_attempts","expired_v2_tombstones","epoch_records"))
    buckets("runtime_observations",r["latest_outcomes"],_OUTCOMES,"outcome");buckets("runtime_attempts_by_outcome",r["attempt_outcomes"],_OUTCOMES,"outcome")
    buckets("runtime_input_availability",r["availability"],_AVAIL,"availability")
    numbers("runtime_buffer_",r["buffer"],("physically_retained_count","physically_retained_bytes","expired_unswept_count","expired_unswept_bytes","recoverable_by_retention_count","recoverable_by_retention_bytes","oldest_recoverable_age_seconds"))
    numbers("runtime_backlog_",r["backlog"],("recorded_received_pending","processable_by_retention","oldest_processable_age_seconds"))
    numbers("runtime_first_attempt_elapsed_seconds_",r["first_attempt_elapsed_seconds"],("samples","sum","max","invalid_clock_samples"))
    buckets("runtime_export_operations",r["export"]["operations"],("pending","failed","confirmed"))
    numbers("runtime_export_",r["export"],("current_interpretations","confirmed_current_interpretations","unconfirmed_current_interpretations","oldest_pending_age_seconds"))
    buckets("control_tasks",c["task_states"],TASK_STATES)
    family("control_tasks_by_domain","Scoped task state.",[('{domain="'+d+'",state="'+state+'"}',c["task_states_by_domain"][d].get(state,0)) for d in _DOMAIN for state in (*TASK_STATES,"other")])
    buckets("control_requirements",c["requirements"],_REQ);buckets("control_effects",c["effects"],_EFFECT)
    family("control_wait_or_failure_reasons","Closed wait/failure reason.",[('{reason="'+k+'"}',c["waiting_or_terminal_failure_reasons"].get(k,0)) for k in (*_REASON,"not_recorded","other")])
    numbers("control_",c,("operation_receipts","inbox_receipts","oldest_nonterminal_task_age_seconds","oldest_pending_effect_age_seconds"))
    numbers("control_outbox_",c["outbox"],("events","published_receipts","pending_wire","pending_internal","oldest_pending_wire_age_seconds"))
    plain("feedback_available",f["available"])
    if f["available"]:
        numbers("feedback_",f,("failure_journal_entries","unconsumed_failure_journal_entries"))
        buckets("feedback_occurrences",f["occurrences"],("resolved","blocked","awaiting_plan","open"))
    plain("scheduler_available",s["available"])
    if s["available"]:
        buckets("scheduler_admissions",s["states"],_ADMISSION);numbers("scheduler_",s,("granted_deadline_passed","granted_not_deadline_passed"))
    plain("model_accounting_available",m["available"])
    if m["available"]:
        buckets("model_calls",m["call_states"],_CALL)
        family("model_calls_by_route_kind","Durable calls by finite route kind.",[('{route_kind="'+d+'",state="'+state+'"}',m["call_states_by_route_kind"][d].get(state,0)) for d in ("community_hosted","customer_provider","customer_local","other") for state in (*_CALL,"other")])
        numbers("model_",m,("accounting_complete","unsettled_calls","known_settled_input_tokens","known_settled_output_tokens","actual_input_tokens","actual_output_tokens","reserved_input_tokens_all_calls","reserved_output_tokens_all_calls","outstanding_reserved_input_tokens","outstanding_reserved_output_tokens","not_dispatched_tombstones"))
    plain("bundle_admitted_records",b["admitted_records"])
    plain("bundle_local_metadata_consistent",b["readiness"]=="local_metadata_consistent")
    buckets("bundle_activation_operations",b["activation_operations"],("activate","rollback"))
    numbers("configured_",report["configured_capacity"],("source_buffer_count","source_buffer_bytes","ttl_seconds","installation_observation_limit","max_attempts_per_observation","max_output_operations"))
    plain("runtime_live_probe_available",False)
    return "\n".join(lines)+"\n"
