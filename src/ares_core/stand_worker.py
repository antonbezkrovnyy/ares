"""Persistent opt-in owner-local stand collector and approved Parser run queue.

This is a supervisor of the actual K06/StandResearch/F02-F04 ports, not a new
research engine. Default mode resumes durable first intake attempts and collects failure receipts. It never
sends external model requests or automatically publishes/activates/replays.
"""
from __future__ import annotations

import argparse
import asyncio
from contextlib import contextmanager, ExitStack
from copy import deepcopy
from dataclasses import asdict, dataclass, replace
import hashlib
import os
from pathlib import Path
import re
import signal
from threading import Event
import time
from urllib.parse import urlsplit
from uuid import uuid4

from .contracts import canonical_json, content_digest, load_json, validate_id
from .contracts_schema import TASK_STATES
from .runtime_flow import FlowBusy
from .runtime_stand import RuntimeStand, StandError, CONFIG, _private_dir, _owned_file, _lock, _read_json, _decode_config
from .stand_observability import _readonly, ObservationError
from .stand_research import StandResearch, StandResearchError, _route, _route_digest
from .study_live import SuiteRateGate
from .study_trace import STUDY_V1_TASK_MODELS

FORMAT = "ares.local.stand.worker/1.0.0"
APPROVAL = "ares.local.stand.worker.approval/1.0.0"
JOB = "ares.local.stand.worker.job/1.0.0"
RUN = "ares.local.stand.worker.run/1.0.0"
STATES = ("queued","claimed","awaiting_owner_publication","needs_reconcile","needs_review","blocked","expired")
_TERMINAL = frozenset(STATES[2:])
_HEX = re.compile(r"[a-f0-9]{64}\Z")
_MAX_ROUTE = 32*1024
_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS stand_worker_jobs(
       scope TEXT NOT NULL, source TEXT NOT NULL, operator_id TEXT NOT NULL,
       case_id TEXT NOT NULL, operation_id TEXT NOT NULL, revision INTEGER NOT NULL, state TEXT NOT NULL,
       body TEXT NOT NULL, digest TEXT NOT NULL, created INTEGER NOT NULL,
       PRIMARY KEY(scope,source,operator_id,case_id), UNIQUE(scope,source,operator_id,operation_id))""",
    """CREATE INDEX IF NOT EXISTS stand_worker_jobs_state ON stand_worker_jobs(scope,source,operator_id,state,created,case_id)""",
    """CREATE TABLE IF NOT EXISTS stand_worker_runs(
       scope TEXT NOT NULL, source TEXT NOT NULL, operator_id TEXT NOT NULL, run_id TEXT NOT NULL,
       state TEXT NOT NULL, started INTEGER NOT NULL, body TEXT NOT NULL, digest TEXT NOT NULL,
       PRIMARY KEY(scope,source,operator_id,run_id))""",
)


class WorkerError(ValueError):
    """Stable safe reason code, no provider body, path or protected material."""


def _need(ok, reason):
    if not ok: raise WorkerError("worker."+reason)


def _id(value):
    try:return validate_id(value)
    except (ValueError, TypeError):raise WorkerError("worker.invalid_id") from None


def _digest(value):
    _need(type(value) is str and _HEX.fullmatch(value) is not None,"invalid_digest")
    return value


def _int(value,lo,hi):
    _need(type(value) is int and lo<=value<=hi,"invalid_limit")
    return value


def _now():return int(time.time())


def _json(value):return canonical_json(value).decode()


def _row(body,digest):
    value=load_json(body);_need(content_digest(value)==digest,"journal_integrity")
    return value


def _subject(stand,kind,id):
    return {"scope":stand.scope,"kind":kind,"id":_id(id)}


@dataclass(frozen=True)
class WorkerLimits:
    poll_seconds:int=5
    collect_limit:int=32
    max_approved_jobs:int=0
    enable_loopback_provider:bool=False
    cycles:int|None=None

    def __post_init__(self):
        _int(self.poll_seconds,1,3600);_int(self.collect_limit,1,128);_int(self.max_approved_jobs,0,128)
        _need(type(self.enable_loopback_provider) is bool and
              self.enable_loopback_provider==(self.max_approved_jobs>0),"explicit_provider_budget")
        if self.cycles is not None:_int(self.cycles,1,1000000)


def _identity(root):
    """Check a private actual stand without reading event content or creating stores."""
    root=_private_dir(Path(root));fd=_lock(root,writable=False)
    try:
        scope,source,operator,_,_=_decode_config(_read_json(root/CONFIG,32*1024,private=True))
        return {"scope":scope,"source":source,"operator_id":operator}
    finally:os.close(fd)


def _key(identity):
    return (_json(identity["scope"]),identity["source"],identity["operator_id"])


def _stand_identity(stand):return {"scope":stand.scope,"source":stand.source,"operator_id":stand.operator_id}


@contextmanager
def _daemon_lock(root):
    """One worker per private stand; independent of short owner command lock."""
    import fcntl
    path=Path(root)/".worker.lock"
    try:fd=_owned_file(path,create=True)
    except FileExistsError:fd=_owned_file(path)
    try:
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except OSError:raise WorkerError("worker.already_running") from None
        yield
    finally:os.close(fd)


def _lock_observation(root):
    import fcntl
    try:fd=_owned_file(Path(root)/".worker.lock",writable=False)
    except FileNotFoundError:return "not_provisioned"
    except (OSError,StandError):return "unavailable"
    try:
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:return "held"
        except OSError:return "unavailable"
        return "free"
    finally:os.close(fd)


def _read_route_file(path):
    fd=_owned_file(Path(path),writable=False)
    with os.fdopen(fd,"rb") as f:
        size=os.fstat(f.fileno()).st_size;_need(0<size<=_MAX_ROUTE,"route_file_size")
        raw=f.read(_MAX_ROUTE+1)
    _need(0<len(raw)<=_MAX_ROUTE,"route_file_size")
    return raw


def _approved_route(raw,sha):
    _digest(sha)
    _need(type(raw) is bytes and 0<len(raw)<=_MAX_ROUTE and hashlib.sha256(raw).hexdigest()==sha,"route_hash")
    try:r=_route(raw,sha);u=urlsplit(r.config.endpoint)
    except (ValueError,TypeError,KeyError):raise WorkerError("worker.route_invalid") from None
    # Persistent worker has no external provider entrance. The existing
    # explicit one-shot owner command retains its separate route policy.
    _need(u.scheme=="http" and u.hostname in {"127.0.0.1","::1"} and r.config.route_kind=="customer_local"
          and r.config.allow_loopback_http is True and r.customer_authorized is True
          and r.credential is None and u.username is None and u.password is None and not u.fragment,
          "loopback_only")
    return r


def _route_path(svc,cid):
    folder=svc.root/"worker-routes"
    folder.mkdir(mode=0o700,exist_ok=True);_private_dir(folder)
    return folder/(_id(cid)+".json")


def _write_route(path,raw):
    if path.exists() or path.is_symlink():
        _need(_read_route_file(path)==raw,"route_conflict");return
    tmp=path.parent/(".route-"+str(uuid4())+".tmp")
    try:
        fd=_owned_file(tmp,create=True)
        with os.fdopen(fd,"wb") as f:
            f.write(raw);f.flush();os.fsync(f.fileno())
        os.rename(tmp,path)
        fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
    finally:
        if tmp.exists():tmp.unlink()


class WorkerJournal:
    """Scoped durable approval/claim receipts, alongside F02 (not task engine)."""
    def __init__(self,stand):
        _need(type(stand) is RuntimeStand and stand._lock_fd is not None,"stand_required")
        self.stand,self.session=stand,stand.session
        self.identity=_stand_identity(stand);self.key=_key(self.identity)
        self.session.require_role("owner");self.session.authorize("worker.journal")
        with self.session.atomic() as db:
            for sql in _SCHEMA:db.execute(sql)

    def _job_row(self,row):
        if row is None:return None
        j=_row(row["body"],row["digest"])
        _need(j["format"]==JOB and j["identity"]==self.identity and j["case_id"]==row["case_id"]
              and j["revision"]==row["revision"] and j["state"]==row["state"] and j["state"] in STATES
              and j["approval"]["operation_id"]==row["operation_id"]
              and j["approval"]["approval_digest"]==content_digest({k:v for k,v in j["approval"].items() if k!="approval_digest"}),
              "journal_integrity")
        return j

    def _job(self,db,cid):
        return self._job_row(db.execute("""SELECT * FROM stand_worker_jobs
            WHERE scope=? AND source=? AND operator_id=? AND case_id=?""",(*self.key,cid)).fetchone())

    def _update(self,db,current,**changes):
        new={**current,**changes,"revision":current["revision"]+1}
        _need(new["state"] in STATES,"journal_state")
        count=db.execute("""UPDATE stand_worker_jobs SET revision=?,state=?,body=?,digest=?
            WHERE scope=? AND source=? AND operator_id=? AND case_id=? AND revision=? AND digest=?""",
            (new["revision"],new["state"],_json(new),content_digest(new),*self.key,current["case_id"],
             current["revision"],content_digest(current))).rowcount
        _need(count==1,"claim_conflict")
        return new

    def approve(self,svc,cid,raw,sha,expires,operation_id,*,authorize_loopback,now):
        _need(type(svc) is StandResearch and svc.stand is self.stand and authorize_loopback is True,"approval_required")
        cid,operation_id=_id(cid),_id(operation_id)
        _int(expires,0,2**53-1);route=_approved_route(raw,sha)
        self.session.authorize("worker.approve",subject=_subject(self.stand,"runtime_feedback",cid))
        supplied={"case_id":cid,"route_sha256":sha,"route_digest":_route_digest(route),"approval_expires_at_epoch":expires,
                  "operation_id":operation_id}
        # Readback of an already approved operation is allowed even after a
        # case advances or the original approval expires. It adds no authority.
        with self.session.atomic() as db:
            old=self._job_row(db.execute("""SELECT * FROM stand_worker_jobs WHERE scope=? AND source=?
                AND operator_id=? AND operation_id=?""",(*self.key,operation_id)).fetchone())
            if old is not None:
                _need(all(old["approval"].get(k)==v for k,v in supplied.items()),"operation_conflict")
                return deepcopy(old["approval"])
            _need(self._job(db,cid) is None,"case_already_approved")
        _need(0<expires-now<=86400 and expires-now>=route.admission.case_timeout_seconds,"approval_deadline")
        case=svc._case(cid);status=svc.status(cid);plan=svc._load_plan(case)
        _need(case["scope"]==self.stand.scope and case["source"]==self.stand.source
              and case["run"] is None and not case.get("k18_case_id") and case["model_material"] is True and plan.classification=="synthetic_fixture"
              and status["task_state"] in ("REQUESTED","READY") and status["feedback"]["status"]=="open"
              and case["previous_pin"]==self.stand.active_pin() and
              self.stand.observation(case["feedback"]["observation_id"])["availability"]=="retained",
              "case_not_eligible")
        task=self.session.get_task(case["task_id"])
        _need(task["current_epoch"]==0 and not status["calls"] and not self.session.list_pending_effects(case["task_id"]),"case_effect_exists")
        # Persistent execution is stricter than local interactive research:
        # require the actual authorized synthetic fixture ingress receipt,
        # never re-label an arbitrary retained event as synthetic.
        try:origin_digest=svc._fixture_origin(plan)
        except Exception:raise WorkerError("worker.synthetic_origin_required") from None
        member=self.stand.reconciler.task_binding(case["task_id"])
        _need(member["feedback_ref"]==case["feedback"]["feedback_ref"] and member["source"]==self.stand.source
              and member["owner_domain"]=="parser","case_binding")
        path=_route_path(svc,cid);_write_route(path,raw)
        approval={"format":APPROVAL,**self.identity,**supplied,"approved_at_epoch":now,
                  "task_id":case["task_id"],"plan_sha256":case["plan_sha256"],"suite_sha256":case["suite_sha256"],
                  "suite_digest":case["suite_digest"],"previous_pin":case["previous_pin"],
                  "case_timeout_seconds":route.admission.case_timeout_seconds,
                  "synthetic_origin_manifest_digest":origin_digest,
                  "max_model_calls":route.study_model_ceiling(),"max_tool_calls":route.study_tool_ceiling(),
                  "provider_mode":"approved_loopback_synthetic_only","publication_authority":False,"activation_authority":False}
        approval["approval_digest"]=content_digest(approval)
        j={"format":JOB,"identity":self.identity,"case_id":cid,"approval":approval,"revision":1,
           "state":"queued","claim":None,"result":None}
        with self.session.atomic() as db:
            self.session.authorize("worker.approve",subject=_subject(self.stand,"runtime_feedback",cid))
            _need(self._job(db,cid) is None,"case_already_approved")
            db.execute("INSERT INTO stand_worker_jobs VALUES(?,?,?,?,?,?,?,?,?,?)",
                       (*self.key,cid,operation_id,1,"queued",_json(j),content_digest(j),now))
        return deepcopy(approval)

    def start_run(self,run_id,limits,now):
        _id(run_id);self.session.authorize("worker.start")
        with self.session.atomic() as db:
            for row in db.execute("""SELECT body,digest,run_id FROM stand_worker_runs
                  WHERE scope=? AND source=? AND operator_id=? AND state='running'""",self.key).fetchall():
                prior=_row(row["body"],row["digest"])
                _need(prior["identity"]==self.identity and prior["run_id"]==row["run_id"],"journal_integrity")
                prior.update(state="interrupted",stopped_at_epoch=now)
                db.execute("UPDATE stand_worker_runs SET state=?,body=?,digest=? WHERE scope=? AND source=? AND operator_id=? AND run_id=?",
                           ("interrupted",_json(prior),content_digest(prior),*self.key,row["run_id"]))
            body={"format":RUN,"identity":self.identity,"run_id":run_id,"state":"running","started_at_epoch":now,
                  "stopped_at_epoch":None,"last_tick_at_epoch":None,"limits":asdict(limits),"cycles":0,
                  "collected_receipts_recorded":0,"recovered_initial_attempts_recorded":0,"jobs_started":0,"last_outcome":"started"}
            db.execute("INSERT INTO stand_worker_runs VALUES(?,?,?,?,?,?,?,?)",
                       (*self.key,run_id,"running",now,_json(body),content_digest(body)))

    def _run(self,db,run_id):
        r=db.execute("SELECT body,digest,state FROM stand_worker_runs WHERE scope=? AND source=? AND operator_id=? AND run_id=?",
                     (*self.key,run_id)).fetchone();_need(r is not None,"run_missing")
        val=_row(r["body"],r["digest"])
        _need(val["identity"]==self.identity and val["run_id"]==run_id and val["state"]==r["state"],"journal_integrity")
        return val

    def _save_run(self,db,run):
        count=db.execute("""UPDATE stand_worker_runs SET state=?,body=?,digest=?
            WHERE scope=? AND source=? AND operator_id=? AND run_id=?""",
            (run["state"],_json(run),content_digest(run),*self.key,run["run_id"])).rowcount
        _need(count==1,"run_missing")

    def tick_receipt(self,run_id,*,collected,now,outcome,recovered_initial=0):
        _int(recovered_initial,0,128)
        with self.session.atomic() as db:
            r=self._run(db,run_id);_need(r["state"]=="running","run_state")
            r.update(last_tick_at_epoch=now,cycles=r["cycles"]+1,
                     collected_receipts_recorded=r["collected_receipts_recorded"]+collected,
                     recovered_initial_attempts_recorded=r.get("recovered_initial_attempts_recorded",0)+recovered_initial,last_outcome=outcome)
            self._save_run(db,r)

    def stop_run(self,run_id,now,outcome):
        with self.session.atomic() as db:
            r=self._run(db,run_id)
            if r["state"]=="running":
                r.update(state="stopped",stopped_at_epoch=now,last_outcome=outcome)
                self._save_run(db,r)

    def candidates(self,limit):
        with self.session.atomic() as db:
            # Nonexpired recovered claims must not starve separately eligible
            # queued jobs. Each bounded page is read independently.
            rows=[]
            for state in ("claimed","queued"):
                rows.extend(db.execute("""SELECT * FROM stand_worker_jobs WHERE scope=? AND source=? AND operator_id=?
                    AND state=? ORDER BY created,case_id LIMIT ?""",(*self.key,state,limit)).fetchall())
            return [self._job_row(row) for row in rows]

    def change(self,j,state,*,result,claim=None):
        with self.session.atomic() as db:
            current=self._job(db,j["case_id"]);_need(current==j,"claim_conflict")
            return self._update(db,current,state=state,result=result,claim=claim)

    def claim(self,j,run_id,now):
        with self.session.atomic() as db:
            current=self._job(db,j["case_id"]);_need(current==j and j["state"]=="queued","claim_conflict")
            r=self._run(db,run_id)
            if (r["state"]!="running" or not r["limits"]["enable_loopback_provider"] or
                r["jobs_started"]>=r["limits"]["max_approved_jobs"]):return None
            a=j["approval"];_need(a["approval_expires_at_epoch"]-now>=a["case_timeout_seconds"],"approval_deadline")
            self.session.authorize("worker.claim",subject=_subject(self.stand,"task",a["task_id"]))
            # Lease is derived from the admitted case deadline plus cleanup.
            # It is NOT authority to retry an uncertain model/effect.
            claim={"run_id":run_id,"claimed_at_epoch":now,
                   "lease_until_epoch":now+a["case_timeout_seconds"]+180}
            new=self._update(db,j,state="claimed",claim=claim,result=None)
            r["jobs_started"]+=1;self._save_run(db,r)
            return new


def _case_facts(svc,j):
    a=j["approval"];c=svc._case(j["case_id"]);status=svc.status(j["case_id"])
    _need(c["task_id"]==a["task_id"] and c["plan_sha256"]==a["plan_sha256"]
          and c["suite_sha256"]==a["suite_sha256"] and c["suite_digest"]==a["suite_digest"]
          and c["previous_pin"]==a["previous_pin"],"case_binding")
    task=svc.stand.session.get_task(a["task_id"])
    pending=svc.stand.session.list_pending_effects(a["task_id"])
    states=[x["state"] for x in status["calls"]]
    run=status["run"]
    uncertain=any(s not in ("settled","released") for s in states) or bool(pending)
    facts={"task_state":task["state"],"task_epoch":task["current_epoch"],"run_state":run["state"] if run else None,
           "recorded_run_matches_approval":None if run is None else
               run.get("route_digest")==a["route_digest"] and run.get("external_model_authorized") is False
               and run.get("worker_approval_deadline_epoch")==a["approval_expires_at_epoch"]
               and run.get("synthetic_origin_manifest_digest")==a["synthetic_origin_manifest_digest"],
           "ledger_calls":len(states),"settled_calls":states.count("settled"),"released_calls":states.count("released"),
           "unsettled_calls":sum(s not in ("settled","released") for s in states),
           "pending_effect_count":len(pending),"uncertain_effects":uncertain}
    return c,status,facts


def _terminal_disposition(facts,now):
    if facts["recorded_run_matches_approval"] is not True:
        state,reason="needs_reconcile","recorded_run_route_mismatch"
    elif facts["run_state"]!="returned" or facts["uncertain_effects"]:
        state,reason="needs_reconcile","run_or_effect_not_confirmed"
    elif facts["task_state"]=="SUCCEEDED":
        state,reason="awaiting_owner_publication","candidate_requires_independent_owner_gate"
    else:
        state,reason="needs_review","task_not_succeeded"
    return state,{"reason":reason,"observed_at_epoch":now,**facts}


def _recover(journal,svc,j,now):
    try:
        _,_,facts=_case_facts(svc,j)
    except Exception:
        return journal.change(j,"needs_reconcile",claim=j["claim"],result={"reason":"case_readback_unavailable","observed_at_epoch":now})
    if facts["run_state"] is not None:
        state,result=_terminal_disposition(facts,now)
        return journal.change(j,state,claim=j["claim"],result=result)
    if j["state"]=="claimed":
        _need(j["claim"] is not None,"journal_integrity")
        if now<j["claim"]["lease_until_epoch"]:return j
        # Existing StandResearch.run persists a durable intent BEFORE any
        # provider setup/request. Only exact proof it never started permits
        # recovery to queue. Ambiguity never re-enters dispatch.
        if (facts["task_state"] in ("REQUESTED","READY") and facts["task_epoch"]==0
            and facts["ledger_calls"]==0 and facts["pending_effect_count"]==0):
            if j["approval"]["approval_expires_at_epoch"]-now<j["approval"]["case_timeout_seconds"]:
                return journal.change(j,"expired",claim=j["claim"],result={"reason":"approval_deadline","observed_at_epoch":now,**facts})
            return journal.change(j,"queued",result={"reason":"proven_no_run_intent","observed_at_epoch":now,**facts})
        return journal.change(j,"needs_reconcile",claim=j["claim"],result={"reason":"attempt_or_effect_unresolved","observed_at_epoch":now,**facts})
    if j["approval"]["approval_expires_at_epoch"]-now<j["approval"]["case_timeout_seconds"]:
        return journal.change(j,"expired",result={"reason":"approval_deadline","observed_at_epoch":now,**facts})
    if facts["task_state"] not in ("REQUESTED","READY") or facts["task_epoch"]!=0 or facts["ledger_calls"] or facts["pending_effect_count"]:
        return journal.change(j,"needs_reconcile",result={"reason":"case_state_changed","observed_at_epoch":now,**facts})
    return j


class _WorkerRateGates:
    """One in-memory sliding window per local provider origin for this daemon.

    Different models, paths or later looser plans at the same origin cannot
    reset the window. Each approved case retains its independent limits.
    Across daemon restarts and other processes this is NOT account-wide.
    """
    def __init__(self,max_jobs):
        self.max_calls=max_jobs*STUDY_V1_TASK_MODELS
        self.windows={}

    def bind(self,route):
        u=urlsplit(route.config.endpoint)
        key=(u.hostname,u.port or 80)
        rpm=route.admission.plan.requests_per_minute
        if key not in self.windows:
            self.windows[key]=SuiteRateGate(rpm,float("inf"),self.max_calls)
        else:
            self.windows[key].rpm=min(self.windows[key].rpm,rpm)
        return replace(route,run_rate_gate=self.windows[key])


def _execute(journal,svc,j,run_id,now,stop,rate_gates=None):
    a=j["approval"]
    try:
        c,status,facts=_case_facts(svc,j)
        plan=svc._load_plan(c)
        _need(c["model_material"] is True and plan.classification=="synthetic_fixture"
              and svc._fixture_origin(plan)==a["synthetic_origin_manifest_digest"]
              and c["run"] is None and not c.get("k18_case_id") and facts["task_epoch"]==0 and not facts["ledger_calls"] and not facts["pending_effect_count"]
              and facts["task_state"] in ("REQUESTED","READY") and status["feedback"]["status"]=="open"
              and svc.stand.active_pin()==a["previous_pin"] and
              svc.stand.observation(c["feedback"]["observation_id"])["availability"]=="retained","case_not_eligible")
        raw=_read_route_file(_route_path(svc,j["case_id"]));route=_approved_route(raw,a["route_sha256"])
        _need(_route_digest(route)==a["route_digest"],"route_hash")
        if rate_gates is not None:route=rate_gates.bind(route)
    except Exception:
        journal.change(j,"blocked",result={"reason":"preflight_denied","observed_at_epoch":now})
        return False
    if stop.is_set():return False
    # Slow owner/material/route reads may consume the approval window. Use
    # fresh wall time at both sides of the durable claim. A whole-second
    # margin also avoids treating a truncated epoch as a full case window.
    now=_now()
    if a["approval_expires_at_epoch"]-now<=a["case_timeout_seconds"]:
        journal.change(j,"expired",result={"reason":"approval_deadline","observed_at_epoch":now})
        return False
    claimed=journal.claim(j,run_id,now)
    if claimed is None:return False
    now=_now()
    if a["approval_expires_at_epoch"]-now<=a["case_timeout_seconds"]:
        journal.change(claimed,"expired",claim=claimed["claim"],result={"reason":"approval_deadline","observed_at_epoch":now})
        return True
    if stop.is_set():
        journal.change(claimed,"queued",result={"reason":"stop_before_run","observed_at_epoch":_now()})
        return True
    # The durable worker claim is committed before touching the original
    # one-shot StandResearch intent. No other business engine is installed.
    try:
        asyncio.run(svc.run(j["case_id"],route,authorize_route=True,authorize_external_model=False,
                            worker_approval_deadline_epoch=a["approval_expires_at_epoch"]))
    except Exception:
        # Observe the exact underlying durable effects below. No exception body
        # and no automatic retry, even on a known local setup failure.
        pass
    try:
        _,_,facts=_case_facts(svc,claimed)
        ended=_now()
        if facts["run_state"] is None and facts["ledger_calls"]==0 and facts["pending_effect_count"]==0 and facts["task_epoch"]==0:
            expired=a["approval_expires_at_epoch"]-ended<=a["case_timeout_seconds"]
            state,result=("expired" if expired else "blocked"),{"reason":"approval_deadline" if expired else "run_preflight_denied","observed_at_epoch":ended,**facts}
        else:state,result=_terminal_disposition(facts,ended)
    except Exception:
        state,result="needs_reconcile",{"reason":"case_readback_unavailable","observed_at_epoch":_now()}
    journal.change(claimed,state,claim=claimed["claim"],result=result)
    return True


class StandWorker:
    """Exclusive daemon supervisor; release the stand lock between bounded polls."""
    def __init__(self,root,*,runtime_binary=None):
        self.root=_private_dir(Path(root).absolute());self.runtime_binary=runtime_binary
        self.identity=_identity(self.root)

    @contextmanager
    def _stand(self):
        with RuntimeStand.open(self.root,runtime_binary=self.runtime_binary) as stand:
            _need(_stand_identity(stand)==self.identity,"scope_changed")
            yield stand

    def run(self,limits,*,stop=None):
        _need(type(limits) is WorkerLimits,"invalid_limits")
        stop=stop if stop is not None else Event()
        _need(isinstance(stop,Event),"invalid_stop")
        rid=str(uuid4());started=False;attempted=0;collected=0;recovered=0;jobs=0;outcome="stopped"
        rate_gates=_WorkerRateGates(limits.max_approved_jobs)
        with _daemon_lock(self.root):
            try:
                while not stop.is_set() and (limits.cycles is None or attempted<limits.cycles):
                    attempted+=1
                    try:
                        with self._stand() as stand:
                            journal=WorkerJournal(stand)
                            if not started:
                                journal.start_run(rid,limits,_now());started=True
                            deferred=False
                            try:
                                recovered_batch=stand.recover_initial(limit=limits.collect_limit)
                                deferred=getattr(stand.flow,'stream_recovery_deferred',False)
                            except FlowBusy:
                                if stand.stream_mode is None:raise
                                recovered_batch=0;deferred=True
                            recovered+=recovered_batch
                            quarantined=stand.stream_mode is not None and stand.flow.stream_quarantine_status(stand.scope,stand.source)['quarantined']
                            receipts=stand.collect(limit=limits.collect_limit)
                            collected+=len(receipts)
                            # Metadata collection continues; no approved model
                            # dispatch while stream recovery is unavailable.
                            candidates=[] if (deferred or quarantined) else journal.candidates(limits.collect_limit)
                            # Only already approved jobs may open private research
                            # state; no domain/task is fabricated from an unknown.
                            if candidates:
                                with StandResearch(stand) as svc:
                                    ready=[]
                                    for j in candidates:
                                        j=_recover(journal,svc,j,_now())
                                        if j["state"]=="queued":ready.append(j)
                                    if (limits.enable_loopback_provider and jobs<limits.max_approved_jobs
                                        and ready and not stop.is_set()):
                                        if _execute(journal,svc,ready[0],rid,_now(),stop,rate_gates):jobs+=1
                            journal.tick_receipt(rid,collected=len(receipts),now=_now(),
                                outcome="runtime_stream_quarantined" if quarantined else "runtime_recovery_deferred" if deferred else "polled",
                                recovered_initial=recovered_batch)
                    except StandError as exc:
                        if str(exc)!="stand.busy":raise
                        # Busy owner lock is not a work receipt nor a failed task.
                    if limits.cycles is not None and attempted>=limits.cycles:break
                    stop.wait(limits.poll_seconds)
            except BaseException:
                outcome="interrupted"
                raise
            finally:
                if started:
                    try:
                        with self._stand() as stand:WorkerJournal(stand).stop_run(rid,_now(),outcome)
                    except (StandError,WorkerError,OSError,ValueError):
                        # The exclusive daemon lock is still released. The
                        # recorded run may remain stale, never claim liveness.
                        pass
        return {"format":FORMAT,"run_id":rid,"scope":self.identity["scope"],"source":self.identity["source"],
                "cycle_attempts":attempted,"collected_receipts_observed":collected,"recovered_initial_attempts_observed":recovered,"jobs_started_observed":jobs,
                "network_mode":"explicit_synthetic_loopback_only" if limits.enable_loopback_provider else "disabled",
                "publication_authority":False,"activation_authority":False,"replay_authority":False,
                "liveness":"not_probed","stopped":True}


def _case_projection(db,key,j):
    """Current owner progress metadata, independent of last worker disposition."""
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='stand_research_cases'").fetchone():
        return {"available":False}
    a=j["approval"]
    row=db.execute("""SELECT json_extract(body,'$.task_id') task_id,
        json_type(body,'$.parser_release')='object' parser_released,
        json_extract(body,'$.bundle.pin.bundle_id') bundle_id,
        json_extract(body,'$.feedback.observation_id') observation_id,
        json_extract(body,'$.feedback.attempt') attempt
        FROM stand_research_cases WHERE scope=? AND case_id=? AND json_extract(body,'$.source')=?""",
        (key[0],j["case_id"],key[1])).fetchone()
    if row is None or row["task_id"]!=a["task_id"]:return {"available":False}
    task=db.execute("""SELECT json_extract(value,'$.state') FROM f02_history
         WHERE scope=? AND kind='task' AND id=? ORDER BY revision DESC LIMIT 1""",(key[0],a["task_id"])).fetchone()
    k06=db.execute("""SELECT resolution IS NOT NULL FROM k06_occurrences
        WHERE scope=? AND feedback=? AND observation=? AND revision=?""",
        (key[0],j["case_id"],row["observation_id"],row["attempt"])).fetchone()
    bundle=row["bundle_id"]
    return {"available":True,"task_state":task[0] if task and task[0] in TASK_STATES else None,
            "parser_release_recorded":bool(row["parser_released"]),
            "assembled_bundle_id":bundle if type(bundle) is str and _HEX.fullmatch(bundle) else None,
            "feedback_resolution_recorded":bool(k06[0]) if k06 else None}


def worker_projection(db,identity,*,limit=25):
    """Safe recorded worker snapshot under an already checked private stand lock."""
    key=_key(identity);_int(limit,1,128)
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='stand_worker_jobs'").fetchone():
        return {"available":False,"reason":"not_provisioned","liveness":"not_probed"}
    counts=dict.fromkeys(STATES,0)
    for state,n in db.execute("SELECT state,count(*) FROM stand_worker_jobs WHERE scope=? AND source=? AND operator_id=? GROUP BY state",key):
        _need(state in STATES,"journal_integrity");counts[state]=n
    rows=[]
    for row in db.execute("""SELECT body,digest FROM stand_worker_jobs WHERE scope=? AND source=? AND operator_id=?
                    ORDER BY created DESC,case_id LIMIT ?""",(*key,limit)):
        j=_row(row[0],row[1]);_need(j["identity"]==identity,"journal_integrity")
        a=j["approval"];result=j["result"] or {}
        reasons={"case_readback_unavailable","run_or_effect_not_confirmed","candidate_requires_independent_owner_gate",
                 "task_not_succeeded","approval_deadline","proven_no_run_intent","attempt_or_effect_unresolved","recorded_run_route_mismatch",
                 "case_state_changed","preflight_denied","run_preflight_denied","stop_before_run"}
        rows.append({"case_id":j["case_id"],"task_id":a["task_id"],"state":j["state"],"revision":j["revision"],
                     "approval_digest":a["approval_digest"],"approval_expires_at_epoch":a["approval_expires_at_epoch"],
                     "claimed_by_run":j["claim"]["run_id"] if j["claim"] else None,
                     "lease_until_epoch":j["claim"]["lease_until_epoch"] if j["claim"] else None,
                     "reason":result.get("reason") if result.get("reason") in reasons else None,
                     "task_state":result.get("task_state") if result.get("task_state") in TASK_STATES else None,
                     "run_state":result.get("run_state") if result.get("run_state") in ("started","returned") else None,
                     "ledger_calls":result.get("ledger_calls"),"unsettled_calls":result.get("unsettled_calls"),
                     "recorded_run_matches_approval":result.get("recorded_run_matches_approval"),
                     "current_case":_case_projection(db,key,j)})
    run=db.execute("""SELECT body,digest FROM stand_worker_runs WHERE scope=? AND source=? AND operator_id=?
                    ORDER BY rowid DESC LIMIT 1""",key).fetchone()
    latest=_row(run[0],run[1]) if run else None
    if latest:_need(latest["identity"]==identity,"journal_integrity")
    return {"available":True,"queue_states":counts,"recent_jobs":rows,"latest_recorded_run":latest,
            "liveness":"not_probed","publication_authority":False,"activation_authority":False,"replay_authority":False}


def status(root):
    root=_private_dir(Path(root).absolute());fd=_lock(root,writable=False)
    try:
        scope,source,operator,_,_=_decode_config(_read_json(root/CONFIG,32*1024,private=True))
        identity={"scope":scope,"source":source,"operator_id":operator}
        with _readonly(root,"state.db") as db:result=worker_projection(db,identity)
        return {"format":FORMAT,"scope":scope,"source":source,"daemon_lock":_lock_observation(root),**result}
    finally:os.close(fd)


def _open_for_run(root,runtime,limits,stop,startup_attempts):
    _int(startup_attempts,1,1000000)
    for i in range(startup_attempts):
        if stop.is_set():return None
        try:return StandWorker(root,runtime_binary=runtime)
        except StandError as exc:
            if str(exc)!="stand.busy":raise
            if stop.is_set():return None
            if i+1==startup_attempts:raise WorkerError("worker.startup_busy") from None
            if stop.wait(limits.poll_seconds):return None


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("--root",type=Path,required=True);p.add_argument("--runtime",type=Path)
    sub=p.add_subparsers(dest="command",required=True)
    sub.add_parser("status")
    enqueue=sub.add_parser("enqueue");enqueue.add_argument("--case-id",required=True)
    enqueue.add_argument("--route",required=True,type=Path);enqueue.add_argument("--route-sha256",required=True)
    enqueue.add_argument("--expires-at-epoch",required=True,type=int);enqueue.add_argument("--operation-id",required=True)
    enqueue.add_argument("--approve-loopback-run",action="store_true")
    run=sub.add_parser("run");run.add_argument("--poll-seconds",type=int,default=5)
    run.add_argument("--collect-limit",type=int,default=32);run.add_argument("--max-approved-jobs",type=int,default=0)
    run.add_argument("--enable-loopback-provider",action="store_true");run.add_argument("--cycles",type=int)
    run.add_argument("--startup-attempts",type=int,default=1)
    a=p.parse_args(argv)
    try:
        if a.command=="status":result=status(a.root)
        elif a.command=="enqueue":
            raw=_read_route_file(a.route)
            with RuntimeStand.open(a.root,runtime_binary=a.runtime) as stand,StandResearch(stand) as svc:
                result=WorkerJournal(stand).approve(svc,a.case_id,raw,a.route_sha256,a.expires_at_epoch,a.operation_id,
                    authorize_loopback=a.approve_loopback_run,now=_now())
        else:
            limits=WorkerLimits(a.poll_seconds,a.collect_limit,a.max_approved_jobs,a.enable_loopback_provider,a.cycles)
            stopped=Event()
            def stop(*_):stopped.set()
            for sig in (signal.SIGINT,signal.SIGTERM):signal.signal(sig,stop)
            worker=_open_for_run(a.root,a.runtime,limits,stopped,a.startup_attempts)
            result=worker.run(limits,stop=stopped) if worker else {"format":FORMAT,"run_started":False,"reason":"stop_before_identity","stopped":True,"liveness":"not_probed"}
        print(_json(result),flush=True);return 0
    except WorkerError as exc:print(_json({"error":str(exc)}),flush=True);return 1
    except (StandError,ObservationError):
        print(_json({"error":"worker.stand_unavailable"}),flush=True);return 1
    except Exception:
        print(_json({"error":"worker.failed_closed"}),flush=True);return 1


if __name__=="__main__":raise SystemExit(main())
