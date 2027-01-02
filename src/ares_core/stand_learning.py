"""Opt-in durable learning admission; no provider dispatch/publication/activation/replay."""
from __future__ import annotations

import argparse
from copy import deepcopy
from pathlib import Path
import signal
from threading import Event
import time
from uuid import UUID, uuid5

from .contracts import canonical_json, content_digest, load_json
from .fixture_ingress import FixtureError, read_fixture_manifest
from .runtime_stand import RuntimeStand, StandError
from .stand_research import StandResearch, _document, _read_private, _sha

FORMAT = "ares.local.stand.learning/1.0.0"
POLICY = "ares.local.stand.learning.policy/1.0.0"
KEYS = set("format scope source operator_id expires_at_epoch max_decisions profiles".split())
PROFILE = set("input_sha256 runtime_pin plan_template suite".split())
DYNAMIC = set("scope source operator_id observation_id attempt feedback_ref runtime_pin input_sha256".split())
TEMPLATE = set("version classification local_research_authorized target objective training controls blind_controls owner_contract".split())
STATES = ("pending", "awaiting_evidence", "prepared", "blocked", "needs_reconcile")


class LearningError(ValueError):
    pass


def need(ok, code):
    if not ok:
        raise LearningError("learning." + code)


def js(v):
    return canonical_json(v).decode()


def now():
    return int(time.time())


def is_digest(x):
    return type(x) is str and len(x) == 64 and all(c in "0123456789abcdef" for c in x)


def _profile(p, stand):
    need(type(p) is dict and set(p) == PROFILE and is_digest(p["input_sha256"]), "profile_shape")
    pin = p["runtime_pin"]
    need(type(pin) is dict and pin.get("scope") == stand.scope and pin.get("source_id") == stand.source
         and is_digest(pin.get("bundle_id")) and is_digest(pin.get("artifact_digest")), "profile_pin")
    template = p["plan_template"]
    need(type(template) is dict and set(template) == TEMPLATE and template["classification"] == "synthetic_fixture"
         and template["local_research_authorized"] is True, "profile_template")
    rows = template["training"]
    need(type(rows) is list and 0 < len(rows) <= 16 and all(type(r) is dict and set(r) == {"id", "raw", "provenance"}
         and type(r["raw"]) is str for r in rows), "profile_training")
    original = [r for r in rows if r["provenance"] == "retained_observation"]
    need(len(original) == 1 and _sha(original[0]["raw"].encode()) == p["input_sha256"], "profile_input")
    need(type(p["suite"]) is list and 0 < len(p["suite"]) <= 256, "profile_suite")
    # Full K03/F07 validation stays in StandResearch.prepare. No synthetic ground truth fabrication.
    return p


class LearningJournal:
    def __init__(self, stand):
        need(type(stand) is RuntimeStand and stand._lock_fd is not None, "stand_required")
        self.stand = stand
        self.session = stand.session
        self.identity = {"scope": stand.scope, "source": stand.source, "operator_id": stand.operator_id}
        self.key = (js(stand.scope), stand.source, stand.operator_id)
        self.session.require_role("owner")
        self.session.authorize("learning.journal")
        with self.session.atomic() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS stand_learning_policy(
                scope TEXT NOT NULL, source TEXT NOT NULL, operator_id TEXT NOT NULL,
                body TEXT NOT NULL, digest TEXT NOT NULL, file_sha TEXT NOT NULL,
                revoked INTEGER NOT NULL, cursor INTEGER NOT NULL,
                PRIMARY KEY(scope,source,operator_id))""")
            db.execute("""CREATE TABLE IF NOT EXISTS stand_learning_work(
                scope TEXT NOT NULL, source TEXT NOT NULL, operator_id TEXT NOT NULL,
                work_id TEXT NOT NULL, feedback_id TEXT NOT NULL, policy_digest TEXT NOT NULL,
                state TEXT NOT NULL, body TEXT NOT NULL, digest TEXT NOT NULL,
                PRIMARY KEY(scope,source,operator_id,work_id), UNIQUE(scope,source,operator_id,feedback_id))""")
            db.execute("CREATE INDEX IF NOT EXISTS stand_learning_work_state ON stand_learning_work(scope,source,operator_id,state,work_id)")

    def _policy(self, db):
        r = db.execute("SELECT * FROM stand_learning_policy WHERE scope=? AND source=? AND operator_id=?", self.key).fetchone()
        if r is None:
            return None
        p = load_json(r["body"])
        need(content_digest(p) == r["digest"] and all(p[k] == v for k,v in self.identity.items()) and r["revoked"] in (0,1), "policy_integrity")
        return p, r["digest"], bool(r["revoked"]), r["cursor"], r["file_sha"]

    def install(self, body, sha, *, authorize):
        need(authorize is True, "approval_required")
        self.session.authorize("learning.approve")
        p = _document(body, sha)
        need(type(p) is dict and set(p) == KEYS and p["format"] == POLICY and all(p[k] == v for k,v in self.identity.items()), "policy_binding")
        need(type(p["expires_at_epoch"]) is int and type(p["max_decisions"]) is int and 1 <= p["max_decisions"] <= 2**31-1, "policy_limits")
        profiles = p["profiles"]
        need(type(profiles) is list and 0 < len(profiles) <= 16, "profiles")
        entries = [_profile(x,self.stand) for x in profiles]
        need(len({(x["input_sha256"],js(x["runtime_pin"])) for x in entries}) == len(entries), "profile_conflict")
        digest = content_digest(p)
        with self.session.atomic() as db:
            old = self._policy(db)
            if old:
                need(old[1]==digest and old[4]==sha, "policy_conflict")
            else:
                need(p["expires_at_epoch"]>now(), "policy_expired")
                db.execute("INSERT INTO stand_learning_policy VALUES(?,?,?,?,?,?,0,0)", (*self.key,js(p),digest,sha))
        return self.status()

    def revoke(self, *, authorize):
        need(authorize is True, "approval_required")
        self.session.authorize("learning.revoke")
        with self.session.atomic() as db:
            need(self._policy(db) is not None, "policy_missing")
            db.execute("UPDATE stand_learning_policy SET revoked=1 WHERE scope=? AND source=? AND operator_id=?", self.key)
        return self.status()

    def _job(self, row):
        if row is None:
            return None
        j = load_json(row["body"])
        need(content_digest(j)==row["digest"] and j["work_id"]==row["work_id"] and j["state"]==row["state"]
             and j["policy_digest"]==row["policy_digest"] and j["feedback_ref"]["entity"]["id"]==row["feedback_id"]
             and j["identity"]==self.identity and j["state"] in STATES, "work_integrity")
        return j

    def _update(self,j,state,reason,**changes):
        new = {**j,**changes,"state":state,"reason":reason}
        with self.session.atomic() as db:
            n=db.execute("UPDATE stand_learning_work SET state=?,body=?,digest=? WHERE scope=? AND source=? AND operator_id=? AND work_id=? AND digest=?",
                         (state,js(new),content_digest(new),*self.key,j["work_id"],content_digest(j))).rowcount
            need(n==1,"work_conflict")

    def _scan(self,p,digest,cursor,limit):
        # Cursor never passes uncommitted K06 work. Exact feedback identity, not guessed family.
        with self.session.atomic() as db:
            count=db.execute("SELECT count(*) FROM stand_learning_work WHERE scope=? AND source=? AND operator_id=?",self.key).fetchone()[0]
        room=p["max_decisions"]-count
        if room<=0:
            return
        page=self.stand.pending(after=cursor,limit=min(limit,room))
        with self.session.atomic() as db:
            need(self._policy(db)[1:4]==(digest,False,cursor),"policy_changed")
            for f in page["pending"]:
                fid=f["feedback_ref"]["entity"]["id"]
                wid=str(uuid5(UUID(self.stand.operator_id),"learning/"+digest+"/"+content_digest(f["feedback_ref"])))
                j={"work_id":wid,"identity":self.identity,"policy_digest":digest,"feedback_ref":f["feedback_ref"],
                   "observation_id":f["observation_id"],"attempt":f["attempt"],"owner_domain":f["owner_domain"],
                   "outcome":f["outcome"],"state":"pending","reason":None,"profile_digest":None,"task_id":None}
                db.execute("INSERT INTO stand_learning_work VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(scope,source,operator_id,feedback_id) DO NOTHING",
                           (*self.key,wid,fid,digest,"pending",js(j),content_digest(j)))
            db.execute("UPDATE stand_learning_policy SET cursor=? WHERE scope=? AND source=? AND operator_id=?",(page["next_after"],*self.key))

    def _prepare(self,p,j):
        stand=self.stand
        if j["owner_domain"]!="parser" or j["outcome"]!="unknown_format" or j["attempt"]!=1:
            self._update(j,"awaiting_evidence","unsupported_owner_or_attempt")
            return
        f=stand.feedback(j["observation_id"],j["attempt"])
        need(f["feedback_ref"]==j["feedback_ref"],"feedback_changed")
        obs=stand.observation(j["observation_id"])
        if obs["availability"]!="retained" or obs["attempt"]!=j["attempt"] or obs["pin"]!=stand.active_pin():
            self._update(j,"blocked","retained_pin_unavailable")
            return
        origin=stand.flow.ingress_origin(stand.scope,j["observation_id"])
        profiles=[x for x in p["profiles"] if x["input_sha256"]==origin["input_digest"] and x["runtime_pin"]==obs["pin"]]
        if not profiles:
            self._update(j,"awaiting_evidence","no_exact_profile")
            return
        try:
            manifest=read_fixture_manifest(stand.root/"fixture-uploads.db",scope=stand.scope,source=stand.source,
                upload_id=origin["upload_id"],operator_id=stand.operator_id,runtime_stream_id=origin["runtime_stream_id"])
        except (FixtureError,FileNotFoundError):
            self._update(j,"awaiting_evidence","synthetic_origin_required")
            return
        if manifest["classification"]!="synthetic_fixture" or not 0<=origin["position"]<manifest["row_count"]:
            self._update(j,"awaiting_evidence","synthetic_origin_required")
            return
        profile=profiles[0]
        plan={**deepcopy(profile["plan_template"]),**self.identity,"observation_id":j["observation_id"],"attempt":j["attempt"],
              "feedback_ref":j["feedback_ref"],"runtime_pin":obs["pin"],"input_sha256":origin["input_digest"]}
        need(set(plan)==DYNAMIC|TEMPLATE,"plan_binding")
        plan_body=canonical_json(plan)
        suite_body=canonical_json(profile["suite"])
        cid=f["feedback_ref"]["entity"]["id"]
        # Exact restart recovery via existing frozen-case/receipt checks.
        if now()>=p["expires_at_epoch"]:
            return
        with StandResearch(stand) as svc:
            result=svc.prepare(plan_body,_sha(plan_body),suite_body,_sha(suite_body),model_material_authorized=True)
            need(result["case_id"]==cid and result["task_state"]=="REQUESTED" and result["run"] is None and not result["calls"],"prepared_binding")
        self._update(j,"prepared","owner_plan_frozen",profile_digest=content_digest(profile),task_id=result["task_id"])

    def tick(self, *, limit=32):
        need(type(limit) is int and 1<=limit<=128,"limit")
        with self.session.atomic() as db:
            config=self._policy(db)
        if not config or config[2] or config[0]["expires_at_epoch"]<=now():
            return self.status()
        p,digest,_,cursor,_=config
        self.stand.recover_initial(limit=limit)
        self.stand.collect(limit=limit)
        self._scan(p,digest,cursor,limit)
        with self.session.atomic() as db:
            rows=db.execute("SELECT * FROM stand_learning_work WHERE scope=? AND source=? AND operator_id=? AND state='pending' ORDER BY rowid LIMIT ?",(*self.key,limit)).fetchall()
        for row in rows:
            if now()>=p["expires_at_epoch"]:
                break
            j=self._job(row)
            try:
                self._prepare(p,j)
            except Exception:
                # Ambiguous preparation is reconciled explicitly, not reissued as a model call.
                self._update(j,"needs_reconcile","prepare_unconfirmed")
        return self.status()

    def status(self):
        with self.session.atomic() as db:
            config=self._policy(db)
            counts=dict.fromkeys(STATES,0)
            for state,count in db.execute("SELECT state,count(*) FROM stand_learning_work WHERE scope=? AND source=? AND operator_id=? GROUP BY state",self.key):
                need(state in STATES,"work_integrity")
                counts[state]=count
            recent=[self._job(r) for r in db.execute("SELECT * FROM stand_learning_work WHERE scope=? AND source=? AND operator_id=? ORDER BY rowid DESC LIMIT 25",self.key)]
        enabled=bool(config and not config[2] and config[0]["expires_at_epoch"]>now())
        return {"format":FORMAT,**self.identity,"enabled":enabled,"policy_digest":config[1] if config else None,
                "revoked":config[2] if config else False,"cursor":config[3] if config else None,"queue_states":counts,
                "recent_work":recent,"capacity_reached":bool(config and sum(counts.values())>=config[0]["max_decisions"]),
                "network_mode":"disabled","publication_authority":False,"activation_authority":False,"replay_authority":False}


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument("--root",type=Path,required=True)
    parser.add_argument("--runtime",type=Path)
    sub=parser.add_subparsers(dest="command",required=True)
    approve=sub.add_parser("approve")
    approve.add_argument("--policy",type=Path,required=True)
    approve.add_argument("--sha256",required=True)
    approve.add_argument("--approve-synthetic-plans",action="store_true")
    revoke=sub.add_parser("revoke")
    revoke.add_argument("--approve",action="store_true")
    sub.add_parser("status")
    tick=sub.add_parser("tick")
    tick.add_argument("--limit",type=int,default=32)
    run=sub.add_parser("run")
    run.add_argument("--limit",type=int,default=32)
    run.add_argument("--poll-seconds",type=int,default=5)
    run.add_argument("--cycles",type=int)
    a=parser.parse_args(argv)
    try:
        if a.command=="run":
            need(1<=a.poll_seconds<=3600 and (a.cycles is None or a.cycles>=1),"limits")
            stop=Event()
            def halt(*_):
                stop.set()
            for sig in (signal.SIGINT,signal.SIGTERM):
                signal.signal(sig,halt)
            attempted=0
            result=None
            while not stop.is_set() and (a.cycles is None or attempted<a.cycles):
                attempted+=1
                try:
                    with RuntimeStand.open(a.root,runtime_binary=a.runtime) as stand:
                        result=LearningJournal(stand).tick(limit=a.limit)
                except StandError as e:
                    if str(e)!="stand.busy":
                        raise
                if result and not result["enabled"]:
                    break
                if a.cycles is None or attempted<a.cycles:
                    stop.wait(a.poll_seconds)
            print(js({"attempted_polls":attempted,"latest_recorded_status":result,"stopped":True}),flush=True)
            return 0
        with RuntimeStand.open(a.root,runtime_binary=a.runtime) as stand:
            j=LearningJournal(stand)
            if a.command=="approve":
                result=j.install(_read_private(a.policy),a.sha256,authorize=a.approve_synthetic_plans)
            elif a.command=="revoke":
                result=j.revoke(authorize=a.approve)
            elif a.command=="tick":
                result=j.tick(limit=a.limit)
            else:
                result=j.status()
        print(js(result),flush=True)
        return 0
    except LearningError as e:
        print(js({"error":str(e)}),flush=True)
        return 1
    except Exception:
        print(js({"error":"learning.failed_closed"}),flush=True)
        return 1


if __name__=="__main__":
    raise SystemExit(main())
