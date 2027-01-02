"""One autonomous synthetic K18 case, serialized under existing stand lock.
Explicit approval covers local HTTP, exact protected independent downstream
controls, local publication and F07 admission; never activation/replay.
"""
from __future__ import annotations
import argparse
from copy import deepcopy
from pathlib import Path
import signal
from threading import Event
from datetime import datetime
from .contracts import canonical_json,content_digest,load_json,validate_id
from ._f04 import check_time
from .coordinated_http import _checked_route
from .coordinated_research import DOMAINS,_id
from .domains.pipeline import parse,normalize
from .domains.rules import token,version
from .runtime_stand import RuntimeStand,StandError
from .stand_coordination import StandCoordinationHost,FORMAT as ADMISSION
from .stand_k18_plans import _View,FORMAT as OWNER_PLAN
from .stand_learning import LearningJournal,need,js,now,is_digest,LearningError
from .stand_research import StandResearch,_document,_read_private,_sha,_route
from .stand_worker import _daemon_lock
FORMAT="ares.local.stand.learning.execution/1.0.0"
POLICY="ares.local.stand.learning.execution.policy/1.0.0"
FIELDS=set("format scope source operator_id learning_policy_digest profile_digest route route_sha256 admission downstream".split())
ADM=set("approval_deadline case_deadline case_limits shared_limits owners".split())
DOWN=set("rule_id version catalog training frozen required_capabilities upstream_expected".split())
ACTIVE=("READY","RUNNING","VALIDATING","VALIDATED")
STATES=("approved","claimed","assembled","blocked","needs_reconcile","revoked")
def wire(v):
    body=canonical_json(v);return body,_sha(body)
def epoch(s):
    check_time(s);return datetime.fromisoformat(s.replace("Z","+00:00")).timestamp()
def sample(row):
    need(type(row) is dict and set(row)=={"observation_id","raw"} and type(row["raw"]) is str and 0<len(row["raw"].encode())<=4096,"execution_sample")
    validate_id(row["observation_id"])
def downstream_shape(d):
    need(type(d) is dict and set(d)==DOWN and token(d["rule_id"]) and version(d["version"]),"execution_downstream")
    need(type(d["catalog"]) is list and bool(d["catalog"]) and type(d["training"]) is list and bool(d["training"]) and type(d["frozen"]) is list and bool(d["frozen"]),"execution_controls")
    for r in d["training"]:sample(r)
    for r in d["frozen"]:
        need(type(r) is dict and set(r)=={"id","category","upstream","expected"} and type(r["expected"]) is dict,"execution_controls")
        sample(r["upstream"])
    ids=[r["observation_id"] for r in d["training"]]+[r["upstream"]["observation_id"] for r in d["frozen"]]
    need(len(ids)==len(set(ids)),"execution_controls")
def project(stage):
    return {n:{k:stage[n].get(k) for k in ("phase","task_state","task_id","release_ref")} for n in DOMAINS}
class LearningExecution:
    def __init__(self,stand):
        self.stand=stand;self.learning=LearningJournal(stand);self.session=stand.session
        self.identity=self.learning.identity;self.key=self.learning.key
        self.session.authorize("learning.execution.journal")
        with self.session.atomic() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS stand_learning_execution(
                scope TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,
                document TEXT NOT NULL,document_digest TEXT NOT NULL,file_sha TEXT NOT NULL,
                receipt TEXT NOT NULL,receipt_digest TEXT NOT NULL,
                PRIMARY KEY(scope,source,operator_id))""")
    def _row(self,db):
        r=db.execute("SELECT * FROM stand_learning_execution WHERE scope=? AND source=? AND operator_id=?",self.key).fetchone()
        if r is None:return None
        p=load_json(r["document"]);v=load_json(r["receipt"])
        need(content_digest(p)==r["document_digest"] and content_digest(v)==r["receipt_digest"] and v["policy_digest"]==r["document_digest"] and v["state"] in STATES and all(p[k]==x for k,x in self.identity.items()),"execution_integrity")
        return p,v,r["file_sha"]
    def _current(self,p):
        if self.stand.stream_mode is not None and self.stand.flow.stream_quarantine_status(self.stand.scope,self.stand.source)['quarantined']:
            return False
        with self.session.atomic() as db:c=self.learning._policy(db)
        return bool(c and c[1]==p["learning_policy_digest"] and not c[2] and now()<c[0]["expires_at_epoch"] and now()<epoch(p["admission"]["case_deadline"]))
    def approve(self,body,sha,*,authorize):
        need(authorize is True,"execution_approval_required");self.session.authorize("learning.execution.approve")
        p=_document(body,sha)
        need(type(p) is dict and set(p)==FIELDS and p["format"]==POLICY and all(p[k]==v for k,v in self.identity.items()),"execution_binding")
        need(is_digest(p["learning_policy_digest"]) and is_digest(p["profile_digest"]),"execution_binding")
        route_body,route_sha=wire(p["route"]);need(route_sha==p["route_sha256"],"execution_route")
        _checked_route(_route(route_body,route_sha))
        a=p["admission"];need(type(a) is dict and set(a)==ADM,"execution_admission")
        with self.session.atomic() as db:
            old=self._row(db);cfg=self.learning._policy(db)
        need(cfg and cfg[1]==p["learning_policy_digest"] and sum(content_digest(x)==p["profile_digest"] for x in cfg[0]["profiles"])==1,"execution_profile")
        need(epoch(a["case_deadline"])<=epoch(a["approval_deadline"])<=cfg[0]["expires_at_epoch"],"execution_deadline")
        need(type(p["downstream"]) is dict and set(p["downstream"])==set(DOMAINS[1:]),"execution_downstream")
        for d in p["downstream"].values():downstream_shape(d)
        digest=content_digest(p)
        if old:need(content_digest(old[0])==digest and old[2]==sha,"execution_conflict")
        else:
            need(self._current(p),"execution_expired")
            v={"policy_digest":digest,"state":"approved","work_id":None,"case_id":None,"stand_case_id":None,"last_observed":None,"reason":None,"bundle_pin":None}
            with self.session.atomic() as db:db.execute("INSERT INTO stand_learning_execution VALUES(?,?,?,?,?,?,?,?)",(*self.key,js(p),digest,sha,js(v),content_digest(v)))
        return self.status()
    def _save(self,old,**changes):
        v={**old,**changes}
        with self.session.atomic() as db:
            n=db.execute("UPDATE stand_learning_execution SET receipt=?,receipt_digest=? WHERE scope=? AND source=? AND operator_id=? AND receipt_digest=?",(js(v),content_digest(v),*self.key,content_digest(old))).rowcount
            need(n==1,"execution_conflict")
        return v
    def revoke(self,*,authorize):
        need(authorize is True,"execution_approval_required");self.session.authorize("learning.execution.revoke")
        with self.session.atomic() as db:r=self._row(db)
        need(r is not None,"execution_missing")
        self._save(r[1],state="revoked",reason="operator_revoked")
        return self.status()
    def _claim(self,p,v):
        with self.session.atomic() as db:
            row=db.execute("SELECT * FROM stand_learning_work WHERE scope=? AND source=? AND operator_id=? AND state='prepared' AND policy_digest=? AND json_extract(body,'$.profile_digest')=? ORDER BY rowid LIMIT 1",(*self.key,p["learning_policy_digest"],p["profile_digest"])).fetchone()
        if row is None:return v
        j=self.learning._job(row)
        need(j["policy_digest"]==p["learning_policy_digest"] and j["profile_digest"]==p["profile_digest"],"execution_work")
        return self._save(v,state="claimed",work_id=j["work_id"],case_id=_id("case",j["feedback_ref"]),stand_case_id=j["feedback_ref"]["entity"]["id"])
    def _job(self,p,v):
        with self.session.atomic() as db:row=db.execute("SELECT * FROM stand_learning_work WHERE scope=? AND source=? AND operator_id=? AND work_id=?",(*self.key,v["work_id"])).fetchone()
        j=self.learning._job(row)
        need(j is not None and j["state"]=="prepared" and j["profile_digest"]==p["profile_digest"] and j["policy_digest"]==p["learning_policy_digest"] and j["feedback_ref"]["entity"]["id"]==v["stand_case_id"] and _id("case",j["feedback_ref"])==v["case_id"],"execution_work")
        return j
    def _downstream(self,p,v,svc,st,n):
        doc=p["downstream"][n];stand=self.stand
        pr=st["stages"]["parser"]["release_ref"]
        nr=st["stages"]["normalization"]["release_ref"] if n=="taxonomy" else None
        up=nr or pr
        parser=svc.reader.read(pr)["content"]
        norm=svc.reader.read(nr)["content"] if nr else None
        view=_View(parser,norm)
        def envelope(r):
            stage=parse(view,r["raw"],stand.source)
            if norm is not None:stage=normalize(view,stage)
            return {"observation_id":r["observation_id"],"scope":stand.scope,"upstream_ref":up,"stage":stage}
        training=[envelope(r) for r in doc["training"]]
        frozen=[{**deepcopy(r),"upstream":envelope(r["upstream"])} for r in doc["frozen"]]
        catalog={**self.identity,"owner":n,"catalog":doc["catalog"]}
        refs=svc.publish_catalog(*wire(catalog))["published"]
        return {"format":OWNER_PLAN,**self.identity,"stand_case_id":v["stand_case_id"],"coordination_case_id":v["case_id"],"owner":n,"rule_id":doc["rule_id"],"version":doc["version"],"upstream_ref":up,"catalog_refs":refs,"training":training,"frozen":frozen,"required_capabilities":doc["required_capabilities"],"upstream_expected":doc["upstream_expected"]}
    def _advance(self,p,v):
        j=self._job(p,v);stand=self.stand
        with StandResearch(stand) as svc:
            c=svc._case(v["stand_case_id"])
            need(c["task_id"]==j["task_id"] and c["feedback"]["feedback_ref"]==j["feedback_ref"] and c["run"] is None and c["previous_pin"]==stand.active_pin(),"execution_case_binding")
            with self.session.atomic() as db:cfg=self.learning._policy(db)
            profile=next(x for x in cfg[0]["profiles"] if content_digest(x)==p["profile_digest"])
            plan={**deepcopy(profile["plan_template"]),**self.identity,"observation_id":j["observation_id"],"attempt":j["attempt"],"feedback_ref":j["feedback_ref"],"runtime_pin":profile["runtime_pin"],"input_sha256":profile["input_sha256"]}
            need(c["plan_sha256"]==wire(plan)[1] and c["suite_sha256"]==wire(profile["suite"])[1] and c["previous_pin"]==profile["runtime_pin"],"execution_plan_binding")
            route_body,route_sha=wire(p["route"])
            adm={"format":ADMISSION,**self.identity,**p["admission"],"stand_case_id":v["stand_case_id"],"route_sha256":route_sha,"plan_sha256":c["plan_sha256"],"suite_sha256":c["suite_sha256"]}
            st=StandCoordinationHost.approve(svc,*wire(adm),route_body,route_sha,authorize=True)
            need(st["case_id"]==v["case_id"],"execution_case_binding")
            with StandCoordinationHost(svc,v["case_id"]) as host:
                st=host.status()
                if st["accounting"]["reconciliation_required"]:
                    return self._save(v,state="needs_reconcile",reason="uncertain_k18_effect",last_observed=project(st["stages"]))
                if not st["transport_admission_current"] or st["accounting"]["budget_exceeded"]:
                    return self._save(v,state="blocked",reason="k18_policy_or_budget",last_observed=project(st["stages"]))
                if not self._current(p):return v
                if st["status"]=="owner_releases_bound":
                    refs=[st["stages"][n]["release_ref"] for n in DOMAINS]
                    result=host.assemble(*wire({"case_id":v["case_id"],"releases":refs}),authorize=True)
                    need(result["bundle"] is not None and stand.active_pin()==c["previous_pin"],"execution_assembly")
                    return self._save(v,state="assembled",reason="independent_gate_passed",bundle_pin=result["bundle"]["pin"],last_observed=project(st["stages"]))
                for n in DOMAINS:
                    phase=st["stages"][n]["phase"]
                    if phase=="release_accepted":continue
                    if phase in ACTIVE:st=host.tick(n)
                    elif phase=="awaiting_owner_release":
                        s=st["stages"][n]
                        result=host.publish(*wire({"case_id":v["case_id"],"owner":n,"candidate_ref":s["candidate_ref"],"evidence_refs":s["evidence_refs"]}),authorize=True)
                        if not self._current(p):return v
                        st=host.accept(*wire({"case_id":v["case_id"],"owner":n,"release_ref":result["release_ref"]}),authorize=True)
                    elif phase in ("not_approved","approved") and n!="parser":
                        doc=self._downstream(p,v,svc,st,n)
                        st=host.approve_stage(*wire(doc),authorize=True)
                    else:return self._save(v,state="blocked",reason="k18_stage_not_runnable",last_observed=project(st["stages"]))
                    if st["accounting"]["reconciliation_required"]:
                        return self._save(v,state="needs_reconcile",reason="uncertain_k18_effect",last_observed=project(st["stages"]))
                    return self._save(v,last_observed=project(st["stages"]))
                raise LearningError("learning.execution_stage")
    def tick(self):
        with self.session.atomic() as db:r=self._row(db)
        if r is None:return self.status()
        p,v,_=r
        if v["state"] not in ("approved","claimed") or not self._current(p):return self.status()
        if v["state"]=="approved":v=self._claim(p,v)
        if v["state"]=="claimed":
            try:self._advance(p,v)
            except Exception:self._save(v,state="needs_reconcile",reason="execution_unconfirmed")
        return self.status()
    def status(self):
        with self.session.atomic() as db:r=self._row(db)
        enabled=bool(r and r[1]["state"] in ("approved","claimed") and self._current(r[0]))
        return {"format":FORMAT,**self.identity,"enabled":enabled,"receipt":r[1] if r else None,"network_mode":"explicit_synthetic_loopback_serialized" if enabled else "disabled","automatic_local_publication_authorized":enabled,"activation_authority":False,"replay_authority":False,"liveness":"not_probed"}
def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False);p.add_argument("--root",type=Path,required=True);p.add_argument("--runtime",type=Path)
    sub=p.add_subparsers(dest="command",required=True)
    a=sub.add_parser("approve");a.add_argument("--policy",type=Path,required=True);a.add_argument("--sha256",required=True);a.add_argument("--approve-synthetic-loopback-and-local-publication",action="store_true")
    a=sub.add_parser("revoke");a.add_argument("--approve",action="store_true")
    sub.add_parser("status");sub.add_parser("tick")
    a=sub.add_parser("run");a.add_argument("--max-ticks",type=int,required=True);a.add_argument("--poll-seconds",type=int,default=5)
    args=p.parse_args(argv)
    try:
        if args.command in ("tick","run"):
            count=args.max_ticks if args.command=="run" else 1
            delay=args.poll_seconds if args.command=="run" else 1
            need(1<=count<=128 and 1<=delay<=3600,"execution_poll_limits")
            stop=Event()
            def halt(*_):stop.set()
            for sig in (signal.SIGINT,signal.SIGTERM):signal.signal(sig,halt)
            result=None
            with _daemon_lock(args.root):
                for i in range(count):
                    if stop.is_set():break
                    try:
                        with RuntimeStand.open(args.root,runtime_binary=args.runtime) as stand:result=LearningExecution(stand).tick()
                    except StandError as e:
                        if str(e)!="stand.busy":raise
                    if result is not None and not result["enabled"]:break
                    if i+1<count:stop.wait(delay)
            print(js({"latest_recorded_status":result,"stopped":True}),flush=True);return 0
        with RuntimeStand.open(args.root,runtime_binary=args.runtime) as stand:
            svc=LearningExecution(stand)
            if args.command=="approve":result=svc.approve(_read_private(args.policy),args.sha256,authorize=args.approve_synthetic_loopback_and_local_publication)
            elif args.command=="revoke":result=svc.revoke(authorize=args.approve)
            else:result=svc.status()
        print(js(result),flush=True);return 0
    except LearningError as e:print(js({"error":str(e)}),flush=True);return 1
    except Exception:print(js({"error":"learning.execution_failed_closed"}),flush=True);return 1
if __name__=="__main__":raise SystemExit(main())
