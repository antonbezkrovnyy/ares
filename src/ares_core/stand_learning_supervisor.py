"""One opt-in durable supervisor of the three exact synthetic learning policies.

No new engine, transport, knowledge publisher or activation mechanism. The
child journals are authoritative; this supervisor only selects one bounded
existing operation per poll under the existing owner lock. Default off.
"""
from __future__ import annotations
import argparse
from pathlib import Path
import signal
from threading import Event

from .contracts import content_digest,load_json
from .runtime_stand import RuntimeStand,StandError
from .stand_learning import LearningError,need,js
from .stand_learning_execution import wire
from .stand_learning_activation import LearningActivation
from .stand_research import _document,_read_private
from .stand_worker import _daemon_lock

FORMAT="ares.local.stand.learning.supervisor/1.0.0"
POLICY="ares.local.stand.learning.supervisor.policy/1.0.0"
FIELDS=set("format scope source operator_id collect_limit learning execution activation".split())
ACTIVE=("awaiting_evidence","executing","activating")

class LearningSupervisor:
    def __init__(self,stand):
        self.stand=stand;self.activation=LearningActivation(stand)
        self.execution=self.activation.execution;self.learning=self.execution.learning
        self.session=stand.session;self.identity=self.learning.identity;self.key=self.learning.key
        self.session.authorize("learning.supervisor.journal")
        with self.session.atomic() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS stand_learning_supervisor(
                scope TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,
                binding TEXT NOT NULL,binding_digest TEXT NOT NULL,file_sha TEXT NOT NULL,
                revoked INTEGER NOT NULL,PRIMARY KEY(scope,source,operator_id))""")

    def _row(self,db):
        row=db.execute("SELECT * FROM stand_learning_supervisor WHERE scope=? AND source=? AND operator_id=?",self.key).fetchone()
        if row is None:return None
        b=load_json(row["binding"])
        need(content_digest(b)==row["binding_digest"] and all(b[k]==v for k,v in self.identity.items()) and row["revoked"] in (0,1),"supervisor_integrity")
        return b,bool(row["revoked"]),row["file_sha"]

    def _bound(self,db,b):
        lp=self.learning._policy(db);ep=self.execution._row(db);ap=self.activation._row(db)
        need(lp is not None and ep is not None and ap is not None and lp[1]==b["learning_policy_digest"] and content_digest(ep[0])==b["execution_policy_digest"] and content_digest(ap[0])==b["activation_policy_digest"] and ep[0]["profile_digest"]==b["profile_digest"] and ap[0]["profile_digest"]==b["profile_digest"],"supervisor_binding_changed")
        return lp,ep,ap

    def approve(self,body,sha,*,authorize):
        need(authorize is True,"supervisor_approval_required");self.session.authorize("learning.supervisor.approve")
        p=_document(body,sha)
        need(type(p) is dict and set(p)==FIELDS and p["format"]==POLICY and all(p[k]==v for k,v in self.identity.items()),"supervisor_policy")
        need(type(p["collect_limit"]) is int and 1<=p["collect_limit"]<=128,"supervisor_limit")
        l,e,a=(p[n] for n in ("learning","execution","activation"))
        need(all(type(d) is dict and all(d.get(k)==v for k,v in self.identity.items()) for d in (l,e,a)),"supervisor_policy")
        # Single exact admitted source profile and one K18 case only. The
        # individual policy validators check provenance, controls and route.
        need(type(l.get("profiles")) is list and len(l["profiles"])==1,"supervisor_one_profile")
        profile=content_digest(l["profiles"][0]);ld=content_digest(l);ed=content_digest(e);ad=content_digest(a)
        need(e.get("learning_policy_digest")==ld and e.get("profile_digest")==profile and a.get("execution_policy_digest")==ed and a.get("profile_digest")==profile,"supervisor_policy_binding")
        b={**self.identity,"envelope_digest":content_digest(p),"learning_policy_digest":ld,"execution_policy_digest":ed,"activation_policy_digest":ad,"profile_digest":profile,"collect_limit":p["collect_limit"]}
        # These approvals write only F02 policy rows; nested savepoints provide
        # atomic all-or-nothing approval, including invalid last document.
        # Do not hold this transaction during tick, HTTP or any owner operation.
        with self.session.atomic() as db:
            old=self._row(db)
            if old:
                need(old[0]==b and old[2]==sha,"supervisor_policy_conflict")
                self._bound(db,b)
            else:
                self.learning.install(*wire(l),authorize=True)
                self.execution.approve(*wire(e),authorize=True)
                self.activation.approve(*wire(a),authorize=True)
                self._bound(db,b)
                db.execute("INSERT INTO stand_learning_supervisor VALUES(?,?,?,?,?,?,0)",(*self.key,js(b),content_digest(b),sha))
        return self.status()

    def revoke(self,*,authorize):
        need(authorize is True,"supervisor_approval_required");self.session.authorize("learning.supervisor.revoke")
        with self.session.atomic() as db:
            r=self._row(db);need(r is not None,"supervisor_missing")
            self._bound(db,r[0]);self.learning.revoke(authorize=True)
            db.execute("UPDATE stand_learning_supervisor SET revoked=1 WHERE scope=? AND source=? AND operator_id=?",self.key)
        # Preserve assembled/completed/unknown child receipts. Revoking the
        # root learning policy disables both descendants; never change pointer.
        return self.status()

    def _prepared(self,db,b):
        row=db.execute("SELECT * FROM stand_learning_work WHERE scope=? AND source=? AND operator_id=? AND state='prepared' AND policy_digest=? AND json_extract(body,'$.profile_digest')=? ORDER BY rowid LIMIT 1",(*self.key,b["learning_policy_digest"],b["profile_digest"])).fetchone()
        if row is None:return False
        j=self.learning._job(row)
        need(j["policy_digest"]==b["learning_policy_digest"] and j["profile_digest"]==b["profile_digest"],"supervisor_work_binding")
        return True

    def status(self):
        with self.session.atomic() as db:
            r=self._row(db)
            if r is not None:
                b,revoked,_=r;self._bound(db,b);prepared=self._prepared(db,b)
        if r is None:
            return {"format":FORMAT,**self.identity,"enabled":False,"phase":"disabled","policy_digest":None,"revoked":False,"learning":None,"execution":None,"activation":None,"active_pin":self.stand.active_pin(),"operator_reconcile_required":False,"liveness":"not_probed"}
        l=self.learning.status();e=self.execution.status();a=self.activation.status()
        es=e["receipt"]["state"];as_=a["receipt"]["state"]
        stream_paused=self.stand.stream_mode is not None and self.stand.flow.stream_quarantine_status(self.stand.scope,self.stand.source)['quarantined']
        reconcile=bool(stream_paused or a["operator_reconcile_required"] or es=="needs_reconcile" or as_=="needs_reconcile")
        if revoked or l["revoked"] or es=="revoked" or as_=="revoked":phase="revoked"
        elif stream_paused:phase="needs_review"
        elif as_ in ("completed","rolled_back"):phase=as_
        elif es in ("blocked","needs_reconcile") or as_ in ("blocked","needs_reconcile") or reconcile:phase="needs_review"
        elif not l["enabled"] or not a["enabled"]:phase="expired"
        elif es=="assembled":phase="activating"
        elif not e["enabled"]:phase="expired"
        elif es=="claimed" or prepared:phase="executing"
        elif l["queue_states"]["needs_reconcile"]:phase="needs_review"
        elif l["capacity_reached"]:phase="capacity_blocked"
        else:phase="awaiting_evidence"
        return {"format":FORMAT,**self.identity,"enabled":phase in ACTIVE,"phase":phase,"policy_digest":b["envelope_digest"],"revoked":revoked,"learning":{"enabled":l["enabled"],"queue_states":l["queue_states"],"capacity_reached":l["capacity_reached"],"cursor":l["cursor"]},"execution":e["receipt"],"activation":a["receipt"],"active_pin":a["active_pin"],"operator_reconcile_required":reconcile,"liveness":"not_probed"}

    def tick(self,*,temporal_operation=None):
        st=self.status()
        # An immutable Temporal binding is a control-mode fence, not just a
        # process lock. Direct local supervisor ticks must not bypass an
        # unresolved durable outer claim after a coordinator restart.
        if st['phase'] in ACTIVE:
            with self.session.atomic() as db:
                table=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='stand_supervisor_temporal_binding'").fetchone()
                bound=table is not None and db.execute("SELECT 1 FROM stand_supervisor_temporal_binding WHERE scope=? AND source=? AND operator_id=? AND policy_digest=?",(*self.key,st['policy_digest'])).fetchone() is not None
                if bound:
                    need(type(temporal_operation) is str,'supervisor_temporal_control_required')
                    claim=db.execute("SELECT 1 FROM stand_supervisor_temporal_ticks WHERE scope=? AND source=? AND operator_id=? AND policy_digest=? AND operation_id=? AND state='claimed'",(*self.key,st['policy_digest'],temporal_operation)).fetchone()
                    need(claim is not None,'supervisor_temporal_control_required')
                else:need(temporal_operation is None,'supervisor_temporal_control_required')
        if st["phase"]=="awaiting_evidence":
            with self.session.atomic() as db:b=self._row(db)[0]
            self.learning.tick(limit=b["collect_limit"])
        elif st["phase"]=="executing":self.execution.tick()
        elif st["phase"]=="activating":self.activation.tick()
        # No supervisor progress inference. On reopen actual child journals
        # decide current phase; uncertain effects are never redispatched.
        return self.status()


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False);p.add_argument("--root",type=Path,required=True);p.add_argument("--runtime",type=Path)
    sub=p.add_subparsers(dest="command",required=True)
    a=sub.add_parser("approve");a.add_argument("--policy",type=Path,required=True);a.add_argument("--sha256",required=True);a.add_argument("--approve-synthetic-supervision",action="store_true")
    a=sub.add_parser("revoke");a.add_argument("--approve",action="store_true")
    sub.add_parser("status");sub.add_parser("tick")
    a=sub.add_parser("run");a.add_argument("--poll-seconds",type=int,default=5);a.add_argument("--max-polls",type=int)
    args=p.parse_args(argv)
    try:
        if args.command in ("tick","run"):
            count=args.max_polls if args.command=="run" else 1
            delay=args.poll_seconds if args.command=="run" else 1
            need(1<=delay<=3600 and (count is None or count>=1),"supervisor_poll_limits")
            stop=Event()
            def halt(*_):stop.set()
            for sig in (signal.SIGINT,signal.SIGTERM):signal.signal(sig,halt)
            result=None;attempted=0;reason="poll_budget"
            # Same exclusive daemon lock as existing approved research workers.
            # Owner lock holds only one operation, never the idle interval.
            with _daemon_lock(args.root):
                while not stop.is_set() and (count is None or attempted<count):
                    attempted+=1
                    try:
                        with RuntimeStand.open(args.root,runtime_binary=args.runtime) as stand:result=LearningSupervisor(stand).tick()
                    except StandError as e:
                        if str(e)!="stand.busy":raise
                    if result is not None and not result["enabled"]:reason="terminal";break
                    if count is None or attempted<count:stop.wait(delay)
            if stop.is_set():reason="signal"
            print(js({"latest_recorded_status":result,"attempted_polls":attempted,"stop_reason":reason,"stopped":True}),flush=True);return 0
        with RuntimeStand.open(args.root,runtime_binary=args.runtime) as stand:
            svc=LearningSupervisor(stand)
            if args.command=="approve":result=svc.approve(_read_private(args.policy),args.sha256,authorize=args.approve_synthetic_supervision)
            elif args.command=="revoke":result=svc.revoke(authorize=args.approve)
            else:result=svc.status()
        print(js(result),flush=True);return 0
    except LearningError as e:print(js({"error":str(e)}),flush=True);return 1
    except Exception:print(js({"error":"learning.supervisor_failed_closed"}),flush=True);return 1
if __name__=="__main__":raise SystemExit(main())
