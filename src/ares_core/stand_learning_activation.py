"""Explicit supervised synthetic activation/replay after independent K18/F07 gate."""
import argparse
from pathlib import Path
from .contracts import content_digest,load_json
from .domains.rules import ref
from .runtime_flow import _validate_result
from .runtime_stand import RuntimeStand
from .stand_coordination import StandCoordinationHost
from .coordinated_research import DOMAINS,_id
from .stand_learning import need,js,now,is_digest,LearningError
from .stand_learning_execution import LearningExecution
from .stand_research import StandResearch,_document,_read_private

FORMAT="ares.local.stand.learning.activation/1.0.0"
POLICY="ares.local.stand.learning.activation.policy/1.0.0"
FIELDS=set("format scope source operator_id execution_policy_digest profile_digest previous_pin input_sha256 expected expires_at_epoch rollback_on_replay_failure".split())
STATES=("approved","activating","replaying","rolling_back","completed","rolled_back","blocked","needs_reconcile","revoked")
LIVE=("approved","activating","replaying","rolling_back")

class LearningActivation:
    def __init__(self,stand):
        self.stand=stand;self.execution=LearningExecution(stand);self.session=stand.session
        self.identity=self.execution.identity;self.key=self.execution.key
        self.session.authorize("learning.activation.journal")
        with self.session.atomic() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS stand_learning_activation(
                scope TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,
                document TEXT NOT NULL,document_digest TEXT NOT NULL,file_sha TEXT NOT NULL,
                receipt TEXT NOT NULL,receipt_digest TEXT NOT NULL,
                PRIMARY KEY(scope,source,operator_id))""")

    def _row(self,db):
        r=db.execute("SELECT * FROM stand_learning_activation WHERE scope=? AND source=? AND operator_id=?",self.key).fetchone()
        if r is None:return None
        p=load_json(r["document"]);v=load_json(r["receipt"])
        need(content_digest(p)==r["document_digest"] and content_digest(v)==r["receipt_digest"] and v["policy_digest"]==r["document_digest"] and v["state"] in STATES and all(p[k]==x for k,x in self.identity.items()),"activation_integrity")
        return p,v,r["file_sha"]

    def _profile(self,p):
        with self.session.atomic() as db:
            ex=self.execution._row(db);cfg=self.execution.learning._policy(db)
        need(ex is not None and cfg is not None and content_digest(ex[0])==p["execution_policy_digest"] and ex[0]["profile_digest"]==p["profile_digest"] and cfg[1]==ex[0]["learning_policy_digest"],"activation_execution_binding")
        matches=[x for x in cfg[0]["profiles"] if content_digest(x)==p["profile_digest"]]
        need(len(matches)==1 and matches[0]["runtime_pin"]==p["previous_pin"] and matches[0]["input_sha256"]==p["input_sha256"],"activation_profile")
        return ex,cfg

    def _current(self,p):
        if self.stand.stream_mode is not None and self.stand.flow.stream_quarantine_status(self.stand.scope,self.stand.source)['quarantined']:
            return False
        ex,cfg=self._profile(p)
        return not cfg[2] and now()<min(cfg[0]["expires_at_epoch"],p["expires_at_epoch"]) and ex[1]["state"] in ("approved","claimed","assembled")

    def approve(self,body,sha,*,authorize):
        need(authorize is True,"activation_approval_required");self.session.authorize("learning.activation.approve")
        p=_document(body,sha)
        need(type(p) is dict and set(p)==FIELDS and p["format"]==POLICY and all(p[k]==v for k,v in self.identity.items()),"activation_binding")
        need(all(is_digest(p[k]) for k in ("execution_policy_digest","profile_digest","input_sha256")) and type(p["expires_at_epoch"]) is int and type(p["rollback_on_replay_failure"]) is bool,"activation_policy")
        e=p["expected"]
        need(type(e) is dict and set(e)=={"outcome","diagnostics","core","modules"} and e["outcome"]=="complete" and type(e["diagnostics"]) is list and type(e["core"]) is dict and type(e["modules"]) is list,"activation_expected")
        ex,cfg=self._profile(p)
        need(p["expires_at_epoch"]<=cfg[0]["expires_at_epoch"],"activation_deadline")
        digest=content_digest(p)
        with self.session.atomic() as db:
            old=self._row(db)
            if old:need(content_digest(old[0])==digest and old[2]==sha,"activation_conflict")
            else:
                need(self._current(p),"activation_expired")
                v={"policy_digest":digest,"state":"approved","work_id":None,"case_id":None,"stand_case_id":None,"observation_id":None,"failed_attempt":None,"target_pin":None,"operations":None,"shadow_digest":None,"replay_proof":None,"reason":None}
                db.execute("INSERT INTO stand_learning_activation VALUES(?,?,?,?,?,?,?,?)",(*self.key,js(p),digest,sha,js(v),content_digest(v)))
        return self.status()

    def _save(self,old,**changes):
        v={**old,**changes}
        with self.session.atomic() as db:
            n=db.execute("UPDATE stand_learning_activation SET receipt=?,receipt_digest=? WHERE scope=? AND source=? AND operator_id=? AND receipt_digest=?",(js(v),content_digest(v),*self.key,content_digest(old))).rowcount
            need(n==1,"activation_conflict")
        return v

    def revoke(self,*,authorize):
        need(authorize is True,"activation_approval_required");self.session.authorize("learning.activation.revoke")
        with self.session.atomic() as db:r=self._row(db)
        need(r is not None,"activation_missing")
        self._save(r[1],state="revoked",reason="operator_revoked_pointer_not_changed")
        return self.status()

    def _bound(self,p,v,svc):
        ex,_=self._profile(p);e=ex[1];stand=self.stand
        need(e["state"]=="assembled" and e["bundle_pin"] is not None,"activation_not_assembled")
        j=self.execution._job(ex[0],e);c=svc._case(e["stand_case_id"])
        need(c["task_id"]==j["task_id"] and c["feedback"]["feedback_ref"]==j["feedback_ref"] and c["previous_pin"]==p["previous_pin"] and c["bundle"] is not None and c["bundle"]["pin"]==e["bundle_pin"],"activation_case_binding")
        svc._synthetic_origin(c)
        target=e["bundle_pin"];need(target!=p["previous_pin"],"activation_unchanged")
        with StandCoordinationHost(svc,e["case_id"]) as host:
            st=host.status()
            need(st["status"]=="owner_releases_bound" and not st["accounting"]["reconciliation_required"] and not st["accounting"]["budget_exceeded"],"activation_owner_gate")
            releases=[st["stages"][n]["release_ref"] for n in DOMAINS]
            for n in DOMAINS:
                task=stand.session.get_task(st["stages"][n]["task_id"])
                need(task["state"]=="SUCCEEDED" and not stand.session.list_pending_effects(task["task_id"]),"activation_pending_task")
        assembly=stand.reconciler.assembly(stand.source,target["bundle_id"])
        need(assembly==c["bundle"] and assembly["previous_pin"]==p["previous_pin"] and assembly["suite_digest"]==c["suite_digest"] and assembly["rule_refs"]==sorted(releases,key=js),"activation_assembly")
        proof=stand.bundles.evidence(target)
        need(proof["gate"]["passed"] is True and proof["manifest"]["previous_bundle_id"]==p["previous_pin"]["bundle_id"],"activation_native_gate")
        for r in assembly["closure"]:need(svc.reader.head(r["kind"],r["id"],domain=r["domain"])==r,"activation_stale_release")
        native={r["domain"]:ref(svc.reader.read(r)["content"]) for r in releases}
        bind={"work_id":e["work_id"],"case_id":e["case_id"],"stand_case_id":e["stand_case_id"],"observation_id":j["observation_id"],"failed_attempt":j["attempt"],"target_pin":target}
        if v["work_id"] is not None:need(all(v[k]==x for k,x in bind.items()),"activation_intent_binding")
        return bind,j,native

    def _matches(self,p,result,event,native):
        return result["outcome"]=="complete" and event is not None and {"outcome":result["outcome"],"diagnostics":result["diagnostics"],"core":event["core"],"modules":event["modules"]}==p["expected"] and all(event[n]==native[n] for n in DOMAINS)

    def _shadow(self,p,bind,j,native):
        stand=self.stand;oid=bind["observation_id"];target=bind["target_pin"]
        obs=stand.observation(oid)
        need(obs["attempt"]==bind["failed_attempt"] and obs["pin"]==p["previous_pin"] and obs["availability"]=="retained","activation_retained_input")
        f=stand.feedback(oid,bind["failed_attempt"])
        need(f["feedback_ref"]==j["feedback_ref"] and f["resolution"] is None,"activation_feedback")
        origin=stand.flow.ingress_origin(stand.scope,oid);need(origin["input_digest"]==p["input_sha256"],"activation_input")
        raw=stand.read_failed_input(oid,bind["failed_attempt"],authorize_material=lambda x:x["feedback_ref"]==j["feedback_ref"])
        result=stand._evaluate(target,raw,stand.scope,stand.source,oid)
        _,_,_,event=_validate_result(result,target,stand.scope,stand.source,oid,stand.policy.max_event_bytes)
        need(self._matches(p,result,event,native),"activation_shadow_failed")
        return content_digest({"target":target,"input_sha256":p["input_sha256"],"expected":p["expected"],"native":native})

    def _activation_receipt(self,p,v):
        r=self.stand.bundles.activation_receipt(self.stand.scope,self.stand.source,v["operations"]["activate"])
        if r is not None:need(r=={"kind":"activate","expected_bundle_id":p["previous_pin"]["bundle_id"],"pin":v["target_pin"]},"activation_operation_conflict")
        return r

    def _begin(self,p,v,svc):
        ex,_=self._profile(p)
        if ex[1]["state"]!="assembled":return v
        bind,j,native=self._bound(p,v,svc)
        need(self.stand.active_pin()==p["previous_pin"],"activation_stale_pointer")
        shadow=self._shadow(p,bind,j,native)
        seed=content_digest({"policy":v["policy_digest"],"binding":bind})
        operations={k:_id("learning-activation-"+k,{"seed":seed}) for k in ("activate","replay","rollback")}
        return self._save(v,**bind,operations=operations,shadow_digest=shadow,state="activating")

    def _activate(self,p,v,svc):
        bind,j,native=self._bound(p,v,svc);stand=self.stand
        r=self._activation_receipt(p,v)
        if r is None:
            need(stand.active_pin()==p["previous_pin"] and self._shadow(p,bind,j,native)==v["shadow_digest"],"activation_stale_pointer")
            obs=stand.observation(bind["observation_id"])
            need(obs["availability"]=="retained" and obs["attempt"]==bind["failed_attempt"] and obs["pin"]==p["previous_pin"],"activation_retained_input")
            need(self._current(p),"activation_expired")
            svc.activate(v["stand_case_id"],p["previous_pin"]["bundle_id"],v["operations"]["activate"])
            r=self._activation_receipt(p,v)
        need(r is not None and stand.active_pin()==v["target_pin"],"activation_pointer_unconfirmed")
        return self._save(v,state="replaying")

    def _failure(self,p,v,reason):
        return self._save(v,state="rolling_back" if p["rollback_on_replay_failure"] else "needs_reconcile",reason=reason)

    def _replay(self,p,v,svc):
        stand=self.stand;bind,j,native=self._bound(p,v,svc)
        need(self._activation_receipt(p,v) is not None and stand.active_pin()==v["target_pin"],"activation_pointer_unconfirmed")
        oid=v["observation_id"];op=v["operations"]["replay"]
        obs=stand.observation(oid);history=stand.flow.history(stand.scope,oid)
        old=[a for a in history if a["operation_id"]==op]
        if old:
            need(len(old)==1 and old[0]["pin"]==v["target_pin"] and old[0]["attempt"]==v["failed_attempt"]+1==obs["attempt"],"activation_replay_conflict")
        else:
            need(obs["attempt"]==v["failed_attempt"] and obs["pin"]==p["previous_pin"],"activation_replay_conflict")
            if obs["availability"]!="retained":return self._failure(p,v,"replay_material_unavailable")
        need(self._current(p),"activation_expired")
        out=svc.replay(v["stand_case_id"],v["target_pin"]["bundle_id"],op,
                       validate_complete=lambda exact:self._matches(p,exact,exact["event"],native))
        need(out["attempt"]==v["failed_attempt"]+1 and out["pin"]==v["target_pin"],"activation_replay_conflict")
        history=stand.flow.history(stand.scope,oid)
        exact=[a for a in history if a["operation_id"]==op]
        need(len(exact)==1 and exact[0]["attempt"]==out["attempt"] and exact[0]["pin"]==v["target_pin"],"activation_replay_conflict")
        if out["outcome"]!="complete":
            return self._failure(p,v,"replay_failed_independent_check")
        if not self._matches(p,exact[0],exact[0]["event"],native):
            # K06 may already record completion by native rule versions. Moving
            # the pointer back cannot erase that independent historical fact.
            return self._failure(p,v,"completed_replay_semantic_mismatch")
        expected={"operation_id":op,"attempt":out["attempt"],"pin":v["target_pin"]}
        need(out["feedback"]["resolution"]==expected and out["feedback"]["status"]=="resolved","activation_replay_unconfirmed")
        return self._save(v,state="completed",reason="exact_replay_confirmed",replay_proof=expected)

    def _rollback(self,p,v):
        stand=self.stand;prev=p["previous_pin"];target=v["target_pin"]
        need(p["rollback_on_replay_failure"] is True and self._activation_receipt(p,v) is not None,"activation_rollback_authority")
        op=v["operations"]["rollback"]
        expected={"kind":"rollback","expected_bundle_id":target["bundle_id"],"pin":prev}
        r=stand.bundles.activation_receipt(stand.scope,stand.source,op)
        if r is None:
            need(stand.active_pin()==target and self._current(p),"activation_rollback_conflict")
            stand.bundles.artifact(prev)
            # Exact historical previous bundle, only our activated target.
            stand.bundles.rollback(stand.scope,stand.source,prev["bundle_id"],target["bundle_id"],op)
            r=stand.bundles.activation_receipt(stand.scope,stand.source,op)
        need(r==expected and stand.active_pin()==prev,"activation_rollback_conflict")
        if v["reason"]=="completed_replay_semantic_mismatch":
            return self._save(v,state="needs_reconcile",reason="pointer_rolled_back_replay_resolution_needs_review")
        return self._save(v,state="rolled_back")

    def tick(self):
        with self.session.atomic() as db:r=self._row(db)
        if not r:return self.status()
        p,v,_=r
        if v["state"] not in LIVE or not self._current(p):return self.status()
        try:
            if v["state"]=="rolling_back":self._rollback(p,v)
            else:
                with StandResearch(self.stand) as svc:
                    if v["state"]=="approved":self._begin(p,v,svc)
                    elif v["state"]=="activating":self._activate(p,v,svc)
                    elif v["state"]=="replaying":self._replay(p,v,svc)
        except LearningError as e:
            self._save(v,state="blocked" if v["state"]=="approved" else "needs_reconcile",reason=str(e))
        except Exception:
            self._save(v,state="needs_reconcile",reason="activation_unconfirmed")
        return self.status()

    def status(self):
        with self.session.atomic() as db:r=self._row(db)
        enabled=bool(r and r[1]["state"] in LIVE and self._current(r[0]))
        inflight=bool(r and r[1]["operations"] and r[1]["state"] not in ("completed","rolled_back","blocked"))
        return {"format":FORMAT,**self.identity,"enabled":enabled,"receipt":r[1] if r else None,"active_pin":self.stand.active_pin(),
                "network_mode":"disabled","activation_authority":enabled,"replay_authority":enabled,
                "operator_reconcile_required":bool(r and (r[1]["state"]=="needs_reconcile" or (inflight and not enabled))),
                "liveness":"not_probed"}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False);p.add_argument("--root",type=Path,required=True);p.add_argument("--runtime",type=Path)
    sub=p.add_subparsers(dest="command",required=True)
    a=sub.add_parser("approve");a.add_argument("--policy",type=Path,required=True);a.add_argument("--sha256",required=True);a.add_argument("--approve-synthetic-activation-and-replay",action="store_true")
    a=sub.add_parser("revoke");a.add_argument("--approve",action="store_true")
    sub.add_parser("status");sub.add_parser("tick")
    a=p.parse_args(argv)
    try:
        with RuntimeStand.open(a.root,runtime_binary=a.runtime) as stand:
            svc=LearningActivation(stand)
            if a.command=="approve":result=svc.approve(_read_private(a.policy),a.sha256,authorize=a.approve_synthetic_activation_and_replay)
            elif a.command=="revoke":result=svc.revoke(authorize=a.approve)
            elif a.command=="tick":result=svc.tick()
            else:result=svc.status()
        print(js(result),flush=True);return 0
    except LearningError as e:print(js({"error":str(e)}),flush=True);return 1
    except Exception:print(js({"error":"learning.activation_failed_closed"}),flush=True);return 1
if __name__=="__main__":raise SystemExit(main())
