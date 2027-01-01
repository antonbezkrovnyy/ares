"""K16 owner-authorized deterministic Dream worker and exact F02 enqueue.
F02 REQUESTED only. No model/READY/publication/activation or runtime feedback claim.
"""
from copy import deepcopy
from uuid import UUID
from .contracts import canonical_json,content_digest,validate_contract
from .engine_types import checked_ref
from .knowledge_maintenance import MaintenanceSession,MaintenanceError,_need,_RESEARCH,_OWNER,_READ,_ID,_match,_integer,_MAX_INT,_MAX_RELEASES,_decode
from .state import StateError,StateSession
from .knowledge_registry import to_version_ref

def _uid(label,ref):return str(UUID(hex=content_digest({"purpose":label,"ref":ref})[:32],version=4))
def _vref(scope,kind,ref):return validate_contract("VersionRef",{"entity":{"scope":scope,"kind":kind,"id":_uid(kind,ref)},"revision":1,"content_digest":ref["digest"]})
def _check(s,r,kind):
    _need(type(r) is dict and r==s._ref(kind,r.get("digest")) and type(r.get("digest")) is str and len(r["digest"])==64 and all(x in "0123456789abcdef" for x in r["digest"]),"maintenance.denied")
    return deepcopy(r)
def _opkey(prefix,ref):return prefix+"."+ref["digest"]
def _stored_op(s,db,key):
    row=db.execute("SELECT actor,fingerprint,result FROM k15_operations WHERE scope=? AND domain=? AND operation_id=?",(s._scope,s._domain,key)).fetchone()
    return (row[0],row[1],_decode(row[2])) if row else None

def authorize_review_schedule(s,*,worker_principal,min_new_releases,max_age_seconds,max_releases,operation_id):
    s._auth("dream.schedule.approve",None,_OWNER)
    _need(_match(_ID,worker_principal) and _integer(min_new_releases,1,_MAX_INT) and _integer(max_age_seconds,1,_MAX_INT) and _integer(max_releases,1,_MAX_RELEASES))
    body=s._body("dream_schedule",worker_principal=worker_principal,min_new_releases=min_new_releases,max_age_seconds=max_age_seconds,
                 max_releases=max_releases,owner=s._actor,deterministic_only=True,authorization_operation=operation_id)
    r=s._ref("dream_schedule",content_digest(body));req={"action":"dream.schedule.approve","ref":r}
    with s._store._tx(write=True) as db:
        s._auth("dream.schedule.approve",r,_OWNER);prior,fp=s._op(db,operation_id,req)
        if prior is not None:return prior
        s._put(db,"dream_schedule",body);s._decide(db,r,"approve",0);return s._record(db,operation_id,fp,r)
def revoke_review_schedule(s,r,*,expected_revision,operation_id):
    r=_check(s,r,"dream_schedule");s._auth("dream.schedule.revoke",r,_OWNER);req={"action":"dream.schedule.revoke","ref":r,"revision":expected_revision}
    with s._store._tx(write=True) as db:
        s._get(db,r);prior,fp=s._op(db,operation_id,req)
        if prior is not None:return prior
        s._auth("dream.schedule.revoke",r,_OWNER);return s._record(db,operation_id,fp,s._decide(db,r,"revoke",expected_revision))
def _schedule(s,db,r):
    d=s._get(db,r);last=s._latest(db,r);_need(last is not None,"maintenance.review_required");return d,last
def _idle(s,d):
    if d in ("approve","idle:none"):return None
    _need(d.startswith("idle:"),"maintenance.review_required");return _check(s,s._ref("scan",d[5:]),"scan")

class DreamReviewWorker:
    def __init__(self,session):
        _need(isinstance(session,MaintenanceSession),"maintenance.denied");self.s=session
    def status(self,r):
        s=self.s;r=_check(s,r,"dream_schedule");s._auth("dream.schedule.read",r,_READ)
        with s._store._tx() as db:
            d,l=_schedule(s,db,r);return {"ref":r,"schedule":d,"decision":l}
    def tick(self,r,*,tick_id):
        s=self.s;r=_check(s,r,"dream_schedule");_need(_match(_ID,tick_id))
        start_key="dream-tick-start."+content_digest({"schedule":r,"tick":tick_id})
        start_req={"action":"dream.review.start","schedule":r,"tick":tick_id}
        with s._store._tx() as db:
            s._auth("dream.review.run",r,_RESEARCH);doc,last=_schedule(s,db,r);_need(doc["worker_principal"]==s._actor,"maintenance.denied")
            intent,_=s._op(db,start_key,start_req)
            if intent:
                intent=_check(s,intent,"dream_tick");done=_stored_op(s,db,_opkey("dream-tick-result",intent))
                if done:
                    _need(done[0]==s._actor,"maintenance.denied");return done[2]
                _need(last["decision"]=="working:"+intent["digest"],"maintenance.review_required")
            else:
                _need(last["decision"]!="revoke","maintenance.denied")
                if last["decision"].startswith("working:"):intent=_check(s,s._ref("dream_tick",last["decision"][8:]),"dream_tick")
                else:previous=_idle(s,last["decision"]);intent=None
        if intent is None:
            due=s.review_due(previous,min_new_releases=doc["min_new_releases"],max_age_seconds=doc["max_age_seconds"])
            if not due["due"]:return {"status":"not_due","due":due,"baseline":previous}
            with s._store._tx(write=True) as db:
                s._auth("dream.review.run",r,_RESEARCH);_,current=_schedule(s,db,r)
                if current["digest"]!=last["digest"]:return {"status":"changed","due":None}
                body=s._body("dream_tick",schedule_ref=r,previous_scan=previous,tick_id=tick_id,due=due,schedule_revision=last["revision"])
                intent=s._put(db,"dream_tick",body);old,fp=s._op(db,start_key,start_req);_need(old is None,"maintenance.operation_conflict")
                s._record(db,start_key,fp,intent);s._decide(db,r,"working:"+intent["digest"],last["revision"])
        with s._store._tx(write=True) as db:
            s._auth("dream.review.run",r,_RESEARCH);_,current=_schedule(s,db,r);old,fp=s._op(db,start_key,start_req)
            if old is None:
                _need(current["decision"]=="working:"+intent["digest"],"maintenance.review_required");s._record(db,start_key,fp,intent)
            else:_need(old==intent,"maintenance.operation_conflict")
            body=s._get(db,intent);_need(body["schedule_ref"]==r,"maintenance.corrupt")
            if current["decision"]!="working:"+intent["digest"]:return {"status":"schedule_changed","due":None}
        sc=s.scan(operation_id=_opkey("dream-scan",intent),max_releases=doc["max_releases"]);report=s.read_scan(sc)
        with s._store._tx(write=True) as db:
            req={"action":"dream.review.complete","intent":intent,"scan":sc};key=_opkey("dream-tick-result",intent);old,fp=s._op(db,key,req)
            if old is not None:return old
            s._auth("dream.review.run",r,_RESEARCH);_,current=_schedule(s,db,r);working=current["decision"]=="working:"+intent["digest"]
            advance=working and report["status"]=="reviewed";baseline=sc if advance else body["previous_scan"]
            if working:s._decide(db,r,"idle:"+(baseline["digest"] if baseline else "none"),current["revision"])
            return s._record(db,key,fp,{"status":"reviewed" if advance else "incomplete" if working else "schedule_changed",
                                         "scan":sc,"baseline":baseline,"baseline_advanced":advance,"intent":intent})

def _domain_plan(s,d,policy,budget,priority,tid):
    try:
        desc=d.descriptor;_need(desc.domain_id==s._domain and len(desc.task_types)==1,"maintenance.plan")
        inputs=deepcopy(d.task_inputs);goals=deepcopy(d.goal_criteria)
        _need(type(inputs) is list and 1<=len(inputs)<=32 and type(goals) in (list,dict) and 1<=len(goals)<=32 and len(canonical_json(goals))<=16384 and _match(_ID,priority),"maintenance.plan")
        scope=s._knowledge.scope;inputs=[checked_ref(r,scope) for r in inputs]
        refs=[checked_ref(r,scope) for r in (policy,budget,desc.definition_ref,desc.instruction_ref,desc.validator_ref)]
        _need(refs[0]["entity"]["kind"]=="policy" and refs[1]["entity"]["kind"]=="budget","maintenance.plan")
        plan={"owner_domain":s._domain,"kind":desc.task_types[0],"input_refs":inputs,"goal_criteria":goals}
        _need(d._bound({"scope":scope,**plan}) is True,"maintenance.plan")
        context=d.proposal_context(tid if s._domain=="parser" else None);_need(_match(_ID,context.get("rule_id")) and type(context.get("version")) is str,"maintenance.plan")
        return {**plan,"policy_ref":refs[0],"budget_ref":refs[1],"priority_class":priority,"descriptor_refs":refs[2:],"target":{"id":context["rule_id"],"version":context["version"]}}
    except MaintenanceError:raise
    except Exception:raise MaintenanceError("maintenance.plan") from None
def _recommendation(s,db,r):
    s._auth("recommendation.read",r,_READ);d=s._get(db,r);s._finding(db,d["finding_ref"]);review=s._latest(db,d["finding_ref"])
    return d,review is not None and review["decision"]=="investigate" and review["digest"]==d["review_digest"] and s._knowledge.snapshot()==d["through"]

def bind_dream_dispatch(s,recommendation_ref,domain,*,policy_ref,budget_ref,priority_class,worker_principal,state_principal):
    r=_check(s,recommendation_ref,"recommendation");s._auth("dream.dispatch.bind",r,_OWNER);_need(_match(_ID,worker_principal))
    try:
        p=validate_contract("Principal",state_principal);_need(p["scope"]==s._knowledge.scope and p["effective_role"] in ("owner","control","operator","domain"),"maintenance.plan")
    except Exception:raise MaintenanceError("maintenance.plan") from None
    tid=_uid("dream-enqueue-task",r);plan=_domain_plan(s,domain,policy_ref,budget_ref,priority_class,tid)
    body=s._body("dream_dispatch",recommendation_ref=r,plan=plan,worker_principal=worker_principal,state_principal=p,
                 operation_id=_uid("dream-enqueue-operation",r),task_id=tid,trigger_ref=_vref(s._knowledge.scope,"dream_recommendation",r))
    key=_opkey("dream-bind",r);req={"action":"dream.dispatch.bind","intent_digest":content_digest(body)}
    with s._store._tx(write=True) as db:
        s._auth("dream.dispatch.bind",r,_OWNER);doc,valid=_recommendation(s,db,r)
        kind="dictionary" if plan["kind"]=="research_module_definition" else "rule"
        _need(any((x["domain"]==s._domain and x["kind"]==kind and x["id"]==plan["target"]["id"]) or
                  to_version_ref(x,published=True) in plan["input_refs"] for x in doc["baseline_refs"]),"maintenance.plan_unrelated")
        s._auth("dream.dispatch.bind",s._ref("dream_dispatch",content_digest(body)),_OWNER)
        old,fp=s._op(db,key,req)
        if old is not None:_need(s._get(db,old)==body,"maintenance.corrupt");return old
        _need(valid,"maintenance.stale_inventory");return s._record(db,key,fp,s._put(db,"dream_dispatch",body))
def _matches(intent,t):
    return (type(t) is dict and t.get("task_id")==intent["task_id"] and t.get("scope")==intent["scope"] and t.get("state")=="REQUESTED"
            and t.get("revision")==1 and t.get("current_epoch")==0 and t.get("active_attempt_id") is None and t.get("result_refs")==[]
            and t.get("trigger_ref")==intent["trigger_ref"] and not t.get("baseline_refs") and "research_ref" not in t and
            all(t.get(k)==intent["plan"][k] for k in ("owner_domain","kind","input_refs","goal_criteria","policy_ref","budget_ref","priority_class")))
def _receipt(s,r,i,t):
    return s._body("dream_dispatch_receipt",intent_ref=r,recommendation_ref=i["recommendation_ref"],trigger_ref=i["trigger_ref"],
           f02_operation_id=i["operation_id"],task_ref={"entity":{"scope":i["scope"],"kind":"task","id":i["task_id"]},
           "revision":1,"content_digest":content_digest(t)},state="REQUESTED",model_dispatched=False,publication_authority=False)

class DreamDispatcher:
    def __init__(self,session,state_session):
        _need(isinstance(session,MaintenanceSession) and isinstance(state_session,StateSession) and session._knowledge.scope==state_session.scope,"maintenance.denied")
        self.s,self.state=session,state_session
    def _read(self,db,r):
        s=self.s;s._auth("dream.dispatch.execute",r,_RESEARCH);i=s._get(db,r)
        _need(i["worker_principal"]==s._actor and i["state_principal"]==self.state.principal,"maintenance.denied")
        _,current=_recommendation(s,db,i["recommendation_ref"]);return i,current
    def _f02_read(self,i):
        try:t=self.state.operation_result(i["operation_id"])
        except StateError as e:
            if e.code=="state.not_found":return None
            raise MaintenanceError("maintenance.f02_unavailable") from None
        _need(_matches(i,t),"maintenance.f02_receipt_mismatch");return t
    def step(self,ref,domain):
        s=self.s;r=_check(s,ref,"dream_dispatch")
        with s._store._tx(write=True) as db:
            i,current=self._read(db,r);t=self._f02_read(i)
            if t is None:
                _need(current,"maintenance.stale_inventory");p=i["plan"]
                _need(_domain_plan(s,domain,p["policy_ref"],p["budget_ref"],p["priority_class"],i["task_id"])==p,"maintenance.plan_changed")
                s._auth("dream.dispatch.execute",r,_RESEARCH)
                try:t=self.state.create_task(i["task_id"],owner_domain=p["owner_domain"],kind=p["kind"],operation_id=i["operation_id"],
                    trigger_ref=i["trigger_ref"],input_refs=p["input_refs"],goal_criteria=p["goal_criteria"],policy_ref=p["policy_ref"],
                    budget_ref=p["budget_ref"],priority_class=p["priority_class"])
                except StateError:raise MaintenanceError("maintenance.f02_unavailable") from None
                _need(_matches(i,t) and self._f02_read(i)==t,"maintenance.f02_receipt_mismatch")
            receipt=_receipt(s,r,i,t);saved=s._put(db,"dream_dispatch_receipt",receipt);actual=self.state.get_task(i["task_id"])
            return {"receipt":saved,"task_ref":receipt["task_ref"],"recommendation_current":current,
                    "enqueued_state":"REQUESTED","current_task_state":actual["state"],"model_dispatched":False}
    def binding_for_task(self,ref,task_id,domain):
        s=self.s;r=_check(s,ref,"dream_dispatch")
        with s._store._tx() as db:
            i,current=self._read(db,r);_need(current and i["task_id"]==task_id,"maintenance.stale_inventory");p=i["plan"]
            _need(_domain_plan(s,domain,p["policy_ref"],p["budget_ref"],p["priority_class"],task_id)==p,"maintenance.plan_changed")
            t=self._f02_read(i);_need(t is not None,"maintenance.f02_receipt_mismatch")
            receipt=_receipt(s,r,i,t);rr=s._ref("dream_dispatch_receipt",content_digest(receipt));_need(s._get(db,rr)==receipt,"maintenance.f02_receipt_mismatch")
            _need(self.state.get_task(task_id)==t,"maintenance.f02_task_changed")
            return {"recommendation_ref":i["recommendation_ref"],"trigger_ref":i["trigger_ref"],"receipt":rr,
                    "task_ref":receipt["task_ref"],"task_id":task_id,"baseline_refs":s._get(db,i["recommendation_ref"])["baseline_refs"]}
