"""Exact owner-reviewed adjacent-domain requests on F02/K06; no publication."""
from copy import deepcopy
from uuid import UUID
from .contracts import canonical_json,content_digest,load_json,validate_contract,validate_id
from .domains.rules import TYPES,normalization_shape,parser_shape,ref,token
from .knowledge_registry import to_version_ref
from .research_reconcile import _current,_version

FORMAT="ares.neighbor.criteria/1.0.0"
NEIGHBORS={"normalization":"parser","taxonomy":"normalization"}
REJECTION_REASONS={"requirement.unsupported","requirement.evidence_unavailable","requirement.plan_conflict"}
_SCHEMA=(
    """CREATE TABLE IF NOT EXISTS k06_typed_neighbor(scope TEXT,id TEXT,source_task TEXT,target_task TEXT,
        digest TEXT,approved TEXT NOT NULL,accepted_revision INTEGER,satisfied_revision INTEGER,
        PRIMARY KEY(scope,id),UNIQUE(scope,source_task,target_task,digest))""",
    """CREATE TABLE IF NOT EXISTS k06_typed_neighbor_ops(scope TEXT,operation TEXT,digest TEXT NOT NULL,
        subject TEXT NOT NULL,result_kind TEXT NOT NULL,result_revision INTEGER NOT NULL,PRIMARY KEY(scope,operation))""",
)
class NeighborError(ValueError):pass
def _need(ok,code):
    if not ok:raise NeighborError("neighbor."+code)
def _json(x):return canonical_json(x).decode()
def _derived(x):return str(UUID(hex=content_digest(["ares.neighbor.identity/1",x])[:32],version=4))

def capabilities(requester,values):
    """Closed protected capability proposal, not source code or raw values."""
    _need(requester in NEIGHBORS and type(values) is list and 1<=len(values)<=8,"capability_shape")
    result=[]
    for cap in values:
        _need(type(cap) is dict and token(cap.get("field")),"capability_shape")
        if requester=="normalization":
            _need(set(cap)=={"kind","field","required"} and cap["kind"]=="extraction.capture" and
                type(cap["required"]) is bool,"capability_shape")
        else:
            _need(set(cap)=={"kind","field","type","unit","required","canonical"} and cap["kind"]=="semantic.field"
                and cap["type"] in ("string","timestamp","integer") and cap["unit"] in (None,"bytes") and
                (cap["unit"] is None or cap["type"]=="integer") and type(cap["required"]) is bool and
                (cap["canonical"] is None or (cap["type"]=="string" and token(cap["canonical"]))),"capability_shape")
        result.append(deepcopy(cap))
    _need(len({c["field"] for c in result})==len(result),"capability_conflict")
    return sorted(result,key=lambda c:c["field"])

def deficits(requester,proposed,baseline):
    caps=capabilities(requester,proposed)
    if requester=="normalization":
        parser_shape(baseline);fields={f["name"]:f for f in baseline["captures"]}
        return [c for c in caps if c["field"] not in fields or c["required"] and not fields[c["field"]]["required"]]
    normalization_shape(baseline);fields={f["name"]:f for f in baseline["fields"]}
    def missing(c):
        f=fields.get(c["field"])
        return (f is None or TYPES[f["operation"]]!=c["type"] or f["unit"]!=c["unit"] or
            c["required"] and not f["required"] or c["canonical"] is not None and
            (f["operation"]!="enum" or c["canonical"] not in f["mapping"].values()))
    return [c for c in caps if missing(c)]

def _version_refs(scope,values):
    _need(type(values) is list and 1<=len(values)<=8,"evidence_required")
    refs=[validate_contract("VersionRef",r) for r in values]
    _need(all(r["entity"]["scope"]==scope and "content_digest" in r for r in refs),"evidence_scope")
    _need(all(r["entity"]["kind"] in ("example_suite","evidence","observation","evaluation","case","tool_result","research") for r in refs),"evidence_required")
    _need(len(set(map(_json,refs)))==len(refs),"evidence_conflict")
    return sorted(refs,key=_json)


class NeighborRequirements:
    """Trusted same-state owner composition. Actor sessions carry per-domain authority."""
    def __init__(self,reconciler,workflow):
        self.reconciler,self.workflow=reconciler,workflow
        self.session=reconciler.session;self.scope,self.key=self.session.scope,self.session.scope_key
        _need(workflow.session is self.session,"workflow_scope")
        self.session.require_role("owner");self.session.authorize("feedback.require")
        with self.session.atomic() as db:
            for stmt in _SCHEMA:db.execute(stmt)

    def _actor_scope(self,actor):
        _need(actor.scope==self.scope and actor._store is self.session._store,"actor_scope")
    def _actor(self,actor,domain,action,kind,ident):
        self._actor_scope(actor)
        actor.require_role("domain","operator");actor.require_domain(domain)
        actor.authorize("neighbor."+action,subject={"kind":kind,"id":validate_id(ident),"scope":self.scope})
    def _binding(self,db,rid):
        row=db.execute("SELECT source_task,target_task,digest,approved,accepted_revision,satisfied_revision FROM k06_typed_neighbor WHERE scope=? AND id=?",(self.key,rid)).fetchone()
        _need(row is not None,"unowned_requirement")
        req=self.session.get_requirement(rid);query=load_json(row[3])
        _need(req["source_task_id"]==row[0] and req["target_task_id"]==row[1] and req["typed_query"]==query and
              content_digest(query)==row[2] and req["evidence_refs"]==query["evidence_refs"] and
              req["origin_input_ref"]==query["origin_ref"] and req["baseline_refs"]==[to_version_ref(query["baseline_ref"],published=True)] and
              req["criteria"]==[{"criterion_ref":_version(self.scope,"criterion",_derived(query),row[2])}],"binding_conflict")
        return req,query,row[4],row[5]
    def _receipt(self,db,actor,op,body,kind,subject=None):
        validate_id(op);d=content_digest({"actor":actor.principal,"command":body})
        row=db.execute("SELECT digest,subject,result_kind,result_revision FROM k06_typed_neighbor_ops WHERE scope=? AND operation=?",(self.key,op)).fetchone()
        if row:
            _need(row[0]==d and row[2]==kind and (subject is None or row[1]==subject),"operation_conflict")
            read=actor.get_requirement if kind=="requirement" else actor.get_task
            return d,read(row[1],row[3])
        return d,None
    def _save(self,db,op,d,kind,record):
        subject=record["requirement_id" if kind=="requirement" else "task_id"]
        db.execute("INSERT INTO k06_typed_neighbor_ops VALUES(?,?,?,?,?,?)",(self.key,op,d,subject,kind,record["revision"]))
        return record
    def _current_closure(self,registry,record):
        visited=set();visiting=set()
        def visit(rec):
            pin=rec["ref"];_need(pin["scope"]==self.scope,"release_scope");key=_json(pin)
            if key in visited:return
            _need(key not in visiting and len(visited)+len(visiting)<256,"release_closure")
            visiting.add(key);_current(registry,pin)
            for dep in rec["dependencies"]:
                _need(dep["scope"]==self.scope,"release_scope")
                item=registry.read(dep);_need(item["ref"]==dep,"release_identity");visit(item)
            visiting.remove(key);visited.add(key)
        visit(record)
    def _baseline(self,registry,pin,domain):
        _need(registry.scope==self.scope and type(pin) is dict and pin.get("scope")==self.scope and pin.get("domain")==domain and pin.get("kind")=="rule","baseline_scope")
        rec=registry.read(pin);_need(rec["ref"]==pin and rec.get("evidence"),"baseline_unverified")
        self._current_closure(registry,rec);return rec

    def submit(self,actor,parent_id,child_id,registry,*,baseline_ref,requested,evidence_refs,expected_parent_revision,operation_id,validate_evidence):
        self._actor_scope(actor)
        with self.session.atomic() as db:
            parent=actor.get_task(parent_id);child=actor.get_task(child_id);requester,target=parent["owner_domain"],child["owner_domain"]
            self._actor(actor,requester,"submit","task",parent_id)
            _need(NEIGHBORS.get(requester)==target,"not_adjacent")
            p=self.reconciler.task_binding(parent_id);c=self.reconciler.task_binding(child_id)
            _need(p["feedback_ref"]==c["feedback_ref"] and p["source"]==c["source"],"origin")
            caps=capabilities(requester,requested);evidence=_version_refs(self.scope,evidence_refs)
            _need(all(r in parent["input_refs"] for r in evidence),"evidence_unbound")
            _need(type(baseline_ref) is dict and baseline_ref.get("scope")==self.scope and baseline_ref.get("domain")==target and baseline_ref.get("kind")=="rule","baseline_scope")
            _need(to_version_ref(baseline_ref,published=True) in parent["input_refs"],"baseline_unbound")
            query={"format":FORMAT,"scope":self.scope,"requester":requester,"target":target,"parent_task_id":parent_id,
                   "child_task_id":child_id,"origin_ref":p["feedback_ref"],"baseline_ref":deepcopy(baseline_ref),
                   "capabilities":caps,"evidence_refs":evidence}
            rid=_derived(query)
            d,prior=self._receipt(db,actor,operation_id,{"action":"submit","query":query,"expected_parent_revision":expected_parent_revision},"requirement",rid)
            if prior is not None:return prior
            if db.execute("SELECT id FROM k06_typed_neighbor WHERE scope=? AND id=?",(self.key,rid)).fetchone():
                req,*_=self._binding(db,rid);actor.get_requirement(rid)
                return self._save(db,operation_id,d,"requirement",req)
            _need(parent["revision"]==expected_parent_revision and parent["state"]=="READY" and not parent["active_attempt_id"],"parent_revision")
            _need(child["state"] in ("REQUESTED","READY") and not child["active_attempt_id"],"child_not_available")
            base=self._baseline(registry,baseline_ref,target)
            _need(deficits(requester,caps,base["content"])==caps,"not_deficient")
            _need(callable(validate_evidence) and validate_evidence(deepcopy(parent),deepcopy(child),deepcopy(query),deepcopy(base)) is True,"evidence_unverified")
            self._current_closure(registry,base)
            req=actor.create_requirement(rid,source_task_id=parent_id,target_task_id=child_id,requester_domain=requester,
                 target_domain=target,operation_id=operation_id,criteria=[{"criterion_ref":_version(self.scope,"criterion",rid,content_digest(query))}],
                 capability_kind="typed.adjacent",origin_input_ref=p["feedback_ref"],typed_query=query,evidence_refs=evidence,
                 baseline_refs=[to_version_ref(baseline_ref,published=True)])
            self.workflow.wait_dependency(parent_id,rid,expected_revision=parent["revision"],operation_id=_derived([operation_id,"park"]))
            db.execute("INSERT INTO k06_typed_neighbor VALUES(?,?,?,?,?,?,NULL,NULL)",(self.key,rid,parent_id,child_id,content_digest(query),_json(query)))
            return self._save(db,operation_id,d,"requirement",req)
    def accept(self,actor,rid,registry,*,expected_revision,operation_id,validate_plan):
        self._actor_scope(actor)
        with self.session.atomic() as db:
            req,q,_,_=self._binding(db,rid);self._actor(actor,req["target_domain"],"accept","requirement",rid)
            d,prior=self._receipt(db,actor,operation_id,{"action":"accept","id":rid,"expected_revision":expected_revision},"requirement",rid)
            if prior is not None:return prior
            _need(req["revision"]==expected_revision and req["state"]=="REQUESTED","requirement_revision")
            child=actor.get_task(req["target_task_id"]);_need(child["state"] in ("REQUESTED","READY") and not child["active_attempt_id"],"child_not_available")
            base=self._baseline(registry,q["baseline_ref"],req["target_domain"])
            _need(callable(validate_plan) and validate_plan(deepcopy(child),deepcopy(q),deepcopy(base)) is True,"target_plan_unverified")
            self._current_closure(registry,base)
            result=actor.transition_requirement(rid,"ACCEPTED",expected_revision=expected_revision,operation_id=operation_id)
            db.execute("UPDATE k06_typed_neighbor SET accepted_revision=? WHERE scope=? AND id=?",(result["revision"],self.key,rid))
            return self._save(db,operation_id,d,"requirement",result)
    def cancel(self,actor,rid,*,expected_revision,operation_id):
        self._actor_scope(actor)
        with self.session.atomic() as db:
            req,_,_,_=self._binding(db,rid);self._actor(actor,req["requester_domain"],"cancel","requirement",rid)
            d,prior=self._receipt(db,actor,operation_id,{"action":"cancel","id":rid,"expected_revision":expected_revision},"requirement",rid)
            if prior is not None:return prior
            result=actor.cancel_requested_requirement(rid,expected_revision=expected_revision,operation_id=operation_id)
            return self._save(db,operation_id,d,"requirement",result)
    def reject(self,actor,rid,*,expected_revision,operation_id,reason):
        _need(type(reason) is str and reason in REJECTION_REASONS,"reason");self._actor_scope(actor)
        with self.session.atomic() as db:
            req,_,_,_=self._binding(db,rid);self._actor(actor,req["target_domain"],"reject","requirement",rid)
            d,prior=self._receipt(db,actor,operation_id,{"action":"reject","id":rid,"expected_revision":expected_revision,"reason":reason},"requirement",rid)
            if prior is not None:return prior
            _need(req["revision"]==expected_revision and req["state"]=="REQUESTED","requirement_revision")
            result=actor.transition_requirement(rid,"REJECTED",expected_revision=expected_revision,operation_id=operation_id,reason_code=reason)
            return self._save(db,operation_id,d,"requirement",result)
    def _released(self,db,registry,req,q):
        _need(registry.scope==self.scope,"release_scope")
        row=db.execute("SELECT binding FROM k06_publications WHERE scope=? AND task=?",(self.key,req["target_task_id"])).fetchone()
        _need(row is not None,"release_missing");b=load_json(row[0]);child=self.session.get_task(req["target_task_id"])
        _need(child["state"]=="SUCCEEDED" and child["result_refs"]==[b["candidate"]] and child["evidence_refs"]==b["evidence"] and bool(b["evidence"]),"release_unverified")
        pin=b["registry_ref"]
        _need(pin["scope"]==self.scope and pin["domain"]==req["target_domain"] and pin["kind"]=="rule" and pin["id"]==q["baseline_ref"]["id"] and pin!=q["baseline_ref"],"release_identity")
        rec=registry.read(pin)
        _need(rec["ref"]==pin and ref(rec["content"])==b["native"] and b["release"]==to_version_ref(pin,published=True) and rec.get("evidence"),"release_unverified")
        self._current_closure(registry,rec)
        _need(not deficits(req["requester_domain"],q["capabilities"],rec["content"]),"capability_unfulfilled")
        return b,rec
    def fulfill(self,actor,rid,registry,*,expected_revision,operation_id,validate_result):
        self._actor_scope(actor)
        with self.session.atomic() as db:
            req,q,accepted,_=self._binding(db,rid);self._actor(actor,req["target_domain"],"fulfill","requirement",rid)
            d,prior=self._receipt(db,actor,operation_id,{"action":"fulfill","id":rid,"expected_revision":expected_revision},"requirement",rid)
            if prior is not None:return prior
            _need(accepted is not None and req["revision"]==expected_revision and req["state"] in ("ACCEPTED","IN_PROGRESS","VERIFICATION"),"not_accepted")
            b,rec=self._released(db,registry,req,q)
            _need(callable(validate_result) and validate_result(deepcopy(q),deepcopy(rec),deepcopy(b["evidence"])) is True,"target_recheck_failed")
            self._current_closure(registry,rec)
            if req["state"]!="VERIFICATION":
                req=actor.transition_requirement(rid,"VERIFICATION",expected_revision=req["revision"],operation_id=_derived([operation_id,"verify"]))
            result=actor.transition_requirement(rid,"SATISFIED",expected_revision=req["revision"],operation_id=operation_id,resolved_artifact_refs=[b["release"]],resolved_evidence_refs=b["evidence"])
            db.execute("UPDATE k06_typed_neighbor SET satisfied_revision=? WHERE scope=? AND id=?",(result["revision"],self.key,rid))
            return self._save(db,operation_id,d,"requirement",result)
    def recheck_parent(self,actor,rid,registry,*,expected_parent_revision,operation_id,parent_recheck):
        self._actor_scope(actor)
        with self.session.atomic() as db:
            req,q,_,satisfied=self._binding(db,rid);self._actor(actor,req["requester_domain"],"recheck","requirement",rid)
            parent=actor.get_task(req["source_task_id"])
            d,prior=self._receipt(db,actor,operation_id,{"action":"recheck","id":rid,"expected_parent_revision":expected_parent_revision},"task",parent["task_id"])
            if prior is not None:return prior
            _need(parent["revision"]==expected_parent_revision,"parent_revision")
            if req["state"]=="SATISFIED":
                _need(satisfied==req["revision"],"unverified_satisfaction");b,rec=self._released(db,registry,req,q)
                _need(req["resolved_artifact_refs"]==[b["release"]] and req["resolved_evidence_refs"]==b["evidence"],"binding_conflict")
                _need(callable(parent_recheck),"requester_validator_required")
                def check(task,observed):
                    accepted=observed==req and parent_recheck(deepcopy(task),deepcopy(q),deepcopy(rec),deepcopy(b["evidence"])) is True
                    self._current_closure(registry,rec);return accepted
            else:
                _need(req["state"] in ("REJECTED","CANCELLED"),"not_terminal")
                check=lambda *_:False
            result=self.workflow.signal_requirement(parent["task_id"],rid,expected_revision=expected_parent_revision,operation_id=operation_id,recheck=check)
            return self._save(db,operation_id,d,"task",result)
