"""Recoverable F03 profile materialization, independent of model rule authoring."""
from copy import deepcopy
from dataclasses import asdict

from .contracts import canonical_json, content_digest, validate_contract
from .domains.rules import DomainError, require
from .downstream_research import _Vault, _fref, _schema
from .engine_types import DomainDescriptor, ToolDescriptor, ToolResult, Validation, EngineError, NoEffect, checked_ref
from .knowledge_registry import KnowledgeError, to_version_ref
from .normalization_knowledge import (NormalizationCatalog, source_controls, profile_report, _same_refs)

TASK_KIND="research_normalization_profile"
_REV="1.0.0"
_COUNT={"type":"integer","minimum":0,"maximum":256}
_FLAG={"type":"boolean"}

def descriptor(scope,kind,rows):
    tools=[]
    for name,effect,args,out in rows:
        tid="normalization."+name
        inp,result=_schema(tid+".input",args),_schema(tid+".output",out)
        pin=_fref(scope,"tool",{"id":tid,"effect":effect,"input":asdict(inp),"output":asdict(result)})
        tools.append(ToolDescriptor(tid,_REV,"normalization",effect,("owner","worker","domain"),(),
                                    "local","readback",pin,inp,result))
    return DomainDescriptor("normalization",_REV,_fref(scope,"descriptor",[t.definition_ref for t in tools]),
        _fref(scope,"instruction",{"profile":kind,"publish":False}),_fref(scope,"validator",{"profile":kind,"controls":"independent"}),
        (kind,),tuple(tools))

class OwnerJournal:
    owner="normalization"
    @property
    def controls_ref(self):return deepcopy(self._controls)
    @property
    def task_inputs(self):return deepcopy(self._inputs)
    @property
    def goal_criteria(self):return deepcopy(self._goal)
    @property
    def tool_permissions(self):return {p for t in self.descriptor.tools for p in (*t.permissions,"tool."+t.effect_class)}
    @property
    def model_material_authorized(self):return self._allow
    def close(self):self._vault.close()
    def _bound(self,t):
        return (t["scope"]==self.scope and t["owner_domain"]==self.owner and t["kind"]==self.task_type and
                t["goal_criteria"]==self.goal_criteria and t["input_refs"]==self.task_inputs and not t.get("baseline_refs"))
    def _task(self,tid):
        validate_contract("ID",tid);require(self._vault.get(tid,"bound") is True,"research.task_unbound")
    def _bind(self,t):
        require(self._bound(t),"research.task_unbound");self._authorized()
        with self._vault.txn():self._vault.put(t["task_id"],"bound",True)
    def preconditions(self,task,tool_id,typed_args):
        require(self._bound(task),"research.task_unbound");self._task(task["task_id"]);self._authorized()
        return tuple(self.task_inputs)
    def _valid(self,c):
        self._task(c.task_id);d=self._tools.get(c.tool_id)
        require(c.scope==self.scope and d is not None and d.definition_ref==c.tool_ref and
                list(c.input_refs)==self.task_inputs and list(c.precondition_refs)==self.task_inputs and
                d.input.check(c.typed_args["data"],"schema.invalid")==c.typed_args,"research.call")
        return d
    @staticmethod
    def _intent(c):
        return content_digest({"task":c.task_id,"step":c.step_id,"operation":c.operation_id,
                               "invocation":c.invocation_id,"tool":c.tool_ref,"args":c.typed_args,
                               "inputs":list(c.input_refs),"preconditions":list(c.precondition_refs)})
    def _prior(self,c):
        old=self._vault.get(c.task_id,"op."+c.operation_id)
        if old is None:return None
        require(old["intent"]==self._intent(c),"research.receipt_conflict")
        r=old["result"]
        return ToolResult(r["data"],r["result_ref"],tuple(r["evidence_refs"]),r["effect_ref"])
    def _receipt(self,c,d,data,*,refs=(),effect=None,material=None):
        typed=d.output.check(data,"schema.invalid")
        rr={"entity":{"scope":self.scope,"kind":"tool_result","id":c.invocation_id},"revision":1,"content_digest":content_digest(typed)}
        r=ToolResult(deepcopy(data),rr,tuple(refs),effect)
        self._vault.put(c.task_id,"op."+c.operation_id,{"intent":self._intent(c),"result":{**asdict(r),"evidence_refs":list(refs)}})
        self._vault.put(c.task_id,"result."+c.invocation_id,{"ref":rr,"data":data,"material":material if self._allow else None})
        return r
    def _result(self,task,ref):
        self._task(task);self._authorized();checked_ref(ref,self.scope)
        r=self._vault.get(task,"result."+ref["entity"]["id"])
        require(r is not None and r["ref"]==ref,"research.result_unavailable");return r
    def model_summary(self,task,ref):return deepcopy(self._result(task,ref)["data"])
    def model_material(self,task,ref):return deepcopy(self._result(task,ref)["material"])

class NormalizationProfileResearch(OwnerJournal):
    task_type=TASK_KIND
    def __init__(self,session,*,profile_ref,training,frozen,state_path,synthetic_authorized=False,model_material_refs=()):
        require(session.domain==self.owner and type(synthetic_authorized) is bool,"research.owner")
        self.session,self.scope=session,session.scope;self.catalog=NormalizationCatalog(session)
        self.profile_ref=deepcopy(profile_ref)
        row,self.native=self.catalog.profile(self.profile_ref);self.profile=row["content"]
        self.rule_id=self.native["id"];self.version=self.native["version"]
        self._allow=synthetic_authorized;self._grants=deepcopy(list(model_material_refs))
        require(len(self._grants)<=128 and all(r["scope"]==self.scope for r in self._grants),"research.material")
        self._closure=self.catalog.closure(self.profile_ref)
        self._controls_doc=source_controls(self.scope,self.profile_ref,self.profile,training=training,frozen=frozen,native=True)
        # Fail early on invalid/foreign controls without treating a failed suite as permission to change them.
        report=self._report()
        require(report["training_fit"],"normalization.training_fit")
        _Vault.prepare(state_path);key=content_digest(self._controls_doc)
        self._controls=session.record_evidence("controls."+key,kind="controls",content=self._controls_doc,operation_id="freeze-profile."+key)
        self._inputs=[to_version_ref(self.profile["parser"],published=True),to_version_ref(self.profile_ref,published=True),
                      _fref(self.scope,"controls",self._controls)]
        self._goal={"criterion":TASK_KIND,"profile":self._inputs[1],"controls_ref":self._inputs[-1],
                    "disclosure_ref":_fref(self.scope,"policy",{"synthetic":self._allow,"grants":self._grants})}
        self.descriptor=descriptor(self.scope,TASK_KIND,(
            ("profile_get","read",{},{"fields":_COUNT,"definitions":_COUNT}),
            ("profile_check","validate",{},{"passed":_FLAG,"checks":_COUNT,"training_fit":_FLAG,"binding_coverage":_FLAG}),
            ("profile_materialize","draft_mutation",{},{"staged":_FLAG})))
        self._tools={d.tool_id:d for d in self.descriptor.tools}
        self._vault=_Vault(state_path,content_digest({"inputs":self._inputs,"goal":self._goal}))
    @classmethod
    def from_catalog(cls,session,*,parser_ref,semantic_refs,training,frozen,state_path,synthetic_authorized=False,model_material_refs=()):
        # Scan a bounded fixed watermark; never infer absence from a partial page.
        cat=NormalizationCatalog(session);after=0;through=None;hits=[]
        for _ in range(8):
            p=cat.profile_candidates(parser_ref,semantic_refs,limit=32,after=after,through=through)
            require(through is None or p["through"]==through,"normalization.catalog_changed")
            through=p["through"];hits.extend(p["refs"])
            if p["complete"]:break
            require(p["next_after"] is not None and p["next_after"]>after,"normalization.catalog_incomplete")
            after=p["next_after"]
        else:raise DomainError("normalization.catalog_incomplete")
        if len(hits)!=1:return None
        return cls(session,profile_ref=hits[0],training=training,frozen=frozen,state_path=state_path,
                   synthetic_authorized=synthetic_authorized,model_material_refs=model_material_refs)
    def _report(self):
        return profile_report(self.native,self.profile,self.scope,self.catalog.current,
                              training=self._controls_doc["training"],frozen=self._controls_doc["frozen"])
    def _authorized(self):
        row,native=self.catalog.profile(self.profile_ref)
        require(row["content"]==self.profile and native==self.native and
                self.session.read_evidence(self._controls)["content"]==self._controls_doc,"normalization.stale_profile")
        for p in self._grants:self.catalog.current(p)
    def _matches(self,row):
        return row["content"]==self.native and _same_refs(row["dependencies"],[self.profile["parser"],self.profile_ref])
    def find_existing(self,task):
        self._bind(task);pin=self.session.head("rule",self.rule_id,domain=self.owner)
        if pin is not None and pin["version"]==self.version and self._matches(self.catalog.current(pin)) and self._report()["passed"]:
            return to_version_ref(pin,published=True)
        return None
    def _stage_receipt(self,c,d,pin):
        row=self.session.read_candidate(pin)
        require(self._matches(row) and self._controls in row["evidence"],"normalization.receipt_conflict")
        self._vault.put(c.task_id,"stage",pin);ref=to_version_ref(pin)
        return self._receipt(c,d,{"staged":True},refs=(ref,),effect=ref)
    def execute(self,c):
        d=self._valid(c);self._authorized()
        with self._vault.txn():
            c.reauthorize();prior=self._prior(c)
            if prior:return prior
            if c.tool_id=="normalization.profile_get":
                rows=self.catalog.closure(self.profile_ref)
                refs=[to_version_ref(r["ref"],published=True) for r in rows]
                material=None
                if self._allow and all(r["ref"] in self._grants or r["ref"]==self.profile_ref for r in rows if r["ref"]["domain"]=="normalization"):
                    material={"profile":self.profile,"definitions":[{"ref":r["ref"],"content":r["content"]} for r in rows
                             if r["ref"]["domain"]=="normalization" and r["ref"]!=self.profile_ref]}
                return self._receipt(c,d,{"fields":len(self.profile["bindings"]),"definitions":len(rows)},refs=refs,material=material)
            if c.tool_id=="normalization.profile_check":
                r=self._report();self._vault.put(c.task_id,"check",r)
                return self._receipt(c,d,{k:r[k] for k in ("passed","checks","training_fit","binding_coverage")})
            r=self._report()
            if not r["passed"] or self._vault.get(c.task_id,"check")!=r:raise NoEffect("normalization.profile_validation")
            if self._vault.get(c.task_id,"stage") is not None:raise NoEffect("normalization.already_staged")
            if self.session.head("rule",self.rule_id,domain=self.owner) is not None:raise NoEffect("normalization.revision_required")
            pin=self.session.stage(kind="rule",id=self.rule_id,version=self.version,title="Bound normalization profile",
                  description="Native exact published profile lowering.",tags=("normalization","profile"),
                  content=self.native,dependencies=[self.profile["parser"],self.profile_ref],evidence=[self._controls],operation_id=c.operation_id)
            return self._stage_receipt(c,d,pin)
    def readback(self,c):
        d=self._valid(c);self._authorized()
        with self._vault.txn():
            c.reauthorize();old=self._prior(c)
            if old:return old
            if c.tool_id!="normalization.profile_materialize":return None
            try:pin=self.session.operation(c.operation_id)
            except KnowledgeError as exc:
                if exc.code=="knowledge.not_found":return None
                raise
            return self._stage_receipt(c,d,pin) if pin else None
    def candidate_for_slot(self,task,slot,*,target="draft"):
        self._task(task);self._authorized()
        if type(slot) is not int or slot!=0 or target!="draft":return None
        pin=self._vault.get(task,"stage")
        return to_version_ref(pin) if pin else None
    def validate(self,task,candidate_ref):
        passed=False
        try:
            require(self._bound(task),"research.task_unbound");self._task(task["task_id"]);self._authorized()
            pin=self.session.resolve_version(candidate_ref);published=candidate_ref["entity"]["kind"]=="release"
            row=self.catalog.current(pin) if published else self.session.read_candidate(pin)
            require(self._matches(row) and pin["id"]==self.rule_id and pin["version"]==self.version and
                    (published or (pin==self._vault.get(task["task_id"],"stage") and self._controls in row["evidence"])),
                    "normalization.candidate")
            passed=self._report()["passed"]
        except (DomainError,KnowledgeError,EngineError,ValueError,KeyError,TypeError):pass
        return Validation(passed,deepcopy(candidate_ref),self.descriptor.validator_ref,(self.task_inputs[-1],))
