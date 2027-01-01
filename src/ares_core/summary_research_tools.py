"""Task/route approved summary reader wrapper; no source read or model mutation."""
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import replace
from threading import local
from uuid import UUID
from .contracts import content_digest,validate_contract
from .engine_types import Schema,ToolDescriptor,ToolResult,NoEffect,EngineError
from .knowledge_maintenance import MaintenanceError,MaintenanceSession,_text,_words,_need
from .knowledge_maintenance_worker import _check,_stored_op
from .research_material import ResearchMaterial
_MAX=8
def _ref(scope,kind,body):
    d=content_digest(body);return {"entity":{"scope":deepcopy(scope),"kind":kind,"id":str(UUID(hex=d[:32],version=4))},"revision":1,"content_digest":d}
def _schema(n,p):return Schema(n,"1.0.0",{"type":"object","properties":p,"required":list(p),"additionalProperties":False})
def _int(n):return {"type":"integer","minimum":0,"maximum":n}
class SummaryResearchTools:
    def __init__(self,domain,maintenance,material,task_ref,route,*,queries,disclosures,authorize_disclosure,synthetic_authorized=False):
        _need(isinstance(maintenance,MaintenanceSession) and isinstance(material,ResearchMaterial) and synthetic_authorized is True and callable(authorize_disclosure),"maintenance.denied")
        self.domain,self.s,self.material=domain,maintenance,material;self.scope=maintenance._knowledge.scope
        self.task=validate_contract("EntityRef",task_ref);self.route=validate_contract("PolicyRef",route)
        d=domain.descriptor;self.owner=d.domain_id
        _need(self.owner==maintenance._domain and self.task["kind"]=="task" and self.task["scope"]==self.route["entity"]["scope"]==self.scope==material.scope
              and not any(t in d.task_types for t in ("research_module_definition","research_class_definition")),"maintenance.denied")
        _need(type(queries) in (list,tuple) and 1<=len(queries)<=_MAX and type(disclosures) in (list,tuple) and 1<=len(disclosures)<=_MAX)
        self.queries=tuple(_text(q,160) for q in queries);_need(all(_words(q) for q in self.queries));self.disclosures=[]
        for p in disclosures:
            _need(type(p) is dict and set(p)=={"ref","approval_digest"} and type(p["approval_digest"]) is str and len(p["approval_digest"])==64 and all(c in "0123456789abcdef" for c in p["approval_digest"]))
            self.disclosures.append({"ref":_check(maintenance,p["ref"],"summary"),"approval_digest":p["approval_digest"]})
        _need(len({p["ref"]["digest"] for p in self.disclosures})==len(self.disclosures))
        self.policy=authorize_disclosure;self.local=local();self.binding=self._binding();self._grant()
        for p in self.disclosures:
            self._allow(p);_need(self.s.read_summary(p["ref"])["approval_digest"]==p["approval_digest"],"maintenance.denied")
        slot=_int(_MAX-1);slots={"type":"array","items":slot,"maxItems":_MAX,"uniqueItems":True}
        self.tools={}
        for name,args,out in [("search_research",{"query":_int(len(self.queries)-1)},{"slots":slots,"count":_int(_MAX)}),
                              ("get_research_summary",{"slot":slot},{"slot":slot,"found":{"type":"boolean"},"historical":{"type":"boolean"}})]:
            id_=self.owner+"."+name;i=_schema(id_+".input",args);o=_schema(id_+".output",out)
            ref=_ref(self.scope,"tool",{"name":id_,"input":i.body,"output":o.body,"binding":self.binding})
            self.tools[id_]=ToolDescriptor(id_,"1.0.0",self.owner,"read",("owner","worker","domain"),(self.owner+".approved_summary",),"local","readback",ref,i,o)
        _need(not set(self.tools)&{t.tool_id for t in d.tools})
        tools=tuple([*d.tools,*self.tools.values()])
        self.descriptor=replace(d,tools=tools,definition_ref=_ref(self.scope,"descriptor",{"base":d.definition_ref,"tools":[t.definition_ref for t in tools]}),
                                instruction_ref=_ref(self.scope,"instruction",{"base":d.instruction_ref,"binding":self.binding}))
    def __getattr__(self,n):return getattr(self.domain,n)
    @property
    def tool_permissions(self):return set(self.domain.tool_permissions)|{self.owner+".approved_summary","tool.read"}
    def _binding(self):return _ref(self.scope,"summary_disclosure",{"task":self.task,"route":self.route,"actor":self.s._actor,
                    "queries":[content_digest(q) for q in self.queries],"approved":self.disclosures})
    def _grant(self):
        _need(self.binding==self._binding(),"maintenance.denied");self.material.grant(self.task,self.route,self.owner)
    def _allow(self,p):
        self._grant()
        try:ok=self.policy(deepcopy(self.task),deepcopy(self.route),deepcopy(p["ref"]),p["approval_digest"])
        except Exception:ok=False
        _need(ok is True,"maintenance.denied")
    @contextmanager
    def _tx(self,*,write=False):
        d=getattr(self.local,"db",None)
        if d is not None:_need(not write,"maintenance.denied");yield d;return
        with self.s._store._tx(write=write) as db:
            self.local.db=db
            try:yield db
            finally:self.local.db=None
    def _read(self,db,p):
        self._allow(p);d,r=self.s._approved(db,p["ref"]);_need(r["digest"]==p["approval_digest"],"maintenance.denied")
        current=self.s._currentness(d["release_refs"]) if d["release_refs"] else "not_bound"
        _need(current!="unknown","maintenance.denied");return d,current
    def _key(self,kind,v):return "summary-"+kind+"."+content_digest({"binding":self.binding,"id":v})
    def _slot(self,db,slot):
        r=_stored_op(self.s,db,self._key("slot",slot))
        _need(r is not None and r[0]==self.s._actor and r[2]==self.disclosures[slot],"maintenance.denied");return r[2]
    def _basis(self,db,tool,args):
        if tool.endswith(".search_research"):return (self.binding,_ref(self.scope,"summary_query",{"binding":self.binding,"slot":args["query"]}))
        p=self._slot(db,args["slot"]);self._read(db,p);return (self.binding,_ref(self.scope,"approved_summary",p))
    def preconditions(self,task,tool_id,typed_args):
        if tool_id not in self.tools:return self.domain.preconditions(task,tool_id,typed_args)
        try:
            _need(task.get("task_id")==self.task["id"] and self.domain._bound(task),"maintenance.denied");self._grant()
            _need(self.tools[tool_id].input.check(typed_args["data"],"tool.invalid_arguments")==typed_args)
            with self._tx() as db:return self._basis(db,tool_id,typed_args["data"])
        except MaintenanceError:raise EngineError("policy.denied") from None
    def _invoke(self,c):
        self._grant();t=self.tools[c.tool_id]
        _need(c.scope==self.scope and c.task_id==self.task["id"] and list(c.input_refs)==self.domain.task_inputs and c.tool_ref==t.definition_ref
              and t.input.check(c.typed_args["data"],"tool.invalid_arguments")==c.typed_args,"maintenance.denied")
        return t,{"binding":self.binding,"task":c.task_id,"operation":c.operation_id,"invocation":c.invocation_id,"step":c.step_id,"tool":c.tool_ref,
                  "typed":c.typed_args,"basis":list(c.precondition_refs),"inputs":list(c.input_refs),"policy":c.policy_ref}
    def _observe(self,db,name,args):
        if name.endswith(".search_research"):
            q=_words(self.queries[args["query"]]);hits=[]
            for i,p in enumerate(self.disclosures):
                try:d,current=self._read(db,p)
                except MaintenanceError as e:
                    if str(e) in ("maintenance.denied","maintenance.not_found","maintenance.reference_unavailable"):continue
                    raise
                if current=="historical":continue
                score=3*len(q&_words(d["title"]+" "+" ".join(d["tags"])))+len(q&_words(d["lesson"]+" "+" ".join(d["limitations"])))
                if score:hits.append((score,i,p,d))
            hits.sort(key=lambda x:(-x[0],x[1]));slots=[h[1] for h in hits]
            return {"slots":slots,"count":len(slots)},{"hits":[{"slot":i,"title":d["title"],"tags":d["tags"],"outcome":d["outcome"],"informational_only":True} for _,i,_,d in hits]},[h[2] for h in hits],slots
        slot=args["slot"];p=self._slot(db,slot);d,current=self._read(db,p);_need(current in ("current","not_bound"),"maintenance.denied")
        return {"slot":slot,"found":True,"historical":False},{k:d[k] for k in ("title","lesson","limitations","tags","outcome","informational_only")},[p],[]
    def _checked(self,db,r):
        self._grant();data,m,pins,_=self._observe(db,r["tool"],r["args"])
        _need(r["binding"]==self.binding and (data,m,pins)==(r["data"],r["material"],r["pins"]),"maintenance.denied")
        _need(content_digest(self.tools[r["tool"]].output.check(data,"integrity.failed"))==r["result_ref"]["content_digest"],"maintenance.corrupt")
        return ToolResult(data,r["result_ref"],())
    def execute(self,c):
        if c.tool_id not in self.tools:return self.domain.execute(c)
        try:
            tool,fp=self._invoke(c);key=self._key("op",c.operation_id)
            with self._tx(write=True) as db:
                c.reauthorize();prior,digest=self.s._op(db,key,fp)
                if prior is not None:
                    r=self._checked(db,self.s._get(db,prior));c.reauthorize();return r
                args=c.typed_args["data"];_need(tuple(c.precondition_refs)==self._basis(db,c.tool_id,args),"maintenance.denied")
                data,m,pins,slots=self._observe(db,c.tool_id,args);typed=tool.output.check(data,"integrity.failed")
                result={"entity":{"scope":self.scope,"kind":"tool_result","id":c.invocation_id},"revision":1,"content_digest":content_digest(typed)}
                for slot in slots:
                    p=self.disclosures[slot];sk=self._key("slot",slot);old,f=self.s._op(db,sk,{"slot":slot,"pin":p})
                    if old is None:self.s._record(db,sk,f,p)
                    else:_need(old==p,"maintenance.corrupt")
                record=self.s._body("summary_tool_result",binding=self.binding,tool=c.tool_id,args=args,data=data,material=m,pins=pins,result_ref=result)
                r=self.s._put(db,"summary_tool_result",record);self.s._record(db,key,digest,r)
                rk=self._key("result",c.invocation_id);old,f=self.s._op(db,rk,{"ref":result});_need(old is None,"maintenance.operation_conflict")
                self.s._record(db,rk,f,r);c.reauthorize();self._grant();return ToolResult(data,result,())
        except MaintenanceError:raise NoEffect("policy.denied") from None
    def readback(self,c):
        if c.tool_id not in self.tools:return self.domain.readback(c)
        try:
            _,fp=self._invoke(c)
            with self._tx() as db:
                r,_=self.s._op(db,self._key("op",c.operation_id),fp)
                if r is None:return None
                c.reauthorize();result=self._checked(db,self.s._get(db,r));c.reauthorize();return result
        except MaintenanceError:raise EngineError("policy.denied") from None
    def _result(self,tid,ref):
        try:
            _need(tid==self.task["id"] and ref["entity"]["scope"]==self.scope,"maintenance.denied");self._grant()
            with self._tx() as db:
                r=_stored_op(self.s,db,self._key("result",ref["entity"]["id"]))
                if r is None:return None
                _need(r[0]==self.s._actor and r[1]==content_digest({"ref":ref}),"maintenance.denied")
                rec=self.s._get(db,r[2]);_need(rec["result_ref"]==ref,"maintenance.corrupt");self._checked(db,rec);return rec
        except MaintenanceError:raise EngineError("policy.denied") from None
    def model_summary(self,tid,ref):
        r=self._result(tid,ref);return self.domain.model_summary(tid,ref) if r is None else deepcopy(r["data"])
    def model_material(self,tid,ref):
        r=self._result(tid,ref);return self.domain.model_material(tid,ref) if r is None else deepcopy(r["material"])
