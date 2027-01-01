"""K17 local already-settled approved reference readers; never invokes fetch."""
from copy import deepcopy
from dataclasses import replace
from uuid import UUID
from .engine_types import Schema,ToolDescriptor,ToolResult,EngineError,NoEffect
from .reference_gateway import ReferenceGateway,ReferenceError,QUERY_TYPES,_need,_text,_decode,_digest
def _ref(sc,k,b):
    d=_digest(b);return {"entity":{"scope":deepcopy(sc),"kind":k,"id":str(UUID(hex=d[:32],version=4))},"revision":1,"content_digest":d}
def _schema(n,p):return Schema(n,"1.0.0",{"type":"object","properties":p,"required":list(p),"additionalProperties":False})
def _int(n):return {"type":"integer","minimum":0,"maximum":n}
def _evidence(r):return {"entity":{"scope":deepcopy(r["scope"]),"kind":"vendor_reference_evidence","id":str(UUID(hex=_digest(r)[:32],version=4))},"revision":1,"content_digest":r["digest"]}
class ReferenceResearchTools:
    def __init__(self,domain,service):
        _need(isinstance(service,ReferenceGateway));self.domain,self.service=domain,service;d=domain.descriptor;self.owner=d.domain_id
        _need(service.owner==self.owner and service.scope==domain.scope and not any(t in d.task_types for t in ("research_module_definition","research_class_definition")))
        with service.journal.tx() as db:g=service._bound(db);service._live()
        self.binding=_ref(service.scope,"vendor_reference_binding",g)
        slot=_int(len(service.catalog.documents)-1);slots={"type":"array","items":slot,"maxItems":len(service.catalog.documents),"uniqueItems":True};self.tools={}
        for n,a,o in [("reference_catalog",{"kind":{"type":"string","enum":["all",*QUERY_TYPES]}},{"slots":slots,"count":_int(len(service.catalog.documents))}),
                      ("reference_read",{"slot":slot},{"slot":slot,"found":{"type":"boolean"}})]:
            id_=self.owner+"."+n;i=_schema(id_+".input",a);out=_schema(id_+".output",o)
            ref=_ref(service.scope,"tool",{"tool_id":id_,"input":i.body,"output":out.body,"binding":self.binding})
            self.tools[id_]=ToolDescriptor(id_,"1.0.0",self.owner,"read",("owner","worker","domain"),(self.owner+".approved_reference",),"local","readback",ref,i,out)
        _need(not set(self.tools)&{t.tool_id for t in d.tools});tools=tuple([*d.tools,*self.tools.values()])
        self.descriptor=replace(d,tools=tools,definition_ref=_ref(service.scope,"descriptor",{"base":d.definition_ref,"tools":[t.definition_ref for t in tools]}),
            instruction_ref=_ref(service.scope,"instruction",{"base":d.instruction_ref,"binding":self.binding}))
    def __getattr__(self,n):return getattr(self.domain,n)
    @property
    def tool_permissions(self):return set(self.domain.tool_permissions)|{self.owner+".approved_reference","tool.read"}
    def _key(self):return self.service.key,self.service.task["id"],self.binding["content_digest"]
    def _active(self,db):
        self.service._live();_need(self.binding==_ref(self.service.scope,"vendor_reference_binding",self.service._bound(db)))
    def _slot(self,db,s):
        r=db.execute("SELECT approval_digest FROM k17_tool_slot WHERE scope=? AND task=? AND binding=? AND slot=?",(*self._key(),s)).fetchone()
        _need(r is not None,"reference.not_available");v=self.service._readback(db,s);_need(v["approval_digest"]==r[0]);return v
    def _basis(self,db,tool,args):
        self._active(db)
        if tool.endswith(".reference_catalog"):return (self.binding,_ref(self.service.scope,"vendor_reference_query",{"binding":self.binding,"kind":args["kind"]}))
        r=self._slot(db,args["slot"]);return (self.binding,_evidence(r["evidence_ref"]),_ref(self.service.scope,"vendor_reference_approval",{"approval_digest":r["approval_digest"]}))
    def preconditions(self,task,tool,typed):
        if tool not in self.tools:return self.domain.preconditions(task,tool,typed)
        try:
            _need(task.get("task_id")==self.service.task["id"] and self.domain._bound(task) and self.tools[tool].input.check(typed["data"],"tool.invalid_arguments")==typed)
            with self.service.journal.tx() as db:return self._basis(db,tool,typed["data"])
        except ReferenceError:raise EngineError("policy.denied") from None
    def _invoke(self,c):
        t=self.tools[c.tool_id]
        _need(c.scope==self.service.scope and c.task_id==self.service.task["id"] and c.tool_ref==t.definition_ref and
              list(c.input_refs)==self.domain.task_inputs and t.input.check(c.typed_args["data"],"tool.invalid_arguments")==c.typed_args)
        return t,_digest({"binding":self.binding,"task":c.task_id,"operation":c.operation_id,"invocation":c.invocation_id,"step":c.step_id,
              "tool":c.tool_ref,"inputs":list(c.input_refs),"basis":list(c.precondition_refs),"policy":c.policy_ref,"typed":c.typed_args})
    def _observe(self,db,tool,args):
        self._active(db)
        if tool.endswith(".reference_catalog"):
            rows=[]
            for i,d in enumerate(self.service.catalog.documents):
                if args["kind"] not in ("all",d.query_type):continue
                try:r=self.service._readback(db,i)
                except ReferenceError as e:
                    if str(e) in ("reference.not_available","reference.denied","reference.evidence_unavailable"):continue
                    raise
                rows.append(r)
            slots=[r["slot"] for r in rows]
            return {"slots":slots,"count":len(slots)},{"references":[{"slot":r["slot"],"provenance":r["provenance"]} for r in rows]},[
                    {"slot":r["slot"],"approval":r["approval_digest"],"evidence_ref":r["evidence_ref"]} for r in rows],[]
        r=self._slot(db,args["slot"]);return {"slot":r["slot"],"found":True},{"source":r["provenance"],"excerpt":r["excerpt"]},[
            {"slot":r["slot"],"approval":r["approval_digest"],"evidence_ref":r["evidence_ref"]}],[_evidence(r["evidence_ref"])]
    def _record(self,db,row):
        r=_decode(row["result"],row["result_digest"]);self._active(db)
        d,m,p,e=self._observe(db,r["tool"],r["args"])
        _need(r["binding"]==self.binding and (d,m,p,e)==(r["data"],r["material"],r["pins"],r["evidence"]))
        _need(_digest(self.tools[r["tool"]].output.check(d,"integrity.failed"))==r["result_ref"]["content_digest"],"reference.corrupt");return r
    def _result(self,r):return ToolResult(r["data"],r["result_ref"],tuple(r["evidence"]))
    def execute(self,c):
        if c.tool_id not in self.tools:return self.domain.execute(c)
        try:
            t,fp=self._invoke(c)
            with self.service.journal.tx(write=True) as db:
                c.reauthorize();old=db.execute("SELECT * FROM k17_tool_operation WHERE scope=? AND task=? AND binding=? AND operation=?",(*self._key(),c.operation_id)).fetchone()
                if old is not None:
                    _need(old["request_digest"]==fp,"reference.corrupt");r=self._record(db,old);c.reauthorize();return self._result(r)
                a=c.typed_args["data"];_need(tuple(c.precondition_refs)==self._basis(db,c.tool_id,a));d,m,p,e=self._observe(db,c.tool_id,a)
                if c.tool_id.endswith(".reference_catalog"):
                    for pin in p:
                        db.execute("INSERT INTO k17_tool_slot VALUES(?,?,?,?,?) ON CONFLICT DO NOTHING",(*self._key(),pin["slot"],pin["approval"]))
                        _need(db.execute("SELECT approval_digest FROM k17_tool_slot WHERE scope=? AND task=? AND binding=? AND slot=?",(*self._key(),pin["slot"])).fetchone()[0]==pin["approval"],"reference.corrupt")
                typed=t.output.check(d,"integrity.failed");r={"binding":self.binding,"tool":c.tool_id,"args":a,"data":d,"material":m,"pins":p,"evidence":e,
                  "result_ref":{"entity":{"scope":c.scope,"kind":"tool_result","id":c.invocation_id},"revision":1,"content_digest":_digest(typed)}}
                db.execute("INSERT INTO k17_tool_operation VALUES(?,?,?,?,?,?,?,?)",(*self._key(),c.operation_id,c.invocation_id,fp,_text(r),_digest(r)))
                c.reauthorize();self._active(db);return self._result(r)
        except ReferenceError:raise NoEffect("policy.denied") from None
    def readback(self,c):
        if c.tool_id not in self.tools:return self.domain.readback(c)
        try:
            _,fp=self._invoke(c)
            with self.service.journal.tx() as db:
                row=db.execute("SELECT * FROM k17_tool_operation WHERE scope=? AND task=? AND binding=? AND operation=?",(*self._key(),c.operation_id)).fetchone()
                if row is None:return None
                _need(row["request_digest"]==fp,"reference.corrupt");c.reauthorize();r=self._record(db,row);c.reauthorize();return self._result(r)
        except ReferenceError:raise EngineError("policy.denied") from None
    def _project(self,tid,ref):
        try:
            _need(tid==self.service.task["id"] and ref["entity"]["scope"]==self.service.scope)
            with self.service.journal.tx() as db:
                self._active(db);row=db.execute("SELECT * FROM k17_tool_operation WHERE scope=? AND task=? AND binding=? AND invocation=?",(*self._key(),ref["entity"]["id"])).fetchone()
                if row is None:return None
                r=self._record(db,row);_need(r["result_ref"]==ref,"reference.corrupt");return r
        except ReferenceError:raise EngineError("policy.denied") from None
    def model_summary(self,tid,ref):
        r=self._project(tid,ref);return self.domain.model_summary(tid,ref) if r is None else deepcopy(r["data"])
    def model_material(self,tid,ref):
        r=self._project(tid,ref);return self.domain.model_material(tid,ref) if r is None else deepcopy(r["material"])
