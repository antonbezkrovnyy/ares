"""K19 graph profile: actual bounded local task trajectory, separate from K07 archive.

Public projection contains only verified host IDs, closed actions/tool names,
typed safe summaries and accounting. Owner-private local file additionally
contains exact synthetic authored native hypotheses and proof refs, but never
held-out raw, prompts/provider bodies or unverified arbitrary text. This module
does not send files, access keys, call models or change a domain/registry.
"""
from __future__ import annotations
import os,stat
from pathlib import Path
from copy import deepcopy
from .contracts import canonical_json,content_digest,load_json
from . import graph_learning_fixture as fixture

PUBLIC_FORMAT="ares.synthetic.graph_learning.trace/1"
PRIVATE_FORMAT="ares.synthetic.graph_learning.owner_trace/1"
_TOOL_PREFIX=("parser.component.","parser.graph.")
_TOOL_SUFFIX={"inspect","search","read","draft","repair","preview","test","stage"}
_ACTIONS={"tool","propose","finish","defer","invalid","stop"}
_SAFE_REASON={"insufficient_information","unsupported_format","missing_dependency","proposal.invalid_output",
              "proposal.refused","proposal.incomplete","proposal.budget_overrun"}
_STATES={"NEW","READY","RUNNING","VALIDATING","VALIDATED","SUCCEEDED","FAILED","REJECTED","CANCELLED","BLOCKED",
         "WAIT_INPUT","WAIT_DEPENDENCY","WAIT_RESOURCE","WAIT_RETRY"}
_CALL_STATES={"intent","reserved","dispatching","dispatched","settled","released","unknown"}
_FLAG={"found","disclosed","drafted","matches_teaching","passed","positive","negative","boundary",
       "teaching_fit","training_fit","reuse_available","staged","complete"}
_INT={"slot","observations","children","checks"}
_STATUS={"matched","unknown_format","parser_error","unique_match","candidate_rejected","ambiguous_parser"}
_LIMIT=512*1024


def need(ok,reason="learning.graph.trace"):
    if not ok:raise ValueError(reason)

def atomic_private(path,data,maximum=_LIMIT):
    path=Path(path);wire=canonical_json(data);need(len(wire)<=maximum,"learning.graph.trace_capacity")
    st=path.parent.stat();need(stat.S_ISDIR(st.st_mode) and st.st_uid==os.getuid() and not(st.st_mode&0o077),"learning.graph.private_directory")
    tmp=path.with_suffix(path.suffix+".tmp")
    fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,"O_NOFOLLOW",0),0o600)
    with os.fdopen(fd,"wb") as f:
        f.write(wire);f.flush();os.fsync(f.fileno())
    os.replace(tmp,path)
    fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)

def _safe_summary(data):
    out={}
    for k,v in data.items():
        if k in _FLAG:
            need(type(v)is bool);out[k]=v
        elif k in _INT:
            need(type(v)is int and 0<=v<=128);out[k]=v
        elif k=="slots":
            need(type(v)is list and len(v)<=32 and all(type(x)is int and 0<=x<=31 for x in v));out[k]=v
        elif k=="status":
            need(v in _STATUS);out[k]=v
        else:need(False,"learning.graph.trace_unknown_summary")
    return out

def _tool(tool_id):
    need(type(tool_id)is str and tool_id.startswith(_TOOL_PREFIX) and tool_id.rsplit(".",1)[-1] in _TOOL_SUFFIX,
         "learning.graph.trace_tool")
    return tool_id

def _usage(entry):
    out={}
    for field in ("reserved_input_tokens","reserved_output_tokens","actual_input_tokens","actual_output_tokens"):
        v=entry.get(field);need(v is None or (type(v)is int and v>=0),"learning.graph.trace_accounting")
        out[field]=v
    if entry["state"]=="settled":
        need(out["actual_input_tokens"] is not None and out["actual_output_tokens"] is not None,
             "learning.graph.trace_accounting")
    return out

class GraphLearningTrace:
    def __init__(self,root,*,run_id,manifest_digest,synthetic_authorized):
        need(synthetic_authorized is True,"learning.graph.trace_auth")
        self.root=Path(root);self.run_id=run_id;self.manifest_digest=manifest_digest
        self._tasks={};self._private={};self._scope=None

    def capture(self,owner,material,domain,task_ref,route,workflow,gateway,*,role):
        tid=task_ref["id"];task=owner.get_task(tid)
        need(task_ref["scope"]==owner.scope==material.scope==domain.scope and
             task["owner_domain"]=="parser" and task["kind"]==domain.task_type and role in
             ("tag","payload","frame","graph","abstain","repeat_component","repeat_graph"),"learning.graph.trace_scope")
        need(self._scope in (None,owner.scope));self._scope=deepcopy(owner.scope)
        material.grant(task_ref,route,"parser")
        checkpoint=(owner.get_checkpoint(tid) or {}).get("checkpoint",{})
        outcomes={r["step_id"]:r for r in checkpoint.get("outcomes",[])}
        tools={t.tool_id:t for t in domain.descriptor.tools}
        ledger=workflow.reconcile(tid)["calls"];need(len(ledger)<=fixture.TASK_CALL_LIMIT)
        rows=[];private=[]
        for c in ledger:
            cid=c["call_id"];entry=gateway.get(cid)
            need(entry is not None and entry["scope"]==owner.scope and entry["state"]==c["state"] and entry["state"] in _CALL_STATES)
            row={"call_id":cid,"state":entry["state"],**_usage(entry),"action":None,"receipt":"unverified"}
            n=10**12
            try:
                stored=material._row(cid);binding=load_json(stored["binding"])
            except ValueError:
                # F04-only intent/reservation is not a known dispatch/decision.
                need(entry["state"]!="settled","learning.graph.trace_missing_settlement")
                rows.append((n,row));continue
            need(binding["task"]==task_ref and binding["route"]==route and binding["call"]==cid)
            n=stored["n"];row["step_id"]=binding["step"]
            if entry["state"]=="settled":
                b,a=material._settled(entry,task_ref,route)
                need(b==binding and a["action"] in _ACTIONS,"learning.graph.trace_decision")
                row["action"]=a["action"];row["decision_digest"]=entry["result_ref"]["version"]["content_digest"]
                row["receipt"]="not_applicable"
                if "reason" in a:
                    need(a["reason"] in _SAFE_REASON);row["reason"]=a["reason"]
                if "tool_id" in a:
                    tool=_tool(a["tool_id"]);desc=tools.get(tool);need(desc is not None)
                    row["tool_id"]=tool
                    typed=desc.input.check(a["args"],"schema.invalid")
                    row["args_digest"]=content_digest(typed)
                    effect=outcomes.get(binding["step"])
                    if effect is not None:
                        rec=owner.get_effect(effect["operation_id"])
                        need(effect["tool_id"]==tool and rec["task_id"]==tid and rec["scope"]==owner.scope and
                             rec["request"]["tool_ref"]==desc.definition_ref and rec["request"]["invocation_id"]==effect["invocation_id"] and
                             rec["request"]["args_digest"]==row["args_digest"] and rec["evidence"]["outcome"]==effect and
                             (rec["state"],effect["status"])in {("CONFIRMED","success"),("REJECTED","rejected")})
                        row.update(receipt=effect["status"],operation_id=effect["operation_id"],invocation_id=effect["invocation_id"])
                        if effect["status"]=="success":
                            summary=domain.model_summary(tid,effect["result_ref"])
                            need(content_digest(desc.output.check(summary,"schema.invalid"))==effect["result_ref"]["content_digest"])
                            row["summary"]=_safe_summary(summary);row["result_digest"]=effect["result_ref"]["content_digest"]
                            if effect.get("effect_ref"):row["effect_digest"]=effect["effect_ref"]["content_digest"]
                        else:
                            from .tool_rejection import is_public_tool_rejection
                            reason=effect.get("reason_code")
                            row["reason"]=reason if is_public_tool_rejection("parser",reason) else "tool.rejected"
                    else:row["receipt"]="not_applicable"
                    if a["action"]=="propose":
                        private.append({"call_id":cid,"step_id":binding["step"],"decision_digest":row["decision_digest"],
                                        "authorable_native":deepcopy(a["rule"])})
                if a["action"]=="finish":
                    need(type(a.get("slot"))is int and 0<=a["slot"]<=7 and a.get("target","draft")in ("draft","catalog"))
                    row["finish"]={"slot":a["slot"],"target":a.get("target","draft")}
            rows.append((n,row))
        ordered=[r for _,r in sorted(rows,key=lambda pair:(pair[0],pair[1]["call_id"]))]
        need(task["state"]in _STATES)
        result={"task_id":tid,"role":role,"kind":domain.task_type,"state":task["state"],
                "ledger_rows":len(ordered),"settled":sum(r["state"]=="settled" for r in ordered),
                "released":sum(r["state"]=="released" for r in ordered),
                "unsettled":sum(r["state"]not in ("settled","released") for r in ordered),
                "known_actual_input_tokens":sum(r["actual_input_tokens"] or 0 for r in ordered if r["state"]=="settled"),
                "known_actual_output_tokens":sum(r["actual_output_tokens"] or 0 for r in ordered if r["state"]=="settled"),
                "known_reserved_input_tokens":sum(r["reserved_input_tokens"] or 0 for r in ordered),
                "known_reserved_output_tokens":sum(r["reserved_output_tokens"] or 0 for r in ordered),
                "turns":ordered,"result_refs":deepcopy(task.get("result_refs",[])),"evidence_refs":deepcopy(task.get("evidence_refs",[]))}
        need(tid not in self._tasks or self._tasks[tid]==result)
        self._tasks[tid]=result;self._private[tid]=private
        need(len(self._tasks)<=fixture.MAX_TASKS)
        self.snapshot()
        return deepcopy(result)

    def snapshot(self,*,outcome=None):
        tasks=list(self._tasks.values())
        rows=sum(t["ledger_rows"] for t in tasks);need(rows<=fixture.GLOBAL_CALL_LIMIT)
        unsettled=sum(t["unsettled"] for t in tasks)
        public={"format":PUBLIC_FORMAT,"profile":fixture.PROFILE,"run_id":self.run_id,"manifest_digest":self.manifest_digest,
                "scope":self._scope,"transport":"local-script-not-a-model","external_model_calls":0,"tasks":tasks,
                "ledger_rows":rows,"accounting_complete":unsettled==0,"unsettled":unsettled,
                "actual_input_tokens":None if unsettled else sum(t["known_actual_input_tokens"]for t in tasks),
                "actual_output_tokens":None if unsettled else sum(t["known_actual_output_tokens"]for t in tasks),
                "outcome":outcome}
        private={"format":PRIVATE_FORMAT,"public_digest":content_digest(public),"run_id":self.run_id,
                 "manifest_digest":self.manifest_digest,"authorized_synthetic_native_hypotheses":self._private}
        atomic_private(self.root/"trace-owner-private.json",private)
        atomic_private(self.root/"trace-public.json",public)
        return public
