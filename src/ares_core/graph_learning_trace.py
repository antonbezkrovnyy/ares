"""K19 graph profile: actual bounded local task trajectory, separate from K07 archive.

Public projection contains only verified host IDs, closed actions/tool names,
typed safe summaries and accounting. Owner-private local file additionally
contains exact synthetic authored native hypotheses and proof refs, but never
held-out raw, prompts/provider bodies or unverified arbitrary text. This module
does not send files, access keys, call models or change a domain/registry.
"""
from __future__ import annotations
import os,stat,base64
from decimal import Decimal,localcontext
from pathlib import Path
from copy import deepcopy
from .contracts import canonical_json,content_digest,load_json,MAX_WIRE_BYTES,validate_contract
from . import graph_learning_fixture as fixture

PUBLIC_FORMAT="ares.synthetic.graph_learning.trace/1"
PRIVATE_FORMAT="ares.synthetic.graph_learning.owner_trace/1"
ENVELOPE_FORMAT="ares.synthetic.graph_learning.owner_envelope/1"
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
    for k in ("estimated_max_cost","actual_cost"):
        v=entry.get(k)
        out[k]=None if v is None else validate_contract("Money",v)
    if entry["state"]=="settled":
        need(out["actual_input_tokens"] is not None and out["actual_output_tokens"] is not None
             and out["actual_cost"] is not None,"learning.graph.trace_accounting")
    return out

def seal_owner(public,private,key,fingerprint):
    """Graph-profile-specific authenticated encryption: never relabel K07."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    body=canonical_json(private)
    need(len(body)<=_LIMIT,"learning.graph.trace_capacity")
    header={"format":ENVELOPE_FORMAT,"profile":fixture.PROFILE,"run_id":public["run_id"],
            "manifest_digest":public["manifest_digest"],"algorithm":"RSA-3072-OAEP-SHA256+AES-256-GCM",
            "recipient_sha256":fingerprint,"public_digest":content_digest(public)}
    session=AESGCM.generate_key(bit_length=256);nonce=os.urandom(12)
    wrapped=key.encrypt(session,padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=None))
    cipher=AESGCM(session).encrypt(nonce,body,canonical_json(header));enc=lambda v:base64.b64encode(v).decode("ascii")
    return {"header":header,"wrapped_key":enc(wrapped),"nonce":enc(nonce),"ciphertext":enc(cipher)}


class GraphLearningTrace:
    def __init__(self,root,*,run_id,manifest_digest,synthetic_authorized,
                 transport="local-script-not-a-model",recipient=None,fingerprint=None,
                 task_call_limit=fixture.TASK_CALL_LIMIT,global_call_limit=fixture.GLOBAL_CALL_LIMIT):
        need(synthetic_authorized is True,"learning.graph.trace_auth")
        need(transport in ("local-script-not-a-model","http-loopback-test","authorized-http-research"))
        self.root=Path(root);self.run_id=run_id;self.manifest_digest=manifest_digest;self.transport=transport
        self._tasks={};self._private={};self._scope=None;self._latencies={};self._handoffs=0
        self.task_call_limit,self.global_call_limit=task_call_limit,global_call_limit
        need(type(task_call_limit)is int and type(global_call_limit)is int and 0<task_call_limit<=global_call_limit)
        self.key=None;self.fingerprint=fingerprint
        if transport!="local-script-not-a-model":
            from .research_trace import validate_recipient
            self.key=validate_recipient(recipient,fingerprint)
        else:need(recipient is None and fingerprint is None,"learning.graph.trace_recipient")

    def record_latency(self,call_id,milliseconds):
        need(type(milliseconds)is int and milliseconds>=0)
        need(call_id not in self._latencies or self._latencies[call_id]==milliseconds)
        self._latencies[call_id]=milliseconds

    def handoffs(self,count):
        need(type(count)is int and self._handoffs<=count<=self.global_call_limit,"learning.graph.trace_accounting")
        self._handoffs=count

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
        ledger=workflow.reconcile(tid)["calls"];need(len(ledger)<=self.task_call_limit)
        rows=[];private=[]
        for c in ledger:
            cid=c["call_id"];entry=gateway.get(cid)
            need(entry is not None and entry["scope"]==owner.scope and entry["state"]==c["state"] and entry["state"] in _CALL_STATES)
            row={"call_id":cid,"state":entry["state"],**_usage(entry),"action":None,"receipt":"unverified"}
            if cid in self._latencies:row["provider_ms"]=self._latencies[cid]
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
        previous=self._tasks.get(tid)
        if previous is not None:
            need(previous["role"]==role and previous["kind"]==domain.task_type)
            current={r["call_id"]:r for r in ordered}
            for r in previous["turns"]:
                now=current.get(r["call_id"]);need(now is not None,"learning.graph.trace_lost_call")
                if r["state"]=="settled":
                    need(now["state"]=="settled" and now.get("decision_digest")==r.get("decision_digest")
                         and now["actual_input_tokens"]==r["actual_input_tokens"]
                         and now["actual_output_tokens"]==r["actual_output_tokens"],"learning.graph.trace_settlement_changed")
                if r["receipt"] in ("success","rejected"):
                    need(all(now.get(k)==v for k,v in r.items()),"learning.graph.trace_effect_changed")
            if previous["result_refs"]:need(previous["result_refs"]==result["result_refs"])
            if previous["evidence_refs"]:need(previous["evidence_refs"]==result["evidence_refs"])
        self._tasks[tid]=result;self._private[tid]=private
        need(len(self._tasks)<=fixture.MAX_TASKS)
        self.snapshot()
        return deepcopy(result)

    def snapshot(self,*,outcome=None):
        tasks=list(self._tasks.values())
        rows=sum(t["ledger_rows"] for t in tasks);need(rows<=self.global_call_limit)
        unsettled=sum(t["unsettled"] for t in tasks)
        turns=[r for task in tasks for r in task["turns"]]
        actual=[r["actual_cost"] for r in turns if r["state"]=="settled"]
        pending=[r["estimated_max_cost"]for r in turns if r["state"]not in("settled","released")and r["estimated_max_cost"]is not None]
        currencies={x["currency"]for x in actual+pending}
        need(len(currencies)<=1,"learning.graph.trace_currency")
        with localcontext() as ctx:
            ctx.prec=100
            subtotal=sum((Decimal(x["amount"])for x in actual),Decimal(0))
            reservation=sum((Decimal(x["amount"])for x in pending),Decimal(0))
        complete=outcome=="complete" and unsettled==0
        public={"format":PUBLIC_FORMAT,"profile":fixture.PROFILE,"run_id":self.run_id,"manifest_digest":self.manifest_digest,
                 "scope":self._scope,"transport":self.transport,
                "external_model_calls":self._handoffs if self.transport=="authorized-http-research" else 0,
                "provider_handoffs":self._handoffs,"tasks":tasks,
                 "ledger_rows":rows,"accounting_complete":complete,"captured_accounting_complete":unsettled==0,"unsettled":unsettled,
                "known_settled_input_tokens":sum(t["known_actual_input_tokens"]for t in tasks),
                "known_settled_output_tokens":sum(t["known_actual_output_tokens"]for t in tasks),
                "actual_input_tokens":sum(t["known_actual_input_tokens"]for t in tasks)if complete else None,
                "actual_output_tokens":sum(t["known_actual_output_tokens"]for t in tasks)if complete else None,
                "cost":{"currency":next(iter(currencies),None),"known_settled_subtotal":format(subtotal,"f"),
                        "confirmed_cost":format(subtotal,"f")if complete else None,
                        "outstanding_reserved_cost":format(reservation,"f")},
                "outcome":outcome}
        private={"format":PRIVATE_FORMAT,"public_digest":content_digest(public),"run_id":self.run_id,
                 "manifest_digest":self.manifest_digest,"authorized_synthetic_native_hypotheses":self._private}
        if self.key is None:
            atomic_private(self.root/"trace-owner-private.json",private)
        else:
            atomic_private(self.root/"trace-owner.enc.json",seal_owner(public,private,self.key,self.fingerprint),MAX_WIRE_BYTES)
        atomic_private(self.root/"trace-public.json",public)
        return public
