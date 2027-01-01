"""One exact owner-reviewed K20 corpus through actual coordinated HTTP research.

The callable is a trusted composition root, not a public route/credential API.
The same preregistered source/controls and independent owner/Rust gates as the
script acceptance are used; no local peer is constructed by this module.
A separate local HTTP fixture may test transport; it proves no live model
quality. No restart or retry of an uncertain directory/case.
"""
from __future__ import annotations
from contextlib import ExitStack,contextmanager
from copy import deepcopy
from datetime import timedelta,datetime
from pathlib import Path
from uuid import uuid4
import os

from . import learning_acceptance as k
from . import diverse_chain_learning as chain
from . import diverse_chain_fixture as f
from .contracts import content_digest,digest_bytes
from .coordinated_chain_admission import (ChainManualAdmission,ROLE_ORDER,ROLE_BY_NAME,
    prepare_owner_manifest,verify_domain_role,need)
from .coordinated_chain_trace import ChainTrace
from .coordinated_chain_http import CoordinatedChainProvider,ChainAuxBridge
from .coordinated_research import DOMAINS,_id
from .domains import demo_scope
from .engine import AgentEngine
from .f07_pilot import RustRuntime,runtime_binary
from .gateway import ModelGateway,RoutePolicy
from .knowledge_pilot import _Policy
from .orchestration import LocalWorkflow
from .research_reconcile import TaskPlan
from .temporal_adapter import ActivityBackend,Binding
from ._f04 import timestamp

REPORT="ares.synthetic.coordinated-chain.report/1"
PROVIDER="k20-coordinated-http"

def source_digest():
    """Content identity of actual executing package source/migrations/catalog JSON.

    No env, untracked state, databases, logs, secrets or compiled cache. The
    separate admitted runtime SHA-256 binds the actual native executable.
    """
    root=Path(__file__).resolve().parent;items=[]
    for p in sorted(root.rglob('*')):
        if p.suffix not in {'.py','.sql','.json'} or '__pycache__'in p.parts:continue
        need(p.is_file()and not p.is_symlink(),"source_identity")
        items.append({"path":p.relative_to(root).as_posix(),"sha256":digest_bytes(p.read_bytes())})
    need(bool(items),"source_identity");return content_digest(items)

def prepare_http_manifest(route,binary):
    """No credentials/readback dispatch. Return private owner-only manifest."""
    b=runtime_binary(binary);need(b is not None and b.is_file()and os.access(b,os.X_OK),"runtime_identity")
    return prepare_owner_manifest(route,digest_bytes(b.read_bytes()),source_digest())

class _Host(chain.Host):
    def __init__(self,root,binary,report,stack,admission,*,external_execution_authorized):
        self.admission=admission;self.route_config=admission.route;self.manifest=admission.manifest()["owner_corpus"]
        self._external=external_execution_authorized;self.trace=None;self._role_grants={};self._role_tasks={};self.typed_steps={}
        def forbidden_script(_):raise RuntimeError("coordinated.chain.script_forbidden")
        # Reuse only the existing owner/domain orchestration and exact K20
        # fixture semantics. The base transport constructor is overridden and
        # this unreachable callback explicitly forbids a scripted local port.
        k._Host.__init__(self,root,binary,report,stack,peer_decide=forbidden_script,formats=chain.FORMATS,gate_factory=chain.Gate)

    def make_runtime(self,binary):return RustRuntime(binary,isolated_environment=True)
    def configure_transport(self,forbidden_script,formats,extra_protected_markers):
        self.provider=CoordinatedChainProvider(self.admission,self.material,self.root/'owner-manifest.json',
                                                external_execution_authorized=self._external)
        c=self.provider.config
        self.gateway=ModelGateway(self.state,self.scheduler,providers={PROVIDER:self.provider},context_access=self.provider.access,
                    lease_seconds=int(c.timeout_seconds)+20,platform_admin=True)
        for dim,key in (("provider",PROVIDER),("tenant",self.scope["tenant_id"]),("payer",c.payer)):
            self.gateway.set_limits(dim,key,self.route_config.limits())
        self.workflow=LocalWorkflow(self.state,self.scheduler,self.gateway)

    def transport_count(self):return self.provider.attempts
    def set_transport_disabled(self,value):
        # Exactly one source; provider is permanently disabled before the
        # runtime-only replay/repeat. No re-enable, even on error.
        if value:self.provider.disable()
    def case_budget(self):return self.route_config.limits()
    def stage_budget(self):return self.route_config.stage_limits()
    def start_case_deadline(self):
        self.provider.case_clock.check()
        return timestamp(self.gateway.clock()+timedelta(seconds=self.provider.case_clock.remaining()))
    def bind_case_origin(self,feedback,source,deadline):
        cid=_id('case',feedback);self.trace=ChainTrace(self.root,self.admission,run_id=self.report["run_id"],case_id=cid)
        self.provider.bind_origin(feedback,source,deadline,self.trace)
        self.report["case_id"]=cid;self.record()
    def repeat_call_field(self):return "repeat_http_handoff_attempts"
    def record(self):
        self.report["observed_http_handoff_attempts"]=self.provider.attempts
        self.report["possible_http_handoffs"]=self.provider.handoffs() if self.provider.binding is not None else 0
        if self.route_config.transport=="authorized-http-research":self.report["observed_external_handoff_attempts"]=self.provider.attempts
        k._save(self.root/"report.json",self.report)
    def route(self,domain,*,aux=False,role=None):
        name=role if aux else domain;spec=ROLE_BY_NAME.get(name)
        need(spec is not None and spec.domain==domain and spec.stage is not aux,"role_route")
        c=self.provider.config
        return self.gateway.install_route(RoutePolicy(k.uid(),domain,PROVIDER,c.model,c.route_kind,c.payer,("synthetic",),
                  self.route_config.role_limits(name),customer_authorized=self.route_config.customer_authorized))
    def _register(self,name,d,tid,route):
        task=self.state.get_task(tid);verify_domain_role(name,d,task)
        tref={"scope":self.scope,"kind":"task","id":tid}
        binding=self.provider._role_binding(name,d,task,route)
        need(tid not in self._role_grants,"role_duplicate")
        self._role_grants[tid]=content_digest(binding);self._role_tasks[tid]=name
        def authorized(actual):return self._role_grants.get(tid)==content_digest(actual)
        self.provider.register_role(name,d,tref,route,authorize_role=authorized);return tref

    def task_report(self,task_id,domain,kind):
        t=self.state.get_task(task_id);cp=self.state.get_checkpoint(task_id);name=self._role_tasks[task_id]
        calls=self.workflow.reconcile(task_id)["calls"];usage=[self.gateway.get(x["call_id"])for x in calls]
        need(all(x is not None for x in usage)and name in self.trace._shards,"accounting")
        shard=self.trace._shards[name]["task"];settled=[x for x in usage if x["state"]=="settled"]
        result={"role":name,"task_id":task_id,"domain":domain,"kind":kind,"state":t["state"],"ledger_rows":len(calls),
            "settled":len(settled),"released":sum(x["state"]=="released"for x in usage),
            "known_input_tokens":sum(x["actual_input_tokens"]for x in settled),"known_output_tokens":sum(x["actual_output_tokens"]for x in settled),
            "reservation_input_tokens":sum(x["reserved_input_tokens"]for x in usage),"reservation_output_tokens":sum(x["reserved_output_tokens"]for x in usage),
            "open_or_unknown":sum(x["state"]not in {"settled","released"}for x in usage),"pending_effects":len(self.state.list_pending_effects(task_id)),
            "model_decisions":cp["checkpoint"]["model_calls"]if cp else None,"tool_calls":cp["checkpoint"]["tool_calls"]if cp else None}
        self.report["tasks"].append(result);self.record()
        need(t["state"]=="SUCCEEDED"and result["pending_effects"]==result["open_or_unknown"]==result["released"]==0 and
             result["ledger_rows"]==result["settled"]==result["model_decisions"]>0 and shard["state"]=="SUCCEEDED" and
             {r["call_id"]for r in shard["turns"]}=={x["call_id"]for x in calls},"task_not_verified")
        return t,result

    def after_owner_release(self,task_id,pin):
        # Exact independent K01 publication receipt, not model text or a
        # tool's assertion. K18 stage hooks call this only after acceptance.
        name=self._role_tasks[task_id];role=ROLE_BY_NAME[name];task=self.state.get_task(task_id)
        receipt=self.reader.release_receipt(pin);record=self.reader.read(pin)
        need(task["state"]=="SUCCEEDED"and not self.state.list_pending_effects(task_id)and
             pin["domain"]==role.domain and record["ref"]==pin and receipt["passed"]is True and
             receipt["candidate_digest"]==pin["digest"] and all(x is True for x in receipt["checks"].values()),"owner_release")
        self.trace.record_owner_acceptance(name,content_digest(receipt));self.record()

    def aux(self,d,feedback,*,reuse=False):
        need(not reuse and self.trace is not None and len(self._role_tasks)<len(ROLE_ORDER),"aux_scope")
        name=ROLE_ORDER[len(self._role_tasks)];spec=ROLE_BY_NAME[name];n=d.descriptor.domain_id
        need(not spec.stage and spec.domain==n,"aux_role");self.aux_total+=1
        plan=TaskPlan.for_domain(d);route=self.route(n,aux=True,role=name)
        task=self.state.create_task(k.uid(),owner_domain=n,kind=plan.kind,input_refs=list(plan.input_refs),
                 goal_criteria=plan.goal_criteria,trigger_ref=feedback,operation_id=k.uid())
        need(d._bound(task),"aux_binding");tid=task["task_id"]
        task=self.state.transition_task(tid,"READY",expected_revision=task["revision"],operation_id=k.uid())
        tref=self._register(name,d,tid,route);wid=k.uid();worker=self.store.session(self.scope,wid,roles=("worker","domain"),domain=n)
        self.material.authorize_task(tref,route,n,synthetic_authorized=True,research_id=feedback["entity"]["id"],available_until=self.case_deadline)
        host=self
        class AuxPolicy(_Policy):
            def authorize(self,**kwargs):
                return super().authorize(**kwargs) if (timestamp(host.gateway.clock())<host.case_deadline and
                    host._role_grants.get(tid) is not None) else None
        policy=AuxPolicy(tref,wid,self.state.principal_id,route,d);limits=self.route_config.engine_limits(name);a=self.route_config.admission
        def engine_for(t,admission):
            need(t["task_id"]==tid and d._bound(t),"aux_binding")
            bridge=ChainAuxBridge(self.workflow,self.material,d,admission,route,self.provider,policy=policy,
                                  max_input_tokens=a.input_tokens,max_output_tokens=a.output_tokens)
            return AgentEngine(worker,d,bridge,policy=policy,limits=limits)
        @contextmanager
        def bind(r):
            remaining=int((datetime.fromisoformat(self.case_deadline.replace("Z","+00:00"))-self.gateway.clock()).total_seconds())
            need(r==tref and remaining>0,"aux_scope");yield Binding(self.workflow,engine_for,wid,ttl_seconds=max(1,remaining))
        backend=ActivityBackend(bind)
        # Budget-derived scheduling bound, not a guessed learning call count.
        for i in range(limits.max_model_calls+limits.max_tool_calls+8):
            o=backend.observe(tref)
            if o["state"]=="READY"and i==0:
                backend.admit({"task_ref":tref,"revision":o["revision"],"attempt_id":k.uid(),"operation_id":k.uid()})
            elif o["runnable"]:
                need(backend.tick({"task_ref":tref,"revision":o["revision"],"epoch":o["epoch"],"attempt_id":o["attempt_id"],"operation_id":k.uid()})=="completed","aux_uncertain")
            else:break
            self.trace.capture(name,self.state,self.material,d,tref,route,self.workflow,self.gateway)
        self.trace.capture(name,self.state,self.material,d,tref,route,self.workflow,self.gateway)
        self.material.revoke_task(tid)
        t,_=self.task_report(tid,n,plan.kind);return t

    def stage(self,cid,name,d,*,upstream=None,required=(),parent_recheck=None):
        self.stage_grants[(cid,name)]=content_digest({"owner":"owner."+name,"plan":self.co._owner_plan(d,name),"upstream":upstream})
        start=self.co.prepare_stage(cid,name,self.owners[name],d,required_capabilities=required,criterion_ref=d.task_inputs[-1]if upstream else None,
                                    parent_recheck=parent_recheck)
        stage=start["stages"][name];tid=stage["task_id"]
        with self.co.journal.tx()as db:_,s=self.co._stage(db,cid,name)
        self._register(name,d,tid,s["route_ref"]);limits=self.route_config.engine_limits(name)
        for _ in range(limits.max_model_calls+limits.max_tool_calls+8):
            out=self.co.step(cid,name,d);stage=out["stages"][name]
            if stage["task_state"]not in ("READY","RUNNING","VALIDATING","VALIDATED")or stage["phase"]=="uncertain_activity":break
        task,result=self.task_report(tid,name,d.descriptor.task_types[0]);need(stage["phase"]=="awaiting_owner_release","stage_not_verified")
        return task


def run_http_chain(binary,directory,admission,*,external_execution_authorized=False):
    """External use requires exact reviewed manifest + separate explicit opt-in.

    The default supports only literal localhost HTTP and no silent fallback.
    The caller must verify its own provider account/shared rate lease and keep
    the recipient private key outside this process. The library never reads a
    private decryption key. No resume of a prior run directory.
    """
    need(type(admission)is ChainManualAdmission and type(external_execution_authorized)is bool and
         external_execution_authorized is (admission.route.transport=="authorized-http-research"),"execution_authorization")
    b=runtime_binary(binary);need(b is not None and b.is_file() and os.access(b,os.X_OK),"runtime_identity")
    need(digest_bytes(b.read_bytes())==admission.runtime_sha256 and source_digest()==admission.source_tree_digest,"source_identity")
    manifest=admission.manifest();root=Path(directory).resolve();root.mkdir(mode=0o700,parents=False,exist_ok=False)
    k._save(root/'owner-manifest.json',manifest);s=f.PlainKV()
    report={"format":REPORT,**admission.public_identity(),"run_id":str(uuid4()),"status":"started",
            "initial_subject_registry_publications":None,"external_model_calls":None if external_execution_authorized else 0,
            "external_provider_completed_verified_case":False,"live_autonomous_proof":False,"tasks":[],"authored_assets":[],"reused_assets":[],
            "owner_source_contracts":[],"cases":[{"source":s.source,"codec":"plain-kv-graph","status":"not_run","activated":False}],
            "graph":{"status":"not_run"},"chain":{"status":"not_run"},"observed_http_handoff_attempts":0,"possible_http_handoffs":0}
    k._save(root/'report.json',report)
    with ExitStack()as stack:
        host=None
        try:
            host=_Host(root,b,report,stack,admission,external_execution_authorized=external_execution_authorized)
            host.case(s)
            need(tuple(host._role_tasks.values())==ROLE_ORDER and tuple(host.trace._accepted)==ROLE_ORDER and
                 len(report["tasks"])==18 and report["cases"][0]["status"]=="complete" and host.provider._disabled,"final_lifecycle")
            proof=content_digest({"case":report["cases"][0],"graph":report["graph"],"chain":report["chain"],
                                  "role_gate_receipts":host.trace._accepted,"authored_assets":report["authored_assets"]})
            index=host.trace.finalize("complete",final_owner_proof_digest=proof)
            usage=index["usage"];need(usage["accounting_complete"]and usage["unsettled_rows"]==usage["released_rows"]==0 and
                usage["ledger_rows"]==usage["settled_rows"]==host.provider.attempts==host.provider.handoffs(),"final_accounting")
            report.update(status="complete",all_call_rows_settled=True,trace_index_digest=content_digest(index),
                          usage=usage,final_owner_proof_digest=proof,external_provider_completed_verified_case=external_execution_authorized)
            host.record();return deepcopy(report)
        except BaseException:
            report.update(status="stopped",reconciliation_required=True,external_provider_completed_verified_case=False)
            if host is not None:
                host.provider.disable()
                try:
                    if host.trace is not None and host.trace._status=="running":
                        index=host.trace.finalize("stopped");report["trace_index_digest"]=content_digest(index);report["usage"]=index["usage"]
                except Exception:report["trace_status"]="trace.unavailable"
                if "usage"not in report:report["usage"]={"accounting_complete":False,"actual_input_tokens":None,"actual_output_tokens":None,"confirmed_cost":None}
                host.record()
            else:k._save(root/'report.json',report)
            raise
