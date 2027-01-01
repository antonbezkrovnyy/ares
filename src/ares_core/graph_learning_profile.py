"""Separate bounded K19 Parser graph learning acceptance, local script only.

The empty subject registry learns reusable atoms/frame and a source graph from
authorized teaching. Independent blind checks are terminal and never feed the
peer. A separately approved fixed downstream contract permits actual native
admission and K06 replay without claiming downstream learning. Unsupported
Base64 is an independent abstention task. No external model or credentials.
"""
from __future__ import annotations
import argparse
from contextlib import ExitStack
from copy import deepcopy
from datetime import timedelta
from dataclasses import asdict
from pathlib import Path
from uuid import uuid4
from ._f04 import timestamp
from .contracts import canonical_json,content_digest,digest_bytes
from .domains import demo_scope,validate_rules
from .domains.rules import RuleSet,ref,parser_shape
from .domains.validation import semantic_lineage
from .domains.parser_graph import COMPONENT_FORMAT,GRAPH_FORMAT,parser_graph_limits
from .knowledge_registry import KnowledgeRegistry,to_version_ref
from .parser_component_research import ComponentResearchDomain,publish_component_terminal
from .parser_component_controls import evaluate_component,component_publication_gate
from .parser_graph_research import GraphParserResearchDomain,publish_graph_terminal
from .parser_graph_controls import evaluate_graph_family,graph_publication_gate
from .parser_graph_knowledge import graph_candidate_closure
from .bundle_registry import BundleRegistry
from .f07_pilot import RustRuntime,runtime_binary
from .runtime_flow import RuntimeFlow
from .research_reconcile import ResearchReconciler,TaskPlan
from .research_material import ResearchMaterial
from .gateway import Limits,ModelGateway,RoutePolicy
from .research_gateway import ResearchBridge,ResearchScriptProvider
from .scheduler import Scheduler
from .orchestration import LocalWorkflow
from .engine import AgentEngine
from .engine_types import Limits as EngineLimits
from .knowledge_pilot import _Policy
from .state import SQLiteStateStore
from . import graph_learning_fixture as f
from .graph_learning_trace import GraphLearningTrace,atomic_private
from .graph_learning_mock import decide as local_peer
from .graph_learning_admission import GraphManualAdmission

REPORT="ares.synthetic.graph_learning.report/1"
CASE_SECONDS=1800  # explicit fixture admission, not production throughput/latency
MAX_INPUT=65536
MAX_OUTPUT=2048
ROUTE=Limits(1,f.TASK_CALL_LIMIT,f.TASK_CALL_LIMIT*MAX_INPUT,f.TASK_CALL_LIMIT*MAX_OUTPUT,{"currency":"USD","amount":"0"})
GLOBAL=Limits(1,f.GLOBAL_CALL_LIMIT,f.GLOBAL_CALL_LIMIT*MAX_INPUT,f.GLOBAL_CALL_LIMIT*MAX_OUTPUT,{"currency":"USD","amount":"0"})
class GraphLearningError(ValueError):pass
def need(ok,reason):
    if not ok:raise GraphLearningError("learning.graph."+reason)
def uid():return str(uuid4())


class _Gate:
    def __init__(self,scope,manifest_digest,manifest):
        self.scope=scope;self.manifest_digest=manifest_digest
        self.trusted=[];self.teaching=[];self.prereq={}
        self.owner_cases=deepcopy(manifest["runtime_admission_controls"])

    def authorize_prerequisite(self,body,pin):
        # Separate operator review of fixed source mapping, never a model claim.
        need(body["manifest_digest"]==self.manifest_digest and body["contract"]==f.OWNER_CONTRACT
             and body["cases"]==self.owner_cases,"prerequisite_contract")
        self.prereq[body["owner"]]=(deepcopy(body),deepcopy(pin))

    def __call__(self,ctx):
        rec=ctx["candidate"];native=rec["content"];fmt=native["format"]
        if fmt==COMPONENT_FORMAT:
            return component_publication_gate(ctx,trusted_controls=self.trusted,trusted_teaching=self.teaching)
        if fmt==GRAPH_FORMAT:
            return graph_publication_gate(ctx,trusted_controls=self.trusted,trusted_teaching=self.teaching)
        checks=dict.fromkeys(("positive","negative","boundary","regression"),False)
        try:
            owner=rec["ref"]["domain"];plan,proof=self.prereq[owner]
            need(owner in ("normalization","taxonomy") and rec["ref"]["scope"]==self.scope
                 and rec["ref"]["kind"]=="rule"and rec["evidence"]==[proof]
                 and ctx["previous"] is None and not ctx["impacted"] and not ctx["peers"],"prerequisite_scope")
            need(ctx["evidence"]==[{"ref":proof,"content":plan}],"prerequisite_evidence")
            closure=ctx["dependency_closure"]
            parser,=[d for d in closure if d["ref"]["domain"]=="parser"and d["ref"]["kind"]=="rule"]
            p=parser["content"]
            defs=graph_candidate_closure(p,[r for r in closure if r["ref"]["kind"]=="component"],
                limits=parser_graph_limits(p),scope=self.scope)
            n=f.downstream(p);t=f.downstream(p,n)
            if owner=="normalization":
                need(native==n and rec["dependencies"]==[parser["ref"]],"prerequisite_native")
            else:
                normal,=[d for d in closure if d["ref"]["domain"]=="normalization"and d["ref"]["kind"]=="rule"]
                need(native==t and normal["content"]==n and rec["dependencies"]==[normal["ref"]],"prerequisite_native")
            actual=validate_rules(RuleSet([p],[n],[t],parser_components=defs),self.owner_cases)
            by_id={r["id"]:r["passed"]for r in actual["checks"]}
            for cat in ("positive","negative","boundary"):
                rows=[x for x in self.owner_cases if x["category"]==cat]
                checks[cat]=bool(rows)and all(by_id[x["id"]]for x in rows)
            checks["regression"]=actual["passed"] and actual["coverage_passed"]
        except (ValueError,KeyError,TypeError,RecursionError):
            checks["regression"]=False
        return {"passed":all(checks.values()),"validator":"learning.graph.prerequisite.v1","policy":"owner.preregistered.native.v1","checks":checks}


class _Host:
    def __init__(self,root,binary,manifest,report,stack,peer,manual=None):
        self.root,self.report,self.stack,self.manifest=root,report,stack,manifest
        self.manual=manual;self._roles={};self.clock=None;self.route=None
        self.scope=manifest["scope"];self.gate=_Gate(self.scope,report["manifest_digest"],manifest)
        self.k=KnowledgeRegistry(root/"knowledge.db",gate=self.gate);stack.callback(self.k.close)
        self.w={d:self.k.session(self.scope,"graph-study-writer."+d,roles=("researcher",),domain=d)for d in("parser","normalization","taxonomy")}
        self.pub={d:self.k.session(self.scope,"graph-study-publisher."+d,roles=("publisher",),domain=d)for d in self.w}
        self.reader=self.k.session(self.scope,"graph-study-audit",roles=("auditor",))
        need(self.reader.snapshot()==0,"initial_registry_nonempty")
        self.runtime=RustRuntime(binary);self.bundles=BundleRegistry(root/"bundles.db",self.runtime.gate)
        def evaluate(pin,raw,scope,source,oid):
            return self.runtime.evaluate(self.bundles.artifact(pin),[{"raw":raw,"scope":scope,"source":source,"observation_id":oid}])[0]
        self.flow=stack.enter_context(RuntimeFlow(root/"flow.db",root/"events",self.bundles.pin,evaluate))
        self.store=stack.enter_context(SQLiteStateStore(root/"state.db"))
        self.state=self.store.session(self.scope,uid(),roles=("owner",))
        self.reconcile=ResearchReconciler(self.state,self.flow);self.material=stack.enter_context(ResearchMaterial(root/"turns.db",self.scope))
        self.scheduler=Scheduler(self.state,{"research":1});self.calls=[];self.disabled=False
        # Synthetic unique heldout markers must never occur in the actual view.
        # This defensive guard does not transmit heldouts to the peer.
        protected_markers=("heldtoken","blindtoken","tag-heldout","heldframe","blindframe",
            "held-graph","blind-graph","gate-sensor","base-held","base-blind","repeat-graph-device")
        def check_projection(view):
            raw=canonical_json(view).decode()
            need(all(m not in raw for m in protected_markers),"protected_control_exposure")
        def peer_guard(view):
            need(not self.disabled and len(self.calls)<f.GLOBAL_CALL_LIMIT,"peer_dispatch")
            check_projection(view)
            self.calls.append(view["task_id"])
            return peer(view)
        if manual is None:
            self.trace=GraphLearningTrace(root,run_id=report["run_id"],manifest_digest=report["manifest_digest"],synthetic_authorized=True)
            self.provider=ResearchScriptProvider(self.material,peer_guard,supported_rule_formats=(COMPONENT_FORMAT,GRAPH_FORMAT))
            global_limit=GLOBAL;self.deadline_seconds=CASE_SECONDS
            self.task_calls=f.TASK_CALL_LIMIT;self.task_tools=f.TASK_TOOL_LIMIT
            self.input_tokens=MAX_INPUT;self.output_tokens=MAX_OUTPUT
            self.lease_seconds=60
        else:
            # The genuine measured K05 HTTP transport rechecks route, material,
            # deadline and shared rate at each actual handoff. No call here.
            from .experiment_admission import CaseClock
            from .study_route import _StudyHTTPProvider
            self.route=manual.route;self.clock=CaseClock(self.route.admission)
            a=self.route.admission
            self.task_calls=a.task_ceiling();self.task_tools=a.task_tool_ceiling()
            self.input_tokens=a.input_tokens;self.output_tokens=a.output_tokens
            self.trace=GraphLearningTrace(root,run_id=report["run_id"],manifest_digest=report["manifest_digest"],
                synthetic_authorized=True,transport=report["transport"],recipient=self.route.owner_public_key,
                fingerprint=self.route.owner_fingerprint,task_call_limit=self.task_calls,global_call_limit=a.calls)
            class GraphHTTPProvider(_StudyHTTPProvider):
                def _payload(provider,context,max_output):
                    # Both estimate and pre-send readback validate the actual
                    # synthetic projection. Owner ACLs are primary; markers are
                    # an additional fixture-specific egress assertion.
                    check_projection(context["view"])
                    return super()._payload(context,max_output)
            self.provider=GraphHTTPProvider(self.route,self.material,self.clock,self.trace)
            global_limit=self.route.limits();self.deadline_seconds=a.case_timeout_seconds
            self.lease_seconds=int(self.route.config.timeout_seconds)+20
        self.provider_name="graph-study-local" if manual is None else "graph-study-http"
        self.gateway=ModelGateway(self.state,self.scheduler,providers={self.provider_name:self.provider},
                                  context_access=self.provider.access,lease_seconds=self.lease_seconds,platform_admin=True)
        for dim,key in (("provider",self.provider_name),("tenant",self.scope["tenant_id"]),("payer",self.provider.config.payer)):
            self.gateway.set_limits(dim,key,global_limit)
        self.workflow=LocalWorkflow(self.state,self.scheduler,self.gateway)
        self.deadline=timestamp(self.gateway.clock()+timedelta(seconds=self.deadline_seconds))

    def _handoffs(self):
        return len(self.calls) if self.manual is None else self.provider.attempts

    def save(self):
        self.report["script_decisions"]=len(self.calls) if self.manual is None else None
        if self.manual is not None:
            self.report["provider_handoffs"]=self.provider.attempts
            self.report["external_model_calls"]=self.provider.attempts if self.report["transport"]=="authorized-http-research" else 0
            self.trace.handoffs(self.provider.attempts)
        atomic_private(self.root/"report-public.json",self.report)

    def capture(self,domain,task_ref,route_ref):
        # Narrow _StudyBridge host hook, records each verified prefix before
        # the next F04 dispatch; an owner trace failure blocks new dispatch.
        if self.manual is not None:self.trace.handoffs(self.provider.attempts)
        return self.trace.capture(self.state,self.material,domain,task_ref,route_ref,self.workflow,self.gateway,
                                  role=self._roles[task_ref["id"]])

    def domain(self,d):
        self.stack.callback(d.close);self.gate.trusted.append(d.controls_ref);self.gate.teaching.append(d.teaching_ref)
        return d

    def run_task(self,d,role,*,feedback=None,bound=False,reuse=False):
        need(timestamp(self.gateway.clock())<self.deadline,"deadline")
        if self.clock is not None:self.clock.check()
        plan=TaskPlan.for_domain(d)
        if bound:
            need(feedback is not None and role=="graph","feedback_scope")
            t=self.reconcile.related_task(feedback["entity"]["id"],"parser",plan)
        else:
            t=self.state.create_task(uid(),owner_domain="parser",kind=plan.kind,operation_id=uid(),
                                     input_refs=list(plan.input_refs),goal_criteria=plan.goal_criteria,
                                     **({"trigger_ref":feedback} if feedback is not None else {}))
        need(d._bound(t),"owner_task_binding")
        tid=t["task_id"];t=self.state.transition_task(tid,"READY",expected_revision=t["revision"],operation_id=uid())
        p=self.provider.config
        limits=ROUTE if self.manual is None else self.route.limits(self.task_calls)
        route=self.gateway.install_route(RoutePolicy(uid(),"parser",self.provider_name,p.model,p.route_kind,p.payer,
            ("synthetic",),limits,customer_authorized=False if self.manual is None else self.route.customer_authorized))
        tref={"scope":self.scope,"kind":"task","id":tid};self._roles[tid]=role
        self.material.authorize_task(tref,route,"parser",synthetic_authorized=True,available_until=self.deadline)
        wid=uid();worker=self.store.session(self.scope,wid,roles=("worker","domain"),domain="parser")
        class Policy(_Policy):
            def authorize(self,**kwargs):
                if reuse and kwargs.get("action")=="model.call":return None
                return super().authorize(**kwargs)
        policy=Policy(tref,wid,self.state.principal_id,route,d)
        ttl=300 if self.clock is None else int(self.clock.remaining())+150
        admission=self.scheduler.start(tid,uid(),expected_revision=t["revision"],operation_id=uid(),ttl_seconds=ttl,executor_id=wid)
        if self.manual is None:
            bridge=ResearchBridge(self.workflow,self.material,d,admission,route,self.provider,policy=policy,
                                  max_input_tokens=self.input_tokens,max_output_tokens=self.output_tokens)
            engine_limits=EngineLimits(max_model_calls=self.task_calls,max_tool_calls=self.task_tools,context_results=self.task_tools)
        else:
            from .study_route import _StudyBridge
            bridge=_StudyBridge(self.workflow,self.material,d,admission,route,self.provider,policy=policy,
                                max_input_tokens=self.input_tokens,max_output_tokens=self.output_tokens,host=self)
            from .experiment_admission import CONTEXT_RESULT_LIMIT
            engine_limits=EngineLimits(max_model_calls=self.task_calls,max_tool_calls=self.task_tools,
                context_results=min(max(1,self.task_tools),CONTEXT_RESULT_LIMIT),
                max_corrections=self.route.admission.finish_corrections)
        previous=self._handoffs()
        if reuse:self.disabled=True
        try:
            result=self.workflow.run_engine(AgentEngine(worker,d,bridge,policy=policy,limits=engine_limits),
                tid,admission,max_steps=max(1,self.task_calls+self.task_tools))
        finally:
            self.disabled=False
            trajectory=self.capture(d,tref,route)
            self.report["tasks"].append({k:trajectory[k]for k in ("task_id","role","kind","state","ledger_rows","settled","unsettled","released",
                "known_actual_input_tokens","known_actual_output_tokens","known_reserved_input_tokens","known_reserved_output_tokens")})
            self.save()
        need(trajectory["unsettled"]==0 and self._handoffs()-previous==trajectory["settled"],"accounting_incomplete")
        if self.manual is None:need(trajectory["settled"]==trajectory["ledger_rows"],"accounting_incomplete")
        if reuse:need(result.model_calls==result.tool_calls==trajectory["ledger_rows"]==0,"reuse_model_call")
        return self.state.get_task(tid),trajectory

    def _terminal(self,d,t):
        need(t["state"]=="SUCCEEDED"and len(t["result_refs"])==1 and t.get("evidence_refs"),"owner_terminal")
        pin,body=d._terminal_definition(t,t["result_refs"][0]);proof=d.validate(t,t["result_refs"][0])
        need(proof.passed and list(proof.evidence_refs)==t["evidence_refs"],"owner_proof")
        return pin,body

    def component(self,spec,role,*,children,child_pins,feedback):
        docs=f.bind_component_docs(self.scope,spec,children);target=spec["target"]
        def make():
            return self.domain(ComponentResearchDomain(self.w["parser"],component_id=target["id"],component_version=target["version"],
                component_kind=target["kind"],purpose=spec["purpose"],limits=f.LIMITS,training=docs["training"],controls=docs["controls"],
                state_path=self.root/("component-"+role+".db"),child_refs=child_pins,model_catalog_refs=child_pins,synthetic_authorized=True))
        d=make();t,trace=self.run_task(d,role,feedback=feedback)
        _,body=self._terminal(d,t)
        records=[self.reader.read(p) for p in child_pins]
        blind=evaluate_component(body,docs["blind"],records=records,limits=f.LIMITS,scope=self.scope)
        need(blind["passed"],"component_blind")
        release=publish_component_terminal(self.state,d,self.w["parser"],self.pub["parser"],t["task_id"],
            authorize=lambda task,pin,proof:task["task_id"]==t["task_id"]and proof in task["evidence_refs"],expected_head=d.expected_head)
        pin=release["registry_ref"];need(not release["reused"] and self.reader.release_receipt(pin)["passed"],"component_release")
        item={"role":role,"task_id":t["task_id"],"release_ref":pin,"native_ref":ref(body),
              "blind_digest":content_digest(docs["blind"]),"blind_checked":len(blind["rows"]),"blind_passed":True,"release_gate_passed":True}
        self.report["authored_components"].append(item);self.save()
        if role=="frame":
            again=make();rt,_=self.run_task(again,"repeat_component",feedback=feedback,reuse=True)
            rp,_=self._terminal(again,rt)
            need(rp==pin and rt["result_refs"][0]==to_version_ref(pin,published=True),"component_exact_reuse")
            self.report["component_reuse"]={"task_id":rt["task_id"],"release_ref":pin,"model_calls":0,"tool_calls":0}
        return pin,body

    def _graph_domain(self,params,child_pins,*,unsupported=False):
        doc=params["training"];target=doc["target"]
        return self.domain(GraphParserResearchDomain(self.w["parser"],rule_id=target["id"],rule_version=target["version"],
            source=target["source"],purpose=params.get("purpose","Interpret CEF envelope, its lexical frame prefix, KV and nested JSON measurement; preserve exact captures."),
            limits=f.LIMITS,scan=f.SCAN,training=doc,controls=params["controls"],
            state_path=self.root/("unsupported-graph.db" if unsupported else "source-graph.db"),child_refs=child_pins,
            model_catalog_refs=child_pins,synthetic_authorized=True))

    def prerequisite(self,owner,body,deps):
        doc={"format":"ares.synthetic.graph_learning.prerequisite/1","owner":owner,"manifest_digest":self.report["manifest_digest"],
             "contract":deepcopy(f.OWNER_CONTRACT),"cases":deepcopy(self.manifest["runtime_admission_controls"])}
        writer=self.w[owner]
        proof=writer.record_evidence("prereq."+owner,kind="controls",content=doc,operation_id=uid())
        self.gate.authorize_prerequisite(doc,proof)
        pin=writer.stage(kind="rule",id=body["id"],version=body["version"],title=body["id"],
            description="Preregistered operator downstream contract; not learned",tags=["operator-prerequisite"],
            content=body,dependencies=deps,evidence=[proof],operation_id=uid())
        self.pub[owner].publish(pin,expected_head=None,operation_id=uid())
        gate=self.reader.release_receipt(pin);need(gate["passed"] and all(gate["checks"].values()),"prerequisite_gate")
        self.report["operator_prerequisites"].append({"owner":owner,"release_ref":pin,"controls_digest":content_digest(doc),
                                                     "release_gate_passed":True,"model_calls":0});self.save()
        return pin

    def _verify_event(self,flow,oid,expected,parser,normalizer,taxonomy):
        event=flow.history(self.scope,oid)[-1]["event"]
        need(event is not None and event["core"]==expected["core"]and event["modules"]==expected["modules"]and
             semantic_lineage(event)==expected["lineage"]and event["parser"]==ref(parser)
             and event["normalization"]==ref(normalizer)and event["taxonomy"]==ref(taxonomy),"exact_runtime_result")

    def supported(self):
        self.report["supported"]["status"]="starting";self.save()
        rules,base=f.sentinel(self.scope)
        need(base==self.manifest["runtime_structural_controls"],"sentinel_preregister")
        frozen=self.bundles.freeze_examples(self.scope,f.SOURCE,base);initial=self.bundles.admit(self.scope,f.SOURCE,rules,frozen)
        self.bundles.activate(self.scope,f.SOURCE,initial["bundle_id"],None,uid())
        raw=self.manifest["graph"]["training"]["cases"][0]["raw"]
        observed=self.flow.ingest(self.scope,f.SOURCE,uid(),0,raw)
        need(observed["outcome"]=="unknown_format","initial_known")
        signal,=self.reconcile.collect(f.SOURCE);feedback=signal["feedback_ref"]
        need(signal["status"]=="awaiting_plan" and self.reader.snapshot()==0,"initial_subject")
        observed_raw=self.reconcile.read_input(observed["observation_id"],1,
            authorize_material=lambda r:r["feedback_ref"]==feedback and r["source"]==f.SOURCE)
        need(observed_raw==raw,"input_binding")
        self.report["supported"].update(status="awaiting_graph_learning",initial_outcome="unknown_format",feedback_ref=feedback,structural_bundle=initial["bundle_id"]);self.save()
        children={};pins=[]
        for spec,role in zip(self.manifest["component_templates"],("tag","payload","frame")):
            pin,native=self.component(spec,role,children=children if role=="frame" else {},
                                      child_pins=pins if role=="frame" else [],feedback=feedback)
            children[role]=native;pins.append(pin)
        d=self._graph_domain(self.manifest["graph"],pins)
        task,trajectory=self.run_task(d,"graph",feedback=feedback,bound=True);_,parser=self._terminal(d,task)
        records=[self.reader.read(p)for p in pins]
        blind=evaluate_graph_family(parser,self.manifest["graph"]["blind"],records=records,scope=self.scope)
        need(blind["passed"],"graph_blind")
        out=publish_graph_terminal(self.state,d,self.w["parser"],self.pub["parser"],task["task_id"],
            authorize=lambda t,p,e:t["task_id"]==task["task_id"]and e in t["evidence_refs"],expected_head=d.expected_head)
        pp=out["registry_ref"]
        def exact(tid,candidate):
            need(tid==task["task_id"]and candidate==task["result_refs"][0]and self.reader.resolve_version(candidate)==pp,
                 "publication_binding")
            return self.reader.read(pp)["content"]
        self.reconcile.bind_publication(task["task_id"],self.w["parser"],pp,read_validated_rule=exact)
        self.report["supported"].update(graph_task=task["task_id"],graph_ref=pp,graph_blind_passed=True,
            graph_blind_digest=content_digest(self.manifest["graph"]["blind"]),graph_blind_rows=len(blind["rows"]),
            graph_gate_passed=True)
        again=self._graph_domain(self.manifest["graph"],pins)
        reuse,_=self.run_task(again,"repeat_graph",feedback=feedback,reuse=True);rp,_=self._terminal(again,reuse)
        need(rp==pp and reuse["result_refs"][0]==to_version_ref(pp,published=True),"graph_exact_reuse")
        self.report["graph_reuse"]={"task_id":reuse["task_id"],"release_ref":pp,"model_calls":0,"tool_calls":0}
        normalizer=f.downstream(parser);np=self.prerequisite("normalization",normalizer,[pp])
        taxonomy=f.downstream(parser,normalizer);tp=self.prerequisite("taxonomy",taxonomy,[np])
        suite=base+self.manifest["runtime_admission_controls"]+self.manifest["runtime_independent_full_suite"]
        dig=self.bundles.freeze_examples(self.scope,f.SOURCE,suite)
        assembly=self.reconcile.admit(self.reader,self.bundles,f.SOURCE,[tp],suite_digest=dig,previous_pin=initial)
        pin=assembly["pin"];gate=self.bundles.evidence(pin)["gate"]
        need(gate["passed"] and all(r["passed"]for r in gate["checks"]) and len(gate["checks"])==len(suite),
             "rust_gate")
        need(self.bundles.pin(self.scope,f.SOURCE)==initial and all(x in assembly["closure"]for x in pins+[pp,np,tp]),
             "exact_native_assembly")
        self.reconcile.activate(self.reader,self.bundles,pin,expected_bundle_id=initial["bundle_id"],operation_id=uid())
        before=self._handoffs()
        self.disabled=True
        try:
            replay=self.reconcile.replay(observed["observation_id"],1,pin=pin,operation_id=uid())
            need(replay["outcome"]=="complete"and replay["attempt"]==2,"replay")
            self._verify_event(self.flow,observed["observation_id"],f.complete(f.TEACHING[0]),parser,normalizer,taxonomy)
            with self.state.atomic()as db:ledger_before=db.execute("SELECT COUNT(*)FROM f04_call WHERE scope=?",(self.state.scope_key,)).fetchone()[0]
            readonly=BundleRegistry(self.root/"bundles.db",gate=None,mode="read_export")
            def check(pin,raw,scope,source,oid):
                return self.runtime.evaluate(readonly.artifact(pin),[{"raw":raw,"scope":scope,"source":source,"observation_id":oid}])[0]
            with RuntimeFlow(self.root/"flow.db",self.root/"events",readonly.pin,check)as flow:
                repeated=flow.ingest(self.scope,f.SOURCE,uid(),0,self.manifest["repeat"]["raw"])
                need(repeated["outcome"]=="complete","runtime_repeat")
                self._verify_event(flow,repeated["observation_id"],self.manifest["repeat"]["expected"],parser,normalizer,taxonomy)
                unknown=flow.ingest(self.scope,f.SOURCE,uid(),0,self.manifest["runtime_abstain_raw"])
                need(unknown["outcome"]=="unknown_format","runtime_abstain")
            feedback_unknown,=self.reconcile.collect(f.SOURCE)
            need(feedback_unknown["observation_id"]==unknown["observation_id"] and feedback_unknown["status"]=="awaiting_plan",
                 "runtime_feedback_abstain")
            with self.state.atomic()as db:ledger_after=db.execute("SELECT COUNT(*)FROM f04_call WHERE scope=?",(self.state.scope_key,)).fetchone()[0]
            need(before==self._handoffs()and ledger_before==ledger_after,"known_repeat_accounting")
            self.report["supported"].update(status="complete",admitted_bundle=pin["bundle_id"],suite_digest=dig,rust_gate_passed=True,
                rust_gate_rows=len(gate["checks"]),closure_refs=assembly["closure"],replay_outcome="complete",
                repeat_outcome="complete",repeat_model_calls=0,repeat_ledger_rows=0,unknown_outcome="unknown_format",
                unknown_feedback_status=feedback_unknown["status"],unknown_model_calls=0)
        finally:self.disabled=False
        self.save()

    def unsupported(self):
        self.report["unsupported"]["status"]="starting";self.save()
        spec=self.manifest["unsupported"];d=self._graph_domain(spec,[],unsupported=True)
        need(self.reader.head("rule",f.ABSTAIN_ID,domain="parser")is None,"unsupported_subject_not_empty")
        t,trajectory=self.run_task(d,"abstain")
        # Owner capability proof: the requested conversion is not admitted by
        # the native closed graph schema. This is bounded, not a universal
        # impossibility theorem for all potential future codecs.
        from .domains.parser_graph import graph_rule_shape
        unsupported_available=True
        try:
            graph_rule_shape({"format":GRAPH_FORMAT,"id":f.ABSTAIN_ID,"version":f.VERSION,"source":f.ABSTAIN_SOURCE,
                "capture_schema":f.VERSION,"codec":"component-graph","max_bytes":f.LIMITS.max_input_bytes,
                "execution_limits":f.limits_dict(f.LIMITS),"discriminators":{},"captures":[{"key":"reading","name":"reading","required":True}],
                "graph":{"layers":[{"id":"base64","source":{"kind":"raw"},"operation":{"kind":"base64"}},
                 {"id":"json","source":{"kind":"layer","layer":"base64","pointer":""},"operation":{"kind":"json","root":"object"}}],
                 "exports":[{"key":"reading","layer":"json","pointer":"/reading"}],"selectors":[],"unmapped":"allow"}},f.LIMITS)
        except ValueError:unsupported_available=False
        explicit=[r for r in trajectory["turns"]if r["action"]=="defer"and r.get("reason")in
                  ("unsupported_format","missing_dependency","insufficient_information")]
        need(not unsupported_available and t["state"]in("WAIT_INPUT","WAIT_DEPENDENCY","BLOCKED")and explicit and not t["result_refs"]
            and all(d.candidate_for_slot(t["task_id"],i)is None for i in range(8))
            and self.reader.head("rule",f.ABSTAIN_ID,domain="parser")is None,"verified_abstention")
        self.report["unsupported"].update(status="abstained",task_id=t["task_id"],reason=explicit[-1]["reason"],
            capability_proof_digest=content_digest({"capability":"base64","admitted":False,"blind":content_digest(spec["blind"])}),
            blind_digest=content_digest(spec["blind"]),candidate_published=False,activated=False)
        self.save()

def _run(binary,directory,*,manifest,peer,manual=None):
    binary=runtime_binary(binary);need(binary is not None and binary.is_file(),"rust_required")
    root=Path(directory).resolve();root.mkdir(mode=0o700,parents=False,exist_ok=False)
    md=content_digest(manifest);atomic_private(root/"manifest-owner-private.json",manifest)
    transport=("local-script-not-a-model" if manual is None else
               "http-loopback-test" if manual.route.config.route_kind=="customer_local" else "authorized-http-research")
    report={"format":REPORT,"profile":f.PROFILE,"run_id":uid(),"manifest_digest":md,"runtime_sha256":digest_bytes(binary.read_bytes()),
            "transport":transport,"external_model_calls":0,"live_autonomous_proof":False,
            "initial_subject_registry_publications":0,"state":"running","planned_cases":2,
            "admission":({"shared":asdict(GLOBAL),"per_task":asdict(ROUTE),"case_deadline_seconds":CASE_SECONDS,"max_tasks":f.MAX_TASKS}
                         if manual is None else deepcopy(manifest["manual_admission"])),
            "tasks":[],"authored_components":[],"operator_prerequisites":[],"supported":{"status":"not_run"},"unsupported":{"status":"not_run"}}
    atomic_private(root/"report-public.json",report)
    with ExitStack()as stack:
        host=_Host(root,binary,manifest,report,stack,peer,manual)
        try:
            host.supported();host.unsupported();host.disabled=True
            with host.state.atomic()as db:rows=db.execute("SELECT state FROM f04_call WHERE scope=?",(host.state.scope_key,)).fetchall()
            settled=sum(x[0]=="settled" for x in rows)
            need(host._handoffs()==settled and len(rows)==sum(t["ledger_rows"]for t in report["tasks"])
                 and all(x[0]in("settled","released")for x in rows),"final_accounting")
            need(len(report["authored_components"])==3 and report["supported"]["status"]=="complete"
                 and report["unsupported"]["status"]=="abstained","profile_incomplete")
            report.update(state="complete",completed_cases=2,ledger_rows=len(rows),all_settled=settled==len(rows),
                settled_rows=settled,released_rows=len(rows)-settled,accounting_complete=True,
                live_autonomous_proof=transport=="authorized-http-research")
            host.save();final=host.trace.snapshot(outcome="complete");report["trace_digest"]=content_digest(final)
            host.save();return deepcopy(report)
        except BaseException:
            report.update(state="stopped",completed_cases=sum(report[k]["status"]in("complete","abstained")for k in ("supported","unsupported")),
                          reconciliation_required=True,live_autonomous_proof=False)
            try:
                with host.state.atomic()as db:rows=db.execute("SELECT state FROM f04_call WHERE scope=?",(host.state.scope_key,)).fetchall()
                report["ledger_rows_so_far"]=len(rows);report["unsettled_rows_so_far"]=sum(x[0]not in("settled","released")for x in rows)
            except Exception:report["ledger_rows_so_far"]=None
            host.save()
            try:host.trace.snapshot(outcome="stopped")
            except Exception:report["trace_unavailable"]=True
            host.save();raise

def run(binary,directory,*,synthetic_authorized=False,peer=local_peer):
    need(synthetic_authorized is True and callable(peer),"explicit_synthetic_activation")
    return _run(binary,directory,manifest=f.preregister(demo_scope()),peer=peer)

def run_manual(binary,directory,admission,*,synthetic_activation_authorized=False):
    """Explicit opt-in route; no CLI, defaults, credential creation or fallback."""
    need(type(admission)is GraphManualAdmission and synthetic_activation_authorized is True,"manual_activation")
    manifest=admission.manifest() # verify approved exact digest before any private directory or provider setup
    return _run(binary,directory,manifest=manifest,peer=None,manual=admission)

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--directory",required=True);p.add_argument("--runtime",required=True)
    p.add_argument("--authorize-synthetic-learning-and-activation",action="store_true");a=p.parse_args(argv)
    run(a.runtime,a.directory,synthetic_authorized=a.authorize_synthetic_learning_and_activation)
    return 0
if __name__=="__main__":raise SystemExit(main())
