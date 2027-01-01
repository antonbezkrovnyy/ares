"""K19 bounded offline, empty-subject learning acceptance.

Run only the hardcoded synthetic preregistered profile with actual ARES
F02/F03/F04/K01/K06/K18 and local Rust. No model credentials, external API,
customer material, arbitrary source import, or automatic provider retry.
"""
from contextlib import ExitStack,contextmanager
from copy import deepcopy
from datetime import timedelta
from pathlib import Path
from uuid import uuid4
import argparse,os
from dataclasses import asdict

from ._f04 import timestamp
from .contracts import canonical_json,content_digest,digest_bytes
from .domains import demo_scope
from .domains.pipeline import normalize,parse
from .domains.rules import ref
from .bundle_registry import BundleRegistry
from .f07_pilot import RustRuntime,runtime_binary
from .runtime_flow import RuntimeFlow
from .research_reconcile import ResearchReconciler,TaskPlan
from .knowledge_registry import KnowledgeRegistry,to_version_ref
from .parser_research import ParserResearchDomain
from .parser_controls import parser_publication_gate
from .normalization_knowledge import (SEMANTIC,LOOKUP,TRANSFORM,PROFILE,NormalizationCatalog,
                                     normalization_publication_gate,handles_reusable_normalization)
from .normalization_asset_research import NormalizationAssetResearch
from .normalization_profile_research import NormalizationProfileResearch
from .module_research import ModuleResearchDomain,publish_module_terminal
from .downstream_module_catalog import MODULE_FORMAT,verify_module_definition
from .class_research import ClassResearchDomain,publish_class_terminal
from .semantic_class import (CLASS_FORMAT,SOURCE_FORMAT,verify_class_definition,
                             check_semantic_catalog,check_source_binding)
from .downstream_research import DownstreamResearchDomain,verify_staged
from .engine import AgentEngine
from .engine_types import Limits as EngineLimits
from .gateway import Limits,ModelGateway,RoutePolicy
from .research_gateway import ResearchBridge,ResearchScriptProvider
from .research_material import ResearchMaterial
from .scheduler import Scheduler
from .orchestration import LocalWorkflow
from .state import SQLiteStateStore
from .temporal_adapter import ActivityBackend,Binding
from .coordinated_research import ResearchCoordinator,CoordinationJournal,StageLimits,DOMAINS
from .knowledge_pilot import _Policy
from .llm_provider import LEGACY_RULE_FORMATS,TAXONOMY_MULTI_FORMAT,TAXONOMY_MODULE_FORMAT,TAXONOMY_CLASS_FORMAT
from .normalization_asset_wire import ASSET_FORMATS
from . import learning_fixture as f
from .learning_script import decide

SCHEMA="ares.synthetic.learning.report/1"
# Explicit finite profile, never automatically grant previously unsupported
# formats merely because a new domain implementation is installed.
FORMATS=(*LEGACY_RULE_FORMATS,TAXONOMY_MULTI_FORMAT,TAXONOMY_MODULE_FORMAT,TAXONOMY_CLASS_FORMAT,*ASSET_FORMATS)
MAX_CASES=2
MAX_LEDGER_CALLS=256
TASK_CALL_CAP=12
AUX_CALL_CAP=11
MAX_AUX_TASKS=16
CASE_SECONDS=1800
CASE_ROUTE=Limits(1,TASK_CALL_CAP,800_000,24_576,{"currency":"USD","amount":"0"})
CASE_BUDGET=Limits(1,3*TASK_CALL_CAP,2_400_000,73_728,{"currency":"USD","amount":"0"})
AUX_ROUTE=Limits(1,AUX_CALL_CAP,AUX_CALL_CAP*65536,AUX_CALL_CAP*2048,{"currency":"USD","amount":"0"})
GLOBAL=Limits(1,MAX_LEDGER_CALLS,20_000_000,600_000,{"currency":"USD","amount":"0"})
STAGE_LIMITS={n:StageLimits(TASK_CALL_CAP,16,65536,2048,16,1) for n in DOMAINS}
class LearningError(ValueError):pass
def need(ok,code):
    if not ok:raise LearningError("learning."+code)
def uid():return str(uuid4())

def _save(path,doc):
    # There is only one operator process and a new owner-private directory.
    tmp=path.with_suffix(path.suffix+".tmp")
    fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"wb") as out:out.write(canonical_json(doc));out.flush();os.fsync(out.fileno())
    os.replace(tmp,path)
    fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)

class _Gate:
    def __init__(self):self.trusted=[];self.bindings={}
    def __call__(self,ctx):
        rec=ctx["candidate"];body=rec["content"];fmt=body.get("format")
        if rec["ref"]["kind"]=="rule" and rec["ref"]["domain"]=="parser":
            return parser_publication_gate(ctx,trusted_controls=self.trusted)
        if handles_reusable_normalization(ctx):return normalization_publication_gate(ctx,trusted_controls=self.trusted)
        if fmt==MODULE_FORMAT:return verify_module_definition(ctx,trusted_controls=self.trusted)
        if fmt==CLASS_FORMAT:return verify_class_definition(ctx,trusted_controls=self.trusted)
        if fmt==SOURCE_FORMAT:
            checks=dict.fromkeys(("positive","negative","boundary","regression"),False)
            try:
                planned,up,parser,proof=self.bindings[rec["ref"]["id"]]
                records=ctx["evidence"];data=records[0]["content"]
                checks["positive"]=(body==planned and rec["evidence"]==[proof] and [v["ref"] for v in records]==[proof]
                    and data["source"]==planned["source_id"] and data["plan_digest"]==content_digest(planned)
                    and data["normalization"]["id"]==up["id"] and data["class"] in rec["dependencies"]
                    and all(r in rec["dependencies"] for r in data["modules"]))
                catalog=check_semantic_catalog([rec,*ctx["dependencies"]])
                check_source_binding(catalog,up,parser)
                bad={**up,"version":"9.9.9"}
                try:check_source_binding(catalog,bad,parser)
                except ValueError:checks["negative"]=True
                checks["boundary"]=catalog["source_contract"]["normalization_ref"]==ref(up) and catalog["source_contract"]["class_ref"]==planned["class_ref"]
                checks["regression"]=ctx["previous"] is None and not ctx["impacted"]
            except (ValueError,KeyError,IndexError,TypeError):pass
            return {"passed":all(checks.values()),"validator":"learning-source-binding/1","policy":"owner-exact-source-contract/1",
                    "checks":checks}
        if rec["ref"]["domain"]=="taxonomy" and rec["ref"]["kind"]=="rule":
            return verify_staged(ctx,trusted_controls=self.trusted)
        return {"passed":False,"validator":"learning-denied/1","policy":"owner-exact/1",
                "checks":dict.fromkeys(("positive","negative","boundary","regression"),False)}

class _View:
    def __init__(self,p,n=None):self.p,self.n=p,n
    def to_dict(self):return {"parsers":[self.p],"normalizers":[self.n] if self.n else [],"taxonomies":[]}
    def observe(self,raw):
        p=parse(self,raw,self.p["source"])
        return normalize(self,p) if self.n else p

class _Host:
    def __init__(self,root,binary,report,stack,*,peer_decide=decide,formats=FORMATS,gate_factory=_Gate,extra_protected_markers=()):
        # Trusted private synthetic composition hook only. Neither a caller
        # CLI nor a model can substitute a provider, scope or owner authority.
        need(callable(peer_decide) and callable(gate_factory) and type(formats) is tuple and
             all(type(x) is str and x for x in extra_protected_markers),"local_profile")
        self.root,self.report,self.stack=root,report,stack
        self.scope=demo_scope();self.gate=gate_factory()
        k=self.k=KnowledgeRegistry(root/"knowledge.db",gate=self.gate);stack.callback(k.close)
        self.w={d:k.session(self.scope,"writer."+d,roles=("researcher",),domain=d) for d in DOMAINS}
        self.pub={d:k.session(self.scope,"publisher."+d,roles=("publisher",),domain=d) for d in DOMAINS}
        self.owners={d:k.session(self.scope,"owner."+d,roles=("owner",),domain=d) for d in DOMAINS}
        self.reader=k.session(self.scope,"auditor",roles=("auditor",))
        need(self.reader.snapshot()==0,"registry_not_empty")
        self.report["initial_subject_registry_publications"]=0
        _save(self.root/"report.json",self.report)
        self.runtime=self.make_runtime(binary)
        self.bundles=BundleRegistry(root/"bundles.db",self.runtime.gate)
        def evaluate(pin,raw,scope,source,observation_id):
            return self.runtime.evaluate(self.bundles.artifact(pin),[{"raw":raw,"scope":scope,"source":source,
                                                                  "observation_id":observation_id}])[0]
        self.flow=stack.enter_context(RuntimeFlow(root/"flow.db",root/"events",self.bundles.pin,evaluate))
        self.store=stack.enter_context(SQLiteStateStore(root/"state.db"))
        self.state=self.store.session(self.scope,uid(),roles=("owner",))
        self.reconcile=ResearchReconciler(self.state,self.flow)
        self.material=stack.enter_context(ResearchMaterial(root/"turns.db",self.scope))
        self.scheduler=Scheduler(self.state,{"research":1})
        self.configure_transport(peer_decide,formats,extra_protected_markers)
        journal=CoordinationJournal(root/"coordination.db");stack.callback(journal.close)
        self.case_grants={};self.stage_grants={};self.release_grants=set()
        def case_allowed(c):
            return self.case_grants.get(content_digest(c["feedback_ref"]))==content_digest({
                "scope":c["scope"],"source":c["source"],"routes":{n:c["routes"][n]["ref"] for n in DOMAINS},"deadline":c["deadline"]})
        def stage_allowed(c,s):
            return self.stage_grants.get((c["case_id"],s["domain"]))==content_digest({"owner":s["owner"]["principal_id"],
                                                                "plan":s["plan"],"upstream":s["upstream_ref"]})
        def release_allowed(c,s,a):
            return (c["case_id"],s["domain"],content_digest(a["release_ref"])) in self.release_grants
        self.co=ResearchCoordinator(journal,self.reconcile,self.workflow,self.material,self.reader,self.provider,
                                    authorize_case=case_allowed,authorize_stage=stage_allowed,authorize_release=release_allowed)
        self.aux_total=0;self.sems=[];self.transforms=[];self.lookup=None;self.module=None;self.cls=None
    def make_runtime(self,binary):return RustRuntime(binary)
    def configure_transport(self,peer_decide,formats,extra_protected_markers):
        self.peer_calls=[];self.disabled=False
        def peer(view):
            need(not self.disabled and len(self.peer_calls)<MAX_LEDGER_CALLS,"script_budget")
            # Defense in depth for independently declared synthetic holdouts.
            s=canonical_json(view).decode()
            need(all(marker not in s for marker in ("actor-blind","actor-boundary","object-blind","object-boundary","unrecognized line",*extra_protected_markers)),"protected_control")
            self.peer_calls.append((view["task_id"],view["domain"]))
            # Only the authorized projection reaches this finite peer.
            return peer_decide(view)
        self.provider=ResearchScriptProvider(self.material,peer,supported_rule_formats=formats)
        self.gateway=ModelGateway(self.state,self.scheduler,providers={"learning-local":self.provider},
                                  context_access=self.provider.access,platform_admin=True)
        for dim,key in (("provider","learning-local"),("tenant",self.scope["tenant_id"]),("payer","ares")):
            self.gateway.set_limits(dim,key,GLOBAL)
        self.workflow=LocalWorkflow(self.state,self.scheduler,self.gateway)
    def transport_count(self):return len(self.peer_calls)
    def set_transport_disabled(self,value):self.disabled=value
    def case_budget(self):return CASE_BUDGET
    def stage_budget(self):return STAGE_LIMITS
    def start_case_deadline(self):return timestamp(self.gateway.clock()+timedelta(seconds=CASE_SECONDS))
    def bind_case_origin(self,feedback,source,deadline):pass
    def after_owner_release(self,task_id,pin):pass
    def repeat_call_field(self):return "repeat_script_calls"
    def record(self):
        self.report["script_peer_calls"]=len(self.peer_calls)
        _save(self.root/"report.json",self.report)
    def route(self,domain,*,aux=False):
        p=self.provider.config
        return self.gateway.install_route(RoutePolicy(uid(),domain,"learning-local",p.model,p.route_kind,p.payer,("synthetic",),
                                                       AUX_ROUTE if aux else CASE_ROUTE))
    def domain(self,d):
        self.stack.callback(d.close)
        if getattr(d,"controls_ref",None) is not None:self.gate.trusted.append(d.controls_ref)
        return d
    def task_report(self,task_id,domain,kind):
        t=self.state.get_task(task_id);cp=self.state.get_checkpoint(task_id)
        calls=self.workflow.reconcile(task_id)["calls"];settled=sum(c["state"]=="settled" for c in calls)
        usage=[self.gateway.get(x["call_id"]) for x in calls]
        need(all(x is not None for x in usage),"accounting")
        known=[x for x in usage if x["state"]=="settled"]
        result={"task_id":task_id,"domain":domain,"kind":kind,"state":t["state"],"ledger_rows":len(calls),"settled":settled,
                "known_script_input_tokens":sum(x["actual_input_tokens"] for x in known),
                "known_script_output_tokens":sum(x["actual_output_tokens"] for x in known),
                "reservation_input_tokens":sum(x["reserved_input_tokens"] for x in usage),
                "reservation_output_tokens":sum(x["reserved_output_tokens"] for x in usage),
                "open_or_unknown":sum(c["state"] not in ("settled","released") for c in calls),
                "tool_calls":cp["checkpoint"]["tool_calls"] if cp else None,"model_decisions":cp["checkpoint"]["model_calls"] if cp else None,
                "pending_effects":len(self.state.list_pending_effects(task_id))}
        self.report["tasks"].append(result);self.record()
        need(t["state"]=="SUCCEEDED" and result["pending_effects"]==0 and result["open_or_unknown"]==0 and
             len(calls)==settled==result["model_decisions"]==sum(a==task_id for a,_ in self.peer_calls),"task_not_verified")
        return t,result
    def aux(self,d,feedback,*,reuse=False):
        """Separately owner-approved prerequisite task; not a K06 member or a publication."""
        self.aux_total+=1;need(self.aux_total<=MAX_AUX_TASKS and timestamp(self.gateway.clock())<self.case_deadline,"aux_budget")
        n=d.descriptor.domain_id;plan=TaskPlan.for_domain(d);route=self.route(n,aux=True)
        task=self.state.create_task(uid(),owner_domain=n,kind=plan.kind,input_refs=list(plan.input_refs),
                 goal_criteria=plan.goal_criteria,trigger_ref=feedback,operation_id=uid())
        need(d._bound(task),"aux_binding");tid=task["task_id"];task=self.state.transition_task(tid,"READY",expected_revision=task["revision"],operation_id=uid())
        tref={"scope":self.scope,"kind":"task","id":tid};wid=uid();worker=self.store.session(self.scope,wid,roles=("worker","domain"),domain=n)
        self.material.authorize_task(tref,route,n,synthetic_authorized=True,research_id=feedback["entity"]["id"],
                                    available_until=self.case_deadline)
        host=self
        class AuxPolicy(_Policy):
            def authorize(self,**kwargs):
                return super().authorize(**kwargs) if timestamp(host.gateway.clock())<host.case_deadline else None
        policy=AuxPolicy(tref,wid,self.state.principal_id,route,d)
        def engine_for(t,admission):
            need(t["task_id"]==tid and d._bound(t),"aux_binding")
            bridge=ResearchBridge(self.workflow,self.material,d,admission,route,self.provider,policy=policy,max_input_tokens=65536,max_output_tokens=2048)
            return AgentEngine(worker,d,bridge,policy=policy,limits=EngineLimits(max_model_calls=AUX_CALL_CAP,max_tool_calls=16,context_results=16))
        @contextmanager
        def bind(r):
            from datetime import datetime
            remaining=int((datetime.fromisoformat(self.case_deadline.replace("Z","+00:00"))-self.gateway.clock()).total_seconds())
            need(r==tref and remaining>0,"aux_scope");yield Binding(self.workflow,engine_for,wid,ttl_seconds=remaining)
        backend=ActivityBackend(bind)
        for i in range(12):
            o=backend.observe(tref)
            if o["state"]=="READY" and i==0:
                backend.admit({"task_ref":tref,"revision":o["revision"],"attempt_id":uid(),"operation_id":uid()})
            elif o["runnable"]:
                need(backend.tick({"task_ref":tref,"revision":o["revision"],"epoch":o["epoch"],"attempt_id":o["attempt_id"],"operation_id":uid()})=="completed","aux_uncertain")
            else:break
        self.material.revoke_task(tid)
        t,r=self.task_report(tid,n,plan.kind)
        if reuse:need(r["ledger_rows"]==0,"reuse_dispatched")
        else:need(r["ledger_rows"]>0,"unexpected_zero_decision")
        return t
    def publish_asset(self,d,t):
        w=self.w["normalization"];pin=w.resolve_version(t["result_refs"][0])
        need(w.head(pin["kind"],pin["id"]) is None,"asset_unexpected_head")
        actual=self.pub["normalization"].publish(pin,expected_head=None,operation_id=uid())
        need(actual==pin and self.reader.release_receipt(pin)["passed"],"asset_gate")
        self.report["authored_assets"].append(pin);self.after_owner_release(t["task_id"],pin);self.record();return pin
    def asset(self,fmt,asset_id,contract,controls,feedback,*,teaching=(),grants=()):
        d=self.domain(NormalizationAssetResearch(self.w["normalization"],rule_format=fmt,asset_id=asset_id,asset_version=f.VERSION,
                      contract=contract,controls=controls,state_path=self.root/(asset_id+".db"),teaching=teaching,
                      model_catalog_refs=list(grants),synthetic_authorized=True))
        return self.publish_asset(d,self.aux(d,feedback))
    def author_normalization_assets(self,feedback):
        need(not self.sems and not self.transforms and self.lookup is None,"asset_already_authored")
        for field,typ,unit,meaning in zip(f.SEMANTICS,f.TYPES,f.UNITS,f.MEANINGS):
            teaching=f.SEMANTIC_TEACHING[typ]
            # Choices and independent semantic controls are owner-provided. The
            # peer still has to choose and produce a checked reusable candidate.
            choices=f.SEMANTIC_CHOICES
            self.sems.append(self.asset(SEMANTIC,"learning.semantic."+field,
                {"field":field,"meaning":meaning,"choices":choices},f.scalar_controls(typ),feedback,teaching=[f.present(teaching)]))
        vocab=f.VOCAB
        self.lookup=self.asset(LOOKUP,"learning.lookup.action",{"meaning":"Owner-authorized action vocabulary",
                        "keys":vocab,"values":list(reversed(vocab))},f.transform_controls("enum"),feedback)
        for operation in dict.fromkeys(f.OPERATIONS):
            meaning=f.TRANSFORM_MEANINGS[operation]
            # Broad finite choices; dictionary slot carries exact approved ref.
            ops=["nonempty-string","utc-timestamp","uint-bytes"]+(["enum"] if operation=="enum" else [])
            dic=[self.lookup] if operation=="enum" else []
            teach=f.TRANSFORM_TEACHING[operation]
            # For lookup/enum both allowed values are in controls, so do not
            # duplicate held-out scalar rows in the teaching collection.
            self.transforms.append(self.asset(TRANSFORM,"learning.transform."+operation,
                {"meaning":meaning,"operations":ops,"dictionaries":dic,"offsets":[]},
                f.transform_controls(operation),feedback,teaching=[] if dic else [f.present(teach)],grants=dic))
    def profile(self,source,pref,p,feedback):
        view=_View(p);training,frozen=source.normalization_controls(self.scope,pref,view.observe)
        cat=NormalizationCatalog(self.w["normalization"]);grants={}
        for r in [pref,*self.sems,*self.transforms]:
            for record in cat.closure(r):grants[record["ref"]["digest"]]=record["ref"]
        contract={"meaning":"Owner goal: learn this source's normalized semantic binding","parser":pref,"capture_schema":f.VERSION,
                  "captures":[c["name"] for c in p["captures"]],"semantics":[{"ref":r,"required":req} for r,req in zip(self.sems,f.REQUIRED)],
                  "transforms":self.transforms}
        pin=self.asset(PROFILE,source.rule_id("normalization"),contract,{"training":training,"frozen":frozen},feedback,grants=grants.values())
        # Distinct native materialization task, not a model-authored hidden native rule.
        domain=self.domain(NormalizationProfileResearch(self.w["normalization"],profile_ref=pin,training=training,frozen=frozen,
                                        state_path=self.root/(source.name+".normalization.db"),synthetic_authorized=True,
                                        model_material_refs=[r["ref"] for r in cat.closure(pin) if r["ref"]["domain"]=="normalization"]))
        return domain,pin
    def stage(self,cid,name,d,*,upstream=None,required=(),parent_recheck=None):
        self.stage_grants[(cid,name)]=content_digest({"owner":"owner."+name,"plan":self.co._owner_plan(d,name),"upstream":upstream})
        self.co.prepare_stage(cid,name,self.owners[name],d,required_capabilities=required,criterion_ref=d.task_inputs[-1] if upstream else None,
                              parent_recheck=parent_recheck)
        for _ in range(12):
            out=self.co.step(cid,name,d);stage=out["stages"][name]
            if stage["task_state"] not in ("READY","RUNNING","VALIDATING","VALIDATED"):break
        t,r=self.task_report(stage["task_id"],name,d.descriptor.task_types[0])
        need(stage["phase"]=="awaiting_owner_release" and r["model_decisions"]>0,"stage_not_verified")
        return t
    def accept(self,cid,name,domain,pin):
        self.release_grants.add((cid,name,content_digest(pin)))
        result=self.co.accept_release(cid,name,self.owners[name],pin,domain)
        need(result["stages"][name]["phase"]=="release_accepted","stage_release")
        self.after_owner_release(result["stages"][name]["task_id"],pin)
        return result
    def publish_parser(self,d,t,proof):
        native=d.rule_for_candidate(t["task_id"],t["result_refs"][0]);w=self.w["parser"]
        cand=w.stage(kind="rule",id=native["id"],version=native["version"],title=native["id"],description="Independently tested source parser",
                     tags=["learning"],content=native,evidence=[proof],operation_id=uid())
        pin=self.pub["parser"].publish(cand,expected_head=None,operation_id=uid());need(pin==cand and self.reader.release_receipt(pin)["passed"],"parser_gate")
        return pin,native
    def author_taxonomy(self,source,p,n,nref,feedback):
        view=_View(p,n);training=[source.envelope(self.scope,nref,view.observe,v,400+i) for i,v in enumerate(source.teaching)]
        bind=[{"slot":"operation","field":"action"},{"slot":"size","field":"size_bytes"}]
        mtraining=[{"upstream":training[0],"bindings":bind,"expected":{"status":"applied","fields":{"bytes":128}}},
                   {"upstream":training[1],"bindings":bind,"expected":{"status":"not_applicable"}}]
        old=self.module
        d=self.domain(ModuleResearchDomain(self.w["taxonomy"],module_id=f.MODULE_ID,module_version=f.VERSION,purpose="Document byte measurement",
            semantic_slots=f.SLOTS,training=mtraining,controls=f.module_controls(self.scope),state_path=self.root/(source.name+".module.db"),
            reuse_refs=[old] if old else [],synthetic_authorized=True))
        t=self.aux(d,feedback,reuse=bool(old))
        result=publish_module_terminal(self.state,d,self.w["taxonomy"],self.pub["taxonomy"],t["task_id"],
                                       authorize=lambda task,pin,proof:task["task_id"]==t["task_id"] and proof in task["evidence_refs"])
        need(result["reused"]==bool(old) and (old is None or result["registry_ref"]==old),"module_reuse")
        self.module=result["registry_ref"];self.after_owner_release(t["task_id"],self.module);mod=self.reader.read(self.module)["content"]
        relations=[{"module_ref":ref(mod),"required":True}]
        ctraining=[{"upstream":training[0],"alias":f.ALIAS,"action_field":"action",
                    "expected":{"status":"matched","class_id":f.CLASS_ID,"module_relations":relations}},
                   {"upstream":training[1],"alias":f.CLASS_ID,"action_field":"action","expected":{"status":"not_match"}}]
        oldcls=self.cls
        c=self.domain(ClassResearchDomain(self.w["taxonomy"],class_id=f.CLASS_ID,class_version=f.VERSION,purpose="Document read class",
                 module_release_refs=[self.module],training=ctraining,controls=f.class_controls(self.scope,mod),
                 state_path=self.root/(source.name+".class.db"),reuse_refs=[oldcls] if oldcls else [],synthetic_authorized=True))
        task=self.aux(c,feedback,reuse=bool(oldcls))
        result=publish_class_terminal(self.state,c,self.w["taxonomy"],self.pub["taxonomy"],task["task_id"],
                                     authorize=lambda t,pin,proof:t["task_id"]==task["task_id"] and proof in t["evidence_refs"])
        need(result["reused"]==bool(oldcls) and (oldcls is None or result["registry_ref"]==oldcls),"class_reuse")
        self.cls=result["registry_ref"];self.after_owner_release(task["task_id"],self.cls);cls=self.reader.read(self.cls)["content"]
        if old is None:self.report["authored_assets"] += [self.module,self.cls]
        else:self.report["reused_assets"] += [self.module,self.cls]
        # This non-runtime contract is an explicit source owner mapping plan,
        # not a hidden native rule or a completed model result.
        roles={"event_time":"event_time","action":"action","subject":"actor","object":"document"}
        attachment={"module_ref":ref(mod),"required":True,"bindings":bind}
        doc={"format":SOURCE_FORMAT,"family":"class","id":f.CLASS_ID,"version":f.VERSION,"contract_id":source.source+".source-binding",
             "contract_version":f.VERSION,"source_id":source.source,"normalization_ref":ref(n),"class_ref":ref(cls),
             "condition":{"field":"action","equals":"read"},"roles":roles,"modules":[attachment]}
        w=self.w["taxonomy"]
        proof=w.record_evidence("binding."+source.name,kind="controls",content={"source":source.source,"plan_digest":content_digest(doc),
                 "normalization":nref,"class":self.cls,"modules":[self.module]},operation_id=uid())
        self.gate.bindings[doc["contract_id"]]=(deepcopy(doc),deepcopy(n),deepcopy(p),proof)
        candidate=w.stage(kind="dictionary",id=doc["contract_id"],version=f.VERSION,title=doc["contract_id"],description="Owner-approved source binding",
                          tags=[],content=doc,dependencies=[self.cls,self.module],evidence=[proof],operation_id=uid())
        binding=self.pub["taxonomy"].publish(candidate,expected_head=None,operation_id=uid())
        need(binding==candidate and self.reader.release_receipt(binding)["passed"],"source_binding")
        self.report["owner_source_contracts"].append(binding);self.record()
        return mod,binding,view
    def research_parser(self,s,rules,sample,cid):
        controls=s.parser_controls();proof=self.w["parser"].record_evidence("parser-controls."+s.name,kind="controls",
                content={"target":s.rule_id("parser"),"cases":controls},operation_id=uid());self.gate.trusted.append(proof)
        pdom=self.domain(ParserResearchDomain(self.scope,source=s.source,rule_id=s.rule_id("parser"),training=[sample,s.wire(s.teaching[1])],
                 controls=controls,catalog=self.w["parser"],competing_rules=rules.to_dict()["parsers"],store_path=self.root/(s.name+".parser.db"),
                 synthetic_authorized=True,owner_contract=s.contract))
        pt=self.stage(cid,"parser",pdom);pref,p=self.publish_parser(pdom,pt,proof);self.accept(cid,"parser",pdom,pref)
        return pref,p

    def case(self,s):
        case=next(c for c in self.report["cases"] if c["source"]==s.source)
        need(case["status"]=="not_run","duplicate_case")
        case["status"]="starting";self.record()
        rules,base=f.sentinel(s,self.scope);suite=self.bundles.freeze_examples(self.scope,s.source,base)
        initial_pin=self.bundles.admit(self.scope,s.source,rules,suite)
        self.bundles.activate(self.scope,s.source,initial_pin["bundle_id"],None,uid())
        raw=s.wire(s.teaching[0]);first=self.flow.ingest(self.scope,s.source,uid(),0,raw)
        need(first["outcome"]=="unknown_format","initial_known")
        signal,=self.reconcile.collect(s.source);feedback=signal["feedback_ref"]
        sample=self.reconcile.read_input(first["observation_id"],1,authorize_material=lambda r:r["feedback_ref"]==feedback and r["source"]==s.source)
        need(sample==raw,"material_binding")
        need(all(self.reader.head("rule",s.rule_id(n),domain=n) is None for n in DOMAINS),"source_registry_not_empty")
        case.update(initial_source_rules_present=0,initial_outcome=first["outcome"],initial_registry_publications=self.reader.snapshot(),
                    bootstrap_native_not_learned=initial_pin["bundle_id"],status="research_started")
        self.record()
        routes={n:self.route(n) for n in DOMAINS};deadline=self.start_case_deadline();self.case_deadline=deadline
        self.bind_case_origin(feedback,s.source,deadline)
        self.case_grants[content_digest(feedback)]=content_digest({"scope":self.scope,"source":s.source,"routes":routes,"deadline":deadline})
        cid=self.co.create_case(feedback,case_limits=self.case_budget(),route_refs=routes,stage_limits=self.stage_budget(),deadline=deadline,synthetic_authorized=True)
        pref,p=self.research_parser(s,rules,sample,cid)
        case["parser_ref"]=pref;case["status"]="parser_released";self.record()
        if not self.sems:self.author_normalization_assets(feedback)
        else:self.report["reused_assets"] += [*self.sems,*self.transforms,self.lookup]
        nd,profile=self.profile(s,pref,p,feedback)
        def check_p(_,criterion,record):return _View(record["content"]).observe(raw)["captures"]==s.captures(s.teaching[0])
        caps=[{"kind":"extraction.capture","field":k,"required":r} for k,r in zip(s.keys,f.REQUIRED)]
        nt=self.stage(cid,"normalization",nd,upstream=pref,required=caps,parent_recheck=check_p)
        nref=self.reconcile.publish_terminal(nt["task_id"],self.w["normalization"],self.pub["normalization"])
        self.accept(cid,"normalization",nd,nref);n=self.reader.read(nref)["content"]
        case["normalization_ref"]=nref;case["profile_ref"]=profile;case["status"]="normalization_released";self.record()
        mod,binding,view=self.author_taxonomy(s,p,n,nref,feedback)
        training,frozen=s.taxonomy_controls(self.scope,nref,view.observe,mod)
        td=self.domain(DownstreamResearchDomain(self.w["taxonomy"],owner="taxonomy",rule_id=s.rule_id("taxonomy"),
               upstream_ref=nref,catalog_refs=[binding,self.cls,self.module],training=training,frozen=frozen,
               state_path=self.root/(s.name+".taxonomy.db"),allow_model_material=True))
        def check_n(_,criterion,record):
            seen=_View(p,record["content"]).observe(raw)
            expect=s.normalization_expected(s.teaching[0])
            projected={key:{"value":row["value"],"type":row["type"],"unit":row["unit"],
                            "capture":row["lineage"]["capture"],"operation":row["lineage"]["operation"],
                            **({"chain":row["lineage"]["chain"]} if "chain" in row["lineage"] else {})}
                       for key,row in seen["values"].items()}
            return seen["outcome"]=="normalized" and projected==expect["fields"] and all(
                row["lineage"]["path"]==s.captures(s.teaching[0])[row["lineage"]["capture"]]["path"] for row in seen["values"].values())
        required=[{"kind":"semantic.field","field":name,"type":typ,"unit":unit,"required":req,"canonical":"read" if name=="action" else None}
                  for name,typ,unit,req in zip(f.SEMANTICS,f.TYPES,f.UNITS,f.REQUIRED)]
        tt=self.stage(cid,"taxonomy",td,upstream=nref,required=required,parent_recheck=check_n)
        tref=self.reconcile.publish_terminal(tt["task_id"],self.w["taxonomy"],self.pub["taxonomy"])
        accepted=self.accept(cid,"taxonomy",td,tref)
        need(accepted["status"]=="owner_releases_bound","coordination_incomplete")
        case["taxonomy_ref"]=tref;case["status"]="taxonomy_released";case["coordination_state"]=accepted["status"]
        checks=[]
        for name in DOMAINS[1:]:
            stage=accepted["stages"][name];r=self.state.get_requirement(stage["requirement_id"])
            with self.state.atomic() as db:
                verdict=db.execute("SELECT outcome FROM f04_recheck WHERE scope=? AND task_id=? AND requirement_id=? AND revision=?",
                     (self.state.scope_key,stage["task_id"],r["requirement_id"],r["revision"])).fetchone()
            need(r["state"]=="SATISFIED" and verdict is not None and verdict[0]=="matched","requester_recheck")
            checks.append({"requester":name,"requirement_id":r["requirement_id"],"state":r["state"],"recheck":verdict[0]})
        case["required_rechecks"]=len(checks);case["requirement_receipts"]=checks
        full=base+s.runtime_examples(self.scope,mod)
        dig=self.bundles.freeze_examples(self.scope,s.source,full)
        assembly=self.reconcile.admit(self.reader,self.bundles,s.source,[tref],suite_digest=dig,previous_pin=initial_pin)
        pin=assembly["pin"];need(self.bundles.pin(self.scope,s.source)==initial_pin,"implicit_activation")
        gate=self.bundles.evidence(pin)["gate"]
        need(gate["passed"] and len(gate["checks"])==len(full) and all(c["passed"] for c in gate["checks"]),"rust_gate")
        case["suite_digest"]=dig;case["rust_gate_checks"]=len(gate["checks"]);case["closure_count"]=len(assembly["closure"])
        case["admitted_bundle"]=pin["bundle_id"];case["status"]="rust_admitted";self.record()
        # Explicit synthetic-local operator activation, separate from research
        # and only after all independent owner/Rust gates.
        self.reconcile.activate(self.reader,self.bundles,pin,expected_bundle_id=initial_pin["bundle_id"],operation_id=uid())
        case["activated"]=True
        before=self.transport_count()
        with self.state.atomic() as db:ledger_before=db.execute("SELECT COUNT(*) FROM f04_call WHERE scope=?",(self.state.scope_key,)).fetchone()[0]
        self.set_transport_disabled(True)
        try:
            replay=self.reconcile.replay(first["observation_id"],1,pin=pin,operation_id=uid())
            need(replay["outcome"]=="complete" and replay["attempt"]==2 and replay["pin"]==pin,"replay")
            from .domains.validation import semantic_lineage
            def verify_complete(observation,flow,values):
                event=flow.history(self.scope,observation)[-1]["event"]
                expected=s.taxonomy_expected(values,mod)
                need(event is not None and all(event[k]==expected[k] for k in ("core","modules")) and
                     semantic_lineage(event)==expected["lineage"],"runtime_projection")
            verify_complete(first["observation_id"],self.flow,s.teaching[0])
            # Fresh read-only F07 bundle connection and runtime consumer, no
            # ResearchMaterial or provider passed to this consumer.
            readonly=BundleRegistry(self.root/"bundles.db",gate=None,mode="read_export")
            def eval_known(pin,raw,scope,source,observation_id):
                return self.runtime.evaluate(readonly.artifact(pin),[{"raw":raw,"scope":scope,"source":source,"observation_id":observation_id}])[0]
            with RuntimeFlow(self.root/"flow.db",self.root/"events",readonly.pin,eval_known) as known:
                repeat=known.ingest(self.scope,s.source,uid(),0,s.wire(s.repeat))
                verify_complete(repeat["observation_id"],known,s.repeat)
            need(repeat["outcome"]=="complete" and repeat["pin"]==pin and self.transport_count()==before,"known_repeat")
            need(not self.reconcile.collect(s.source),"known_repeat_feedback")
            with self.state.atomic() as db:ledger_after=db.execute("SELECT COUNT(*) FROM f04_call WHERE scope=?",(self.state.scope_key,)).fetchone()[0]
            need(ledger_before==ledger_after,"known_repeat_ledger")
            case.update(status="complete",replay_outcome=replay["outcome"],repeat_outcome=repeat["outcome"],repeat_ledger_rows=0,**{self.repeat_call_field():0})
        finally:self.set_transport_disabled(False)
        self.record()

def run(binary,directory,*,synthetic_authorized=False):
    need(synthetic_authorized is True,"explicit_synthetic_activation")
    binary=runtime_binary(binary);need(binary is not None and binary.is_file(),"rust_required")
    root=Path(directory).resolve();root.mkdir(mode=0o700,parents=False,exist_ok=False)

    # Manifest declared before any state, model decisions or learned artifacts.
    binary_digest=digest_bytes(binary.read_bytes())
    need(all(MAX_CASES*getattr(CASE_BUDGET,key)+MAX_AUX_TASKS*getattr(AUX_ROUTE,key)<=getattr(GLOBAL,key)
             for key in ("max_calls","max_input_tokens","max_output_tokens")),"budget_preflight")
    admission={"shared":asdict(GLOBAL),"per_source_stage":asdict(CASE_ROUTE),"per_source":asdict(CASE_BUDGET),
               "per_aux_task":asdict(AUX_ROUTE),"max_aux_tasks":MAX_AUX_TASKS,"case_deadline_seconds":CASE_SECONDS,"formats":list(FORMATS)}
    manifest=f.preregister(demo_scope());manifest["admission"]=admission;manifest["runtime_sha256"]=binary_digest
    digest=content_digest(manifest);_save(root/"owner-manifest.json",manifest)
    from .normalization_primitives import FORMAT as primitive_format,DIGEST as primitive_digest
    report={"format":SCHEMA,"status":"started","manifest_digest":digest,"runtime_sha256":binary_digest,"profile":"two-supported-synthetic-formats",
        "transport":"local-script-not-a-model","external_model_calls":0,"initial_subject_registry_publications":None,"admission":admission,
        "structural_primitive_catalog":{"format":primitive_format,"digest":primitive_digest},"max_scripted_calls":MAX_LEDGER_CALLS,"script_peer_calls":0,
        "tasks":[],"authored_assets":[],"reused_assets":[],"owner_source_contracts":[],
        "cases":[{"source":source.source,"codec":source.codec,"status":"not_run","activated":False} for source in f.SOURCES]}
    _save(root/"report.json",report)
    with ExitStack() as stack:
        host=None
        try:
            host=_Host(root,binary,report,stack)
            for source in f.SOURCES:host.case(source)
            host.disabled=True
            need(len(report["cases"])==MAX_CASES and all(c["status"]=="complete" for c in report["cases"]),"incomplete")
            # All finite profile usage must agree with authoritative F04 ledger,
            # never infer a live model's real usage or economic efficiency.
            with host.state.atomic() as db:
                rows=db.execute("SELECT state FROM f04_call WHERE scope=?",(host.state.scope_key,)).fetchall()
            need(len(rows)==len(host.peer_calls)==sum(t["ledger_rows"] for t in report["tasks"]) and
                 len(rows)<=MAX_LEDGER_CALLS and all(x[0]=="settled" for x in rows),"accounting")
            report["status"]="complete";report["all_call_rows_settled"]=True
            report["live_autonomous_proof"]=False;host.record()
            return deepcopy(report)
        except BaseException:
            report["status"]="stopped";report["reconciliation_required"]=True
            for case in report["cases"]:
                if case["status"] not in ("not_run","complete"):
                    case["last_verified_phase"]=case["status"];case["status"]="stopped"
            # This is a partial run, never a claim that absent task rows are
            # zero usage. Count only readable ledger states and leave final
            # totals unknown until explicit independent reconciliation.
            try:
                need(host is not None,"host_missing")
                with host.state.atomic() as db:rows=db.execute("SELECT state FROM f04_call WHERE scope=?",(host.state.scope_key,)).fetchall()
                report["ledger_rows_so_far"]=len(rows)
                report["settled_rows_so_far"]=sum(r[0]=="settled" for r in rows)
                report["open_or_unknown_rows_so_far"]=sum(r[0] not in ("settled","released") for r in rows)
            except Exception:report["ledger_rows_so_far"]=None
            if host is not None:host.record()
            else:_save(root/"report.json",report)
            raise

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--directory",required=True);p.add_argument("--runtime",required=True)
    p.add_argument("--authorize-synthetic-learning-and-activation",action="store_true")
    a=p.parse_args(argv)
    run(a.runtime,a.directory,synthetic_authorized=a.authorize_synthetic_learning_and_activation)
    return 0
if __name__=="__main__":raise SystemExit(main())
