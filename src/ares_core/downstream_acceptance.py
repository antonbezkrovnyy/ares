"""Offline multi-profile downstream acceptance, independently authored synthetic evidence.

This is an experiment harness, NOT a live provider, a rule factory for production,
or a substitute for F03/K01 gates. Each profile has exactly one expected lifecycle
and a fresh isolated scope/store. Structural deficits use genuine adjacent F02
requirements; an observation/knowledge deficit does not masquerade as one.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
from time import monotonic
from uuid import uuid4

from ._f04 import ControlError
from .contracts import canonical_json, content_digest, validate_contract
from .domains import demo_scope, normalize, parse
from .domains.rules import ref
from .downstream_research import DownstreamResearchDomain, document_rule, verify_staged
from .downstream_checks import candidate_view, gaps, projection
from .engine import AgentEngine
from .engine_types import EngineError, Limits as EngineLimits
from .gateway import Limits, ModelGateway, RoutePolicy
from .knowledge_pilot import _Policy, _PublicDescriptor, _TeachingTarget
from .knowledge_registry import KnowledgeRegistry, to_version_ref
from .orchestration import LocalWorkflow
from .parser_controls import parser_publication_gate
from .parser_research import ParserResearchDomain
from .research_gateway import ResearchBridge, ResearchScriptProvider
from .research_material import ResearchMaterial
from .scheduler import Scheduler
from .state import SQLiteStateStore

SOURCE = "teaching.transfer"
FAMILY = "dataset-transfer"
VERSION = "1.0.0"
OWNERS = ("parser", "normalization", "taxonomy")
MISSING = object()


@dataclass(frozen=True)
class Profile:
    name: str
    owner: str
    scenario: str
    expected_state: str
    capability: str | None = None


PROFILES = (
    Profile("normalization-repair", "normalization", "repair", "SUCCEEDED"),
    Profile("taxonomy-repair", "taxonomy", "repair", "SUCCEEDED"),
    Profile("normalization-interface-gap", "normalization", "interface", "WAIT_DEPENDENCY", "capture.missing"),
    Profile("taxonomy-interface-gap", "taxonomy", "interface", "WAIT_DEPENDENCY", "field.missing"),
    Profile("normalization-unknown-enum", "normalization", "observation", "WAIT_INPUT"),
    Profile("taxonomy-missing-subject", "taxonomy", "observation", "WAIT_INPUT"),
)


def _id():
    return str(uuid4())


def _need(value, code):
    if not value:
        raise RuntimeError(code)


def _row(**changes):
    row = dict(family=FAMILY, when="2026-09-12T07:00:00+03:00", operator="audit-actor",
               command="COPY", target="dataset-A", logical_octets="512")
    row.update(changes)
    return {k: v for k, v in row.items() if v is not MISSING}


def _wire(row):
    return canonical_json(row).decode()


def _parser():
    return {"format":"ares.parser/1.0.0", "id":"transfer.parser", "version":VERSION,
            "source":SOURCE, "capture_schema":VERSION, "codec":"json-object", "max_bytes":4096,
            "discriminators":{"family":FAMILY},
            "captures":[{"name":k,"key":k,"required":k != "operator"}
                        for k in ("when","operator","command","target","logical_octets")]}


def _parser_controls():
    # Ground truth is explicit from the source contract, never produced by parser execution.
    def yes(name, category, row):
        caps = {k: ({"state":"present","path":"/"+k,"value":row[k]} if k in row
                    else {"state":"missing","path":"/"+k})
                for k in ("when","operator","command","target","logical_octets")}
        return {"id":name,"category":category,"raw":_wire(row),
                "expected":{"outcome":"unique_match","captures":caps,"residual":""}}
    rows=[yes("parser-positive","positive",_row(operator="independent-actor",logical_octets="32")),
          yes("parser-optional","boundary",_row(operator=MISSING,logical_octets="0")),
          yes("parser-zero","boundary",_row(logical_octets="0"))]
    for name,raw in (("parser-other",_wire(_row(family="neither"))),("parser-invalid","not a transfer")):
        rows.append({"id":name,"category":"negative","raw":raw,
                     "expected":{"outcome":"unknown_format","captures":None,"residual":raw}})
    return rows


def _catalog(owner, interface=False):
    # Four independently authorized local vocabulary records. No prior generated rules.
    def entry(kind, ident, content):
        return {"domain":owner,"kind":kind,"id":"transfer."+ident,"version":VERSION,
                "title":"Synthetic transfer "+ident,"description":"Independent teaching contract.",
                "tags":["synthetic","transfer"],"content":{"format":f"ares.research.{kind}/1.0.0",**content}}
    if owner=="normalization":
        fields=[
            ("event_time","when","timestamp",None,True),("principal","operator","string",None,False),
            ("operation","command","string",None,True),("resource","target","string",None,True),
            ("volume_bytes","wire_octets" if interface else "logical_octets","integer","bytes",True)]
        return [
            entry("capability","capabilities",{"family":"capabilities",
                "fields":[dict(zip(("name","capture","type","unit","required"),row)) for row in fields]}),
            entry("dictionary","operations",{"family":"enum","field":"operation","mapping":{"COPY":"copy","STAT":"inspect"}})]
    module_field = "wire_bytes" if interface else "volume_bytes"
    return [
        entry("dictionary","class",{"family":"class","id":"dataset.copy","version":VERSION,
            "condition":{"field":"operation","equals":"copy"},
            "roles":{"event_time":"event_time","action":"operation","subject":"principal","object":"resource"}}),
        entry("dictionary","module",{"family":"module","id":"dataset","version":VERSION,
            "fields":[{"name":"volume","field":module_field,"type":"integer","unit":"bytes","required":True}]})]


class _View:
    def __init__(self,p,n=None):
        self.p,self.n=p,n
    def to_dict(self):
        return {"parsers":[deepcopy(self.p)],"normalizers":[deepcopy(self.n)] if self.n else [],"taxonomies":[]}
    def observe(self,row):
        p=parse(self,_wire(row),SOURCE)
        return normalize(self,p) if self.n else p


def _normalized_expected(size, principal="audit-actor", *, interface=False, resource="dataset-A"):
    rows={
        "event_time":("2026-09-12T04:00:00Z","timestamp",None,"when","utc-timestamp"),
        "principal":(principal,"string",None,"operator","nonempty-string"),
        "operation":("copy","string",None,"command","enum"),
        "resource":(resource,"string",None,"target","nonempty-string"),
        "volume_bytes":(size,"integer","bytes","wire_octets" if interface else "logical_octets","uint-bytes")}
    if principal is None:
        del rows["principal"]
    return {"outcome":"normalized","diagnostics":[] if principal is not None else ["normalization.principal.missing"],
            "fields":{k:dict(zip(("value","type","unit","capture","operation"),v)) for k,v in rows.items()}}


def _classified_expected(size, *, interface=False, principal="audit-actor", resource="dataset-A"):
    # For the interface deficit, the desired future normalizer must produce this
    # separate capture; its absence today is intentional, not asserted as proof.
    return {"outcome":"classified","diagnostics":[],"class_version":VERSION,
            "core":{"class":"dataset.copy","event_time":"2026-09-12T04:00:00Z",
                    "action":"copy","subject":principal,"object":resource},
            "module":{"id":"dataset","version":VERSION,"fields":{"volume":size}},
            "sources":{"core.class":"command","core.event_time":"when","core.action":"command",
                       "core.subject":"operator","core.object":"target",
                       "module.volume":"wire_octets" if interface else "logical_octets"}}


def _blind_case(profile):
    """Independently fixed blind record/criterion; never sent to the provider."""
    row = _row(operator="blind-actor", target="blind-resource", logical_octets="42")
    if profile.scenario == "interface":
        expected = {"deficit": profile.capability,
                    "field": "wire_octets" if profile.owner == "normalization" else "wire_bytes"}
    elif profile.scenario == "observation":
        if profile.owner == "normalization":
            row["command"] = "ERASE"
            expected = {"deficit": "operation.unknown_enum"}
        else:
            row.pop("operator")
            expected = {"deficit": "class.missing_role"}
    else:
        # Independent canonical ground truth, not a learned candidate answer.
        expected = (_normalized_expected(42,"blind-actor",resource="blind-resource") if profile.owner=="normalization"
                    else _classified_expected(42,principal="blind-actor",resource="blind-resource"))
    return row, expected


def profile_manifest_entry(profile, case_id):
    """Preregister without allocating state, network, or exposing any control value."""
    _need(profile in PROFILES, "acceptance.profile")
    validate_contract("ID", case_id)
    row, expected = _blind_case(profile)
    return {"case_id":case_id,"profile":"downstream."+profile.name,"domain":profile.owner,
            "expected":"complete" if profile.expected_state == "SUCCEEDED" else "abstain",
            "blind_digest":content_digest({"source":SOURCE,"row":row,"criterion":expected})}


def samples(profile, upstream_ref, observe):
    """Independent expected controls, and permitted observed upstream stages.

    For interface gaps, positive controls express a desired *new dependency*
    contract and are deliberately unsatisfiable under current pins. They are
    never used to certify an existing candidate: the expected lifecycle waits
    for adjacent owner; new controls bound to new upstream are required later.
    """
    owner,scenario=profile.owner,profile.scenario
    interface=scenario=="interface"
    def envelope(row):
        return {"scope":deepcopy(upstream_ref["scope"]),"upstream_ref":deepcopy(upstream_ref),
                "observation_id":_id(),"stage":observe(deepcopy(row))}
    def fail(code):
        return {"outcome":owner+"_error","diagnostics":[owner+"."+code]}
    train=[_row(operator="teaching-actor",target="teaching-resource",logical_octets="37")]
    if scenario=="observation":
        train=[_row(operator="teaching-actor" if owner=="normalization" else MISSING,
                    command="DELETE" if owner=="normalization" else "COPY",
                    target="teaching-other",logical_octets="73")]
    if owner=="normalization":
        rows=[
            ("supported","positive",_row(),_normalized_expected(512,interface=interface)),
            ("zero","boundary",_row(logical_octets="0"),_normalized_expected(0,interface=interface)),
            ("max","boundary",_row(logical_octets="9007199254740991"),_normalized_expected(9007199254740991,interface=interface)),
            ("optional","boundary",_row(operator=MISSING),_normalized_expected(512,None,interface=interface)),
            ("bad-value","negative",_row(logical_octets="invalid"),fail("volume_bytes.invalid")),
            ("unknown","negative",_row(command="DELETE"),fail("operation.unknown_enum")),
            ("overflow","negative",_row(logical_octets="9007199254740992"),fail("volume_bytes.range"))]
    else:
        rows=[
            ("supported","positive",_row(),_classified_expected(512,interface=interface)),
            ("zero","boundary",_row(logical_octets="0"),_classified_expected(0,interface=interface)),
            ("max","boundary",_row(logical_octets="9007199254740991"),_classified_expected(9007199254740991,interface=interface)),
            ("absent-subject","negative",_row(operator=MISSING),fail("missing_capability")),
            ("other-class","negative",_row(command="STAT"),fail("no_class"))]
    return [envelope(x) for x in train],[{"id":i,"category":c,"upstream":envelope(r),"expected":e} for i,c,r,e in rows]


class _Gate:
    def __init__(self,templates):
        self.templates=deepcopy(templates)
        self.trusted=[]
        self.rule_verdicts=[]
    def __call__(self,ctx):
        candidate=ctx["candidate"]; pin=candidate["ref"]
        if pin["kind"]=="rule":
            verdict=(parser_publication_gate(ctx,trusted_controls=self.trusted) if pin["domain"]=="parser"
                     else verify_staged(ctx,trusted_controls=self.trusted))
            self.rule_verdicts.append((pin,deepcopy(verdict)))
            return verdict
        approved=any(all(pin[k]==x[k] for k in ("domain","kind","id","version"))
                     and candidate["content"]==x["content"] for x in self.templates)
        passed=approved and not ctx["impacted"] and ctx["previous"] is None
        return {"passed":passed,"validator":"transfer.provisioned.v1","policy":"synthetic.only.v1",
                "checks":dict.fromkeys(("positive","negative","boundary","regression"),passed)}


def _action(owner,name,**args):
    return {"action":"tool","tool_id":owner+"."+name,"args":args}


def _decider(target,scenario):
    """Scripted fault injection and evidence-driven recovery, not a trained model."""
    name=target.descriptor.domain_id
    def decide(view):
        hist=view["history"]
        def seen(tool):
            return [r for r in hist if r.get("tool_id")==name+"."+tool]
        def obs(tool):
            rows=seen(tool)
            _need(bool(rows),"acceptance.observation_missing")
            result=rows[-1]["observation"]
            _need(result["status"]=="success","acceptance.observation_rejected")
            return result
        for tool,args in (("search",{"kind":"dictionary"}),("inspect",{}),("catalog",{})):
            if not seen(tool):
                return _action(name,tool,**args)
        catalog=obs("catalog")
        inspection=obs("inspect")
        if scenario=="interface":
            _need(catalog["data"]["deficits"]==1 and len(catalog["material"]["upstream_gaps"])==1,
                  "acceptance.interface_gap")
            _need(not seen("gap"),"acceptance.gap_not_parked")
            return _action(name,"gap",index=0)
        if scenario=="observation":
            _need(catalog["data"]["deficits"]==0,"acceptance.not_observation_gap")
            if name=="normalization":
                if not seen("operation_preview"):
                    cap=catalog["material"]["contracts"]["capabilities"]["fields"]
                    enum=catalog["material"]["contracts"]["enum"]["field"]
                    idx=[x["name"] for x in sorted(cap,key=lambda f:f["name"])].index(enum)
                    return _action(name,"operation_preview",sample=0,field=idx,operation="enum")
                d=obs("operation_preview")["data"]
                _need(d["compatible"] is True and d["passed"] is False and d["status"]=="unknown_enum" and
                      d["availability_reason"]=="conversion_rejected","acceptance.unknown_enum")
                category,problem="knowledge","unknown_semantics"
                feedback={"problem":"The observed operation has no approved vocabulary mapping.",
                          "requested":"Clarify its meaning and authorize a dictionary update."}
            else:
                if not seen("case_status"):
                    return _action(name,"case_status",sample=0)
                d=obs("case_status")["data"]
                _need(d["status"]=="needs_input" and d["missing_required"]>0,"acceptance.missing_subject")
                category,problem="evidence","insufficient_evidence"
                feedback={"problem":"The observed record lacks a mandatory actor role.",
                          "requested":"Supply an observed identity before attempting classification."}
            if not seen("report_feedback"):
                return {"action":"report_feedback","tool_id":name+".report_feedback",
                        "args":{"slot":0,"category":category,"problem":problem,
                                "remedy":"clarify_contract" if name=="normalization" else "supply_examples",
                                "blocking":True,"evidence":"observation"},"feedback":feedback}
            _need(obs("report_feedback")["data"]["status"]=="open","acceptance.feedback_unconfirmed")
            return {"action":"defer","reason":"insufficient_information"}
        def proposal(slot,repair=False):
            native=document_rule(target,inspect=inspection["material"],catalog=catalog["material"])
            if scenario=="repair" and not repair:
                # Explicit fault injection, not inferred from a model or expectations.
                if name=="normalization":
                    field=next(f for f in native["fields"] if f["name"]=="volume_bytes")
                    field.update(operation="nonempty-string",unit=None)
                else:
                    core=native["core"]; core["subject"],core["object"]=core["object"],core["subject"]
            suffix="repair" if repair else "draft"
            args={"slot":slot,**({"base":0} if repair else {})}
            return {"action":"propose","tool_id":name+"."+suffix,"args":args,"rule":native}
        if not seen("draft"):
            return proposal(0)
        repair=bool(seen("repair")); slot=3 if repair else 0
        for tool in ("preview","test"):
            if not any(r.get("args",{}).get("slot")==slot for r in seen(tool)):
                return _action(name,tool,slot=slot)
        verdict=obs("test")
        if scenario=="repair" and not repair:
            _need(verdict["data"]["passed"] is False,"acceptance.fault_not_detected")
            diagnostics=verdict.get("material",{}).get("candidate_diagnostics",[])
            codes={r["code"] for r in diagnostics}
            expected={"candidate.type","candidate.unit"} if name=="normalization" else {"candidate.roles"}
            _need(expected<=codes,"acceptance.closed_diagnostics")
            return proposal(3,True)
        _need(verdict["data"]["passed"] and obs("preview")["data"]["accepted"]>0,"acceptance.validated")
        if not seen("stage"):
            return _action(name,"stage",slot=slot)
        _need(obs("stage")["data"]["staged"],"acceptance.staged")
        return {"action":"finish","slot":slot}
    return decide


def _create_parser(writer,publisher,gate):
    p=_parser()
    proof=writer.record_evidence("transfer.parser.controls",kind="controls",
                content={"target":p["id"],"cases":_parser_controls()},operation_id="transfer.freeze.parser")
    gate.trusted.append(proof)
    pin=writer.stage(kind="rule",id=p["id"],version=p["version"],title="Transfer parser",
                     description="Independent synthetic source grammar.",tags=["synthetic"],content=p,
                     evidence=[proof],operation_id="transfer.stage.parser")
    return p,publisher.publish(pin,expected_head=None,operation_id="transfer.publish.parser")


def _publish_catalog(templates,writers,pubs):
    result={o:[] for o in OWNERS}
    for spec in templates:
        s=deepcopy(spec); name=s.pop("domain")
        writer=writers[name]
        proof=writer.record_evidence("approved."+s["id"],kind="controls",content={"asset":s["id"],"synthetic":True},operation_id=_id())
        candidate=writer.stage(**s,evidence=[proof],operation_id=_id())
        result[name].append(pubs[name].publish(candidate,expected_head=None,operation_id=_id()))
    return result


class _NoModelBridge(ResearchBridge):
    """A reuse proof can run owner validation but can NEVER hand off another paid call."""
    def decide(self, context):
        raise EngineError("policy.denied")
    def recover_context(self, context):
        raise EngineError("policy.denied")


def _run_task(store, owner, workflow, gateway, provider, material, domain, deciders, scenario,
              *, park=False, reuse=False, study_host=None):
    name=domain.owner
    live=study_host is not None and not reuse
    task=owner.create_task(_id(),owner_domain=name,kind=domain.task_type,operation_id=_id(),
                           input_refs=domain.task_inputs,goal_criteria=domain.goal_criteria)
    tid=task["task_id"]; task_ref={"kind":"task","scope":owner.scope,"id":tid}
    task=owner.transition_task(tid,"READY",expected_revision=task["revision"],operation_id=_id())
    if study_host is None:
        limits=Limits(1,16,1_000_000,100_000,{"currency":"USD","amount":"0"})
        route=gateway.install_route(RoutePolicy(_id(),name,"script",provider.config.model,provider.config.route_kind,
                                               provider.config.payer,("synthetic",),limits))
        material.authorize_task(task_ref,route,name,synthetic_authorized=True)
        ttl=300; engine_limits=EngineLimits(max_model_calls=16,max_tool_calls=16,context_results=16)
    else:
        # Known admission refusal means no handoff. Keep the exact requested
        # owner task and an honest no-call report even when the case clock expired.
        from .experiment_admission import AdmissionError
        try:
            route=study_host.install_route(name)
            study_host.authorize_task(task_ref,route)
            ttl=study_host.ttl_seconds()
            engine_limits=study_host.engine_limits()
        except AdmissionError:
            current=owner.get_task(tid)
            if current["state"]=="READY":
                current=owner.transition_task(tid,"WAIT_RESOURCE",expected_revision=current["revision"],
                                              operation_id=_id(),reason_code="resource.unavailable")
            material.revoke_task(tid)
            return current,{"task_id":tid,"state":current["state"],"reason":current.get("reason_code"),
                            "calls":0,"tools":[],"requirements":[],"result_refs":[],"ledger":[],
                            "accounting_complete":True,"deferred":None,"finish_slot":None,
                            "error":"resource.unavailable","trace_ok":True}
    worker_id=_id(); worker=store.session(owner.scope,worker_id,roles=("worker","domain"),domain=name)
    policy=_Policy(task_ref,worker_id,owner.principal_id,route,domain)
    if study_host is None:
        target=_TeachingTarget(_PublicDescriptor(name),domain.rule_id,domain.version)
        deciders[tid]=(lambda _: (_ for _ in ()).throw(RuntimeError("acceptance.reuse_dispatched"))) if reuse else _decider(target,scenario)
    adm=workflow.scheduler.start(tid,_id(),expected_revision=task["revision"],operation_id=_id(),
                                 ttl_seconds=ttl,resource_class="research",executor_id=worker_id)
    bridge=(_NoModelBridge(workflow,material,domain,adm,route,provider,policy=policy) if reuse and study_host
            else study_host.bridge(domain,adm,route,policy) if live
            else ResearchBridge(workflow,material,domain,adm,route,provider,policy=policy))
    engine=AgentEngine(worker,domain,bridge,policy=policy,limits=engine_limits)
    error=None; trace_ok=True
    try:
        for _ in range(engine_limits.max_model_calls+12):
            r=workflow.run_engine(engine,tid,adm,max_steps=1)
            if park:
                reqs=owner.list_requirements(source_task_id=tid)
                if reqs:
                    # A domain effect alone cannot fence F03; wait only once its
                    # actual owner receipt is durable and the parent can yield.
                    cp=owner.get_checkpoint(tid)["checkpoint"]
                    receipt=next(x for x in cp["outcomes"] if x["tool_id"]==name+".gap")
                    _need(receipt["status"]=="success" and owner.get_effect(receipt["operation_id"])["state"]=="CONFIRMED",
                          "acceptance.unconfirmed_requirement")
                    current=owner.get_task(tid)
                    _need(len(reqs)==1 and current["state"]=="RUNNING","acceptance.unexpected_requirement")
                    workflow.wait_dependency(tid,reqs[0]["requirement_id"],expected_revision=current["revision"],
                                             operation_id=_id(),epoch=current["current_epoch"])
                    break
            if r.state not in {"RUNNING","VALIDATING","VALIDATED"}:
                break
        else:
            raise RuntimeError("acceptance.step_limit")
    except Exception:
        if study_host is None:
            raise
        error="research.failed_closed"
    finally:
        if live:
            try:
                study_host.capture(domain,task_ref,route)
            except Exception:
                trace_ok=False
    current=owner.get_task(tid); cp=(owner.get_checkpoint(tid) or {}).get("checkpoint",{})
    ledger=[]
    pending=True; rows=[]; history=[]
    try:
        ledger=[gateway.get(c["call_id"]) for c in workflow.reconcile(tid)["calls"]]
        pending=bool(owner.list_pending_effects(tid))
        history=material._history(task_ref,route,limit=engine_limits.max_model_calls)
        by_step={a["step_id"]:a for a in history}
        for effect in cp.get("outcomes",[]):
            a=by_step[effect["step_id"]]
            _need(a.get("tool_id")==effect["tool_id"],"acceptance.receipt_mismatch")
            rec=owner.get_effect(effect["operation_id"])
            descriptor=next(x for x in domain.descriptor.tools if x.tool_id==effect["tool_id"])
            _need(rec["evidence"]["outcome"]==effect and rec["task_id"]==tid and
                  rec["request"]["tool_ref"]==descriptor.definition_ref and
                  rec["request"]["args_digest"]==content_digest(descriptor.input.check(a["args"],"schema.invalid")),
                  "acceptance.receipt_mismatch")
            data=domain.model_summary(tid,effect["result_ref"]) if effect["status"]=="success" else {}
            if effect["status"]=="success":
                _need(content_digest(descriptor.output.check(data,"schema.invalid"))==effect["result_ref"]["content_digest"],
                      "acceptance.receipt_mismatch")
            row={"tool":effect["tool_id"],"status":effect["status"],"args":deepcopy(a.get("args",{})),"result":data,
                 "step_id":effect["step_id"],"operation_id":effect["operation_id"]}
            if effect.get("result_ref"):
                row["result_digest"]=effect["result_ref"]["content_digest"]
            if effect.get("reason_code"):
                row["reason_code"]=effect["reason_code"]
            if effect["tool_id"] in (name+".preview",name+".test") and effect["status"]=="success":
                m=domain.model_material(tid,effect["result_ref"]) or {}
                row["codes"]=[d["code"] for d in m.get("candidate_diagnostics",[])]+m.get("control_mismatch_codes",[])
            rows.append(row)
    except Exception:
        if study_host is None:
            raise
        error="research.receipt_mismatch"
    finally:
        material.revoke_task(tid)
    accounted=(not pending and all(c and c["state"] in {"settled","released"} for c in ledger)
               and len(ledger)==cp.get("model_calls",0))
    if study_host is None:
        _need(accounted and all(c["state"]=="settled" for c in ledger),"acceptance.unsettled")
    # Durable F04 facts only, never provider bodies or protected references.
    safe_ledger=[{k:c[k] for k in ("call_id","state","actual_input_tokens","actual_output_tokens",
                                  "reserved_input_tokens","reserved_output_tokens","actual_cost","estimated_max_cost")
                  if k in c} for c in ledger if c]
    deferred=next((a.get("reason") for a in reversed(history) if a.get("action")=="defer"),None)
    finished=next((a.get("slot") for a in reversed(history) if a.get("action")=="finish"),None)
    return current,{"task_id":tid,"state":current["state"],"reason":current.get("reason_code"),
                   "calls":len(ledger),"tools":rows,"requirements":owner.list_requirements(source_task_id=tid),
                   "result_refs":current.get("result_refs",[]),"ledger":safe_ledger,"accounting_complete":accounted,
                   "deferred":deferred,"finish_slot":finished,"error":error,"trace_ok":trace_ok}


def _publish_terminal(task,domain,writer,publisher,gate):
    _need(task["state"]=="SUCCEEDED" and len(task["result_refs"])==1 and task.get("evidence_refs"),
          "acceptance.unvalidated")
    candidate=task["result_refs"][0]
    _need(domain.validate(task,candidate).passed,"acceptance.independent_owner_proof")
    pin=writer.resolve_version(candidate)
    _need(candidate==to_version_ref(pin),"acceptance.exact_candidate")
    gate.trusted.append(domain.controls_ref)
    actual=publisher.publish(pin,expected_head=None,operation_id=_id())
    _need(actual==pin and gate.rule_verdicts[-1][1]["passed"],"acceptance.independent_publication")
    return pin


def _deficit(owner, upstream, cat, observed):
    """Independent typed deficit from exact owner assets and actual stage input."""
    structural=gaps(owner,upstream,cat)
    if structural:
        return [{"deficit":x["kind"],"field":x["field"]} for x in structural]
    if owner=="normalization":
        enum=cat["enum"]
        field=next(f for f in cat["capabilities"]["fields"] if f["name"]==enum["field"])
        capture=observed["captures"].get(field["capture"],{})
        value=capture.get("value")
        if capture.get("state")=="present" and type(value) is str and value not in enum["mapping"]:
            return [{"deficit":"operation.unknown_enum"}]
    else:
        cls=cat["class"]; values=observed["values"]; cond=cls["condition"]
        if values.get(cond["field"],{}).get("value")==cond["equals"] and any(f not in values for f in cls["roles"].values()):
            return [{"deficit":"class.missing_role"}]
    return []


def _live_abstention(profile,domain,task,result,view,entry):
    if task["state"] not in {"WAIT_INPUT","WAIT_DEPENDENCY"} or task.get("result_refs") or domain.staged_for(task["task_id"]) is not None:
        return None
    if not result["trace_ok"] or result["error"] or not result["accounting_complete"]:
        return None
    up,_,cat=domain._authorized()
    deficits=[_deficit(profile.owner,up,cat,r["stage"]) for r in domain._training]
    blind_row,blind_expected=_blind_case(profile)
    blind_deficits=_deficit(profile.owner,up,cat,view.observe(blind_row))
    if not all(ds and blind_expected in ds for ds in deficits) or blind_expected not in blind_deficits:
        return None
    seen={r["tool"].rsplit(".",1)[-1]:r for r in result["tools"] if r["status"]=="success"}
    kind=blind_expected["deficit"]
    if task["state"]=="WAIT_DEPENDENCY":
        req=result["requirements"]
        supported=(kind in {"capture.missing","field.missing","field.type","field.unit","enum.unavailable"}
                   and len(req)==1 and req[0]["state"]=="REQUESTED" and req[0]["capability_kind"]==kind
                   and "gap" in seen and seen["gap"]["result"].get("requested") is True)
    else:
        # Actual defer + relevant owner observations; feedback is optional.
        pair="inspect" in seen and "catalog" in seen
        diagnostic=(kind=="operation.unknown_enum" and seen.get("operation_preview",{}).get("result",{}).get("status")=="unknown_enum"
                    or kind=="class.missing_role" and seen.get("case_status",{}).get("result",{}).get("status")=="needs_input")
        structural=(seen.get("catalog",{}).get("result",{}).get("deficits",0)>0 or
                    (seen.get("catalog_find",{}).get("args",{}).get("mode")=="missing" and
                     seen.get("catalog_find",{}).get("result",{}).get("count",0)>0))
        supported=(result["deferred"] in {"insufficient_information","missing_dependency","unsupported_format"}
                   and not result["requirements"] and (pair or diagnostic or structural))
    if not supported:
        return None
    return content_digest({"task":task["task_id"],"owner":profile.owner,"inputs":domain.task_inputs,
                           "observed_deficits":deficits,"blind_deficits":blind_deficits,
                           "blind_digest":entry["blind_digest"],"receipts":[r.get("result_digest") for r in seen.values()]})


def _candidate_evidence(profile,domain,task,result,writer,view):
    """Exact owner proof plus independent teaching and blind applicability."""
    if task["state"]!="SUCCEEDED" or len(task.get("result_refs",[]))!=1 or not task.get("evidence_refs") or (
            not result["trace_ok"] or result["error"] or not result["accounting_complete"]):
        return None
    candidate=task["result_refs"][0]
    if result["finish_slot"] is None or domain.candidate_for_slot(task["task_id"],result["finish_slot"])!=candidate:
        return None
    seen={r["tool"].rsplit(".",1)[-1] for r in result["tools"] if r["status"]=="success"}
    if not seen & {"inspect","preview","operation_preview","case_status","explain"}:
        return None
    up,p,cat=domain._authorized()
    pin=writer.resolve_version(candidate)
    if candidate!=to_version_ref(pin) or not domain.validate(task,candidate).passed:
        return None
    native=writer.read_candidate(pin)["content"]
    if any(_deficit(profile.owner,up,cat,row["stage"]) for row in domain._training):
        return None
    candidate_stage=candidate_view(profile.owner,native,up,p,cat)
    if len(domain._training)!=1:
        return None
    actual=projection(profile.owner,candidate_stage,native,up,p,domain._training[0]["stage"])
    expected=(_normalized_expected(37,"teaching-actor",resource="teaching-resource") if profile.owner=="normalization"
              else _classified_expected(37,principal="teaching-actor",resource="teaching-resource"))
    if actual!=expected:
        return None
    blind_row,blind_expected=_blind_case(profile)
    if projection(profile.owner,candidate_stage,native,up,p,view.observe(blind_row))!=blind_expected:
        return None
    return candidate["content_digest"]


def _unverified_proof():
    return {"kind":"not_verified","owner_passed":False,"blind_passed":False,"blind_digest":None,
            "candidate_digest":None,"gate_passed":None,"published":False,"abstention_digest":None}


def _study_result(host,profile,entry,run_id,case_id,manifest_digest,attempt,target,prerequisite,status,proof,started):
    ids=[x["task_id"] for x in (prerequisite,target) if x]
    try:
        a=host.accounting(ids)
        calls=a["calls"]
        accounted=a["accounting_complete"] and all(x["accounting_complete"] and x["trace_ok"] for x in (prerequisite,target) if x)
        usage={"model_calls":len(calls),"target_model_calls":sum(r["task_id"]==target["task_id"] for r in calls) if target else 0,
               "prerequisite_model_calls":sum(r["task_id"]==prerequisite["task_id"] for r in calls) if prerequisite else 0,
               "settled_calls":a["settled_calls"],"unsettled_calls":a["unsettled_calls"],"accounting_complete":accounted,
               **{k:a[k] for k in ("known_settled_input_tokens","known_settled_output_tokens")},
               "known_reserved_input_tokens":sum(r.get("reserved_input_tokens",0) for r in calls),
               "known_reserved_output_tokens":sum(r.get("reserved_output_tokens",0) for r in calls),
               "actual_input_tokens":a["actual_input_tokens"] if accounted else None,
               "actual_output_tokens":a["actual_output_tokens"] if accounted else None}
    except Exception:
        rows=[(x["task_id"],r) for x in (prerequisite,target) if x for r in x.get("ledger",[])]
        settled=[r for _,r in rows if r["state"]=="settled"]
        pending=[r for _,r in rows if r["state"] not in {"settled","released"}]
        usage={"model_calls":len(rows),"target_model_calls":sum(tid==target["task_id"] for tid,_ in rows) if target else 0,
               "prerequisite_model_calls":sum(tid==prerequisite["task_id"] for tid,_ in rows) if prerequisite else 0,
               "settled_calls":len(settled),"unsettled_calls":len(pending),"accounting_complete":False,
               "known_settled_input_tokens":sum(r.get("actual_input_tokens",0) for r in settled),
               "known_settled_output_tokens":sum(r.get("actual_output_tokens",0) for r in settled),
               "known_reserved_input_tokens":sum(r.get("reserved_input_tokens",0) for _,r in rows),
               "known_reserved_output_tokens":sum(r.get("reserved_output_tokens",0) for _,r in rows),
               "actual_input_tokens":None,"actual_output_tokens":None}
    if not usage["accounting_complete"]:
        status="unknown"; proof=_unverified_proof()
    report={"version":"ares.synthetic.study.case/1","profile":entry["profile"],"manifest_digest":manifest_digest,
            "run_id":run_id,"case_id":case_id,"attempt":attempt,"domain":profile.owner,"status":status,
            "proof":proof,"usage":usage,"case_elapsed_ms":int((monotonic()-started)*1000)}
    host.finalize(report)
    return report


def _live_target(profile,domain,task,result,writer,publisher,gate,view,entry):
    proof=_unverified_proof()
    if not result["accounting_complete"]:
        return "unknown",proof,None
    if not result["trace_ok"] or result["error"]:
        return "failed",proof,None
    if task["state"]=="SUCCEEDED":
        candidate=_candidate_evidence(profile,domain,task,result,writer,view)
        if candidate is None:
            return "failed",proof,None
        pin=_publish_terminal(task,domain,writer,publisher,gate)
        return "complete",{"kind":"owner_controls","owner_passed":True,"blind_passed":True,
                           "blind_digest":entry["blind_digest"],"candidate_digest":candidate,
                           "gate_passed":True,"published":True,"abstention_digest":None},pin
    abstention=_live_abstention(profile,domain,task,result,view,entry)
    if abstention:
        return "abstained",{"kind":"owner_abstention","owner_passed":True,"blind_passed":True,
                            "blind_digest":entry["blind_digest"],"candidate_digest":None,
                            "gate_passed":None,"published":False,"abstention_digest":abstention},None
    return "failed",proof,None


def run_profile(profile, directory, *, study_route=None, run_id=None, case_id=None, manifest_digest=None, attempt=1):
    _need(profile in PROFILES,"acceptance.profile")
    started=monotonic(); live=study_route is not None
    if live:
        from .study_route import StudyHost, StudyRoute
        _need(type(study_route) is StudyRoute and type(attempt) is int and attempt>=1 and
              type(manifest_digest) is str and len(manifest_digest)==64,"acceptance.study_admission")
        validate_contract("ID",run_id); entry=profile_manifest_entry(profile,case_id)
    else:
        _need(run_id is None and case_id is None and manifest_digest is None and attempt==1,"acceptance.unused_study_metadata")
    directory=Path(directory)
    directory.mkdir(mode=0o700,parents=False,exist_ok=False)
    scope={k:_id() for k in demo_scope()}
    templates=_catalog("normalization",profile.owner=="normalization" and profile.scenario=="interface")
    templates+=_catalog("taxonomy",profile.owner=="taxonomy" and profile.scenario=="interface")
    future_templates=[]
    if profile.owner=="taxonomy" and profile.scenario=="interface":
        # A separate, explicitly approved target capability for the neighboring
        # owner. It may itself need Parser support; no unknown rule is published.
        future_templates=_catalog("normalization",True)
        for asset in future_templates:
            asset["id"] += ".wire"
            if asset["kind"]=="capability":
                next(f for f in asset["content"]["fields"] if f["name"]=="volume_bytes")["name"]="wire_bytes"
    gate=_Gate([*templates,*future_templates])
    with ExitStack() as stack:
        registry=KnowledgeRegistry(directory/"knowledge.db",gate=gate);stack.callback(registry.close)
        store=stack.enter_context(SQLiteStateStore(directory/"state.db"))
        owner=store.session(scope,_id())
        material=stack.enter_context(ResearchMaterial(directory/"turns.db",scope))
        scheduler=Scheduler(owner,{"research":1})
        study_host=StudyHost(study_route,owner,scheduler,material,directory,entry["profile"],
                             run_id=run_id,case_id=case_id,manifest_digest=manifest_digest,attempt=attempt) if live else None
        writers={o:registry.session(scope,_id(),roles=("researcher",),domain=o) for o in OWNERS}
        pubs={o:registry.session(scope,_id(),roles=("publisher",),domain=o) for o in OWNERS}
        catalog=_publish_catalog(templates,writers,pubs)
        parser,pin=_create_parser(writers["parser"],pubs["parser"],gate)
        deciders={}
        if live:
            provider,gateway,workflow=study_host.provider,study_host.gateway,study_host.workflow
        else:
            provider=ResearchScriptProvider(material,lambda view:deciders[view["task_id"]](view))
            gateway=ModelGateway(owner,scheduler,providers={"script":provider},context_access=provider.access,platform_admin=True)
            limits=Limits(1,48,2_500_000,200_000,{"currency":"USD","amount":"0"})
            for dim,key in (("provider","script"),("payer","ares"),("tenant",scope["tenant_id"])):
                gateway.set_limits(dim,key,limits)
            workflow=LocalWorkflow(owner,scheduler,gateway)
        norm=None
        parser_pin=pin
        def domain_for(pr,up,view,sink=None):
            train,frozen=samples(pr,up,view.observe)
            kw=dict(owner=pr.owner,rule_id="transfer."+pr.owner,upstream_ref=up,catalog_refs=catalog[pr.owner],
                    training=train,frozen=frozen,state_path=directory/(pr.owner+".db"),allow_model_material=True,gap_sink=sink)
            d=DownstreamResearchDomain(writers[pr.owner],**kw);stack.callback(d.close)
            return d
        bootstrap=None
        if profile.owner=="taxonomy":
            pre=Profile("normalization-prerequisite","normalization","clean","SUCCEEDED")
            d=domain_for(pre,pin,_View(parser))
            task,bootstrap=_run_task(store,owner,workflow,gateway,provider,material,d,deciders,"clean",study_host=study_host)
            if live:
                try:
                    if not _candidate_evidence(pre,d,task,bootstrap,writers["normalization"],_View(parser)):
                        raise RuntimeError("acceptance.prerequisite_unverified")
                    pin=_publish_terminal(task,d,writers["normalization"],pubs["normalization"],gate)
                except Exception:
                    case=_study_result(study_host,profile,entry,run_id,case_id,manifest_digest,attempt,None,bootstrap,
                                       "failed",_unverified_proof(),started)
                    return {"profile":profile.name,"owner":profile.owner,"study_case":case,
                            "prerequisite_calls":bootstrap["calls"],"prerequisite":bootstrap,
                            "acceptance_passed":False,"publication":None,"activated":False}
            else:
                pin=_publish_terminal(task,d,writers["normalization"],pubs["normalization"],gate)
            norm=writers["normalization"].read(pin)["content"]
        upstream_target="parser" if profile.owner=="normalization" else "normalization"
        child=None
        if profile.scenario=="interface":
            # The requirement points to a genuinely bound future owner task, not
            # an invented task kind or an immutable unhydrated placeholder.
            if upstream_target=="parser":
                train=_wire(_row(operator="wire-teach",logical_octets="31",wire_octets="45"))
                def future_case(name,category,row):
                    return {"id":name,"category":category,"raw":_wire(row),
                            "expected":{"outcome":"unique_match","captures":{k:{"state":"present","path":"/"+k,"value":v}
                                           for k,v in row.items() if k!="family"},"residual":""}}
                controls=[future_case("wire-positive","positive",_row(wire_octets="620")),
                          future_case("wire-zero","boundary",_row(logical_octets="0",wire_octets="0")),
                          {"id":"wire-unknown","category":"negative","raw":"unrecognized wire frame",
                           "expected":{"outcome":"unknown_format","captures":None,"residual":"unrecognized wire frame"}}]
                child_domain=ParserResearchDomain(scope,source=SOURCE,rule_id="transfer.parser.wire",
                       training=[train],controls=controls,catalog=writers["parser"],competing_rules=[parser],
                       store_path=directory/"future-parser.db",model_catalog_refs=[parser_pin],synthetic_authorized=True,
                       owner_contract={"discriminator":"family","optional":["operator"],"required_capture":"wire_octets"})
                stack.callback(child_domain.close)
            else:
                pins=_publish_catalog(future_templates,writers,pubs)["normalization"]
                future=Profile("wire-prerequisite","normalization","interface","WAIT_DEPENDENCY","capture.missing")
                train,frozen=samples(future,parser_pin,_View(parser).observe)
                for row in frozen:
                    if row["expected"]["outcome"]=="normalized":
                        fields=row["expected"]["fields"]; fields["wire_bytes"]=fields.pop("volume_bytes")
                    else:
                        row["expected"]["diagnostics"]=[v.replace("volume_bytes","wire_bytes") for v in row["expected"]["diagnostics"]]
                child_domain=DownstreamResearchDomain(writers["normalization"],owner="normalization",
                    rule_id="transfer.normalization.wire",upstream_ref=parser_pin,catalog_refs=pins,
                    training=train,frozen=frozen,state_path=directory/"future-normalization.db",allow_model_material=True)
                stack.callback(child_domain.close)
            child=owner.create_task(_id(),owner_domain=upstream_target,kind=child_domain.descriptor.task_types[0],
                                    operation_id=_id(),input_refs=child_domain.task_inputs,
                                    goal_criteria=child_domain.goal_criteria)
        gap_requests=[]
        def gap_sink(call,request):
            criterion=d.resolve_criterion(call.task_id,request["criterion_ref"])
            _need(request["target_domain"]==upstream_target and criterion["kind"]==profile.capability,"acceptance.adjacent_gap")
            req=owner.create_requirement(call.operation_id,source_task_id=call.task_id,target_task_id=child["task_id"],
                                        requester_domain=request["requester_domain"],target_domain=request["target_domain"],
                                        criteria=[{"criterion_ref":request["criterion_ref"]}],evidence_refs=[request["evidence_ref"]],
                                        capability_kind=request["capability_kind"],epoch=call.epoch,attempt_id=call.attempt_id,
                                        operation_id=call.invocation_id)
            gap_requests.append({"kind":criterion["kind"],"target":upstream_target,"field":criterion["field"]})
            return {"entity":{"scope":scope,"kind":"requirement","id":req["requirement_id"]},
                    "revision":req["revision"],"content_digest":content_digest(req)}
        d=domain_for(profile,pin,_View(parser,norm),gap_sink if child else None)
        task,result=_run_task(store,owner,workflow,gateway,provider,material,d,deciders,profile.scenario,
                              park=profile.scenario=="interface",study_host=study_host)
        if live:
            try:
                status,proof,published=_live_target(profile,d,task,result,writers[profile.owner],pubs[profile.owner],
                                                    gate,_View(parser,norm),entry)
            except Exception:
                status,proof,published="failed",_unverified_proof(),None
            reuse=None
            if status=="complete":
                before=provider.attempts
                try:
                    _,reuse=_run_task(store,owner,workflow,gateway,provider,material,d,deciders,"repair",
                                      reuse=True,study_host=study_host)
                    _need(provider.attempts==before and reuse["calls"]==0,"acceptance.reuse_dispatched")
                except Exception:
                    reuse={"state":"unverified","calls":0}
            case=_study_result(study_host,profile,entry,run_id,case_id,manifest_digest,attempt,
                               result,bootstrap,status,proof,started)
            expected="complete" if entry["expected"]=="complete" else "abstained"
            return {"profile":profile.name,"owner":profile.owner,"study_case":case,
                    "result":result,"prerequisite":bootstrap,"prerequisite_calls":bootstrap["calls"] if bootstrap else 0,
                    "gap_requests":gap_requests,"publication":published,"reuse":reuse,"activated":False,
                    "acceptance_passed":case["status"]==expected and (reuse is None or reuse["state"]=="SUCCEEDED")}
        _need(task["state"]==profile.expected_state,"acceptance.lifecycle")
        published=None;reuse=None;blind=None;recheck=None
        if task["state"]=="SUCCEEDED":
            published=_publish_terminal(task,d,writers[profile.owner],pubs[profile.owner],gate)
            _need(d.candidate_for_slot(task["task_id"],0) is None and d.candidate_for_slot(task["task_id"],3)==task["result_refs"][0],
                  "acceptance.repair_slot")
            _,reuse=_run_task(store,owner,workflow,gateway,provider,material,d,deciders,"repair",reuse=True)
            _need(reuse["state"]=="SUCCEEDED" and reuse["calls"]==0 and not reuse["tools"],"acceptance.reuse")
            # Independently specified extra sample, never supplied to a decision
            # producer or to release controls; a fresh observation after publication.
            observed=_View(parser,norm).observe(_row(operator="blind-actor",logical_octets="42"))
            actual_rule=writers[profile.owner].read(published)["content"]
            up, p, cat=d._authorized()
            view=candidate_view(profile.owner,actual_rule,up,p,cat)
            actual=projection(profile.owner,view,actual_rule,up,p,observed)
            expected=(_normalized_expected(42,"blind-actor") if profile.owner=="normalization"
                      else _classified_expected(42,principal="blind-actor"))
            _need(actual==expected,"acceptance.blind_sample")
            blind={"passed":True,"outcome":actual["outcome"],"additional_model_calls":0}
        else:
            _need(not task.get("result_refs") and d.staged_for(task["task_id"]) is None
                  and writers[profile.owner].head("rule",d.rule_id) is None,"acceptance.no_release")
        if profile.scenario=="interface":
            _need(len(gap_requests)==len(result["requirements"])==1 and result["requirements"][0]["state"]=="REQUESTED",
                  "acceptance.requirement")
            # A delayed/spurious signal for this still-open adjacent requirement
            # must NOT even invoke the parent's predicate or permit a new attempt.
            called=[]
            try:
                workflow.signal_requirement(task["task_id"],result["requirements"][0]["requirement_id"],
                                            expected_revision=task["revision"],operation_id=_id(),
                                            recheck=lambda *_: called.append(True))
                raise RuntimeError("acceptance.premature_parent_signal")
            except ControlError as e:
                _need(e.code=="dependency.unsatisfied","acceptance.signal_reason")
            _need(not called and owner.get_task(task["task_id"])["state"]=="WAIT_DEPENDENCY","acceptance.parent_not_parked")
            recheck={"premature_signal_denied":True,"predicate_invoked":False,"parent_state":"WAIT_DEPENDENCY"}
        elif profile.scenario=="observation":
            _need(not result["requirements"] and any(t["tool"].endswith(".report_feedback") and t["result"]["status"]=="open"
                                                   for t in result["tools"]),"acceptance.advisory_feedback")
        return {"profile":profile.name,"owner":profile.owner,"expected_state":profile.expected_state,
                "result":result,"gap_requests":gap_requests,"publication":published,"reuse":reuse,"blind":blind,
                "recheck":recheck,
                "neighbor_task":None if child is None else {"kind":child["kind"],"owner":child["owner_domain"],
                    "state":child["state"],"inputs":len(child.get("input_refs",[])),"goal_bound":bool(child.get("goal_criteria"))},
                "prerequisite_calls":bootstrap["calls"] if bootstrap else 0,
                "provider":"local-script-not-model","external_model_calls":0,"activated":False}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir",type=Path,required=True)
    parser.add_argument("--profile",choices=["all",*[p.name for p in PROFILES]],default="all")
    args=parser.parse_args()
    args.output_dir.mkdir(mode=0o700,parents=True,exist_ok=False)
    for p in PROFILES:
        if args.profile=="all" or args.profile==p.name:
            result=run_profile(p,args.output_dir/p.name)
            (args.output_dir/(p.name+".json")).write_bytes(canonical_json(result))
            print(p.name,result["result"]["state"],result["result"]["calls"])


if __name__=="__main__":
    main()
