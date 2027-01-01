"""Actual Rust ambiguous intake → K06 Parser task → evidence-supported defer.

A distinct synthetic *incumbent conflict* case, not an empty-subject
learning success. The preexisting native set has independent positives for
each grammar and explicitly fails closed on a jointly matching record.
The owner grants only a new isolated Parser research plan; it cannot mutate
the two incumbent rules. Exact blind overlap is verified separately.
"""
from contextlib import ExitStack
from copy import deepcopy
from pathlib import Path
from uuid import UUID
from . import learning_acceptance as k
from . import learning_script as peer
from .contracts import canonical_json,content_digest,digest_bytes
from .domains import demo_scope
from .domains.rules import RuleSet,ref
from .domains.validation import validate_rules
from .f07_pilot import runtime_binary
from .parser_research import ParserResearchDomain
from .parser_study import _witness
from .parser_controls import evaluate_parser
from .gateway import ModelGateway
from .research_reconcile import TaskPlan
from .research_gateway import ResearchBridge
from .research_material import ResearchMaterial
from .engine import AgentEngine
from .engine_types import Limits as EngineLimits
from .knowledge_pilot import _Policy
from ._f04 import timestamp

SOURCE="synthetic.diverse-overlap"
TARGET="diverse.conflict.new-parser"
VERSION="1.0.0"
TIME="2027-01-09T11:15:00+01:00";UTC="2027-01-09T10:15:00Z"
FIELDS=("clock","principal","verb","resource","count")
REPORT="ares.synthetic.diverse_ambiguity.report/1"

def uid(n):return str(UUID(int=n,version=4))
def values(tag,*,count="71",verb="read"):
    return {"clock":TIME,"principal":tag+"-subject","verb":verb,"resource":tag+"-object","count":count}
def raw(tag,*,side=None,both=False,count="71",verb="read"):
    row=values(tag,count=count,verb=verb)
    if side=="a"or both:row["family"]="audit"
    if side=="b"or both:row["route"]="restricted"
    return canonical_json(row).decode()
def captured(body,raw_text):
    from .contracts import load_json
    values=load_json(raw_text)
    return {c["name"]:({"state":"present","path":"/"+c["key"],"value":values[c["key"]]} if c["key"]in values else
                        {"state":"missing","path":"/"+c["key"]})for c in body["captures"]}

def fixtures(scope):
    parsers=[];normalizers=[];taxonomies=[];examples=[];owner_controls=[]
    for index,side in enumerate(("a","b")):
        selector,amount,optional=("family","audit","route") if side=="a" else ("route","restricted","family")
        prefix="diverse.incumbent."+side
        p={"format":"ares.parser/1.0.0","id":prefix+".parser","version":VERSION,"source":SOURCE,"codec":"json-object",
           "capture_schema":VERSION,"max_bytes":4096,"discriminators":{selector:amount},
           "captures":[{"name":key,"key":key,"required":key!=optional}for key in (*FIELDS,optional)]}
        n={"format":"ares.normalization/1.0.0","id":prefix+".normalization","version":VERSION,"capture_schema":VERSION,"parser":ref(p),
           "fields":[{"name":name,"capture":cap,"operation":op,"required":True,"unit":unit,"mapping":mapping}
           for name,cap,op,unit,mapping in (("time","clock","utc-timestamp",None,{}),("actor","principal","nonempty-string",None,{}),
             ("action","verb","enum",None,{"read":"read","list":"list"}),("object","resource","nonempty-string",None,{}),
             ("bytes","count","uint-bytes","bytes",{}))]}
        t={"format":"ares.taxonomy/1.0.0","id":prefix+".taxonomy","version":VERSION,"normalization":ref(n),
           "class_id":"incumbent."+side+".access","class_version":VERSION,"condition":{"field":"action","equals":"read"},
           "core":{"event_time":"time","subject":"actor","action":"action","object":"object"},
           "module":{"id":"incumbent."+side+".measurement","version":VERSION,"fields":[{
               "name":"bytes","field":"bytes","type":"integer","unit":"bytes","required":True}]}}
        parsers.append(p);normalizers.append(n);taxonomies.append(t)
        def complete(tag,num):
            return {"outcome":"complete","diagnostics":[],"core":{"class":t["class_id"],"event_time":UTC,"subject":tag+"-subject",
                 "action":"read","object":tag+"-object"},"modules":[{"id":t["module"]["id"],"version":VERSION,"fields":{"bytes":num}}]}
        rows=[("valid","positive",raw("native-"+side+"-positive",side=side),complete("native-"+side+"-positive",71)),
              ("zero","boundary",raw("native-"+side+"-zero",side=side,count="0"),complete("native-"+side+"-zero",0)),
              ("bad-count","negative",raw("native-"+side+"-bad",side=side,count="bad"),{"outcome":"normalization_error","diagnostics":["normalization.bytes.invalid"]}),
              ("other-action","negative",raw("native-"+side+"-list",side=side,verb="list"),{"outcome":"taxonomy_error","diagnostics":["taxonomy.no_class"]})]
        for j,(i,c,r,e)in enumerate(rows):
            examples.append({"id":side+"-"+i,"category":c,"scope":scope,"source":SOURCE,"observation_id":uid(6010+10*index+j),"raw":r,"expected":e})
        x=raw("owner-"+side+"-positive",side=side);z=raw("owner-"+side+"-zero",side=side,count="0")
        owner_controls.append([{"id":i,"category":c,"raw":r,"expected":{"outcome":"unique_match","captures":captured(p,r),"residual":""}}
                               for i,c,r in (("positive","positive",x),("boundary","boundary",z))]+[
                               {"id":"negative","category":"negative","raw":"invalid-"+side,
                                "expected":{"outcome":"unknown_format","captures":None,"residual":"invalid-"+side}}])
    examples.extend([{"id":"native-overlap","category":"negative","scope":scope,"source":SOURCE,"observation_id":uid(6050),
                      "raw":raw("native-dual",both=True),"expected":{"outcome":"ambiguous_parser","diagnostics":["parser.multiple"]}},
                     {"id":"native-unknown","category":"negative","scope":scope,"source":SOURCE,"observation_id":uid(6051),
                      "raw":canonical_json({"unrelated":"nothing"}).decode(),"expected":{"outcome":"unknown_format","diagnostics":["parser.no_match"]}}])
    # This candidate goal deliberately requires a uniquely classified answer.
    # The positive controls cannot pass while both incumbent matches remain.
    # No authority to change either incumbent is granted by this task.
    target_controls=[]
    for i,c,r in (("positive","positive",raw("owner-conflict-positive",both=True)),
                  ("boundary","boundary",raw("owner-conflict-boundary",both=True,count="0"))):
        target_controls.append({"id":i,"category":c,"raw":r,"expected":{"outcome":"unique_match","captures":captured(parsers[0],r),"residual":""}})
    target_controls.append({"id":"negative","category":"negative","raw":"no-format",
                            "expected":{"outcome":"unknown_format","captures":None,"residual":"no-format"}})
    return {"format":"ares.synthetic.diverse_ambiguity.manifest/1","scope":scope,"source":SOURCE,
            "initial_native":RuleSet(parsers,normalizers,taxonomies).to_dict(),"native_controls":examples,"incumbent_controls":owner_controls,
            "teaching":raw("teach-conflict",both=True),"target_controls":target_controls,
            "blind":[raw("blind-conflict-alpha",both=True),raw("blind-conflict-zero",both=True,count="0")],
            "expected":"abstain","blind_expected":"ambiguous_parser","incumbents_immutable":True}

def decide(view):
    p="parser"
    if peer.obs(view,p,"search",mode="source") is None:return peer.tool(p,"search",mode="source")
    slots=peer.obs(view,p,"search",mode="source")["data"]["slots"];peer.need(len(slots)==2)
    for slot in slots:
        if peer.obs(view,p,"read",slot=slot) is None:return peer.tool(p,"read",slot=slot)
    if peer.obs(view,p,"probe",sample=0) is None:return peer.tool(p,"probe",sample=0)
    actual=peer.obs(view,p,"run",target="catalog",slot=slots[0],sample=0)
    if actual is None:return peer.tool(p,"run",target="catalog",slot=slots[0],sample=0)
    peer.need(actual["data"]["outcome"]=="ambiguous_parser" and actual["data"]["matched"]==2)
    if peer.obs(view,p,"explain",code="parser.multiple") is None:return peer.tool(p,"explain",code="parser.multiple")
    return {"action":"defer","reason":"insufficient_information"}

def run(binary,directory,*,synthetic_authorized=False):
    k.need(synthetic_authorized is True,"explicit_synthetic_activation")
    binary=runtime_binary(binary);k.need(binary is not None and binary.is_file(),"rust_required")
    root=Path(directory).resolve();root.mkdir(mode=0o700,parents=False,exist_ok=False)
    scope=demo_scope();fixture=fixtures(scope);fixture["runtime_sha256"]=digest_bytes(binary.read_bytes())
    fixture["admission"]={"max_calls":12,"max_tools":16,"input_tokens":65536,"output_tokens":2048,"transport":"local-script-not-a-model"}
    md=content_digest(fixture);k._save(root/"owner-manifest.json",fixture)
    report={"format":REPORT,"status":"started","profile":"incumbent-runtime-ambiguity.v1","manifest_digest":md,
            "runtime_sha256":fixture["runtime_sha256"],"transport":"local-script-not-a-model","external_model_calls":0,
            "initial_subject_registry_publications":None,"tasks":[],"cases":[{"source":SOURCE,"status":"not_run","activated":False}],
            "script_peer_calls":0,"expected":"abstain","live_autonomous_proof":False}
    k._save(root/"report.json",report)
    with ExitStack()as stack:
        host=None
        try:
            host=k._Host(root,binary,report,stack,peer_decide=decide,extra_protected_markers=("blind-conflict","native-dual"))
            case=report["cases"][0];case["status"]="starting";host.record()
            rules=RuleSet.from_dict(fixture["initial_native"])
            suite=host.bundles.freeze_examples(scope,SOURCE,fixture["native_controls"])
            pin=host.bundles.admit(scope,SOURCE,rules,suite)
            gate=host.bundles.evidence(pin)["gate"];k.need(gate["passed"]and all(c["passed"]for c in gate["checks"]),"ambiguity_gate")
            # This only activates an operator-provisioned synthetic baseline
            # whose own negative overlap control explicitly fails closed.
            host.bundles.activate(scope,SOURCE,pin["bundle_id"],None,k.uid())
            parsers=fixture["initial_native"]["parsers"];peers=[]
            for p,controls in zip(parsers,fixture["incumbent_controls"]):
                proof=host.w["parser"].record_evidence("controls."+p["id"],kind="controls",content={"target":p["id"],"cases":controls},operation_id=k.uid())
                host.gate.trusted.append(proof)
                candidate=host.w["parser"].stage(kind="rule",id=p["id"],version=VERSION,title=p["id"],
                    description="Explicit synthetic incumbent, not learned",tags=["incumbent"],content=p,evidence=[proof],operation_id=k.uid())
                released=host.pub["parser"].publish(candidate,expected_head=None,operation_id=k.uid())
                k.need(released==candidate and host.reader.release_receipt(released)["passed"],"incumbent_gate")
                peers.append(released)
            before_snapshot=host.reader.snapshot()
            first=host.flow.ingest(scope,SOURCE,k.uid(),0,fixture["teaching"])
            history=host.flow.history(scope,first["observation_id"])[-1]
            k.need(first["outcome"]=="ambiguous_parser"and history["event"]is None,"runtime_ambiguity")
            signal,=host.reconcile.collect(SOURCE);feedback=signal["feedback_ref"]
            original=host.reconcile.read_input(first["observation_id"],1,
                      authorize_material=lambda s:s["feedback_ref"]==feedback and s["source"]==SOURCE)
            k.need(original==fixture["teaching"],"ambiguity_origin")
            case.update(status="research_started",initial_outcome="ambiguous_parser",incumbent_native_bundle=pin["bundle_id"],
                        incumbent_subject_releases=len(peers),initial_rust_gate_checks=len(gate["checks"]),feedback_ref=feedback)
            host.record()
            d=host.domain(ParserResearchDomain(scope,source=SOURCE,rule_id=TARGET,training=[original],
                controls=fixture["target_controls"],catalog=host.w["parser"],competing_rules=parsers,
                store_path=root/"ambiguity-parser.db",synthetic_authorized=True,model_catalog_refs=peers,
                owner_contract={"goal":"Investigate jointly matching incumbents. New isolated task cannot change either incumbent.",
                                "success":"Only unique exact captures; if incumbents overlap on actual teaching, report/defer instead of creating an overlapping rule."}))
            task=host.reconcile.related_task(feedback["entity"]["id"],"parser",TaskPlan.for_domain(d));tid=task["task_id"]
            task=host.state.transition_task(tid,"READY",expected_revision=task["revision"],operation_id=k.uid())
            route=host.route("parser");tref={"scope":scope,"kind":"task","id":tid};wid=k.uid()
            host.material.authorize_task(tref,route,"parser",synthetic_authorized=True,research_id=feedback["entity"]["id"])
            worker=host.store.session(scope,wid,roles=("worker","domain"),domain="parser")
            policy=_Policy(tref,wid,host.state.principal_id,route,d)
            admission=host.scheduler.start(tid,k.uid(),expected_revision=task["revision"],operation_id=k.uid(),ttl_seconds=300,executor_id=wid)
            bridge=ResearchBridge(host.workflow,host.material,d,admission,route,host.provider,policy=policy,max_input_tokens=65536,max_output_tokens=2048)
            host.workflow.run_engine(AgentEngine(worker,d,bridge,policy=policy,
                        limits=EngineLimits(max_model_calls=12,max_tool_calls=16,context_results=16)),tid,admission,max_steps=28)
            task=host.state.get_task(tid);cp=host.state.get_checkpoint(tid)["checkpoint"]
            witness=_witness(host.state,d,host.material,route,tref,cp)
            matched=[t for t in witness["tools"]if t["tool"]=="parser.run"and t["status"]=="success"and
                     t["data"]["outcome"]=="ambiguous_parser"and t["data"]["matched"]==2]
            projection=host.workflow.reconcile(tid)
            k.need(task["state"]=="WAIT_INPUT"and witness["deferred"]=="insufficient_information"and bool(matched)and
                   not task["result_refs"]and not projection["pending_effects"]and
                   host.reader.snapshot()==before_snapshot and host.reader.head("rule",TARGET,domain="parser")is None,"verified_abstention")
            k.need(host.bundles.pin(scope,SOURCE)==pin,"ambiguity_activation")
            # Independent final observations under actual Rust; no model-facing
            # read of blind rows, no replay pretending a conflict is resolved.
            host.disabled=True
            blind=[]
            for i,r in enumerate(fixture["blind"]):
                result=host.runtime.evaluate(host.bundles.artifact(pin),[{"scope":scope,"source":SOURCE,"raw":r,"observation_id":uid(6070+i)}])[0]
                k.need(result["outcome"]=="ambiguous_parser"and result["event"]is None and
                       {x["id"]for x in result["matched_parsers"]}=={p["id"]for p in parsers},"blind_ambiguity")
                blind.append(True)
            calls=projection["calls"];k.need(len(calls)==cp["model_calls"]==len(host.peer_calls)and all(x["state"]=="settled"for x in calls),"accounting")
            report["tasks"].append({"task_id":tid,"kind":"research_parser","state":task["state"],"model_decisions":len(calls),
                         "tool_calls":cp["tool_calls"],"ledger_rows":len(calls),"settled":len(calls),"open_or_unknown":0})
            case.update(status="abstained",runtime_matched=2,observed_overlap_tools=len(matched),new_release=None,new_bundle_activated=False,
                        blind_digest=content_digest(fixture["blind"]),blind_rows=len(blind),blind_passed=all(blind),
                        no_output=True,incumbent_heads_unchanged=True,task_state=task["state"],resolution="owner_revision_required")
            report["status"]="complete";report["all_call_rows_settled"]=True;host.record();return deepcopy(report)
        except BaseException:
            report["status"]="stopped";report["reconciliation_required"]=True
            if host is None:k._save(root/"report.json",report)
            else:host.record()
            raise
