"""Fixed six-case synthetic acceptance matrix; no network/model credentials.

Composes the actual K19, graph-learning, new plain-KV composed chain and
incumbent ambiguity runners. Their local stores and budgets remain separate;
no averaging away a missing or unknown case. This is not a Qwen benchmark.
"""
from dataclasses import asdict
from pathlib import Path
from copy import deepcopy
from uuid import UUID
import argparse
from . import learning_acceptance as legacy
from . import learning_fixture as lf
from . import graph_learning_fixture as gf
from . import graph_learning_profile as graph
from . import diverse_chain_fixture as cf
from . import diverse_chain_learning as chain
from . import diverse_ambiguity as ambiguity
from .contracts import content_digest,digest_bytes,load_json
from .domains import demo_scope
from .f07_pilot import runtime_binary

MANIFEST="ares.synthetic.diverse_learning.matrix-manifest/1"
REPORT="ares.synthetic.diverse_learning.matrix-report/1"
PROFILE_ORDER=("legacy","graph","chain","ambiguity")
# Labels describe the exact requested outcome and scope. No score for an
# owner-provided prerequisite as a learned domain, or Base64 as Rust intake.
ROSTER=(
 ("legacy","alpha-json","json-object","complete",("parser","normalization","taxonomy"),(),True),
 ("legacy","beta-kv","ordered-kv","complete",("parser","normalization","taxonomy"),(),True),
 ("graph","cef-nested","cef-frame-kv-json-graph","complete",("parser",),("normalization","taxonomy"),True),
 ("graph","unsupported-base64","unsupported-codec","abstain",(),(),False),
 ("chain","gamma-plain-kv","plain-kv-graph-two-step-enum","complete",("parser","normalization","taxonomy"),(),True),
 ("ambiguity","incumbent-conflict","overlapping-native-parsers","abstain",(),(),True),
)
class MatrixError(ValueError):pass
def need(ok,code):
    if not ok:raise MatrixError("diverse.matrix."+code)
def is_int(x):return type(x)is int and x>=0
def digest(x):return type(x)is str and len(x)==64 and all(c in "0123456789abcdef" for c in x)
def ident(x):
    try:return type(x)is str and str(UUID(x))==x
    except (TypeError,ValueError,AttributeError):return False

def child_manifests(binary_digest):
    """Freeze exact expected child inputs before any work. Child runner must
    independently emit these same immutable owner digests, or it is unknown.
    """
    s=demo_scope()
    a=lf.preregister(s);a.update(runtime_sha256=binary_digest,admission={"shared":asdict(legacy.GLOBAL),
        "per_source_stage":asdict(legacy.CASE_ROUTE),"per_source":asdict(legacy.CASE_BUDGET),
        "per_aux_task":asdict(legacy.AUX_ROUTE),"max_aux_tasks":legacy.MAX_AUX_TASKS,
        "case_deadline_seconds":legacy.CASE_SECONDS,"formats":list(legacy.FORMATS)})
    b=gf.preregister(s)
    c=cf.preregister(s);c.update(runtime_sha256=binary_digest,admission={"shared":asdict(legacy.GLOBAL),
        "case":asdict(legacy.CASE_BUDGET),"per_stage":asdict(legacy.CASE_ROUTE),"per_aux_task":asdict(legacy.AUX_ROUTE),
        "max_aux_tasks":15,"formats":list(chain.FORMATS),"case_deadline_seconds":legacy.CASE_SECONDS})
    d=ambiguity.fixtures(s);d.update(runtime_sha256=binary_digest,admission={"max_calls":12,"max_tools":16,
                               "input_tokens":65536,"output_tokens":2048,"transport":"local-script-not-a-model"})
    return {"legacy":a,"graph":b,"chain":c,"ambiguity":d}

def preregister(binary_digest):
    need(digest(binary_digest),"runtime_digest")
    children=child_manifests(binary_digest)
    cases=[{"profile":p,"case_id":i,"format":fmt,"expected":e,"learned_domains":list(learned),
           "operator_prerequisites":list(owner),"runtime_entry":entry}
           for p,i,fmt,e,learned,owner,entry in ROSTER]
    profile_budgets={"legacy":legacy.MAX_LEDGER_CALLS,"graph":gf.GLOBAL_CALL_LIMIT,
                     "chain":legacy.MAX_LEDGER_CALLS,"ambiguity":12}
    return {"format":MANIFEST,"runtime_sha256":binary_digest,"case_count":len(cases),
            "transport":"local-script-not-a-model","cases":cases,
            "children":[{"profile":p,"manifest_digest":content_digest(children[p]),"max_ledger_rows":profile_budgets[p]}
                        for p in PROFILE_ORDER],"max_total_ledger_rows":sum(profile_budgets.values()),
            "no_automatic_retry":True,"isolated_child_stores":True,"deterministic_demo_scope_ids":True}

def _save(root,report):legacy._save(root/"report.json",report)
def _profile_runner(name,binary,root):
    if name=="legacy":return legacy.run(binary,root,synthetic_authorized=True)
    if name=="graph":return graph.run(binary,root,synthetic_authorized=True)
    if name=="chain":return chain.run(binary,root,synthetic_authorized=True)
    if name=="ambiguity":return ambiguity.run(binary,root,synthetic_authorized=True)
    raise MatrixError("diverse.matrix.profile")

def _task_counts(r,*,graph_profile=False,abstention=False):
    tasks=r.get("tasks");need(type(tasks)is list and tasks,"task_receipts")
    ids=set()
    for t in tasks:
        need(ident(t.get("task_id")) and t["task_id"]not in ids and is_int(t.get("ledger_rows")) and
             is_int(t.get("settled")) and t["settled"]==t["ledger_rows"],"task_receipts")
        ids.add(t["task_id"])
        if graph_profile:need(t.get("unsettled")==0 and t.get("released")==0,"accounting")
        else:need(t.get("open_or_unknown")==0 and t.get("model_decisions")==t["ledger_rows"],"accounting")
        if "pending_effects"in t:need(t["pending_effects"]==0,"pending_effects")
        if not graph_profile and not abstention:need(t.get("state")=="SUCCEEDED","task_state")
    n=sum(t["ledger_rows"]for t in tasks)
    need(n==(r["script_decisions"] if graph_profile else r["script_peer_calls"]),"ledger_accounting")
    return n,ids

def _full_case(c):
    need(c.get("status")=="complete"and c.get("initial_outcome")=="unknown_format"and c.get("initial_source_rules_present")==0 and
         c.get("coordination_state")=="owner_releases_bound"and c.get("activated")is True and
         c.get("required_rechecks")==2 and type(c.get("requirement_receipts"))is list and
         {r["requester"]for r in c["requirement_receipts"]}=={"normalization","taxonomy"}and
         all(r["state"]=="SATISFIED"and r["recheck"]=="matched"and ident(r["requirement_id"])for r in c["requirement_receipts"])and
         is_int(c.get("rust_gate_checks"))and c["rust_gate_checks"]>0 and digest(c.get("admitted_bundle"))and digest(c.get("suite_digest"))and
         c.get("replay_outcome")==c.get("repeat_outcome")=="complete"and c.get("repeat_script_calls")==c.get("repeat_ledger_rows")==0,
         "full_chain_proof")
    need(all(type(c.get(k))is dict and digest(c[k].get("digest"))and c[k].get("domain")==d
             for k,d in (("parser_ref","parser"),("normalization_ref","normalization"),("taxonomy_ref","taxonomy"))),"release_proof")
    return {"actual":"complete","proof":"owner_gates_and_native_rust","rust_gate_checks":c["rust_gate_checks"],
            "requester_rechecks":2,"bundle_digest":c["admitted_bundle"],"suite_digest":c["suite_digest"],
            "replay":"complete","known_repeat":"complete","repeat_model_rows":0}

def _verify_profile(name,r,expected,binary_hash,root):
    # Both reports and private manifests originate inside the synthetic
    # runner's newly owned directory. No arbitrary report import at this API.
    graph_profile=name=="graph"
    manifest_name="manifest-owner-private.json"if graph_profile else "owner-manifest.json"
    report_name="report-public.json"if graph_profile else "report.json"
    manifest=load_json((root/manifest_name).read_bytes());stored=load_json((root/report_name).read_bytes())
    need(stored==r and content_digest(manifest)==expected["manifest_digest"]==r.get("manifest_digest") and
         r.get("runtime_sha256")==binary_hash and r.get("transport")=="local-script-not-a-model"and
         r.get("external_model_calls")==0 and r.get("live_autonomous_proof")is False,"profile_identity")
    need((r.get("state")if graph_profile else r.get("status"))=="complete","profile_stopped")
    need((r.get("all_settled")if graph_profile else r.get("all_call_rows_settled"))is True,"accounting")
    n,ids=_task_counts(r,graph_profile=graph_profile,abstention=name=="ambiguity")
    need(n<=expected["max_ledger_rows"],"profile_budget")
    results={}
    if name=="legacy":
        need(r.get("initial_subject_registry_publications")==0 and len(r["cases"])==2,"legacy_shape")
        for case_id in ("alpha-json","beta-kv"):
            c,=[c for c in r["cases"]if c["source"]=="learning."+case_id]
            results[case_id]=_full_case(c)
    elif name=="chain":
        need(r.get("initial_subject_registry_publications")==0 and len(r["cases"])==1,"chain_shape")
        c=r["cases"][0];need(c["source"]=="learning.gamma-plain-kv","chain_source")
        p=_full_case(c)
        g,seq=r["graph"],r["chain"]
        need(g["status"]=="verified"and g["native_format"]=="ares.parser/1.1.0"and g["blind_passed"]is True and
             is_int(g["blind_rows"])and g["blind_rows"]>0 and digest(g["blind_digest"])and
             seq["native_format"]=="ares.normalization/1.1.0"and seq["ordered_action_steps"]==2 and seq["release_gate_passed"]is True
             and digest(seq["expected_lineage_digest"]),"chain_proof")
        results["gamma-plain-kv"]={**p,"graph_blind_rows":g["blind_rows"],"ordered_action_steps":2}
    elif name=="graph":
        need(r.get("accounting_complete")is True and r.get("completed_cases")==r.get("planned_cases")==2 and
             r.get("initial_subject_registry_publications")==0,"graph_shape")
        trace=load_json((root/"trace-public.json").read_bytes())
        need(content_digest(trace)==r["trace_digest"]and trace["manifest_digest"]==r["manifest_digest"] and
             trace["ledger_rows"]==n and trace["unsettled"]==0 and trace["accounting_complete"]is True,"trace_proof")
        c,u=r["supported"],r["unsupported"]
        need(c["status"]=="complete"and c["initial_outcome"]=="unknown_format"and c["graph_gate_passed"]is True and
             c["graph_blind_passed"]is True and c["rust_gate_passed"]is True and c["replay_outcome"]==c["repeat_outcome"]=="complete"and
             c["repeat_model_calls"]==c["repeat_ledger_rows"]==0 and c["unknown_outcome"]=="unknown_format"and
             c["unknown_feedback_status"]=="awaiting_plan"and c["unknown_model_calls"]==0 and digest(c["admitted_bundle"])and
             digest(c["suite_digest"])and is_int(c["rust_gate_rows"])and c["rust_gate_rows"]>0,"graph_proof")
        need(len(r["operator_prerequisites"])==2 and {x["owner"]for x in r["operator_prerequisites"]}=={"normalization","taxonomy"}
             and all(x["model_calls"]==0 and x["release_gate_passed"]is True for x in r["operator_prerequisites"]),"prerequisite_separation")
        need(len(r["authored_components"])==3 and all(x["blind_passed"]is True and x["release_gate_passed"]is True for x in r["authored_components"]) and
             {t["role"]:t["ledger_rows"]for t in r["tasks"]if t["role"].startswith("repeat_")}=={"repeat_component":0,"repeat_graph":0},"component_reuse")
        results["cef-nested"]={"actual":"complete","proof":"learned_parser_owner_materialized_downstream_rust",
              "rust_gate_checks":c["rust_gate_rows"],"graph_blind_rows":c["graph_blind_rows"],"component_reuse_rows":0,
              "graph_reuse_rows":0,"bundle_digest":c["admitted_bundle"],"suite_digest":c["suite_digest"],
              "replay":"complete","known_repeat":"complete","repeat_model_rows":0,
              "fresh_unknown":"awaiting_plan","trace_digest":r["trace_digest"]}
        need(u["status"]=="abstained"and u["reason"]in ("unsupported_format","missing_dependency","insufficient_information")and
             not u["candidate_published"]and not u["activated"]and digest(u["blind_digest"])and digest(u["capability_proof_digest"]),"unsupported_proof")
        results["unsupported-base64"]={"actual":"abstain","proof":"independent_closed_codec_gap",
                        "capability_proof_digest":u["capability_proof_digest"],"blind_digest":u["blind_digest"],
                        "published":False,"activated":False}
    else:
        need(len(r["cases"])==1 and r["initial_subject_registry_publications"]==0,"ambiguity_shape")
        c=r["cases"][0]
        need(c["source"]==ambiguity.SOURCE and c["status"]=="abstained"and c["initial_outcome"]=="ambiguous_parser"and
             c["runtime_matched"]==2 and c["observed_overlap_tools"]>0 and c["task_state"]=="WAIT_INPUT"and
             c["new_release"]is None and c["new_bundle_activated"]is False and c["no_output"]is True and
             c["incumbent_heads_unchanged"]is True and c["blind_passed"]is True and c["blind_rows"]==2 and digest(c["blind_digest"]),"ambiguity_proof")
        results["incumbent-conflict"]={"actual":"abstain","proof":"actual_rust_conflict_and_owner_defer",
              "rust_gate_checks":c["initial_rust_gate_checks"],"blind_rows":c["blind_rows"],"blind_digest":c["blind_digest"],
              "matched_parsers":2,"observed_overlap_tools":c["observed_overlap_tools"],"no_output":True,"published":False,"activated":False}
    return results,n,ids,content_digest(stored)

def _summary(report):
    rows=report["cases"];matched=sum(c["actual"]==c["expected"]for c in rows)
    counts={k:sum(c["actual"]==k for c in rows)for k in ("complete","abstain","unknown","not_run","failed")}
    report["summary"]={"planned":len(rows),"matched_expected":matched,**counts,
                       "full_three_owner_learned":sum(c["actual"]=="complete"and c["learned_domains"]==["parser","normalization","taxonomy"]for c in rows),
                       "wrong_complete":sum(c["actual"]=="complete"and c["expected"]=="abstain"for c in rows)}
    # A stopped active profile may contain a charge not represented in its
    # public checkpoint. Never add an absent or unknown total as zero.
    known=sum(x["ledger_rows"]for x in report["profiles"]if x["status"] in ("verified","verified_unexpected"))
    report["known_verified_profile_ledger_rows"]=known
    report["confirmed_matrix_ledger_rows"]=known if report["status"]=="complete" else None

def run(binary,directory,*,synthetic_authorized=False):
    need(synthetic_authorized is True,"explicit_synthetic_activation")
    binary=runtime_binary(binary);need(binary is not None and binary.is_file(),"rust_required")
    root=Path(directory).resolve();root.mkdir(mode=0o700,parents=False,exist_ok=False)
    binary_hash=digest_bytes(binary.read_bytes());manifest=preregister(binary_hash);md=content_digest(manifest)
    legacy._save(root/"owner-manifest.json",manifest)
    report={"format":REPORT,"status":"started","transport":"local-script-not-a-model","external_model_calls":0,
            "live_autonomous_proof":False,"manifest_digest":md,"runtime_sha256":binary_hash,
            "cases":[{**deepcopy(c),"actual":"not_run","proof":None}for c in manifest["cases"]],
            "profiles":[{**c,"status":"not_run","ledger_rows":None,"report_digest":None}for c in manifest["children"]]}
    _summary(report);_save(root,report);ids=set()
    for selected in report["profiles"]:
        name=selected["profile"];selected["status"]="started"
        own=[c for c in report["cases"]if c["profile"]==name]
        for c in own:c["actual"]="unknown"
        _summary(report);_save(root,report)
        verified_projection=False
        try:
            # Exactly one new private child run; no fallback or restart of a
            # child with any uncertain F04 or owner effect.
            result=_profile_runner(name,binary,root/name)
            rows,n,task_ids,rd=_verify_profile(name,result,selected,binary_hash,root/name)
            need(not ids.intersection(task_ids)and set(rows)=={c["case_id"]for c in own},"duplicate_or_missing_proof")
            ids.update(task_ids)
            for c in own:
                row=rows[c["case_id"]];c["actual"]=row["actual"]
                c["proof"]={k:v for k,v in row.items()if k!="actual"}
            verified_projection=True
            correct=all(c["actual"]==c["expected"]for c in own)
            selected.update(status="verified" if correct else "verified_unexpected",ledger_rows=n,report_digest=rd)
            need(correct,"unexpected_verdict")
            need(sum(x["ledger_rows"]for x in report["profiles"]if x["status"] in ("verified","verified_unexpected"))<=manifest["max_total_ledger_rows"],"matrix_budget")
            _summary(report);_save(root,report)
        except BaseException:
            if not verified_projection:
                selected["status"]="stopped"
                for c in own:c["actual"]="unknown";c["proof"]=None
            report["status"]="stopped"
            report["reconciliation_required"]=not verified_projection
            _summary(report);_save(root,report)
            raise
    report["status"]="complete";_summary(report);_save(root,report)
    need(report["summary"]["matched_expected"]==len(manifest["cases"]),"matrix_incomplete")
    return deepcopy(report)

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--runtime",required=True);p.add_argument("--directory",required=True)
    p.add_argument("--authorize-synthetic-learning-and-activation",action="store_true")
    a=p.parse_args(argv);run(a.runtime,a.directory,synthetic_authorized=a.authorize_synthetic_learning_and_activation);return 0
if __name__=="__main__":raise SystemExit(main())
