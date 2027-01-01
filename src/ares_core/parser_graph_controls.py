"""Exact source graph validation, mixed-codec competition, owner publication gate."""
from __future__ import annotations
from copy import deepcopy
from .contracts import canonical_json, content_digest, digest_bytes, validate_scope
from .contracts_schema import MAX_INT
from .domains.rules import MAX_INPUT_BYTES, MAX_RULES, parser_shape, ref, token, version
from .domains.parser_graph import GRAPH_FORMAT, GraphProgram, parser_graph_limits
from .parser_controls import CATEGORIES, freeze_controls, record_bytes, run_parser
from .parser_graph_knowledge import (GraphKnowledgeError, graph_candidate_closure, graph_roots,
                                      direct_component_pins, resolve_components)

CONTROLS_FORMAT="ares.parser.graph-controls/1.0.0"
TEACHING_FORMAT="ares.parser.graph-teaching/1.0.0"
VALIDATOR="parser.graph.exact.v1"
POLICY="parser.graph.owner.frozen.v1"


def need(ok,reason="parser.graph.controls"):
    if not ok:raise GraphKnowledgeError(reason)


def target_for(rule):
    return {k:rule[k] for k in ("id","version","source","capture_schema")}


def scan_policy(value):
    need(type(value) is dict and set(value)=={"max_candidates","max_total_work"}
         and type(value["max_candidates"]) is int and 1<=value["max_candidates"]<=MAX_RULES
         and type(value["max_total_work"]) is int and 1<=value["max_total_work"]<=MAX_INT,
         "parser.graph.scan_policy")
    return deepcopy(value)


def freeze_graph_doc(doc,*,scope,target,teaching=False):
    need(type(doc) is dict and set(doc)=={"format","scope","target","scan_policy","cases"}
         and doc["format"]==(TEACHING_FORMAT if teaching else CONTROLS_FORMAT)
         and validate_scope(doc["scope"])==scope and doc["target"]==target)
    need(type(target) is dict and set(target)=={"id","version","source","capture_schema"}
         and token(target["id"]) and token(target["source"]) and version(target["version"])
         and target["capture_schema"]=="1.0.0")
    scan_policy(doc["scan_policy"])
    need(type(doc["cases"]) is list and len(doc["cases"])>0)
    if teaching:
        need(len(doc["cases"])<=16);rows=[]
        for r in doc["cases"]:
            need(type(r) is dict and set(r)=={"id","raw","expected"})
            rows.append({**deepcopy(r),"category":"positive" if r["expected"]["outcome"]=="unique_match" else "negative"})
    else:
        rows=doc["cases"];need({r["category"] for r in rows}==set(CATEGORIES))
    frozen=freeze_controls(rows,max_path=MAX_INPUT_BYTES+102)
    for r in frozen:
        need(r["expected"]["residual"]==("" if r["expected"]["outcome"]=="unique_match" else r["raw"]))
    return deepcopy(doc)


def disjoint_docs(training,controls):
    known={digest_bytes(record_bytes(r["raw"])) for r in training["cases"]}
    need(known.isdisjoint(digest_bytes(record_bytes(r["raw"])) for r in controls["cases"]),
         "parser.graph.training_overlap")


def _family(rule,peers,records,scope,policy):
    seen={};out=[]
    for r in [rule,*peers]:
        parser_shape(r)
        if r["source"]!=rule["source"]:continue
        native=ref(r)
        if r["id"] in seen:
            need(seen[r["id"]]==native,"parser.graph.rule_version_conflict");continue
        seen[r["id"]]=native;program=None
        if r["format"]==GRAPH_FORMAT:
            p=parser_graph_limits(r)
            program=GraphProgram(r,graph_candidate_closure(r,records,limits=p,scope=scope),p)
        out.append((r,program))
    need(len(out)<=policy["max_candidates"],"parser.graph.candidate_limit")
    return sorted(out,key=lambda x:x[0]["id"])


def _run_family(family,raw,source,target,policy):
    rb=record_bytes(raw);hits,errors,traces=[],[],[];remaining=policy["max_total_work"]
    for rule,program in family:
        if program is None:
            actual=run_parser(rule,raw,source=source)
        else:
            if remaining<=0:errors.append("parser.resource");break
            actual=program.run(raw,work_budget=remaining);remaining-=actual["resource_usage"]["work"]
            traces.append({"parser":ref(rule),"outcome":actual["outcome"],"trace":actual["trace"],
                           "resource_usage":actual["resource_usage"],"diagnostics":actual["diagnostics"]})
        if actual["outcome"]=="unique_match":hits.append(actual)
        elif actual["outcome"]=="parser_error":errors.extend(actual["diagnostics"])
    matched=[h["parser"] for h in hits]
    if len(hits)>1:outcome="ambiguous_parser";diagnostics=["parser.multiple",*errors]
    elif errors:outcome="parser_error";diagnostics=errors
    elif not hits:outcome="unknown_format";diagnostics=["parser.no_match"]
    else:outcome="unique_match";diagnostics=[]
    result={"outcome":outcome,"matched_parsers":matched,"diagnostics":diagnostics,
            "captures":hits[0]["captures"] if outcome=="unique_match" else None,
            "residual":"" if outcome=="unique_match" else raw,
            "provenance":{"source":source,"input_digest":digest_bytes(rb),"input_bytes":len(rb),
                          "target":target,"matched_parsers":matched},"candidate_traces":traces}
    if outcome=="unique_match":result.update(parser=hits[0]["parser"],capture_schema=hits[0]["capture_schema"])
    return result


def run_graph_family(rule,raw,*,peers=(),records,scope,policy):
    p=scan_policy(policy)
    return _run_family(_family(rule,peers,records,scope,p),raw,rule["source"],ref(rule),p)


def evaluate_graph_family(rule,doc,*,peers=(),records,scope,policy=None,teaching=False,legacy=False):
    if legacy:
        cases=freeze_controls(doc);policy=scan_policy(policy)
    else:
        frozen=freeze_graph_doc(doc,scope=scope,target=doc["target"],teaching=teaching);cases=frozen["cases"]
        policy=frozen["scan_policy"] if policy is None else scan_policy(policy)
    family=_family(rule,peers,records,scope,policy);alone=[r for r in family if r[0]["id"]==rule["id"]]
    target=ref(rule);rows=[]
    for r in cases:
        observed=_run_family(family,r["raw"],rule["source"],target,policy);expected=r["expected"]
        projected={k:observed[k] for k in ("outcome","captures","residual")}
        if expected["outcome"]=="candidate_rejected" and observed["outcome"] in ("unique_match","unknown_format"):
            own=_run_family(alone,r["raw"],rule["source"],target,policy)
            if own["outcome"]=="unknown_format":
                projected={"outcome":"candidate_rejected","captures":None,"residual":own["residual"]}
        reason="ok"
        if observed["outcome"] in ("parser_error","ambiguous_parser") or projected["outcome"]!=expected["outcome"]:reason="outcome"
        elif projected["outcome"]=="unique_match" and observed.get("parser")!=target:reason="different_rule"
        elif canonical_json(projected["captures"])!=canonical_json(expected["captures"]):reason="captures"
        elif projected["residual"]!=expected["residual"]:reason="residual"
        rows.append({"id":r["id"],"category":r.get("category"),"passed":reason=="ok","reason":reason,
                     "outcome":observed["outcome"],"sample_digest":observed["provenance"]["input_digest"],
                     "projection_digest":content_digest(projected),"expected_digest":content_digest(expected),
                     "matched_parsers":observed["matched_parsers"]})
    flags={c:any(r["category"]==c for r in rows) and all(r["passed"] for r in rows if r["category"]==c) for c in CATEGORIES}
    return {"passed":all(r["passed"] for r in rows) if teaching else all(flags.values()),
            "checks":flags,"rows":rows,"rule_ref":target,"controls_digest":content_digest(doc),
            "peer_refs":[ref(p) for p in peers],"validator":VALIDATOR}


def graph_publication_gate(context,*,trusted_controls,trusted_teaching):
    """Independent exact K01 candidate, peer and previous graph/legacy checks."""
    checks=dict.fromkeys((*CATEGORIES,"regression"),False)

    def evidence(record,proofs,kind,trusted):
        selected=[p for p in proofs if p["ref"] in trusted and p["ref"] in record["evidence"]
                  and p["ref"]["scope"]==record["ref"]["scope"] and p["ref"]["domain"]=="parser"
                  and p["ref"]["kind"]==kind]
        need(len(selected)==1,"parser.graph.independent_evidence")
        return selected[0]["content"]

    def controls(record,proofs):
        doc=evidence(record,proofs,"controls",trusted_controls)
        if record["content"]["format"]==GRAPH_FORMAT:
            return freeze_graph_doc(doc,scope=scope,target=target_for(record["content"])),False
        need(type(doc) is dict and set(doc)=={"target","cases"} and doc["target"]==record["ref"]["id"])
        return freeze_controls(doc["cases"]),True

    def verify(record,material,exact=False):
        rule=record["content"];pin=record["ref"];parser_shape(rule)
        need(pin["scope"]==scope and pin["domain"]=="parser" and pin["kind"]=="rule"
             and (pin["id"],pin["version"])==(rule["id"],rule["version"]))
        if rule["format"]==GRAPH_FORMAT:
            roots=graph_roots(rule)
            need(sorted(map(canonical_json,record["dependencies"]))==
                 sorted(map(canonical_json,direct_component_pins(roots,material,scope))),"parser.graph.edges")
            return resolve_components(material,roots,limits=parser_graph_limits(rule),scope=scope,exact=exact)
        need(not record["dependencies"],"parser.graph.edges");return []

    try:
        rec=context["candidate"];rule=rec["content"];scope=rec["ref"]["scope"]
        need(rule["format"]==GRAPH_FORMAT and not context["impacted"],"parser.graph.impact_unverified")
        previous=context["previous"];material=context["dependency_closure"];related=context["related_dependency_closure"]
        need(type(related) is list);verify(rec,material,exact=True)
        peers=[p for p in context["peers"] if p["content"]["source"]==rule["source"]];used={}
        for p in ([previous] if previous else [])+peers:
            for d in verify(p,related):used[content_digest(ref(d))]=ref(d)
        need(set(used)=={content_digest(ref(r["content"])) for r in related},"parser.graph.related_closure")
        all_records=[*material,*related];own,legacy=controls(rec,context["evidence"]);need(not legacy)
        teaching=evidence(rec,context["evidence"],"research",trusted_teaching)
        freeze_graph_doc(teaching,scope=scope,target=target_for(rule),teaching=True);disjoint_docs(teaching,own)
        need(teaching["scan_policy"]==own["scan_policy"])
        peer_rules=[p["content"] for p in peers]
        report=evaluate_graph_family(rule,own,peers=peer_rules,records=all_records,scope=scope)
        checks.update(report["checks"])
        regression=evaluate_graph_family(rule,teaching,peers=peer_rules,records=all_records,scope=scope,teaching=True)["passed"]
        if previous:
            need(previous["ref"]["id"]==rec["ref"]["id"] and previous["content"]["source"]==rule["source"])
            old,l=controls(previous,context["previous_evidence"])
            regression &= evaluate_graph_family(rule,old,peers=peer_rules,records=all_records,scope=scope,
                policy=own["scan_policy"] if l else None,legacy=l)["passed"]
        for peer in peers:
            old,l=controls(peer,context["related_evidence"])
            others=[rule,*[p["content"] for p in peers if p["ref"]!=peer["ref"]]]
            regression &= evaluate_graph_family(peer["content"],old,peers=others,records=all_records,scope=scope,
                policy=own["scan_policy"] if l else None,legacy=l)["passed"]
        checks["regression"]=bool(regression)
    except (ValueError,KeyError,TypeError,RecursionError):
        checks["regression"]=False
    return {"passed":all(checks.values()),"checks":checks,"validator":VALIDATOR,"policy":POLICY}
