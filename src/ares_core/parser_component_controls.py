"""Exact independent full-match component controls and K01 publication gate."""
from __future__ import annotations

from copy import deepcopy
from .contracts import canonical_json, content_digest, digest_bytes, validate_scope
from .domains.rules import ref, token, version
from .domains.parser_graph import COMPONENT_FORMAT
from .parser_controls import CATEGORIES, MAX_CONTROLS, record_bytes
from .parser_graph_knowledge import (GraphKnowledgeError, component_candidate_closure, component_children,
                                     direct_component_pins, graph_limits, limits_dict, resolve_components)

CONTROLS_FORMAT = "ares.parser.component-controls/1.0.0"
TEACHING_FORMAT = "ares.parser.component-teaching/1.0.0"
KINDS = ("literal", "atom", "composite")


def _need(ok, reason="parser.component.controls"):
    if not ok:
        raise GraphKnowledgeError(reason)


def _shape(value, keys, reason="parser.component.controls"):
    _need(type(value) is dict and set(value) == set(keys.split()), reason)


def _target(target):
    _shape(target, "id version kind")
    _need(token(target["id"]) and version(target["version"]) and target["kind"] in KINDS)


def _span(sp, raw_bytes):
    _shape(sp, "component_ref byte_start byte_length")
    pin = sp["component_ref"]
    _shape(pin, "id version digest")
    _need(token(pin["id"]) and version(pin["version"]) and type(pin["digest"]) is str
          and len(pin["digest"]) == 64 and all(c in "0123456789abcdef" for c in pin["digest"]))
    _need(type(sp["byte_start"]) is int and type(sp["byte_length"]) is int
          and 0 <= sp["byte_start"] <= raw_bytes and 0 <= sp["byte_length"] <= raw_bytes-sp["byte_start"])


def freeze_component_doc(doc, *, scope, target, limits, teaching=False):
    p = graph_limits(limits)
    _shape(doc, "format scope target limits cases")
    _target(doc["target"])
    _need(doc["format"] == (TEACHING_FORMAT if teaching else CONTROLS_FORMAT)
          and validate_scope(doc["scope"]) == scope and doc["target"] == target
          and doc["limits"] == limits_dict(p))
    rows = doc["cases"]
    _need(type(rows) is list and 0 < len(rows) <= (16 if teaching else MAX_CONTROLS))
    ids, digests = set(), set()
    for row in rows:
        _shape(row, "id raw expected" if teaching else "id category raw expected")
        _need(token(row["id"]) and row["id"] not in ids)
        ids.add(row["id"])
        raw = row["raw"]
        rb = record_bytes(raw)
        digest = digest_bytes(rb)
        _need(digest not in digests, "parser.component.overlap")
        digests.add(digest)
        exp = row["expected"]
        _shape(exp, "outcome present value residual spans")
        _need(exp["outcome"] in ("matched", "unknown_format") and type(exp["present"]) is bool
              and type(exp["residual"]) is str and type(exp["spans"]) is list and len(exp["spans"]) <= p.max_trace_rows)
        matched = exp["outcome"] == "matched"
        _need(exp["residual"] == ("" if matched else raw))
        _need(exp["present"] or exp["value"] is None)
        if not matched:
            _need(not exp["present"] and exp["value"] is None and not exp["spans"])
        for sp in exp["spans"]:
            _span(sp, len(rb))
        _need(len(canonical_json(exp["value"])) <= p.max_value_bytes)
        if not teaching:
            _need(row["category"] in CATEGORIES and
                  (row["category"] != "positive" or matched) and
                  (row["category"] != "negative" or not matched))
    if not teaching:
        _need({row["category"] for row in rows} == set(CATEGORIES))
    return deepcopy(doc)


def disjoint_component_docs(training, controls):
    def unique(doc):
        return {digest_bytes(record_bytes(row["raw"])) for row in doc["cases"]}
    _need(unique(training).isdisjoint(unique(controls)), "parser.component.training_overlap")


def component_projection(component, raw, actual):
    outcome = actual["outcome"]
    accepted = outcome == "matched"
    spans = []
    if accepted:
        root = ref(component)
        roots = [r for r in actual["trace"] if r["component_ref"] == root]
        _need(len(roots) == 1 and roots[0]["status"] == "matched" and
              roots[0]["byte_start"] == 0 and roots[0]["byte_length"] == len(record_bytes(raw)),
              "parser.component.root_span")
        spans = [{k: r[k] for k in ("component_ref","byte_start","byte_length")}
                 for r in actual["trace"] if r["component_ref"] != root and r["status"] == "matched"]
    return {"outcome": outcome, "present": actual["present"] if accepted else False,
            "value": actual["value"] if accepted else None,
            "residual": "" if accepted else raw, "spans": spans}


def run_component(component, raw, *, records, limits, scope):
    """Execute a real native independent component closure; protected values."""
    record_bytes(raw)
    runner = component_candidate_closure(component, records, limits=limits, scope=scope)
    actual = runner.inspect(ref(component), raw)
    return {"projection": component_projection(component, raw, actual),
            "trace": actual["trace"], "diagnostics": actual["diagnostics"], "resource_usage": actual["resource_usage"]}


def evaluate_component(component, controls, *, records, limits, scope, teaching=False):
    target = controls["target"]
    frozen = freeze_component_doc(controls, scope=scope, target=target, limits=limits, teaching=teaching)
    _need(component["kind"] == target["kind"], "parser.component.kind")
    runner = component_candidate_closure(component, records, limits=limits, scope=scope)
    rows = []
    for row in frozen["cases"]:
        actual = runner.inspect(ref(component), row["raw"])
        got = component_projection(component, row["raw"], actual)
        expected = row["expected"]
        status = got["outcome"]
        passed = status != "parser_error" and canonical_json(got) == canonical_json(expected)
        reason = "ok" if passed else "outcome" if status != expected["outcome"] else "value" if canonical_json([got["present"], got["value"]]) != canonical_json([expected["present"], expected["value"]]) else (
            "spans" if got["spans"] != expected["spans"] else "residual")
        rows.append({"id":row["id"],"category":row.get("category"),"outcome":status,"reason":reason,
                     "passed":passed,"sample_digest":digest_bytes(record_bytes(row["raw"])),
                     "actual_digest":content_digest(got),"expected_digest":content_digest(expected)})
    categories = {cat: any(r["category"]==cat for r in rows) and
                  all(r["passed"] for r in rows if r["category"]==cat) for cat in CATEGORIES}
    return {"passed": bool(rows) and all(r["passed"] for r in rows), "checks": categories,
            "rows":rows,"definition_ref":ref(component),"controls_digest":content_digest(frozen),
            "validator":"parser.component.full.v1"}


def component_publication_gate(context, *, trusted_controls, trusted_teaching):
    checks = dict.fromkeys((*CATEGORIES,"regression"),False)

    def evidence_for(rec, proofs, *, kind, trusted, fmt):
        selected=[p for p in proofs if p["ref"] in rec["evidence"] and p["ref"] in trusted
                  and p["ref"]["kind"]==kind and p["ref"]["domain"]=="parser"
                  and p["ref"]["scope"]==rec["ref"]["scope"] and p["content"]["format"]==fmt]
        _need(len(selected)==1,"parser.component.independent_evidence")
        return selected[0]["content"]
    try:
        rec,previous=context["candidate"],context["previous"]
        pin,definition=rec["ref"],rec["content"]
        _need(pin["domain"]=="parser" and pin["kind"]=="component" and definition["format"]==COMPONENT_FORMAT
              and (pin["id"],pin["version"])==(definition["id"],definition["version"])
              and not context["impacted"], "parser.component.impact_unverified")
        scope=pin["scope"]
        controls=evidence_for(rec,context["evidence"],kind="controls",trusted=trusted_controls,fmt=CONTROLS_FORMAT)
        teaching=evidence_for(rec,context["evidence"],kind="research",trusted=trusted_teaching,fmt=TEACHING_FORMAT)
        target={"id":definition["id"],"version":definition["version"],"kind":definition["kind"]}
        limits=graph_limits(controls["limits"])
        _need(controls["target"]==teaching["target"]==target)
        freeze_component_doc(teaching,scope=scope,target=target,limits=limits,teaching=True)
        disjoint_component_docs(teaching,controls)
        related=context["dependency_closure"]
        _need(sorted(map(canonical_json,rec["dependencies"]))==
              sorted(map(canonical_json,direct_component_pins(component_children(definition),related,scope))),
              "parser.component.edges")
        resolve_components(related,component_children(definition),limits=limits,scope=scope,exact=True)
        report=evaluate_component(definition,controls,records=related,limits=limits,scope=scope)
        checks.update(report["checks"])
        regression=evaluate_component(definition,teaching,records=related,limits=limits,scope=scope,teaching=True)["passed"]
        if previous is not None:
            _need(previous["ref"]["scope"]==scope and previous["ref"]["id"]==pin["id"]
                  and previous["content"]["kind"]==definition["kind"])
            old=evidence_for(previous,context["previous_evidence"],kind="controls",trusted=trusted_controls,fmt=CONTROLS_FORMAT)
            regression &= old["limits"] == limits_dict(limits) and evaluate_component(
                definition,old,records=related,limits=limits,scope=scope)["passed"]
        checks["regression"]=bool(regression)
    except (ValueError, KeyError, TypeError, RecursionError):
        checks["regression"]=False
    return {"passed":all(checks.values()),"checks":checks,"validator":"parser.component.full.v1",
            "policy":"parser.component.frozen.v1"}
