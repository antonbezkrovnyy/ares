"""Exact scoped K01→native Parser component closure, never latest lookup.

Trusted owner resolves a bounded declared reference set. Independent gates
consume detached exact records from K01's CAS context, not live catalog reads.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import asdict, fields
from .contracts import canonical_json, content_digest
from .domains.rules import ref, version, token
from .domains.parser_graph import (COMPONENT_FORMAT, GRAPH_FORMAT, GraphLimits,
                                   ComponentSet, component_definition_shape, graph_rule_shape,
                                   component_dependencies, graph_component_roots, SOURCE_BYTES)


class GraphKnowledgeError(ValueError):
    """Stable scoped graph knowledge failure, never component text."""


def _need(ok, reason="parser.graph.knowledge"):
    if not ok:
        raise GraphKnowledgeError(reason)


def graph_limits(value):
    """Exact explicit policy, no default or model-supplied resource budget."""
    if type(value) is GraphLimits:
        return value
    _need(type(value) is dict and set(value) == {f.name for f in fields(GraphLimits)}, "parser.graph.limits")
    try:
        return GraphLimits(**value)
    except (ValueError, TypeError):
        raise GraphKnowledgeError("parser.graph.limits") from None


def limits_dict(value):
    return asdict(graph_limits(value))


def _native_key(pin):
    _need(type(pin) is dict and set(pin) == {"id", "version", "digest"} and token(pin["id"])
          and version(pin["version"]) and type(pin["digest"]) is str and len(pin["digest"]) == 64
          and all(ch in "0123456789abcdef" for ch in pin["digest"]), "parser.graph.reference")
    return (pin["id"], pin["version"], pin["digest"])


def unique_native(refs):
    values = {_native_key(pin): deepcopy(pin) for pin in refs}
    return [values[key] for key in sorted(values)]


def component_children(definition):
    return unique_native(component_dependencies(definition))


def graph_roots(rule):
    return unique_native(graph_component_roots(rule))


def _record_key(record, scope):
    _need(type(record) is dict and type(record.get("ref")) is dict and type(record.get("content")) is dict,
          "parser.graph.record")
    r, d = record["ref"], record["content"]
    _need(r.get("scope") == scope and r.get("domain") == "parser" and r.get("kind") == "component"
          and d.get("format") == COMPONENT_FORMAT and (r.get("id"), r.get("version")) == (d.get("id"), d.get("version"))
          and type(record.get("dependencies")) is list, "parser.graph.record")
    manifest={"identity":{k:v for k,v in r.items() if k!="digest"},
              "title":record.get("title"),"description":record.get("description"),
              "tags":record.get("tags"),"dependencies":record["dependencies"],
              "evidence":record.get("evidence"),"content_digest":content_digest(d)}
    _need(type(record.get("ordinal")) is int and record["ordinal"]>0 and
          content_digest(manifest)==r.get("digest"),"parser.graph.record_integrity")
    return _native_key(ref(d))


def component_records(session, approved_refs, *, limits, current=True):
    """Read only exact locally approved component references; no model IDs or fetch."""
    p = graph_limits(limits)
    _need(session.domain == "parser" and type(approved_refs) in (tuple, list)
          and len(approved_refs) <= p.max_components, "parser.graph.scope")
    records, seen = [], set()
    for pin in approved_refs:
        _need(type(pin) is dict and pin.get("scope") == session.scope and pin.get("domain") == "parser"
              and pin.get("kind") == "component", "parser.graph.scope")
        key = content_digest(pin)
        _need(key not in seen, "parser.graph.duplicate_reference")
        seen.add(key)
        stored = session.read(pin)
        _need(stored["ref"] == pin, "parser.graph.reference")
        _record_key(stored, session.scope)
        if current:
            _need(session.head("component", pin["id"]) == pin, "parser.graph.dependency_stale")
        records.append(stored)
    for record in records:
        resolve_components(records, [ref(record["content"])], limits=p, scope=session.scope)
    return records


def direct_component_pins(roots, records, scope):
    """Verify exact direct edges without silently adding a transitive child."""
    by_native = {}
    for rec in records:
        key = _record_key(rec, scope)
        prior = by_native.setdefault(key, rec)
        _need(prior["ref"] == rec["ref"] and prior["content"] == rec["content"], "parser.graph.reference")
    pins = []
    for root in unique_native(roots):
        record = by_native.get(_native_key(root))
        _need(record is not None, "parser.graph.missing_component")
        pins.append(deepcopy(record["ref"]))
    return sorted(pins, key=canonical_json)


def _keys(refs):
    return sorted(map(canonical_json, refs))


def resolve_components(records, roots, *, limits, scope, exact=False):
    """Selected exact transitive native closure, sorted as required by kernel."""
    p = graph_limits(limits)
    _need(type(records) in (list, tuple) and type(roots) in (list, tuple), "parser.graph.closure")
    by_native = {}
    for rec in records:
        key = _record_key(rec, scope)
        prior = by_native.setdefault(key, rec)
        _need(prior["ref"] == rec["ref"] and prior["content"] == rec["content"]
              and prior["dependencies"] == rec["dependencies"], "parser.graph.reference")
    seen, pending, ids = {}, unique_native(roots), {}
    while pending:
        root = pending.pop()
        key = _native_key(root)
        if key in seen:
            continue
        _need(len(seen) < p.max_components, "parser.graph.component_limit")
        r = by_native.get(key)
        _need(r is not None, "parser.graph.missing_component")
        _need(key[0] not in ids or ids[key[0]] == key, "parser.graph.component_version_conflict")
        ids[key[0]] = key
        definition = r["content"]
        try:
            component_definition_shape(definition, p)
            children = component_children(definition)
        except (ValueError, KeyError, TypeError, RecursionError):
            raise GraphKnowledgeError("parser.graph.component_shape") from None
        _need(_keys(r["dependencies"]) == _keys(direct_component_pins(children, records, scope)),
              "parser.graph.component_edges")
        seen[key] = r
        pending.extend(children)
    if exact:
        _need(set(by_native) == set(seen), "parser.graph.extra_component")
    native = [deepcopy(seen[key]["content"]) for key in sorted(seen)]
    _need(len(canonical_json(native)) <= SOURCE_BYTES, "parser.graph.source_bytes")
    try:
        ComponentSet(native, p)
    except (ValueError, KeyError, TypeError, RecursionError):
        raise GraphKnowledgeError("parser.graph.component_closure") from None
    return native


def component_candidate_closure(definition, records, *, limits, scope):
    """Candidate + exact approved children. No same-id replacement in children."""
    p = graph_limits(limits)
    component_definition_shape(definition, p)
    child_defs = resolve_components(records, component_children(definition), limits=p, scope=scope)
    _need(all(c["id"] != definition["id"] for c in child_defs), "parser.graph.component_self_reference")
    defs = sorted([*child_defs, deepcopy(definition)], key=lambda d: d["id"])
    _need(len(canonical_json(defs)) <= SOURCE_BYTES, "parser.graph.source_bytes")
    return ComponentSet(defs, p)


def graph_candidate_closure(rule, records, *, limits, scope):
    p = graph_limits(limits)
    graph_rule_shape(rule, p)
    return resolve_components(records, graph_roots(rule), limits=p, scope=scope)


def resolve_graph_release(record, resolve, *, scope):
    """Resolve exact direct/transitive release edges of one published graph.

    The trusted resolve port supplies exact local published records (and may
    additionally require current heads). No catalog query by native identity.
    Returns (component_records, native_definitions) for independent assembly.
    """
    _need(type(record) is dict and type(record.get("ref")) is dict and type(record.get("content")) is dict,
          "parser.graph.record")
    pin, rule = record["ref"], record["content"]
    _need(pin.get("scope")==scope and pin.get("domain")=="parser" and pin.get("kind")=="rule"
          and rule.get("format")==GRAPH_FORMAT and (pin.get("id"), pin.get("version"))==(rule.get("id"),rule.get("version"))
          and type(record.get("dependencies")) is list, "parser.graph.record")
    from .domains.parser_graph import parser_graph_limits
    limits=parser_graph_limits(rule); graph_rule_shape(rule,limits)
    records,visiting={},set()
    def visit(r):
        _need(type(r) is dict and r.get("scope")==scope and r.get("domain")=="parser" and r.get("kind")=="component",
              "parser.graph.record")
        key=canonical_json(r)
        if key in records:return
        _need(key not in visiting and len(visiting)+len(records)<limits.max_components,"parser.graph.component_limit")
        visiting.add(key); rec=resolve(r)
        _need(rec.get("ref")==r,"parser.graph.reference"); _record_key(rec,scope)
        for child in rec["dependencies"]:visit(child)
        visiting.remove(key);records[key]=rec
    for r in record["dependencies"]:visit(r)
    roots=graph_roots(rule); material=list(records.values())
    _need(_keys(record["dependencies"])==_keys(direct_component_pins(roots,material,scope)),"parser.graph.edges")
    native=resolve_components(material,roots,limits=limits,scope=scope,exact=True)
    return sorted(material,key=lambda x:canonical_json(x["ref"])),native
