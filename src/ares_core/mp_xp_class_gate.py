"""Optional explicit native class filter for MP target mapping 1.1.

Native class identity and conditions are not MP object/status/category names.
Only the owner mapping determines those target values. Literal captures are
all present; absent normalized values indicate a failed transform, not a clean
missing-input predicate. Other Parser codecs and timestamp applicability
comparisons remain blocked here until their exact missing/type semantics are
proved. No taxonomy import or vendor-side category inference.
"""
from .bundle_registry import _require,BundleError
from .domains import ref,evaluate
from .domains.rules import TYPES


def selected_class(rules,mapping):
    data=rules.to_dict();selector=mapping.get("class_filter")
    if selector is None:
        _require("class_filter" not in mapping,"xp.class_filter")
        return None
    _require(mapping["format"]=="ares.mp-siem-xp-mapping/1.1.0" and type(selector) is dict and
        set(selector)=={"taxonomy","class_id","class_version"} and len(data["parsers"])==len(data["normalizers"])==1 and
        data["parsers"][0]["codec"]=="literal-template","xp.class_filter")
    norm=data["normalizers"][0]
    matches=[t for t in data["taxonomies"] if t["normalization"]==ref(norm) and ref(t)==selector["taxonomy"] and
             (t["class_id"],t["class_version"])==(selector["class_id"],selector["class_version"])]
    _require(len(matches)==1,"xp.class_filter")
    t=matches[0];by={r["target"]:r for r in mapping["fields"]}
    for target,role in (("action","action"),("time","event_time")):
        r=by[target]
        _require(r["kind"]=="normalized" and r["field"]==t["core"][role] and r["required"] is True,"xp.class_filter_role")
    if t["format"]=="ares.taxonomy/1.1.0":
        defs={d["id"]:d for d in data["module_definitions"]}
        for binding in t["modules"]:
            definition=defs[binding["module_ref"]["id"]];slots={s["name"]:s for s in definition["slots"]}
            _require(ref(definition)==binding["module_ref"],"xp.class_filter")
            _require(all(p["op"]!="equals" or slots[p["slot"]]["type"]!="timestamp" for p in definition["applicability"]["all_of"]),"xp.class_filter_timestamp_predicate")
    return t


def emit_class_gate(b,rules,normalized,selected):
    """Evaluate the selected native class including all competing conditions,
    core required fields and typed module applicability before target outputs."""
    from .mp_xp_export import lit,eq,ne,inv,allof,anyof,Stmt
    data=rules.to_dict();begin=len(b.rows)
    def present(name):return ne(normalized[name],lit(None))
    def matches(t):
        name=t["condition"]["field"];flag=b.temp(lit(0))
        b.when(present(name),[Stmt("if",expr=eq(normalized[name],lit(t["condition"]["equals"])),body=(Stmt("assign",flag.value,lit(1)),))])
        return eq(flag,lit(1))
    b.guard(matches(selected))
    for other in data["taxonomies"]:
        if other!=selected and other["normalization"]==selected["normalization"]:b.guard(inv(matches(other)))
    for name in selected["core"].values():b.guard(present(name))
    if selected["format"]=="ares.taxonomy/1.0.0":
        for f in selected["module"]["fields"]:
            if f["required"]:b.guard(present(f["field"]))
    else:
        # RuleSet already validates slot type/unit and bound field identity. A
        # valid normalized value has the correct type/unit by construction.
        # For literal captures missing never occurs, so optional transform
        # failure is UNKNOWN. A proven unequal present slot alone dominates
        # unknown in native conjunction.
        definitions={d["id"]:d for d in data["module_definitions"]}
        for binding in selected["modules"]:
            definition=definitions[binding["module_ref"]["id"]];bound={r["slot"]:r["field"] for r in binding["bindings"]}
            application=b.temp(lit(1));false=b.temp(lit(0))
            for pred in definition["applicability"]["all_of"]:
                name=bound[pred["slot"]];value=normalized[name]
                b.when(eq(value,lit(None)),[Stmt("assign",application.value,lit(0))])
                if pred["op"]=="equals":
                    b.when(present(name),[Stmt("if",expr=ne(value,lit(pred["value"])),body=(Stmt("assign",application.value,lit(0)),Stmt("assign",false.value,lit(1))))])
            b.guard(anyof(eq(application,lit(1)),eq(false,lit(1))))
            if binding["required"]:b.guard(eq(application,lit(1)))
            body=[];outputs=[]
            for field in definition["fields"]:
                name=bound[field["slot"]];outputs.append(present(name))
                if field["required"]:body.append(Stmt("if",expr=inv(present(name)),body=(Stmt("drop"),)))
            body.append(Stmt("if",expr=inv(anyof(*outputs)),body=(Stmt("drop"),)))
            b.when(eq(application,lit(1)),body)
    b.finish(begin,drop=True)


def matches_frozen_class(rules,example,selected):
    # A separate native interpreter and the independently admitted full F07
    # control are the oracle, never the emitted XP code.
    observed=evaluate(rules,example["raw"],example["scope"],example["source"],example["observation_id"])
    _require(observed["outcome"]==example["expected"]["outcome"],"xp.class_filter_control")
    if observed["outcome"]!="complete":return False
    return observed["event"]["taxonomy"]==ref(selected)
