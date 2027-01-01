"""Independently versioned source-neutral Taxonomy classes and source bindings.

Native runtime rule format stays 1.1.0. Semantic class identities and aliases
are not source IDs or executable field bindings; exact K01 releases authorize
every relation. Old 1.0/1.1 catalogs remain unchanged.
"""
from __future__ import annotations
from copy import deepcopy
from .contracts import canonical_json,content_digest
from .domains.rules import DomainError,require,ref,token,version,reference_shape,module_definition_shape
from .downstream_module_catalog import (MODULE_FORMAT,CLASS_FORMAT as LEGACY_SOURCE_FORMAT,ROLES,
    check_module_catalog,MAX_MODULES)
CLASS_FORMAT="ares.taxonomy.class/1.0.0"
SOURCE_FORMAT="ares.research.dictionary/1.2.0"
CONTROLS_FORMAT="ares.taxonomy.class-controls/1.0.0"
MAX_CLASS_MODULES=MAX_MODULES-1 # upstream + class + source + modules + controls <= 32

def _shape(obj,keys,code="class.shape"):require(type(obj) is dict and set(obj)==set(keys.split()),code)
def _plain(v):return type(v) is str and 0<len(v)<=512 and v==v.strip() and all(c.isprintable() for c in v)
def class_id(native_id):
    require(token(native_id),"class.identity");return "class:"+native_id
def class_definition_shape(body):
    _shape(body,"format id version description aliases actions module_relations")
    require(body["format"]==CLASS_FORMAT and token(body["id"]) and version(body["version"]) and _plain(body["description"]),"class.identity")
    for key in ("aliases","actions"):
        rows=body[key];require(type(rows) is list and len(rows)<=32 and (key!="actions" or bool(rows))
            and all(token(x) for x in rows) and rows==sorted(set(rows)),"class.tokens")
    require(body["id"] not in body["aliases"],"class.alias")
    relations=body["module_relations"]
    require(type(relations) is list and 1<=len(relations)<=MAX_CLASS_MODULES,"class.relations")
    for row in relations:
        _shape(row,"module_ref required");reference_shape(row["module_ref"]);require(type(row["required"]) is bool,"class.relations")
    ids=[r["module_ref"]["id"] for r in relations];require(ids==sorted(set(ids)),"class.relations")
def _pin_identity(rec,scope):
    p=rec["ref"];b=rec["content"]
    require(p["scope"]==scope and p["domain"]=="taxonomy" and p["kind"]=="dictionary","class.scope")
    if b["format"]==CLASS_FORMAT:class_definition_shape(b);require(p["id"]==class_id(b["id"]) and p["version"]==b["version"],"class.identity")
    elif b["format"]==MODULE_FORMAT:module_definition_shape(b);require(p["id"]==b["id"] and p["version"]==b["version"] and not rec.get("dependencies"),"class.module")
    elif b["format"]==SOURCE_FORMAT:require(p["id"]==b["contract_id"] and p["version"]==b["contract_version"],"class.source_identity")
    else:raise DomainError("class.format")
def _refs(rows):return sorted(map(canonical_json,rows))
def verify_class_dependencies(rec,modules):
    cls=rec["content"];scope=rec["ref"]["scope"];_pin_identity(rec,scope)
    require(cls["format"]==CLASS_FORMAT and type(modules) is list and len(modules)==len(cls["module_relations"]),"class.relations")
    for r in modules:_pin_identity(r,scope);require(r["content"]["format"]==MODULE_FORMAT,"class.module")
    native=[ref(r["content"]) for r in modules]
    require(_refs(native)==_refs(a["module_ref"] for a in cls["module_relations"])
        and len({x["id"] for x in native})==len(native) and sum(len(r["content"]["fields"]) for r in modules)<=32,"class.relations")
    if "dependencies" in rec:require(_refs(rec["dependencies"])==_refs(r["ref"] for r in modules),"class.dependencies")
    return cls
def is_semantic_catalog(docs):
    return any(type(d.get("content")) is dict and d["content"].get("format") in {CLASS_FORMAT,SOURCE_FORMAT} for d in docs)
def check_semantic_catalog(docs):
    """Check exact class+source contract+all module release pins. Return the
    legacy native-facing 1.1 view only after verifying new semantics."""
    require(type(docs) in (list,tuple) and 3<=len(docs)<=MAX_CLASS_MODULES+2,"class.catalog")
    scope=docs[0]["ref"]["scope"];classes=[];sources=[];modules=[]
    for rec in docs:
        _pin_identity(rec,scope);f=rec["content"]["format"]
        (classes if f==CLASS_FORMAT else sources if f==SOURCE_FORMAT else modules).append(rec)
    require(len(classes)==len(sources)==1,"class.catalog")
    cls=verify_class_dependencies(classes[0],modules);src=sources[0]["content"]
    _shape(src,"format family id version contract_id contract_version source_id normalization_ref class_ref condition roles modules","class.source")
    require(src["family"]=="class" and (src["id"],src["version"])==(cls["id"],cls["version"])
        and src["class_ref"]==ref(cls) and token(src["source_id"]) and src["contract_id"]!=cls["id"],"class.source")
    reference_shape(src["normalization_ref"]);reference_shape(src["class_ref"])
    if "dependencies" in sources[0]:
        require(_refs(sources[0]["dependencies"])==_refs([classes[0]["ref"],*(r["ref"] for r in modules)]),"class.source_dependencies")
    relations=[{"module_ref":a["module_ref"],"required":a["required"]} for a in src["modules"]]
    require(relations==cls["module_relations"],"class.source_relations")
    # Reuse the existing module slots/types/order owner validator without
    # inventing a K01 digest: temporary projection isn't stored or returned as a ref.
    legacy=deepcopy(src);legacy["format"]=LEGACY_SOURCE_FORMAT
    for k in ("source_id","normalization_ref","class_ref"):legacy.pop(k)
    oldrec={"ref":sources[0]["ref"],"content":legacy}
    if "dependencies" in sources[0]:oldrec["dependencies"]=[r["ref"] for r in modules]
    view=check_module_catalog([oldrec,*modules])
    view["semantic_class"]=deepcopy(cls);view["source_contract"]=deepcopy(src)
    return view
def check_source_binding(cat,upstream,parser=None):
    if "semantic_class" not in cat:return
    cls,src=cat["semantic_class"],cat["source_contract"]
    require(src["normalization_ref"]==ref(upstream) and (parser is None or src["source_id"]==parser["source"]),"class.source_pin")
    action=next((f for f in upstream["fields"] if f["name"]==src["roles"]["action"]),None)
    require(action is not None and action["operation"]=="enum","class.action")
    values=set(action["mapping"].values());cond=src["condition"]
    if cond["field"]==action["name"]:require(cond["equals"] in values and cond["equals"] in cls["actions"],"class.action")
    else:require(bool(values) and values<=set(cls["actions"]),"class.action")
def class_projection(definition,alias,action):
    class_definition_shape(definition)
    if alias not in {definition["id"],*definition["aliases"]} or action not in definition["actions"]:
        return {"status":"not_match"}
    return {"status":"matched","class_id":definition["id"],"module_relations":deepcopy(definition["module_relations"])}
def validate_class_controls(proof,*,scope,target):
    _shape(proof,"format scope target cases","class.controls")
    require(proof["format"]==CONTROLS_FORMAT and proof["scope"]==scope and proof["target"]==target,"class.controls")
    rows=proof["cases"];require(type(rows) is list and 3<=len(rows)<=128,"class.controls")
    ids=set();facts=set();cats=set()
    for row in rows:
        _shape(row,"id category alias action expected","class.controls")
        require(token(row["id"]) and row["id"] not in ids and row["category"] in ("positive","negative","boundary")
            and token(row["alias"]) and token(row["action"]),"class.controls")
        facts_key=(row["alias"],row["action"]);require(facts_key not in facts,"class.controls_overlap");facts.add(facts_key);ids.add(row["id"]);cats.add(row["category"])
        e=row["expected"];require(type(e) is dict and e.get("status") in ("matched","not_match"),"class.controls")
        if e["status"]=="matched":
            _shape(e,"status class_id module_relations");require(e["class_id"]==target["id"] and type(e["module_relations"]) is list,"class.controls")
            for a in e["module_relations"]:_shape(a,"module_ref required");reference_shape(a["module_ref"]);require(type(a["required"]) is bool,"class.controls")
        else:_shape(e,"status")
        require((row["category"]!="positive" or e["status"]=="matched") and (row["category"]!="negative" or e["status"]=="not_match"),"class.controls")
    require(cats=={"positive","negative","boundary"},"class.controls")
    return rows
def class_control_report(definition,proof,*,scope,target):
    class_definition_shape(definition);rows=validate_class_controls(proof,scope=scope,target=target)
    result={k:True for k in ("positive","negative","boundary")}
    accepted_aliases=set();accepted_actions=set()
    for row in rows:
        actual=class_projection(definition,row["alias"],row["action"])
        # A separately approved reusable class with another canonical ID still
        # needs an explicit owner mapping. Never treat aliases as replacement ID.
        passed=canonical_json(actual)==canonical_json(row["expected"])
        result[row["category"]]&=passed
        if passed and actual["status"]=="matched":accepted_aliases.add(row["alias"]);accepted_actions.add(row["action"])
    # Every authored alias and action must independently appear in a successful
    # control. A novel untested alias/action is not a verified class definition.
    result["boundary"]&=accepted_aliases=={definition["id"],*definition["aliases"]} and accepted_actions==set(definition["actions"])
    return result
def verify_class_definition(ctx,*,trusted_controls):
    checks={k:False for k in ("positive","negative","boundary","regression")}
    try:
        rec=ctx["candidate"];cls=verify_class_dependencies(rec,ctx["dependencies"]);pin=rec["ref"]
        proof=[e for e in ctx["evidence"] if e["ref"]["kind"]=="controls"]
        require(len(proof)==1 and proof[0]["ref"] in trusted_controls,"class.controls_untrusted")
        target={"id":cls["id"],"version":cls["version"]}
        checks.update(class_control_report(cls,proof[0]["content"],scope=pin["scope"],target=target))
        aliases={cls["id"],*cls["aliases"]}
        aliases_ok=all(not aliases.intersection({p["content"]["id"],*p["content"]["aliases"]})
            for p in ctx["peers"] if p["content"].get("format")==CLASS_FORMAT and p["content"]["id"]!=cls["id"])
        previous=ctx["previous"];regression=not ctx["impacted"] and aliases_ok
        if previous is not None:
            old=[e for e in ctx["previous_evidence"] if e["ref"]["kind"]=="controls"]
            regression&=len(old)==1 and old[0]["ref"] in trusted_controls
            if regression:regression=all(class_control_report(cls,old[0]["content"],scope=pin["scope"],
                target={"id":cls["id"],"version":previous["content"]["version"]}).values())
        checks["regression"]=bool(regression)
    except (DomainError,ValueError,KeyError,TypeError,AttributeError):pass
    return {"passed":all(checks.values()),"checks":checks,"validator":"taxonomy-class/1.0.0","policy":"owner-class-controls/1.0.0"}
