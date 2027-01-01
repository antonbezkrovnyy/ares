"""Scoped exact reusable Normalization definitions and independent source binding.

Reconstructed after executor loss. Native F05 single-primitive lowering stays
unchanged; K01 owns release authority and exact dependency/currentness checks.
"""
from copy import deepcopy
from datetime import datetime
import re

from .contracts import canonical_json, content_digest, validate_contract
from .contracts_schema import MAX_INT
from .domains.pipeline import _transform
from .normalization_primitives import UNITS, FAILURE_REASONS
from .normalization_chain import CHAIN_RULE_FORMAT,CHAIN_PROFILE_FORMAT,catalog_pin,policy_shape
from .domains.rules import (DomainError, MAX_FIELDS, TYPES, normalization_field_shape,
    normalization_shape, parser_shape, ref as native_ref, require, token, version)
from .downstream_checks import CLASSES, _Stage, check_samples, projection
from .knowledge_registry import KnowledgeError, to_version_ref
from .knowledge_search import KnowledgeSearch

SEMANTIC="ares.normalization.semantic-field/1.0.0"
LOOKUP="ares.normalization.lookup/1.0.0"
TRANSFORM="ares.normalization.transform/1.0.0"
PROFILE="ares.normalization.profile/1.0.0"
ASSET_CONTROLS="ares.normalization.asset-controls/1.0.0"
PROFILE_CONTROLS="ares.normalization.profile-controls/1.0.0"
GATE_VERSION="normalization-reusable/1.0.0"
_ASSETS={SEMANTIC:"capability",LOOKUP:"dictionary",TRANSFORM:"component",PROFILE:"component",CHAIN_PROFILE_FORMAT:"component"}
_PROFILE_FORMATS=(PROFILE,CHAIN_PROFILE_FORMAT)
_ERROR_REASONS=FAILURE_REASONS
_STAMP=re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")

def _shape(obj,*keys): require(type(obj) is dict and set(obj)==set(keys),"normalization.asset_shape")

def _target(doc):
    require(type(doc) is dict and doc.get("format") in _ASSETS and token(doc.get("id"))
            and version(doc.get("version")),"normalization.asset_identity")
    return {"kind":_ASSETS[doc["format"]],"id":doc["id"],"version":doc["version"]}

def _pin(pin,scope,*,owner="normalization",kind):
    to_version_ref(pin,published=True)
    require(pin["scope"]==scope and pin["domain"]==owner and pin["kind"]==kind,"normalization.pin")
    return deepcopy(pin)

def _same_refs(a,b):return sorted(map(canonical_json,a))==sorted(map(canonical_json,b))

def _unique_refs(rows):
    by={canonical_json(r):r for r in rows}
    require(len(by)<=32,"normalization.dependencies_limit")
    return [deepcopy(by[k]) for k in sorted(by)]

def _type_unit(typ,unit):
    require(typ in ("string","integer","timestamp") and (unit is None or (typ=="integer" and unit=="bytes")),
            "normalization.semantic_type")

def _field(operation,mapping,*,name="value",capture="input",required=True):
    f={"name":name,"capture":capture,"operation":operation,"required":required,
       "unit":UNITS[operation],"mapping":deepcopy(mapping)}
    normalization_field_shape(f);return f

def dependencies(doc,scope):
    validate_contract("Scope",scope);_target(doc);fmt=doc["format"]
    if fmt==SEMANTIC:
        _shape(doc,"format","id","version","field","meaning","type","unit")
        m=doc["meaning"]
        require(token(doc["field"]) and type(m) is str and 0<len(m)<=512 and m==m.strip()
                and all(c.isprintable() for c in m),"normalization.semantic")
        _type_unit(doc["type"],doc["unit"]);return []
    if fmt==LOOKUP:
        _shape(doc,"format","id","version","input","output","mapping","unknown")
        require(doc["input"]==doc["output"]=="string" and doc["unknown"]=="reject","normalization.lookup")
        _field("enum",doc["mapping"]);return []
    if fmt==TRANSFORM:
        _shape(doc,"format","id","version","input","operation","type","unit","parameters","dictionary")
        op=doc["operation"]
        require(doc["input"]=="scalar" and type(op) is str and op in TYPES and doc["type"]==TYPES[op]
                and doc["unit"]==UNITS[op],"normalization.transform")
        if op=="enum":
            require(doc["parameters"]=={},"normalization.transform_parameters")
            return [_pin(doc["dictionary"],scope,kind="dictionary")]
        require(doc["dictionary"] is None,"normalization.transform_dictionary")
        _field(op,doc["parameters"]);return []
    if fmt==CHAIN_PROFILE_FORMAT:
        _shape(doc,"format","id","version","parser","capture_schema","bindings","chain_policy","primitive_catalog")
        policy_shape(doc["chain_policy"]);require(doc["primitive_catalog"]==catalog_pin(),"normalization.chain_catalog")
    else:_shape(doc,"format","id","version","parser","capture_schema","bindings")
    require(version(doc["capture_schema"]) and type(doc["bindings"]) is list and
            1<=len(doc["bindings"])<=MAX_FIELDS,"normalization.profile")
    pins=[_pin(doc["parser"],scope,owner="parser",kind="rule")]
    for b in doc["bindings"]:
        _shape(b,"capture","required","semantic","transforms" if fmt==CHAIN_PROFILE_FORMAT else "transform")
        require(token(b["capture"]) and type(b["required"]) is bool,"normalization.profile_binding")
        pins.append(_pin(b["semantic"],scope,kind="capability"))
        if fmt==CHAIN_PROFILE_FORMAT:
            require(type(b["transforms"]) is list and 1<=len(b["transforms"])<=doc["chain_policy"]["max_steps"],
                    "normalization.chain_resource")
            pins.extend(_pin(t,scope,kind="component") for t in b["transforms"])
        else:pins.append(_pin(b["transform"],scope,kind="component"))
    if fmt==CHAIN_PROFILE_FORMAT:
        require(sum(len(b["transforms"]) for b in doc["bindings"])<=doc["chain_policy"]["max_total_steps"]
                and any(len(b["transforms"])>1 for b in doc["bindings"]),"normalization.chain_resource")
    return _unique_refs(pins)

def _entry(resolve,pin,scope,fmt=None):
    row=resolve(deepcopy(pin))
    require(type(row) is dict and row.get("ref")==pin and scope==pin["scope"]
            and type(row.get("ordinal")) is int and row["ordinal"]>0,"normalization.release")
    doc=row["content"]
    if fmt is not None:
        require(doc.get("format")==fmt and (doc["id"],doc["version"])==(pin["id"],pin["version"])
                and _same_refs(row["dependencies"],dependencies(doc,scope)),"normalization.asset_dependency")
    return row

def _mapping(doc,scope,resolve):
    require(doc["format"]==TRANSFORM,"normalization.transform");dependencies(doc,scope)
    return deepcopy(_entry(resolve,doc["dictionary"],scope,LOOKUP)["content"]["mapping"]
                    if doc["operation"]=="enum" else doc["parameters"])

def lower_profile(profile,scope,resolve):
    require(type(profile) is dict and profile.get("format") in _PROFILE_FORMATS,"normalization.profile")
    dependencies(profile,scope)
    parser=_entry(resolve,profile["parser"],scope)["content"];parser_shape(parser)
    require((parser["id"],parser["version"])==(profile["parser"]["id"],profile["parser"]["version"])
            and parser["capture_schema"]==profile["capture_schema"],"normalization.parser_contract")
    captures={c["name"] for c in parser["captures"]};result=[]
    for b in profile["bindings"]:
        sem=_entry(resolve,b["semantic"],scope,SEMANTIC)["content"]
        chain=profile["format"]==CHAIN_PROFILE_FORMAT
        pins=b["transforms"] if chain else [b["transform"]]
        docs=[_entry(resolve,p,scope,TRANSFORM)["content"] for p in pins];tr=docs[-1]
        require(b["capture"] in captures and (sem["type"],sem["unit"])==(tr["type"],tr["unit"]),
                "normalization.semantic_transform")
        f=_field(tr["operation"],_mapping(tr,scope,resolve),name=sem["field"],capture=b["capture"],required=b["required"])
        if chain:f["steps"]=[{"transform":deepcopy(pin),"dictionary":deepcopy(d["dictionary"]),"operation":d["operation"],
                              "mapping":_mapping(d,scope,resolve)} for pin,d in zip(pins,docs)]
        result.append(f)
    n={"format":CHAIN_RULE_FORMAT if profile["format"]==CHAIN_PROFILE_FORMAT else "ares.normalization/1.0.0","id":profile["id"],"version":profile["version"],
       "parser":native_ref(parser),"capture_schema":profile["capture_schema"],"fields":result}
    if profile["format"]==CHAIN_PROFILE_FORMAT:n.update(chain_policy=deepcopy(profile["chain_policy"]),primitive_catalog=catalog_pin())
    normalization_shape(n);return n

def _semantic_value(doc,value):
    if value is None:return None,"null"
    if value=="":return None,"empty"
    typ=doc["type"]
    if typ=="integer":
        if type(value) is not int:return None,"type"
        if not 0<=value<=MAX_INT:return None,"range"
    else:
        if type(value) is not str:return None,"type"
        if typ=="timestamp":
            if not _STAMP.fullmatch(value):return None,"timestamp_context_or_format"
            try:datetime.fromisoformat(value[:-1]+"+00:00")
            except ValueError:return None,"invalid"
    return value,None

def evaluate_asset(doc,scope,resolve,observation):
    dependencies(doc,scope);fmt=doc["format"]
    require(fmt in (SEMANTIC,LOOKUP,TRANSFORM),"normalization.asset_format")
    if observation=={"state":"missing"}:value,reason=None,"missing"
    else:
        _shape(observation,"state","value")
        require(observation["state"]=="present" and (observation["value"] is None or
                type(observation["value"]) in (str,int,bool)),"normalization.observation")
        v=observation["value"]
        if type(v) is str:require(len(v.encode("utf8"))<=4096,"normalization.observation")
        if fmt==SEMANTIC:value,reason=_semantic_value(doc,v)
        else:
            operation="enum" if fmt==LOOKUP else doc["operation"]
            mapping=doc["mapping"] if fmt==LOOKUP else _mapping(doc,scope,resolve)
            value,reason=_transform(v,_field(operation,mapping))
    return {"outcome":"accepted","value":value} if reason is None else {"outcome":"rejected","reason":reason}

def _asset_report(doc,scope,resolve,controls):
    require(type(controls) is list and 1<=len(controls)<=96,"normalization.controls")
    ids=set();flags={k:[] for k in CLASSES}
    for row in controls:
        _shape(row,"id","category","input","expected")
        category=row["category"];expected=row["expected"]
        require(token(row["id"]) and row["id"] not in ids and category in CLASSES,"normalization.controls")
        ids.add(row["id"])
        if expected.get("outcome")=="accepted":
            _shape(expected,"outcome","value");require(category!="negative","normalization.controls")
        else:
            _shape(expected,"outcome","reason")
            require(expected["outcome"]=="rejected" and expected["reason"] in _ERROR_REASONS and category!="positive",
                    "normalization.controls")
        actual=evaluate_asset(doc,scope,resolve,row["input"])
        flags[category].append(canonical_json(actual)==canonical_json(expected))
    require(any(r["category"]=="boundary" and r["expected"]["outcome"]=="accepted" for r in controls),"normalization.controls")
    if doc["format"]==LOOKUP or (doc["format"]==TRANSFORM and doc["operation"]=="enum"):
        mapping=doc["mapping"] if doc["format"]==LOOKUP else _mapping(doc,scope,resolve)
        tested={r["input"]["value"] for r in controls if r["input"]["state"]=="present" and
                type(r["input"]["value"]) is str and r["expected"]["outcome"]=="accepted"}
        require(tested==set(mapping) and any(r["expected"]=={"outcome":"rejected","reason":"unknown_enum"}
                 for r in controls),"normalization.lookup_coverage")
    return {k:bool(v) and all(v) for k,v in flags.items()}

def profile_report(native,profile,scope,resolve,*,training,frozen):
    require(native==lower_profile(profile,scope,resolve),"normalization.native_lowering")
    parser=_entry(resolve,profile["parser"],scope)["content"]
    check_samples("normalization",training,frozen,profile["parser"],parser,parser)
    view=_Stage(parser,native);flags={k:[] for k in CLASSES};covered=set()
    for row in frozen:
        got=projection("normalization",view,native,parser,parser,row["upstream"]["stage"])
        passed=canonical_json(got)==canonical_json(row["expected"]);flags[row["category"]].append(passed)
        if passed and got["outcome"]=="normalized":covered.update(got["fields"])
    checks={k:bool(v) and all(v) for k,v in flags.items()}
    coverage=covered=={f["name"] for f in native["fields"]}
    accepted=sum(projection("normalization",view,native,parser,parser,row["stage"])["outcome"]=="normalized" for row in training)
    return {"passed":all(checks.values()) and coverage and bool(training) and accepted==len(training),**checks,
            "binding_coverage":coverage,"training_fit":bool(training) and accepted==len(training),"accepted":accepted,
            "checks":len(frozen),"training_digest":content_digest(training),"suite_digest":content_digest(frozen),
            "native_digest":content_digest(native)}

def asset_controls(scope,doc,cases):
    require(doc["format"] in (SEMANTIC,LOOKUP,TRANSFORM),"normalization.asset_format")
    return {"format":ASSET_CONTROLS,"scope":validate_contract("Scope",scope),"target":_target(doc),"cases":deepcopy(cases)}

def source_controls(scope,profile_ref,profile,*,training,frozen,native=False):
    target=_target(profile)
    if native:target["kind"]="rule"
    return {"format":PROFILE_CONTROLS,"scope":validate_contract("Scope",scope),"target":target,
            "parser_ref":deepcopy(profile["parser"]),"profile_ref":deepcopy(profile_ref),
            "training":deepcopy(training),"frozen":deepcopy(frozen)}

class NormalizationCatalog:
    def __init__(self,session):self.session=session;self.scope=session.scope
    def current(self,pin):
        require(pin["scope"]==self.scope and self.session.head(pin["kind"],pin["id"],domain=pin["domain"])==pin,
                "normalization.stale_dependency")
        row=self.session.read(pin)
        require(self.session.head(pin["kind"],pin["id"],domain=pin["domain"])==pin,"normalization.stale_dependency")
        return row
    def closure(self,pin):
        records,pending={},[pin]
        while pending:
            item=pending.pop();key=canonical_json(item)
            if key in records:continue
            require(len(records)<128,"normalization.dependencies_limit")
            row=self.current(item);records[key]=row;pending.extend(row["dependencies"])
        return tuple(records[k] for k in sorted(records))
    def profile(self,pin):
        row=_entry(self.current,_pin(pin,self.scope,kind="component"),self.scope)
        require(row["content"].get("format") in _PROFILE_FORMATS,"normalization.profile")
        _entry(self.current,pin,self.scope,row["content"]["format"])
        self.closure(pin);return row,lower_profile(row["content"],self.scope,self.current)
    def discover(self,query="",*,kind,top_k=8,scan_limit=64,after=0,through=None):
        require(kind in ("capability","dictionary","component"),"normalization.asset_kind")
        return KnowledgeSearch(self.session).keyword(query,kind=kind,domain="normalization",top_k=top_k,
                                                     scan_limit=scan_limit,after=after,through=through)
    def profile_candidates(self,parser_pin,semantic_pins,*,limit=32,after=0,through=None):
        _pin(parser_pin,self.scope,owner="parser",kind="rule")
        require(type(limit) is int and 1<=limit<=32,"normalization.scan_limit")
        semantics=_unique_refs([_pin(p,self.scope,kind="capability") for p in semantic_pins]);require(semantics)
        page=self.discover(kind="component",top_k=limit,scan_limit=limit,after=after,through=through);hits=[]
        for h in page.hits:
            try:
                row=self.current(h.ref);doc=row["content"]
                if doc.get("format") in _PROFILE_FORMATS and doc["parser"]==parser_pin and _same_refs(
                    _unique_refs([b["semantic"] for b in doc["bindings"]]),semantics):
                    self.profile(h.ref);hits.append(deepcopy(h.ref))
            except (DomainError,KnowledgeError):continue
        return {"refs":hits,"through":page.through,"next_after":page.next_after,"complete":page.all_visible_matches_returned}
    def stage_asset(self,doc,*,evidence_ref,operation_id,title,description):
        require(self.session.domain=="normalization","normalization.owner")
        target=_target(doc);deps=dependencies(doc,self.scope)
        for dep in deps:self.current(dep)
        proof=self.session.read_evidence(evidence_ref)["content"]
        require(proof["scope"]==self.scope and proof["target"]==target,"normalization.controls")
        if doc["format"] in _PROFILE_FORMATS:
            require(proof["format"]==PROFILE_CONTROLS and proof["parser_ref"]==doc["parser"] and proof["profile_ref"] is None,
                    "normalization.controls")
            require(profile_report(lower_profile(doc,self.scope,self.current),doc,self.scope,self.current,
                        training=proof["training"],frozen=proof["frozen"])["passed"],"normalization.profile_validation")
        else:
            require(proof["format"]==ASSET_CONTROLS and all(_asset_report(doc,self.scope,self.current,proof["cases"]).values()),
                    "normalization.asset_validation")
        return self.session.stage(**target,title=title,description=description,tags=("normalization",target["kind"]),
                                  content=doc,dependencies=deps,evidence=[evidence_ref],operation_id=operation_id)

def handles_reusable_normalization(context):
    entry=context.get("candidate",{});pin=entry.get("ref",{});body=entry.get("content",{})
    if pin.get("domain")!="normalization":return False
    if pin.get("kind")=="rule":return body.get("format")==CHAIN_RULE_FORMAT or any(r.get("content",{}).get("format") in _PROFILE_FORMATS for r in context.get("dependencies",()))
    return body.get("format") in _ASSETS

def normalization_publication_gate(context,*,trusted_controls):
    checks={"positive":False,"negative":False,"boundary":False,"regression":False}
    try:
        entry=context["candidate"];pin=entry["ref"];doc=entry["content"];scope=pin["scope"]
        require(pin["domain"]=="normalization","normalization.owner")
        lookup={canonical_json(r["ref"]):r for r in context["dependency_closure"]}
        def resolve(r):return lookup[canonical_json(r)]
        def proof(record,records):
            found=[e for e in records if e["ref"] in record["evidence"] and e["ref"]["kind"]=="controls"
                   and e["ref"] in trusted_controls and e["ref"]["scope"]==scope and e["ref"]["domain"]=="normalization"]
            require(len(found)==1,"normalization.untrusted_controls");return found[0]["content"]
        data=proof(entry,context["evidence"])
        require(data["scope"]==scope and data["target"]=={k:pin[k] for k in ("kind","id","version")},"normalization.controls")
        if pin["kind"]=="rule":
            profiles=[r for r in context["dependencies"] if r["content"].get("format") in _PROFILE_FORMATS]
            require(len(profiles)==1,"normalization.profile_dependency")
            pr=profiles[0];profile=_entry(resolve,pr["ref"],scope,pr["content"]["format"])["content"]
            require(_same_refs(entry["dependencies"],[profile["parser"],pr["ref"]]) and
                    doc==lower_profile(profile,scope,resolve),"normalization.native_lowering")
            require(not any(r["content"]["parser"]==doc["parser"] for r in context["peers"]),"normalization.peer_conflict")
            expected=pr["ref"]
        else:
            require(_target(doc)=={k:pin[k] for k in ("kind","id","version")} and
                    _same_refs(entry["dependencies"],dependencies(doc,scope)),"normalization.asset_dependency")
            profile=doc if doc["format"] in _PROFILE_FORMATS else None;expected=None
        if profile is not None:
            _shape(data,"format","scope","target","parser_ref","profile_ref","training","frozen")
            require(data["format"]==PROFILE_CONTROLS and data["parser_ref"]==profile["parser"] and data["profile_ref"]==expected,
                    "normalization.controls")
            native=doc if pin["kind"]=="rule" else lower_profile(profile,scope,resolve)
            report=profile_report(native,profile,scope,resolve,training=data["training"],frozen=data["frozen"])
            checks.update({k:report[k] and report["training_fit"] and report["binding_coverage"] for k in CLASSES})
        else:
            _shape(data,"format","scope","target","cases")
            require(data["format"]==ASSET_CONTROLS,"normalization.controls")
            checks.update(_asset_report(doc,scope,resolve,data["cases"]))
        regression=not context["impacted"]
        prev=context["previous"]
        if prev is not None and regression:
            old=proof(prev,context["previous_evidence"])
            require(old["scope"]==scope and old["target"]=={k:prev["ref"][k] for k in ("kind","id","version")},"normalization.controls")
            if profile is None:regression=old["format"]==ASSET_CONTROLS and all(_asset_report(doc,scope,resolve,old["cases"]).values())
            else:regression=(old["format"]==PROFILE_CONTROLS and old["parser_ref"]==profile["parser"] and
                             profile_report(native,profile,scope,resolve,training=old["training"],frozen=old["frozen"])["passed"])
        checks["regression"]=bool(regression)
    except (DomainError,KnowledgeError,ValueError,KeyError,TypeError,AttributeError,StopIteration):pass
    return {"passed":all(checks.values()),"validator":GATE_VERSION,"policy":"owner-independent-normalization-controls/1.0.0","checks":checks}
