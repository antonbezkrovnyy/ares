"""Finite local K19 decision peer, not an LLM.

Only the authorized K05 view is consumed. No owner fixture, control store,
candidate target body or release capability is imported here. Declared
teaching semantics and visible tool results guide bounded hypotheses.
"""
from copy import deepcopy
from .contracts import load_json
from .normalization_asset_wire import ASSET_FORMATS
from .normalization_knowledge import SEMANTIC,LOOKUP,TRANSFORM,PROFILE
from .llm_provider import TAXONOMY_MODULE_FORMAT,TAXONOMY_CLASS_FORMAT,TAXONOMY_MULTI_FORMAT

class ScriptError(ValueError):pass
def need(ok):
    if not ok:raise ScriptError("learning.script_evidence")
def tool(prefix,name,**args):return {"action":"tool","tool_id":prefix+"."+name,"args":args}
def propose(prefix,rule,slot=0,base=None):return {"action":"propose","tool_id":prefix+(".draft" if base is None else ".repair"),
          "args":{"slot":slot,**({} if base is None else {"base":base})},"rule":rule}
def obs(view,prefix,name,**args):
    for item in reversed(view["history"]):
        if item.get("tool_id")==prefix+"."+name and item.get("observation",{}).get("status")=="success" and all(
                item["args"].get(k)==v for k,v in args.items()):
            return item["observation"]
    return None
def finish(slot=0,*,target=None):return {"action":"finish","slot":slot,**({"target":target} if target else {})}
def tested(view,prefix,slot=0,*,tool_name="test"):
    x=obs(view,prefix,tool_name,target="draft",slot=slot);return x["data"]["passed"] if x is not None else None
def find(view,prefix,name):return any(t["name"]==prefix+"."+name for t in view["tools"])

def parser(view):
    p="parser"
    search=obs(view,p,"search",mode="source")
    if search is None:return tool(p,"search",mode="source")
    # The ordinary F03 find_existing shortcut happens independently. Neither
    # a positive search hit nor a metadata list proves applicability here.
    probe=obs(view,p,"probe",sample=0)
    if probe is None:return tool(p,"probe",sample=0)
    material=probe["material"];codec=probe["data"]["format"];owner=material["owner_contract"];raw=material["sample"]
    if codec=="json-object":
        obj=load_json(raw);key=owner.get("discriminator")
        need(type(obj) is dict and key in obj and type(obj[key]) is str)
        keys=[k for k in obj if k!=key];disc=[{"key":key,"value":obj[key]}]
    elif codec=="ordered-kv":
        chunks=raw.split(" ");first=owner.get("first_capture");need(first and all("=" in x for x in chunks[1:]))
        keys=[first,*[x.split("=",1)[0] for x in chunks[1:]]];disc=[]
    else:return {"action":"defer","reason":"unsupported_format"}
    wire={"codec":codec,"max_bytes":4096,"discriminators":disc,
          "captures":[{"name":k,"key":k,"required":k not in owner.get("optional",[])} for k in keys]}
    if obs(view,p,"draft",slot=0) is None:return propose(p,wire)
    run=obs(view,p,"run",target="draft",slot=0,sample=0)
    if run is None:return tool(p,"run",target="draft",slot=0,sample=0)
    need(run["data"]["outcome"]=="unique_match")
    status=tested(view,p,tool_name="evaluate")
    if status is None:return tool(p,"evaluate",target="draft",slot=0)
    need(status);return finish()

def asset_wire(fmt,material):
    c=material["contract"]
    if fmt==SEMANTIC:
        meaning=c["meaning"].lower()
        wanted={"type":"timestamp","unit":None} if "timestamp" in meaning else (
            {"type":"integer","unit":"bytes"} if "bytes" in meaning else {"type":"string","unit":None})
        return {"type_slot":c["choices"].index(wanted)}
    if fmt==LOOKUP:
        return {"entries":[{"key_slot":i,"value_slot":next(j for j,v in enumerate(c["values"]) if v["meaning"]==k["meaning"])}
                           for i,k in enumerate(c["keys"])]}
    if fmt==TRANSFORM:
        meaning=c["meaning"].lower()
        op=("enum" if c["dictionaries"] else "utc-timestamp" if "timestamp" in meaning else
            "uint-bytes" if "bytes" in meaning else "nonempty-string")
        need(op in c["operations"])
        return {"operation":op,**({"dictionary_slot":0} if op=="enum" else {})}
    # Select exact semantic/transform/capture slots using public contracts and
    # actual teaching values, not a prebuilt source mapping or held-out answer.
    records={x["ref"]["digest"]:x["content"] for x in material["definitions"]}
    samples=material["teaching"];need(bool(samples))
    caps=samples[0]["stage"]["captures"]
    values={k:row["value"] for k,row in caps.items() if row["state"]=="present"}
    transforms=[records[x["digest"]] for x in c["transforms"]]
    actions=set()
    for t in transforms:
        if t["operation"]=="enum":actions.update(records[t["dictionary"]["digest"]]["mapping"])
    predicates={"event_time":lambda v:type(v) is str and "T" in v and ":" in v,
                "actor":lambda v:type(v) is str and v.startswith("actor-"),
                "document":lambda v:type(v) is str and v.startswith("object-"),
                "action":lambda v:v in actions,
                "size_bytes":lambda v:type(v) is str and v.isdigit()}
    result=[]
    for i,row in enumerate(c["semantics"]):
        definition=records[row["ref"]["digest"]];field=definition["field"]
        matched=[k for k,v in values.items() if predicates[field](v)]
        need(len(matched)==1)
        op={"event_time":"utc-timestamp","actor":"nonempty-string","document":"nonempty-string",
            "action":"enum","size_bytes":"uint-bytes"}[field]
        matches=[i for i,t in enumerate(transforms) if t["operation"]==op]
        need(len(matches)==1)
        result.append({"semantic_slot":i,"capture_slot":c["captures"].index(matched[0]),"transform_slot":matches[0]})
    return {"bindings":result}

def asset(view):
    p="normalization.asset";fmt=view["rule_format"]
    ins=obs(view,p,"inspect")
    if ins is None:return tool(p,"inspect")
    if obs(view,p,"search",mode="approved") is None:return tool(p,"search",mode="approved")
    if obs(view,p,"draft",slot=0) is None:return propose(p,asset_wire(fmt,ins["material"]))
    # Primitive preview projects only explicitly allowed teaching; tests are
    # owner independent and use no exported protected expected values.
    if ins["data"]["teaching"] and obs(view,p,"preview",target="draft",slot=0,sample=0) is None:
        return tool(p,"preview",target="draft",slot=0,sample=0)
    status=tested(view,p)
    if status is None:return tool(p,"test",target="draft",slot=0)
    need(status)
    if obs(view,p,"stage",slot=0) is None:return tool(p,"stage",slot=0)
    return finish(target="draft")

def profile(view):
    p="normalization";ins=obs(view,p,"profile_get")
    if ins is None:return tool(p,"profile_get")
    report=obs(view,p,"profile_check")
    if report is None:return tool(p,"profile_check")
    need(report["data"]["passed"])
    if obs(view,p,"profile_materialize") is None:return tool(p,"profile_materialize")
    return finish()

def module(view):
    p="taxonomy.module";ins=obs(view,p,"inspect")
    if ins is None:return tool(p,"inspect")
    if obs(view,p,"search",mode="approved") is None:return tool(p,"search",mode="approved")
    data=ins["material"]
    good=next(x for x in data["training"] if x["expected"]["status"]=="applied")
    bad=next(x for x in data["training"] if x["expected"]["status"]=="not_applicable")
    name,val=next(iter(good["expected"]["fields"].items()))
    bindings=[k for k,v in good["slots"].items() if v.get("value")==val];need(len(bindings)==1);binding=bindings[0]
    differences=[k for k,v in good["slots"].items() if k!=binding and v.get("value")!=bad["slots"].get(k,{}).get("value")]
    need(len(differences)==1);d=differences[0]
    wire={"description":"Observed size measurement","slots":data["semantic_slots"],
          "fields":[{"name":name,"slot":binding,"required":True,"description":"Measured quantity"}],"applicability":{"all_of":[]}}
    # Deliberately broad first hypothesis. Repair uses actual independent
    # failed validation and differing semantic teaching, not hidden controls.
    if obs(view,p,"draft",slot=0) is None:return propose(p,wire)
    initial=tested(view,p)
    if initial is None:return tool(p,"test",target="draft",slot=0)
    need(not initial)
    wire["applicability"]["all_of"]=[{"slot":d,"op":"equals","value":good["slots"][d]["value"]}]
    if obs(view,p,"repair",slot=1) is None:return propose(p,wire,slot=1,base=0)
    if obs(view,p,"preview",target="draft",slot=1,sample=0) is None:return tool(p,"preview",target="draft",slot=1,sample=0)
    status=tested(view,p,1)
    if status is None:return tool(p,"test",target="draft",slot=1)
    need(status)
    if obs(view,p,"stage",slot=1) is None:return tool(p,"stage",slot=1)
    return finish(1,target="draft")

def semantic_class(view):
    p="taxonomy.class";ins=obs(view,p,"inspect")
    if ins is None:return tool(p,"inspect")
    if obs(view,p,"search",mode="approved") is None:return tool(p,"search",mode="approved")
    teach=ins["material"]["training"];v=next(x for x in teach if x["expected"]["status"]=="matched")
    wire={"description":"Source-independent access semantics","aliases":[v["alias"]],"actions":[v["action"]],
          "module_relations":v["expected"]["module_relations"]}
    if obs(view,p,"draft",slot=0) is None:return propose(p,wire)
    if obs(view,p,"preview",target="draft",slot=0,sample=0) is None:return tool(p,"preview",target="draft",slot=0,sample=0)
    status=tested(view,p)
    if status is None:return tool(p,"test",target="draft",slot=0)
    need(status)
    if obs(view,p,"stage",slot=0) is None:return tool(p,"stage",slot=0)
    return finish(target="draft")

def mapping(view):
    p="taxonomy"
    if obs(view,p,"search",kind="dictionary") is None:return tool(p,"search",kind="dictionary")
    ins=obs(view,p,"inspect")
    if ins is None:return tool(p,"inspect")
    catalog=obs(view,p,"catalog")
    if catalog is None:return tool(p,"catalog")
    contract=catalog["material"]["contracts"]["class"]
    wire={"class_id":contract["id"],"class_version":contract["version"],"condition":contract["condition"],
          "core":contract["roles"],"modules":contract["modules"]}
    if obs(view,p,"draft",slot=0) is None:return propose(p,wire)
    if obs(view,p,"preview",slot=0) is None:return tool(p,"preview",slot=0)
    test=obs(view,p,"test",slot=0)
    if test is None:return tool(p,"test",slot=0)
    need(test["data"]["passed"])
    if obs(view,p,"stage",slot=0) is None:return tool(p,"stage",slot=0)
    return finish()

def decide(view):
    fmt=view.get("rule_format");d=view["domain"]
    if fmt in ASSET_FORMATS:return asset(view)
    if fmt==TAXONOMY_MODULE_FORMAT:return module(view)
    if fmt==TAXONOMY_CLASS_FORMAT:return semantic_class(view)
    if fmt==TAXONOMY_MULTI_FORMAT:return mapping(view)
    if d=="parser":return parser(view)
    if d=="normalization" and find(view,"normalization","profile_get"):return profile(view)
    raise ScriptError("learning.script_format")
