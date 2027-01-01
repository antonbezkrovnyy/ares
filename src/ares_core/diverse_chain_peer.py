"""Finite local peer for the plain-KV graph + composed normalization study.

Uses only the actual K05 view, never imports the owner fixture, reference
definers, final runtime projections, or hidden control corpora.
"""
from . import learning_script as legacy
from .domains.parser_graph_codecs import kv
from .domains.parser_graph import GRAPH_FORMAT
from .normalization_chain import CHAIN_PROFILE_FORMAT

def graph(view):
    p="parser.graph"
    ins=legacy.obs(view,p,"inspect")
    if ins is None:return legacy.tool(p,"inspect")
    if legacy.obs(view,p,"search",mode="approved") is None:return legacy.tool(p,"search",mode="approved")
    material=ins["material"];rows=material["training"]
    good=[r for r in rows if r["expected"]["outcome"]=="unique_match"]
    bad=[r for r in rows if r["expected"]["outcome"]!="unique_match"]
    legacy.need(good and bad and "kv" in material["codecs"])
    # Determine delimiter/assignment from observed source syntax. Quoted
    # embedded separators are checked by actual authorized teaching.
    pairs=[]
    for sep in (";","|"," "):
        for assign in ("=",":"):
            if sep==assign:continue
            try:
                decoded=[kv(r["raw"],sep,assign,'"') for r in good]
                if all(all(v["state"]=="missing" and k not in x or
                           v["state"]=="present" and x.get(k)==v["value"]
                           for k,v in r["expected"]["captures"].items()) for x,r in zip(decoded,good)):
                    pairs.append((sep,assign,decoded))
            except (ValueError,KeyError,TypeError):pass
    legacy.need(len(pairs)==1)
    sep,assign,positive=pairs[0]
    expected=good[0]["expected"]["captures"]
    negatives=[]
    for r in bad:
        try:negatives.append(kv(r["raw"],sep,assign,'"'))
        except (ValueError,KeyError,TypeError):pass
    # A selector is justified only by a constant unexported producer value
    # which distinguishes the actual negative teaching observation.
    selectors=[{"layer":"kv","pointer":"/"+k,"value":v} for k,v in positive[0].items() if k not in expected
               and all(x.get(k)==v for x in positive) and any(x.get(k)!=v for x in negatives)]
    legacy.need(len(selectors)==1)
    body={"captures":[{"name":k,"key":k,"required":all(r["expected"]["captures"][k]["state"]=="present" for r in good)}
                      for k in sorted(expected)],
          "graph":{"layers":[{"id":"kv","source":{"kind":"raw"},"operation":{"kind":"kv","separator":sep,"assignment":assign,"quote":'"'}}],
                   "exports":[{"key":k,"layer":"kv","pointer":"/"+k}for k in sorted(expected)],
                   "selectors":selectors,"unmapped":"allow"}}
    if legacy.obs(view,p,"draft",slot=0) is None:return legacy.propose(p,body)
    if legacy.obs(view,p,"preview",target="draft",slot=0,sample=0) is None:return legacy.tool(p,"preview",target="draft",slot=0,sample=0)
    report=legacy.obs(view,p,"test",target="draft",slot=0)
    if report is None:return legacy.tool(p,"test",target="draft",slot=0)
    legacy.need(report["data"]["passed"])
    if legacy.obs(view,p,"stage",slot=0) is None:return legacy.tool(p,"stage",slot=0)
    return legacy.finish(target="draft")

def chain_plan(contract,entries):
    # The chain profile deliberately exposes choices through the finite
    # catalogue tools, not wholesale definitions or teaching values.
    # Source capture names and owner-approved asset IDs are visible.
    by_field={r["ref"]["id"].rsplit(".",1)[-1]:i for i,r in enumerate(contract["semantics"])}
    synonyms={"event_time":{"time","clock","ts","when","timestamp"},
              "actor":{"user","principal","actor","who","account"},
              "document":{"object","resource","item","target","document"},
              "size_bytes":{"bytes","size","octets","nbytes","count"},
              "action":{"action","operation","op","verb"}}
    ops={"event_time":"utc-timestamp","actor":"nonempty-string","document":"nonempty-string","size_bytes":"uint-bytes"}
    ordered=[]
    for stage in ("source-to-intermediate","intermediate-to-canonical"):
        choices=[r["slot"]for r in entries if r["operation"]=="enum"and r["ref"]["id"].rsplit(".",1)[-1]==stage]
        legacy.need(len(choices)==1);ordered.append(choices[0])
    bindings=[];selected=None
    for field,i in by_field.items():
        caps=[j for j,k in enumerate(contract["captures"]) if k in synonyms[field]]
        legacy.need(len(caps)==1);cap=caps[0]
        if field=="action":steps=ordered;selected=(i,cap,steps)
        else:
            steps=[r["slot"]for r in entries if r["operation"]==ops[field]]
            legacy.need(len(steps)==1)
        bindings.append({"semantic_slot":i,"capture_slot":cap,"transform_slots":steps})
    legacy.need(selected is not None)
    return {"bindings":sorted(bindings,key=lambda b:b["semantic_slot"])},selected

def chain(view):
    p="normalization.asset"
    ins=legacy.obs(view,p,"inspect")
    if ins is None:return legacy.tool(p,"inspect")
    if legacy.obs(view,p,"search",mode="approved") is None:return legacy.tool(p,"search",mode="approved")
    c=ins["material"]["contract"]
    semantic=next(i for i,r in enumerate(c["semantics"])if r["ref"]["id"].rsplit(".",1)[-1]=="action")
    found=legacy.obs(view,p,"chain_find",kind="transform",mode="all",semantic_slot=semantic)
    if found is None:return legacy.tool(p,"chain_find",kind="transform",mode="all",semantic_slot=semantic)
    wire,(semantic,capture,steps)=chain_plan(c,found["material"]["entries"])
    legacy.need(all(s in found["data"]["slots"]for s in steps))
    for slot in steps:
        read=legacy.obs(view,p,"chain_read",kind="transform",slot=slot)
        if read is None:return legacy.tool(p,"chain_read",kind="transform",slot=slot)
        legacy.need(read["data"]["disclosed"]and read["material"]["content"]["operation"]=="enum")
    observed=[]
    for sample in (0,1):
        preview=legacy.obs(view,p,"chain_preview",sample=sample,capture_slot=capture,semantic_slot=semantic,transform_slots=steps)
        if preview is None:return legacy.tool(p,"chain_preview",sample=sample,capture_slot=capture,semantic_slot=semantic,transform_slots=steps)
        legacy.need(preview["data"]["accepted"] and preview["data"]["compatible"] and preview["data"]["steps"]==2)
        observed.append(preview["material"]["preview"]["value"])
    legacy.need(set(observed)=={"read","list"})
    if legacy.obs(view,p,"draft",slot=0) is None:return legacy.propose(p,wire)
    check=legacy.obs(view,p,"test",target="draft",slot=0)
    if check is None:return legacy.tool(p,"test",target="draft",slot=0)
    legacy.need(check["data"]["passed"])
    if legacy.obs(view,p,"stage",slot=0) is None:return legacy.tool(p,"stage",slot=0)
    return legacy.finish(target="draft")

def decide(view):
    try:
        if view.get("rule_format")==GRAPH_FORMAT:return graph(view)
        if view.get("rule_format")==CHAIN_PROFILE_FORMAT:return chain(view)
        return legacy.decide(view)
    except (ValueError,KeyError,TypeError,StopIteration):
        return {"action":"defer","reason":"insufficient_information"}
