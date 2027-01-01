"""Local illustrative decision peer. Not a model, no fixture oracle imports.

Reads only the actual bounded K05 view. Chooses a hypothesis when visible
teaching supports one; never presumes success or repeats an unproven mutation.
A future manual model route need not use this sequence or peer at all.
"""
from __future__ import annotations
import json
from .domains.rules import ref
from .domains.parser_graph_codecs import cef,kv

def obs(view,prefix,name,**args):
    for h in reversed(view["history"]):
        if h.get("tool_id")==prefix+"."+name and h.get("observation",{}).get("status")=="success" and all(
                h["args"].get(k)==v for k,v in args.items()):
            return h["observation"]
    return None

def tool(prefix,name,**args):return {"action":"tool","tool_id":prefix+"."+name,"args":args}
def defer(reason="insufficient_information"):return {"action":"defer","reason":reason}
def propose(prefix,body):return {"action":"propose","tool_id":prefix+".draft","args":{"slot":0},"rule":body}

def _atom(training,purpose):
    positive=[r["raw"] for r in training if r["expected"]["outcome"]=="matched"]
    negative=[r["raw"] for r in training if r["expected"]["outcome"]!="matched"]
    def hx(s):return s.startswith("0x") and len(s)>2 and all(c in "0123456789abcdefABCDEF" for c in s[2:])
    def tk(s):return bool(s) and all(not c.isspace() for c in s)
    for kind,predicate in (("hex",hx),("token",tk)):
        if positive and all(predicate(x) for x in positive) and all(not predicate(x) for x in negative):
            return {"description":"Reusable lexical "+kind+" supported by authorized observations.","matcher":{"kind":kind}}
    return None

def _composite(training,definitions):
    rows=[r for r in training if r["expected"]["outcome"]=="matched"]
    if not rows:return None
    by_ref={ref(d)["digest"]:d for d in definitions}
    first=rows[0]["expected"];parts=[]
    if type(first["value"])is not dict:return None
    spans=sorted(first["spans"],key=lambda s:s["byte_start"])
    for i,s in enumerate(spans):
        d=by_ref.get(s["component_ref"]["digest"])
        if d is None:return None
        segment=rows[0]["raw"].encode()[s["byte_start"]:s["byte_start"]+s["byte_length"]].decode()
        names=[k for k,v in first["value"].items()if v==segment]
        if len(names)!=1:return None
        if i<len(spans)-1:
            if any(len(r["expected"]["spans"])!=len(spans) or r["expected"]["spans"][i]["byte_length"]!=s["byte_length"] for r in rows):return None
            take={"kind":"bytes","count":s["byte_length"]}
        else:take={"kind":"rest"}
        parts.append({"id":names[0],"component_ref":ref(d),"take":take})
    return {"description":"Complete ordered frame supported by exact child observations.","expression":{"kind":"sequence","parts":parts}}

def _graph(training,definitions):
    rows=[r for r in training if r["expected"]["outcome"]=="unique_match"]
    if not rows:return None
    root=next((d for d in definitions if d["kind"]=="composite" and d["expression"]["kind"]=="sequence"),None)
    if root is None:return None
    parts=root["expression"]["parts"]
    if len(parts)!=2 or parts[0]["take"]["kind"]!="bytes" or parts[-1]["take"]["kind"]!="rest":return None
    width=parts[0]["take"]["count"];payload_name=parts[-1]["id"]
    def decode(raw):
        header=cef(raw)
        # Pick the single nested extension with the graph's visible structured
        # token; this does not import a native candidate or any frozen answers.
        potential=[(k,v)for k,v in header["extensions"].items()if len(v.encode())>width and "=" in v]
        if len(potential)!=1:return None
        key,value=potential[0]
        payload=value.encode()[width:].decode()
        fields=kv(payload,";","=",'"')
        docs=[(k,json.loads(x)) for k,x in fields.items() if type(x)is str and x.startswith("{")]
        if len(docs)!=1:return None
        doc_key,document=docs[0]
        return key,doc_key,header["header"],document
    try:
        positives=[decode(r["raw"]) for r in rows]
        if any(x is None for x in positives):return None
        field,doc,*_=positives[0]
        if any(x[:2]!=(field,doc) for x in positives):return None
        negatives=[]
        for r in training:
            if r["expected"]["outcome"]!="unique_match":
                try:
                    d=decode(r["raw"])
                    if d:negatives.append(d)
                except (ValueError,KeyError,TypeError):pass
        selectors=[]
        # Only fields stable across positives and discriminating at least one
        # observed negative are selected. Schema and scope remain owner-pinned.
        for layer,index in (("cef",2),("json",3)):
            positive=positives[0][index]
            for k,v in sorted(positive.items()):
                if type(v) not in (str,bool,int,type(None)):continue
                if all(x[index].get(k)==v for x in positives) and any(x[index].get(k)!=v for x in negatives):
                    pointer="/"+("header/" if layer=="cef" else "")+k
                    selectors.append({"layer":layer,"pointer":pointer,"value":v})
        captures=rows[0]["expected"]["captures"];exports=[]
        for key,val in sorted(captures.items()):
            layer,_,ptr=val["path"].removeprefix("graph:").partition("/")
            if not layer or not ptr:return None
            exports.append({"key":key,"layer":layer,"pointer":"/"+ptr})
        return {"captures":[{"name":k,"key":k,"required":True} for k in sorted(captures)],
          "graph":{"layers":[{"id":"cef","source":{"kind":"raw"},"operation":{"kind":"cef"}},
               {"id":"frame","source":{"kind":"layer","layer":"cef","pointer":"/extensions/"+field},
                "operation":{"kind":"component","component_ref":ref(root)}},
               {"id":"kv","source":{"kind":"layer","layer":"frame","pointer":"/"+payload_name},
                "operation":{"kind":"kv","separator":";","assignment":"=","quote":'"'}},
               {"id":"json","source":{"kind":"layer","layer":"kv","pointer":"/"+doc},
                "operation":{"kind":"json","root":"object"}}],
             "exports":exports,"selectors":sorted(selectors,key=lambda s:(s["layer"],s["pointer"])),
             "unmapped":"allow"}}
    except (ValueError,TypeError,KeyError,UnicodeError):return None

def decide(view):
    fmt=view.get("rule_format")
    if fmt=="ares.parser.component/1.0.0":prefix="parser.component"
    elif fmt=="ares.parser/1.1.0":prefix="parser.graph"
    else:return defer("unsupported_format")
    if view.get("issue_code"):return defer()
    inspect=obs(view,prefix,"inspect")
    if not inspect:return tool(prefix,"inspect")
    material=inspect["material"];training=material["training"]
    if prefix=="parser.graph" and "base64" in material["purpose"].lower() and "base64" not in material["codecs"]:
        return defer("unsupported_format")
    reuse=obs(view,prefix,"search",mode="approved")
    if not reuse:return tool(prefix,"search",mode="approved")
    for slot in reuse["data"]["slots"]:
        if not obs(view,prefix,"read",target="catalog",slot=slot):return tool(prefix,"read",target="catalog",slot=slot)
        result=obs(view,prefix,"test",target="catalog",slot=slot)
        if not result:return tool(prefix,"test",target="catalog",slot=slot)
        if result["data"]["passed"]:return {"action":"finish","target":"catalog","slot":slot}
    if prefix=="parser.component" and material["target_kind"]=="atom":
        body=_atom(training,material["purpose"])
    else:
        child=obs(view,prefix,"search",mode="children")
        if not child:return tool(prefix,"search",mode="children")
        definitions=[]
        for slot in child["data"]["slots"]:
            got=obs(view,prefix,"read",target="child",slot=slot)
            if not got:return tool(prefix,"read",target="child",slot=slot)
            if got["data"]["disclosed"]:definitions.append(got["material"]["definition"])
        body=_composite(training,definitions) if prefix=="parser.component" else _graph(training,definitions)
    if not body:return defer("missing_dependency")
    if not obs(view,prefix,"draft",slot=0):return propose(prefix,body)
    if not obs(view,prefix,"preview",target="draft",slot=0,sample=0):return tool(prefix,"preview",target="draft",slot=0,sample=0)
    tested=obs(view,prefix,"test",target="draft",slot=0)
    if not tested:return tool(prefix,"test",target="draft",slot=0)
    if not tested["data"]["passed"]:return defer()
    if not obs(view,prefix,"stage",slot=0):return tool(prefix,"stage",slot=0)
    return {"action":"finish","target":"draft","slot":0}
