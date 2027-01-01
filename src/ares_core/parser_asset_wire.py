"""Closed K05-only proposal wire for native Parser component and sealed graph."""
from __future__ import annotations
from copy import deepcopy
from jsonschema import Draft202012Validator
from .contracts import canonical_json
from .domains.rules import DomainError,MAX_FIELDS,parser_shape,token,version
from .domains.parser_graph import (COMPONENT_FORMAT,GRAPH_FORMAT,GRAPH_CODEC,CAPTURE_SCHEMA,
    SOURCE_BYTES,component_definition_shape,component_dependencies,graph_component_roots)
from .parser_graph_knowledge import graph_limits,limits_dict,unique_native

FORMATS=(COMPONENT_FORMAT,GRAPH_FORMAT)
TASKS={COMPONENT_FORMAT:"research_parser_component",GRAPH_FORMAT:"research_parser_graph"}
PREFIX={COMPONENT_FORMAT:"parser.component",GRAPH_FORMAT:"parser.graph"}
EFFECTS=lambda selected:{PREFIX[selected]+"."+k:v for k,v in {
    "inspect":"read","search":"read","read":"read","draft":"draft_mutation","repair":"draft_mutation",
    "preview":"validate","test":"validate","stage":"draft_mutation"}.items()}

INSTRUCTION=(
    "You are researching one owner-authorized native Parser asset, not executing arbitrary code or publishing. "
    "Inspect authorized training and search/read exact reusable assets before creating another definition. "
    "Only the protected action=propose on draft/repair may carry the authored body; stage is a private exact tested candidate. "
    "The controller inserts identity, version, source and execution limits; do not guess or override them. "
    "Use exact observed component refs; a search hit is not proof. Preview executes teaching; test executes separate frozen controls with only aggregate outcomes. "
    "If the source is ambiguous, a required component is absent, a control fails or evidence is inadequate, repair with a fresh slot or explicitly defer; never assert success without proof. "
    "Atom regular matcher is a finite flat postorder AST, each child index earlier and used once, root last. No regex strings. "
    "Graph has one raw first layer, earlier-layer input pointers, component/json/csv/kv/cef operations, scalar captures/exports and exact selectors. "
    "Finish selects target=draft (staged) or catalog (reviewed exact reused asset) and slot. No publication tool."
)
HELP={
    "inspect":"Read authorized teaching, exact task purpose and owner limits; no held-out answers.",
    "search":"mode=children lists approved child definitions; approved/keyword lists reviewed completed reuse candidates. Hits aren't semantic proof.",
    "read":"Read exact catalog or child slot only after discovery; body disclosure is separate.",
    "draft":"Use action=propose, fresh slot, full native authorable body only; identity and limits pinned.",
    "repair":"Propose fresh draft slot and existing base, preserve identity, use real preview/test evidence.",
    "preview":"Execute selected draft or reuse candidate against one teaching sample; examine status, fit, authorized capture/layer details.",
    "test":"Independent frozen controls and teaching fit. No held-out values, no publication.",
    "stage":"Stage only exact passing tested draft and only if no approved reuse satisfies the task.",
}


def need(ok,code="schema.unsupported"):
    if not ok:raise DomainError(code)


def checked_context(data):
    need(type(data) is dict and data.get("rule_format") in FORMATS and data.get("domain")=="parser")
    selected=data["rule_format"];common={"domain","rule_format","rule_id","version","upstream","graph_limits","component_refs"}
    extra={"component_kind"} if selected==COMPONENT_FORMAT else {"source","capture_schema"}
    need(set(data)==common|extra and token(data["rule_id"]) and version(data["version"]) and data["upstream"] is None)
    p=graph_limits(data["graph_limits"]);refs=data["component_refs"]
    need(type(refs) is list and len(refs)<=p.max_components and len(refs)<=32
         and refs==unique_native(refs) and len({r["id"] for r in refs})==len(refs))
    if selected==COMPONENT_FORMAT:need(data["component_kind"] in ("literal","atom","composite"))
    else:need(token(data["source"]) and data["capture_schema"]==CAPTURE_SCHEMA)
    return deepcopy(data)


def can_propose(data):
    d=checked_context(data)
    return d["rule_format"]!=COMPONENT_FORMAT or d["component_kind"]!="composite" or bool(d["component_refs"])


def obj(**fields):return {"type":"object","properties":fields,"required":list(fields),"additionalProperties":False}
def enum(*s):return {"type":"string","enum":list(s)}
def integer(lo,hi):return {"type":"integer","minimum":lo,"maximum":hi}
def array(item,max_,min_=1):return {"type":"array","items":item,"minItems":min_,"maxItems":max_}
def either(*arms):return {"anyOf":list(arms)} if len(arms)>1 else arms[0]
STR={"type":"string"};BOOL={"type":"boolean"}
REF=obj(id=STR,version=STR,digest=STR)
SCALAR=either(STR,integer(-(1<<53)+1,(1<<53)-1),BOOL,{"type":"null"})
RANGE=obj(lo=integer(0,127),hi=integer(0,127))


def wire_schema(context):
    d=checked_context(context);p=graph_limits(d["graph_limits"])
    count=integer(1,p.max_input_bytes);zero=integer(0,p.max_input_bytes);desc={"type":"string","minLength":1,"maxLength":512}
    if d["rule_format"]==COMPONENT_FORMAT:
        kind=d["component_kind"]
        if kind=="literal":return obj(description=desc,values=array(STR,p.max_items))
        if kind=="atom":
            idx=integer(0,p.max_items-1);ranges=array(RANGE,p.max_items)
            nodes=either(obj(op=enum("class"),ranges=ranges),obj(op=enum("literal"),value=STR),
                obj(op=enum("seq","alt"),items=array(idx,p.max_items,2)),
                obj(op=enum("repeat"),min=zero,max=zero,node=idx))
            matcher=either(obj(kind=enum("token","uint","ipv4","ipv6","hex","text")),
                obj(kind=enum("words"),count=count),obj(kind=enum("ascii-class"),ranges=ranges,min=count,max=count),
                obj(kind=enum("regular"),nodes=array(nodes,p.max_items)))
            return obj(description=desc,matcher=matcher)
        take=either(obj(kind=enum("literal","rest")),obj(kind=enum("bytes","words"),count=count),
                    obj(kind=enum("until"),delimiter_ref=REF))
        expression=either(obj(kind=enum("sequence"),parts=array(obj(id=STR,component_ref=REF,take=take),p.max_items)),
            obj(kind=enum("choice"),alternatives=array(obj(id=STR,component_ref=REF),p.max_items,2)),
            obj(kind=enum("optional"),component_ref=REF),
            obj(kind=enum("repeat"),component_ref=REF,separator_ref=REF,min=zero,max=zero))
        return obj(description=desc,expression=expression)
    source=either(obj(kind=enum("raw")),obj(kind=enum("layer"),layer=STR,pointer=STR))
    arms=[obj(kind=enum("json"),root=enum("object","array")),
          obj(kind=enum("csv"),delimiter=STR,quote=STR,columns=array(STR,p.max_items)),
          obj(kind=enum("kv"),separator=STR,assignment=STR,quote={"type":["string","null"]}),obj(kind=enum("cef"))]
    if d["component_refs"]:arms.insert(0,obj(kind=enum("component"),component_ref=REF))
    return obj(captures=array(obj(name=STR,key=STR,required=BOOL),min(MAX_FIELDS,p.max_items)),
        graph=obj(layers=array(obj(id=STR,source=source,operation=either(*arms)),p.max_layers),
                  exports=array(obj(key=STR,layer=STR,pointer=STR),p.max_items),
                  selectors=array(obj(layer=STR,pointer=STR,value=SCALAR),p.max_items,0),unmapped=enum("allow")))


def materialize(context,body):
    d=checked_context(context);p=graph_limits(d["graph_limits"]);selected=d["rule_format"]
    need(can_propose(d) and Draft202012Validator(wire_schema(d)).is_valid(body),"proposal.schema_invalid")
    native=deepcopy(body);native.update(format=selected,id=d["rule_id"],version=d["version"])
    if selected==COMPONENT_FORMAT:
        native["kind"]=d["component_kind"]
        if native["kind"]=="atom":
            matcher=native["matcher"]
            if matcher["kind"]=="ascii-class":matcher["ranges"]=[[r["lo"],r["hi"]] for r in matcher["ranges"]]
            elif matcher["kind"]=="regular":
                rows=matcher.pop("nodes");built=[];counts=[0]*len(rows);depths=[]
                def child(i,index):
                    need(type(index) is int and 0<=index<i,"proposal.regular_order")
                    counts[index]+=1;need(counts[index]==1,"proposal.regular_reused_node")
                    return deepcopy(built[index]),depths[index]
                for i,node in enumerate(rows):
                    x=deepcopy(node);depth=1
                    if x["op"]=="class":x["ranges"]=[[r["lo"],r["hi"]] for r in x["ranges"]]
                    elif x["op"] in ("seq","alt"):
                        children=[child(i,j) for j in x["items"]];x["items"]=[c[0] for c in children]
                        depth=1+max(c[1] for c in children)
                    elif x["op"]=="repeat":x["node"],dep=child(i,x["node"]);depth=dep+1
                    need(depth<=p.max_depth,"proposal.regular_depth");built.append(x);depths.append(depth)
                need(counts==[1]*(len(rows)-1)+[0],"proposal.regular_unreachable");matcher["expression"]=built[-1]
        component_definition_shape(native,p);refs=component_dependencies(native)
    else:
        native.update(source=d["source"],capture_schema=d["capture_schema"],codec=GRAPH_CODEC,
                      discriminators={},max_bytes=p.max_input_bytes,execution_limits=limits_dict(p))
        parser_shape(native);refs=graph_component_roots(native)
    need(all(r in d["component_refs"] for r in refs),"proposal.component_ref_denied")
    need(len(canonical_json(native))<=SOURCE_BYTES,"proposal.size")
    return native


def native_to_wire(context,native):
    d=checked_context(context)
    if d["rule_format"]==GRAPH_FORMAT:body={k:deepcopy(native[k]) for k in ("captures","graph")}
    else:
        field={"literal":"values","atom":"matcher","composite":"expression"}[d["component_kind"]]
        body={"description":native["description"],field:deepcopy(native[field])}
        if field=="matcher":
            m=body["matcher"]
            if m["kind"]=="ascii-class":m["ranges"]=[{"lo":r[0],"hi":r[1]} for r in m["ranges"]]
            if m["kind"]=="regular":
                rows=[]
                def visit(node):
                    x=deepcopy(node)
                    if x["op"]=="class":x["ranges"]=[{"lo":r[0],"hi":r[1]} for r in x["ranges"]]
                    elif x["op"] in ("seq","alt"):x["items"]=[visit(n) for n in x["items"]]
                    elif x["op"]=="repeat":x["node"]=visit(x["node"])
                    rows.append(x);return len(rows)-1
                visit(m.pop("expression"));m["nodes"]=rows
    need(materialize(d,body)==native,"proposal.identity_denied")
    return body
