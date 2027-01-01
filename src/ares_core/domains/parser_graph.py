"""Versioned reusable parser components and layered deterministic graph reference.

Owner-supplied limits, exact source refs and protected structural diagnostics.
No generated executable code; closed grammar and full input consumption.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import asdict, dataclass
from ipaddress import IPv4Address, IPv6Address

from ..contracts import ContractError, canonical_json, load_json, MAX_DEPTH
from ..contracts_schema import MAX_INT
from .rules import DomainError, MAX_FIELDS, MAX_INPUT_BYTES, ref, token, version, reference_shape
from .parser_graph_codecs import CodecMismatch, decode

COMPONENT_FORMAT = "ares.parser.component/1.0.0"
GRAPH_FORMAT = "ares.parser/1.1.0"
GRAPH_CODEC = "component-graph"
CAPTURE_SCHEMA = "1.0.0"
SOURCE_BYTES = 128 * 1024
_MISSING = object()


class GraphResource(DomainError): pass
class _NoMatch(DomainError): pass
class _Ambiguous(DomainError): pass


def need(ok, code="parser.graph.contract"):
    if not ok: raise DomainError(code)


def closed(value, keys, code="parser.graph.contract"):
    need(type(value) is dict and set(value)==set(keys.split()),code)


def _bytes(text): return len(text.encode("utf-8","strict"))

def _num(x, lo=1, hi=MAX_INT):
    need(type(x) is int and lo<=x<=hi,"parser.graph.bounds")

def _text(x, empty=False):
    need(type(x) is str and (empty or bool(x)),"parser.graph.text")
    _bytes(x)

def _arr(x, n, lo=1): need(type(x) is list and lo<=len(x)<=n,"parser.graph.bounds")

def _names(x, ordered=False):
    need(all(token(i) for i in x) and len(x)==len(set(x)) and (not ordered or x==sorted(x)),"parser.graph.order")

def _scalar(x): return type(x) in (str,int,bool,type(None)) and (type(x)is not int or abs(x)<=MAX_INT)

def _wire(x):
    # Fail before encoding an oversized source structure. Wire bytes are a
    # representation bound, not an inferred operational budget.
    pending=[(x,0)];units=0;strings=0
    while pending:
        v,depth=pending.pop();units+=1
        need(depth<=MAX_DEPTH and units<=SOURCE_BYTES,"parser.graph.source_bytes")
        if type(v)is str: strings+=_bytes(v)
        elif type(v)is dict:
            need(len(v)<=SOURCE_BYTES-units,"parser.graph.source_bytes")
            for k,y in v.items():
                need(type(k)is str);strings+=_bytes(k);pending.append((y,depth+1))
        elif type(v)is list:
            need(len(v)<=SOURCE_BYTES-units,"parser.graph.source_bytes")
            pending.extend((y,depth+1)for y in v)
        else:need(_scalar(v))
        need(strings<=SOURCE_BYTES,"parser.graph.source_bytes")
    need(len(canonical_json(x))<=SOURCE_BYTES,"parser.graph.source_bytes")


@dataclass(frozen=True)
class GraphLimits:
    max_input_bytes:int
    max_components:int
    max_layers:int
    max_depth:int
    max_items:int
    max_value_bytes:int
    max_component_visits:int
    max_work:int
    max_trace_rows:int
    max_trace_bytes:int

    def __post_init__(self):
        for name,value in asdict(self).items(): _num(value)
        need(self.max_input_bytes<=MAX_INPUT_BYTES and self.max_depth<=MAX_DEPTH,"parser.graph.limit")
        # F01 canonical source/value representation and explicit finite owner caps.
        need(self.max_value_bytes<=8*1024*1024 and self.max_trace_bytes<=8*1024*1024,"parser.graph.limit")


class _Meter:
    def __init__(self,p,work_budget=None):
        self.p=p; self.max_work=p.max_work if work_budget is None else min(p.max_work,work_budget)
        self.counts={"work":0,"component_visits":0,"layers":0,"items":0,"value_bytes":0,"trace_rows":0,"trace_bytes":0}
        self.trace=[]

    def add(self,key,n=1):
        maximum=self.max_work if key=="work" else getattr(self.p,"max_"+key)
        if self.counts[key]+n>maximum:raise GraphResource("parser.graph.resource."+key)
        self.counts[key]+=n

    def charge(self,n): self.add("work",n)

    def value(self,v):
        def walk(x,depth=0):
            if depth>self.p.max_depth:raise GraphResource("parser.graph.resource.depth")
            self.add("items")
            if type(x) is dict:
                for key,y in x.items():self.add("items");walk(y,depth+1)
            elif type(x) is list:
                for y in x:walk(y,depth+1)
        walk(v); n=len(canonical_json(v));self.add("value_bytes",n);self.charge(n)
        return v

    def row(self,row):
        n=len(canonical_json(row))
        if self.counts["trace_rows"]+1>self.p.max_trace_rows:raise GraphResource("parser.graph.resource.trace_rows")
        if self.counts["trace_bytes"]+n>self.p.max_trace_bytes:raise GraphResource("parser.graph.resource.trace_bytes")
        self.add("trace_rows");self.add("trace_bytes",n);self.trace.append(row)

    def usage(self):return dict(self.counts)


def _ranges(x,p):
    _arr(x,p.max_items)
    previous=-1
    for r in x:
        need(type(r)is list and len(r)==2,"parser.graph.range")
        a,b=r;_num(a,0,127);_num(b,a,127);need(a>previous,"parser.graph.order");previous=b


def _regular_shape(x,p,depth=1):
    need(depth<=p.max_depth,"parser.graph.depth")
    need(type(x)is dict,"parser.graph.regular")
    op=x.get("op")
    if op=="class":closed(x,"op ranges");_ranges(x["ranges"],p)
    elif op=="literal":closed(x,"op value");_text(x["value"])
    elif op in ("seq","alt"):
        closed(x,"op items");_arr(x["items"],p.max_items)
        for v in x["items"]:_regular_shape(v,p,depth+1)
    elif op=="repeat":
        closed(x,"op min max node");_num(x["min"],0,p.max_items);_num(x["max"],x["min"],p.max_items)
        _regular_shape(x["node"],p,depth+1)
    else:raise DomainError("parser.graph.regular")


def _atom_shape(m,p):
    need(type(m)is dict,"parser.graph.atom")
    k=m.get("kind")
    if k in ("token","uint","ipv4","ipv6","hex","text"):closed(m,"kind")
    elif k=="words":closed(m,"kind count");_num(m["count"],1,p.max_items)
    elif k=="ascii-class":
        closed(m,"kind ranges min max");_ranges(m["ranges"],p);_num(m["min"],0,p.max_input_bytes);_num(m["max"],m["min"],p.max_input_bytes)
    elif k=="regular":closed(m,"kind expression");_regular_shape(m["expression"],p)
    else:raise DomainError("parser.graph.atom")


def component_definition_shape(d,p:GraphLimits):
    try:
        need(type(p)is GraphLimits and type(d)is dict);_wire(d)
        k=d.get("kind")
        special={"literal":"values","atom":"matcher","composite":"expression"}.get(k)
        need(special is not None);closed(d,"format id version description kind "+special)
        need(d["format"]==COMPONENT_FORMAT and token(d["id"]) and version(d["version"]))
        _text(d["description"]);need(len(d["description"])<=512 and bool(d["description"].strip()) and not any(ord(c)<32 or ord(c)==127 for c in d["description"]))
        if k=="literal":
            v=d["values"];_arr(v,p.max_items)
            for x in v:_text(x);need(_bytes(x)<=p.max_input_bytes)
            need(v==sorted(set(v),key=lambda x:x.encode("utf-8")),"parser.graph.order")
        elif k=="atom":_atom_shape(d["matcher"],p)
        else:
            e=d["expression"];need(type(e)is dict);kind=e.get("kind")
            if kind=="sequence":
                closed(e,"kind parts");_arr(e["parts"],p.max_items);_names([a["id"] for a in e["parts"]])
                for a in e["parts"]:
                    closed(a,"id component_ref take");reference_shape(a["component_ref"]);t=a["take"];need(type(t)is dict)
                    m=t.get("kind")
                    if m in ("literal","rest"):closed(t,"kind")
                    elif m=="until":closed(t,"kind delimiter_ref");reference_shape(t["delimiter_ref"])
                    elif m in ("bytes","words"):closed(t,"kind count");_num(t["count"],1,p.max_input_bytes)
                    else:raise DomainError("parser.graph.take")
                need(all(a["take"]["kind"]!="rest" for a in e["parts"][:-1]),"parser.graph.take")
            elif kind=="choice":
                closed(e,"kind alternatives");_arr(e["alternatives"],p.max_items);_names([a["id"] for a in e["alternatives"]])
                for a in e["alternatives"]:closed(a,"id component_ref");reference_shape(a["component_ref"])
            elif kind=="optional":closed(e,"kind component_ref");reference_shape(e["component_ref"])
            elif kind=="repeat":
                closed(e,"kind component_ref separator_ref min max");reference_shape(e["component_ref"]);reference_shape(e["separator_ref"]);_num(e["min"],0,p.max_items);_num(e["max"],e["min"],p.max_items)
            else:raise DomainError("parser.graph.composite")
    except DomainError:raise
    except (ContractError,UnicodeError,KeyError,TypeError,ValueError,RecursionError,OverflowError):raise DomainError("parser.graph.contract") from None


def component_dependencies(d):
    if d["kind"]!="composite":return []
    e=d["expression"];k=e["kind"]
    if k=="sequence":rs=[r for a in e["parts"] for r in ([a["component_ref"],a["take"]["delimiter_ref"]] if a["take"]["kind"]=="until" else [a["component_ref"]])]
    elif k=="choice":rs=[a["component_ref"] for a in e["alternatives"]]
    elif k=="repeat":rs=[e["component_ref"],e["separator_ref"]]
    else:rs=[e["component_ref"]]
    unique={(r["id"],r["version"],r["digest"]):r for r in rs}
    return [deepcopy(unique[k]) for k in sorted(unique)]


def graph_component_roots(rule):
    return [deepcopy(l["operation"]["component_ref"]) for l in rule["graph"]["layers"] if l["operation"]["kind"]=="component"]


def _pointer(s,p):
    _text(s,True);need(not s or s.startswith("/"),"parser.graph.pointer")
    need(_bytes(s)<=p.max_input_bytes,"parser.graph.pointer")
    i=0
    while i<len(s):
        if s[i]=="~":need(i+1<len(s) and s[i+1] in "01","parser.graph.pointer");i+=1
        i+=1


def _pick(v,s):
    if not s:return v
    for key in s[1:].split("/"):
        key=key.replace("~1","/").replace("~0","~")
        if type(v)is dict:v=v.get(key,_MISSING)
        elif type(v)is list:
            if not key or not key.isascii() or not key.isdigit() or (len(key)>1 and key[0]=="0") or len(key)>len(str(len(v))):return _MISSING
            i=int(key);v=v[i] if i<len(v) else _MISSING
        else:return _MISSING
        if v is _MISSING:return v
    return v


def _char(s):return type(s)is str and len(s)==1 and 0<ord(s)<128 and s not in "\r\n"


def _operation(op,p):
    need(type(op)is dict); k=op.get("kind")
    if k=="component":closed(op,"kind component_ref");reference_shape(op["component_ref"])
    elif k=="json":closed(op,"kind root");need(op["root"] in ("object","array"))
    elif k=="csv":
        closed(op,"kind delimiter quote columns");need(_char(op["delimiter"])and _char(op["quote"])and op["delimiter"]!=op["quote"]);_arr(op["columns"],p.max_items);_names(op["columns"])
    elif k=="kv":
        closed(op,"kind separator assignment quote");s,a,q=op["separator"],op["assignment"],op["quote"];need(_char(s)and _char(a)and s!=a and (q is None or _char(q)and q not in (s,a,"\\")))
    elif k=="cef":closed(op,"kind")
    else:raise DomainError("parser.graph.codec")


def parser_graph_limits(rule):
    try:return GraphLimits(**rule["execution_limits"])
    except (KeyError,TypeError,DomainError):raise DomainError("parser.graph.owner_limits") from None


def graph_rule_shape(rule,p):
    try:
        _wire(rule);need(type(p)is GraphLimits)
        sealed="execution_limits" in rule
        closed(rule,"format id version source capture_schema codec max_bytes discriminators captures graph"+(" execution_limits" if sealed else ""))
        if sealed:need(parser_graph_limits(rule)==p and rule["execution_limits"]==asdict(p),"parser.graph.owner_limits")
        need(rule["format"]==GRAPH_FORMAT and rule["codec"]==GRAPH_CODEC and rule["capture_schema"]==CAPTURE_SCHEMA and all(token(rule[k])for k in ("id","source")) and version(rule["version"]) and rule["discriminators"]=={})
        _num(rule["max_bytes"],1,p.max_input_bytes)
        cs=rule["captures"];_arr(cs,min(MAX_FIELDS,p.max_items))
        for c in cs:closed(c,"name key required");need(type(c["required"])is bool)
        for k in ("name","key"):_names([c[k]for c in cs])
        g=rule["graph"];closed(g,"layers exports selectors unmapped");need(g["unmapped"]=="allow")
        layers=g["layers"];_arr(layers,p.max_layers);_names([l["id"]for l in layers]);depth={}
        for i,l in enumerate(layers):
            closed(l,"id source operation");s=l["source"]
            if i==0:closed(s,"kind");need(s["kind"]=="raw");depth[l["id"]]=1
            else:
                closed(s,"kind layer pointer");need(s["kind"]=="layer" and s["layer"] in depth);_pointer(s["pointer"],p);depth[l["id"]]=depth[s["layer"]]+1
            need(depth[l["id"]]<=p.max_depth,"parser.graph.depth");_operation(l["operation"],p)
        _arr(g["exports"],p.max_items);_names([x["key"]for x in g["exports"]],True)
        need({x["key"]for x in g["exports"]}=={c["key"]for c in cs})
        for x in g["exports"]:closed(x,"key layer pointer");need(x["layer"]in depth);_pointer(x["pointer"],p)
        _arr(g["selectors"],p.max_items,0);keys=[]
        for x in g["selectors"]:closed(x,"layer pointer value");need(x["layer"]in depth and _scalar(x["value"]));_pointer(x["pointer"],p);keys.append((x["layer"],x["pointer"].encode("utf-8")))
        need(keys==sorted(set(keys)),"parser.graph.order")
    except DomainError:raise
    except (ContractError,UnicodeError,KeyError,TypeError,ValueError,RecursionError,OverflowError):raise DomainError("parser.graph.contract") from None


def graph_capture_path(rule,key):
    x=next((x for x in rule["graph"]["exports"] if x["key"]==key),None);need(x is not None)
    return "graph:"+x["layer"]+x["pointer"]


def _regular(expression,text,m):
    memo={}
    def ends(node_bytes,start):
        m.charge(len(node_bytes));key=(node_bytes,start)
        if key not in memo:
            m.add("items");memo[key]=compute(node_bytes,start)
        return memo[key]
    def compute(node_bytes,start):
        n=load_json(node_bytes);op=n["op"];m.charge(1)
        if op=="literal":
            v=n["value"];m.charge(_bytes(v));return frozenset([start+len(v)] if text.startswith(v,start) else [])
        if op=="class":
            m.charge(len(n["ranges"]));return frozenset([start+1] if start<len(text) and any(a<=ord(text[start])<=b for a,b in n["ranges"]) else [])
        if op=="alt":
            out=set()
            for c in n["items"]:out.update(ends(canonical_json(c),start));m.charge(len(out))
            return frozenset(out)
        if op=="seq":
            out={start}
            for c in n["items"]:
                nxt=set()
                for i in out:nxt.update(ends(canonical_json(c),i));m.charge(1+len(nxt))
                out=nxt
            return frozenset(out)
        current={start};out=set()
        for i in range(n["max"]+1):
            m.charge(1)
            if i>=n["min"]:out.update(current)
            if i==n["max"] or not current:break
            nxt=set()
            for pos in current:nxt.update(ends(canonical_json(n["node"]),pos));m.charge(1+len(nxt))
            current=nxt
        return frozenset(out)
    return len(text)in ends(canonical_json(expression),0)


def _atom_match(a,t,m):
    k=a["kind"];m.charge(_bytes(t))
    if k=="text":return bool(t)
    if k=="token":return bool(t)and all(not c.isspace()and ord(c)>=32 and ord(c)!=127 for c in t)
    if k=="uint":return bool(t)and t.isascii()and t.isdigit()
    if k=="hex":return t.startswith("0x")and len(t)>2 and all(c in "0123456789abcdefABCDEF"for c in t[2:])
    if k in ("ipv4","ipv6"):
        try:(IPv4Address if k=="ipv4" else IPv6Address)(t);return "%"not in t
        except ValueError:return False
    if k=="words":return bool(t) and not t.startswith(" ")and not t.endswith(" ")and all(c==" "or not c.isspace()for c in t)and len([s for s in t.split(" ")if s])==a["count"]
    if k=="ascii-class":
        matched=a["min"]<=len(t)<=a["max"]
        for c in t:m.charge(len(a["ranges"]));matched &= any(lo<=ord(c)<=hi for lo,hi in a["ranges"])
        return matched
    return _regular(a["expression"],t,m)


class ComponentSet:
    def __init__(self,definitions,limits):
        self._limits=limits; _wire(definitions);_arr(definitions,limits.max_components,0)
        self._defs=load_json(canonical_json(definitions));_names([d["id"]for d in self._defs],True)
        self._by_id={d["id"]:d for d in self._defs};self._refs={d["id"]:ref(d)for d in self._defs}
        for d in self._defs:component_definition_shape(d,limits)
        for d in self._defs:
            for r in component_dependencies(d):self._resolve(r)
            if d["kind"]=="composite":
                e=d["expression"]
                if e["kind"]=="sequence":
                    for a in e["parts"]:
                        t=a["take"]
                        if t["kind"]=="literal":need(self._resolve(a["component_ref"])["kind"]=="literal","parser.graph.delimiter")
                        if t["kind"]=="until":need(self._resolve(t["delimiter_ref"])["kind"]=="literal","parser.graph.delimiter")
                elif e["kind"]=="repeat":need(self._resolve(e["separator_ref"])["kind"]=="literal","parser.graph.delimiter")
        stack=set();cache={}
        def cost(id,depth):
            need(depth<=limits.max_depth and id not in stack,"parser.graph.cycle")
            if id in cache:return cache[id]
            stack.add(id);d=self._by_id[id];cs=[]
            if d["kind"]=="composite":
                e=d["expression"];k=e["kind"]
                def child(r):return cost(r["id"],depth+1)
                if k=="sequence":cs=[child(a["component_ref"])for a in e["parts"]]
                elif k=="choice":cs=[child(a["component_ref"])for a in e["alternatives"]]
                elif k=="repeat":
                    c,h=child(e["component_ref"]);s,sh=child(e["separator_ref"]);cs=[(c*e["max"]+s*max(0,e["max"]-1),max(h,sh))]
                else:cs=[child(e["component_ref"])]
            value=(1+sum(c for c,h in cs),1+max((h for c,h in cs),default=0))
            stack.remove(id);need(value[0]<=limits.max_component_visits and value[1]<=limits.max_depth,"parser.graph.static_budget");cache[id]=value;return value
        for id in self._by_id:cost(id,1)
        self._cost=cache
    @property
    def limits(self):return self._limits
    @property
    def definitions(self):return deepcopy(self._defs)
    @property
    def ids(self):return frozenset(self._by_id)
    @property
    def cost(self):return dict(self._cost)
    def _resolve(self,r):
        reference_shape(r);need(r["id"]in self._by_id and r==self._refs[r["id"]],"parser.graph.reference");return self._by_id[r["id"]]
    def resolve(self,r):return deepcopy(self._resolve(r))
    def closure(self,roots):
        seen=set();pending=list(roots)
        while pending:
            r=pending.pop();d=self._resolve(r)
            if d["id"] not in seen:seen.add(d["id"]);pending.extend(component_dependencies(d))
        return seen
    def literal_candidates(self,r):return tuple(self._resolve(r)["values"])
    def _prefix(self,r,t,m):
        found=[]
        for v in self.literal_candidates(r):m.charge(_bytes(v));found.extend([v]if t.startswith(v)else [])
        if not found:raise _NoMatch("parser.graph.component_no_match")
        if len(found)>1:raise _Ambiguous("parser.graph.component_ambiguous")
        return found[0]
    def _delimiter(self,r,t,m):
        found=[]
        for v in self.literal_candidates(r):
            m.charge(_bytes(t)+_bytes(v));i=t.find(v)
            if i>=0:found.append((i,v))
        if not found:return None
        pos=min(i for i,v in found);same=[v for i,v in found if i==pos]
        if len(same)!=1:raise _Ambiguous("parser.graph.component_ambiguous")
        return pos,same[0]
    def _take(self,a,t,m):
        mode=a["take"];k=mode["kind"]
        if k=="rest":return t
        if k=="literal":return self._prefix(a["component_ref"],t,m)
        if k=="until":
            x=self._delimiter(mode["delimiter_ref"],t,m)
            if x is not None:return t[:x[0]]
        elif k=="bytes":
            b=t.encode("utf-8");m.charge(len(b))
            if len(b)>=mode["count"]:
                try:return b[:mode["count"]].decode("utf-8")
                except UnicodeError:pass
        elif k=="words":
            m.charge(_bytes(t));i=0
            for n in range(mode["count"]):
                if i>=len(t) or t[i]==" ":break
                j=t.find(" ",i);j=len(t)if j==-1 else j
                if n+1==mode["count"]:return t[:j]
                i=j
                while i<len(t)and t[i]==" ":i+=1
        raise _NoMatch("parser.graph.component_no_match")
    def _run(self,r,t,m,offset=0,layer="component"):
        d=self._resolve(r);m.add("component_visits");m.charge(_bytes(t));status="no_match"
        try:
            k=d["kind"]
            if k=="literal":
                matched=False
                for candidate in d["values"]:m.charge(_bytes(candidate));matched |= candidate==t
                if not matched:raise _NoMatch("parser.graph.component_no_match")
                value=t
            elif k=="atom":
                if not _atom_match(d["matcher"],t,m):raise _NoMatch("parser.graph.component_no_match")
                value=t
            else:
                e=d["expression"];kind=e["kind"]
                if kind=="sequence":
                    cursor=0;value={}
                    for a in e["parts"]:
                        sub=self._take(a,t[cursor:],m);v=self._run(a["component_ref"],sub,m,offset+_bytes(t[:cursor]),layer);cursor+=len(sub)
                        if v is not _MISSING:value[a["id"]]=v
                    if cursor!=len(t):raise _NoMatch("parser.graph.component_no_match")
                elif kind=="choice":
                    hits=[]
                    for a in e["alternatives"]:
                        try:hits.append((a["id"],self._run(a["component_ref"],t,m,offset,layer)))
                        except _NoMatch:pass
                    if not hits:raise _NoMatch("parser.graph.component_no_match")
                    if len(hits)>1:raise _Ambiguous("parser.graph.component_ambiguous")
                    key,v=hits[0];value={}if v is _MISSING else {key:v}
                elif kind=="optional":
                    value=_MISSING if not t else self._run(e["component_ref"],t,m,offset,layer)
                else:
                    value=[];cursor=0
                    if t:
                        while True:
                            if len(value)>=e["max"]:raise _NoMatch("parser.graph.component_no_match")
                            match=self._delimiter(e["separator_ref"],t[cursor:],m)
                            end=len(t)if match is None else cursor+match[0]
                            v=self._run(e["component_ref"],t[cursor:end],m,offset+_bytes(t[:cursor]),layer)
                            if v is _MISSING:raise _NoMatch("parser.graph.component_no_match")
                            value.append(v)
                            if match is None:break
                            self._run(e["separator_ref"],match[1],m,offset+_bytes(t[:end]),layer)
                            cursor=end+len(match[1])
                            if cursor==len(t):raise _NoMatch("parser.graph.component_no_match")
                    if len(value)<e["min"]:raise _NoMatch("parser.graph.component_no_match")
            if value is not _MISSING:m.value(value)
            status="matched"
            return value
        except _Ambiguous:status="ambiguous";raise
        finally:m.row({"kind":"component","layer":layer,"component_ref":r,"byte_start":offset,"byte_length":_bytes(t),"status":status})
    def inspect(self,r,text):
        m=_Meter(self._limits);v=_MISSING;diagnostics=[]
        try:
            _text(text,True)
            if _bytes(text)>self._limits.max_input_bytes:raise GraphResource("parser.graph.resource.input")
            v=self._run(r,text,m);outcome="matched"
        except _NoMatch as e:outcome="unknown_format";diagnostics=[str(e)]
        except (GraphResource,_Ambiguous) as e:outcome="parser_error";diagnostics=[str(e)]
        except (DomainError,ContractError,UnicodeError,RecursionError):outcome="parser_error";diagnostics=["parser.graph.input"]
        return {"outcome":outcome,"value":None if v is _MISSING else v,"present":v is not _MISSING,"diagnostics":diagnostics,"trace":m.trace,"resource_usage":m.usage()}


class GraphProgram:
    def __init__(self,rule,definitions,limits):
        graph_rule_shape(rule,limits);self.rule=deepcopy(rule);self._limits=limits;self.components=ComponentSet(definitions,limits)
        roots=graph_component_roots(rule);need(self.components.closure(roots)==self.components.ids,"parser.graph.closure")
        need(sum(self.components.cost[r["id"]][0]for r in roots)<=limits.max_component_visits,"parser.graph.static_budget")
    def run(self,raw,work_budget=None):
        m=_Meter(self._limits,work_budget);r=self.rule;g=r["graph"];values={};caps=None;diagnostics=[]
        try:
            _text(raw,True);size=_bytes(raw)
            if size>r["max_bytes"] or size>self._limits.max_input_bytes:raise GraphResource("parser.resource")
            for l in g["layers"]:
                m.add("layers");s=l["source"];text=raw if s["kind"]=="raw" else _pick(values[s["layer"]],s["pointer"])
                if type(text)is not str:raise _NoMatch("parser.graph.layer_input")
                m.charge(_bytes(text));op=l["operation"]
                v=self.components._run(op["component_ref"],text,m,layer=l["id"])if op["kind"]=="component" else decode(op,text)
                if v is _MISSING:raise _NoMatch("parser.graph.layer_input")
                values[l["id"]]=m.value(v)
                m.row({"kind":"layer","layer":l["id"],"codec":op["kind"],"status":"matched","byte_length":_bytes(text)})
            for s in g["selectors"]:
                v=_pick(values[s["layer"]],s["pointer"]);m.charge(1)
                if type(v)is not type(s["value"])or v!=s["value"]:raise _NoMatch("parser.graph.selector_no_match")
            caps={}
            for c in r["captures"]:
                x=next(x for x in g["exports"]if x["key"]==c["key"]);v=_pick(values[x["layer"]],x["pointer"]);m.charge(1)
                if v is _MISSING and c["required"]:raise _NoMatch("parser.graph.export_missing")
                if v is not _MISSING and not _scalar(v):raise _NoMatch("parser.graph.export_type")
                caps[c["name"]]={"state":"missing"if v is _MISSING else "present","path":graph_capture_path(r,c["key"])}
                if v is not _MISSING:caps[c["name"]]["value"]=v
            m.value(caps);outcome="unique_match"
        except (_NoMatch,CodecMismatch)as e:outcome="unknown_format";diagnostics=[str(e)];caps=None
        except (_Ambiguous,GraphResource)as e:outcome="parser_error";diagnostics=[str(e)];caps=None
        except (DomainError,ContractError,UnicodeError,RecursionError)as e:outcome="parser_error";diagnostics=["parser.graph.input"];caps=None
        result={"outcome":outcome,"matched_parsers":[ref(r)]if caps is not None else [],"captures":caps,"diagnostics":diagnostics,"trace":m.trace,"resource_usage":m.usage()}
        if caps is not None:result.update(parser=ref(r),capture_schema=r["capture_schema"])
        return result


def graph_program(rule,definitions):
    p=parser_graph_limits(rule)
    # Shared snapshot may include components used by other graph parsers.
    by_id={d["id"]:d for d in definitions};seen=set();pending=graph_component_roots(rule)
    while pending:
        r=pending.pop();d=by_id.get(r["id"]);need(d is not None and ref(d)==r,"parser.graph.reference")
        if d["id"]not in seen:seen.add(d["id"]);pending.extend(component_dependencies(d))
    return GraphProgram(rule,[deepcopy(by_id[k])for k in sorted(seen)],p)


def graph_dispatch_plan(parsers,definitions):
    need(type(definitions)is list and [d["id"]for d in definitions]==sorted(set(d["id"]for d in definitions)),"parser.graph.order")
    used=set();out={}
    for p in parsers:
        if p["codec"]!=GRAPH_CODEC:continue
        program=graph_program(p,definitions);used.update(program.components.ids);limits=program.components.limits
        row=out.setdefault(p["source"],{"graph_candidates":0,"worst_component_visits":0,"max_component_visits":0,"max_work":0,"max_trace_bytes":0})
        row["graph_candidates"]+=1;row["worst_component_visits"]+=sum(program.components.cost[r["id"]][0]for r in graph_component_roots(p))
        for k in ("max_component_visits","max_work","max_trace_bytes"):row[k]+=getattr(limits,k)
        need(all(v<=MAX_INT for v in row.values()),"parser.graph.dispatch")
    need(used=={d["id"]for d in definitions},"parser.graph.closure")
    return out


def match_graph_candidates(programs,raw,source,*,max_candidates,max_total_work):
    scoped=[p for p in programs if p.rule["source"]==source];hits=[];errors=[];traces=[];remaining=max_total_work
    if len(scoped)>max_candidates:return {"outcome":"parser_error","matched_parsers":[],"diagnostics":["parser.resource"],"captures":None,"candidate_traces":[]}
    for p in scoped:
        result=p.run(raw,remaining);remaining-=result["resource_usage"]["work"];traces.append({"parser":ref(p.rule),"trace":result["trace"],"resource_usage":result["resource_usage"]})
        if result["outcome"]=="unique_match":hits.append(result)
        elif result["outcome"]=="parser_error":errors.extend(result["diagnostics"])
    matched=sorted((r["parser"]for r in hits),key=lambda r:(r["id"],r["version"]))
    if len(hits)>1:return {"outcome":"ambiguous_parser","matched_parsers":matched,"diagnostics":["parser.multiple"]+errors,"captures":None,"candidate_traces":traces}
    if errors:return {"outcome":"parser_error","matched_parsers":matched,"diagnostics":errors,"captures":None,"candidate_traces":traces}
    if not hits:return {"outcome":"unknown_format","matched_parsers":[],"diagnostics":["parser.source"if not scoped else "parser.no_match"],"captures":None,"candidate_traces":traces}
    return {**{k:v for k,v in hits[0].items()if k not in ("trace","resource_usage")},"candidate_traces":traces}
