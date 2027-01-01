"""Narrow deterministic parser lowering for MP SIEM XP 28.0.

Use only documented string/list operators. Native parser success is not
assumed from a vendor dictionary decoder with unknown duplicate handling.
All candidates depend on independently approved source isolation and vendor
SDK replay; no product behavior is claimed here.
"""
from __future__ import annotations

from .bundle_registry import _require
from .domains.rules import ref, token
from .contracts import canonical_json, load_json, ContractError


def _printable(text):
    return type(text) is str and all(32 <= ord(ch) <= 126 for ch in text)


def capture_modes(parser):
    """Only lexical types explicitly proved by the native grammar.

    No dynamic IP conversion can make an arbitrary captured string a proven
    canonical IPv4 field. Graph/KV scalar strings have no such proof here.
    """
    if parser["codec"]=="literal-template":
        return {x["key"]:x["mode"] for x in parser["template"]["parts"]}
    return {x["key"]:"string" for x in parser["captures"]}


def _ascii_witness(field):
    """A successful *required* native operation implies printable ASCII input.

    This is a proof over the existing normalization semantics, not a newly
    imposed input contract or empirical assertion about examples.
    """
    if field["required"] is not True:return False
    op=field["operation"]
    if op in ("utc-timestamp","syslog-year-timestamp","uint-bytes","uint-port","uint-count"):
        return True
    if op=="enum":
        return bool(field["mapping"]) and all(_printable(k) and bool(k) for k in field["mapping"])
    return False


def ordered_kv_ascii_proof(parser,normalizer):
    """Prove no non-ASCII/control record can yield normalized output.

    Legacy ordered-kv accepts Unicode tokens; XP length is documented in
    characters, not UTF-8 bytes. Every capture must be constrained by an
    independently defined required native operation, even optional parser
    captures (missing then prevents normalizer success). All other raw
    characters are the rule's ASCII key names, '=' and literal single spaces.
    Consequently every normalized native event has printable-ASCII raw,
    and applying the existing XP ASCII/length guard cannot lose an event.
    """
    _require(parser["format"]=="ares.parser/1.0.0" and parser["codec"]=="ordered-kv"
             and normalizer["format"]=="ares.normalization/1.0.0" and normalizer["parser"]==ref(parser),
             "xp.unsupported_codec_or_format")
    witnesses={}
    for field in normalizer["fields"]:
        if _ascii_witness(field):witnesses.setdefault(field["capture"],[]).append(field["name"])
    _require(all(c["name"] in witnesses for c in parser["captures"]),"xp.ordered_kv_ascii_proof")
    return {c["name"]:sorted(witnesses[c["name"]]) for c in parser["captures"]}


def check_parser(parser,normalizer,components=None):
    """Return the supported source-codec profile, fail closed otherwise."""
    if parser.get("codec")=="literal-template" and parser.get("format")=="ares.parser/1.0.0":
        return "literal-template"
    if parser.get("codec")=="ordered-kv":
        ordered_kv_ascii_proof(parser,normalizer)
        return "ordered-kv"
    if parser.get("codec")=="component-graph":
        layers=parser["graph"]["layers"]
        if len(layers)==2 and layers[1]["operation"]["kind"]=="json":
            graph_json_proof(parser,components)
            return "fixed-graph-json"
        graph_kv_proof(parser,components)
        return "ascii-graph-kv"
    _require(False,"xp.unsupported_codec_or_format")


def _split_first(b,value):
    """Split one known nonempty string at its first ASCII space.

    The caller proves there is no leading/trailing separator or doubled
    separator. Avoid invoking substr with invalid zero/overrun spans.
    """
    from . import mp_xp_export as x
    space=b.temp(x.find(value," "))
    size=b.temp(x.length(value))
    b.when(x.ne(space,x.lit(None)),[x.Stmt("assign",size.value,space)])
    token=b.cut(value,x.lit(0),size)
    tail=b.temp(x.lit(""))
    begin=len(b.rows)
    b.guard(x.ne(space,x.lit(None)))
    b.set(tail,b.tail(value,x.add(space,x.lit(1))))
    b.finish(begin,drop=False)
    return token,tail


def _ordered_kv(b,parser):
    from . import mp_xp_export as x
    raw=x.var("$ares_raw")
    b.guard(x.nonempty(raw));b.guard(x.le(x.length(raw),x.lit(parser["max_bytes"])))
    b.guard(x.digits(raw,"[ -~]"))
    # Exact native whitespace/token semantics on the proved success domain.
    b.guard(x.ne(b.cut(raw,x.lit(0),x.lit(1)),x.lit(" ")))
    b.guard(x.ne(b.cut(raw,x.sub(x.length(raw),x.lit(1)),x.lit(1)),x.lit(" ")))
    b.guard(x.eq(x.find(raw,"  "),x.lit(None)))
    first,rest=_split_first(b,raw)
    b.guard(x.nonempty(first));b.guard(x.eq(x.find(first,"="),x.lit(None)))
    captures={parser["captures"][0]["name"]:first}
    for capture in parser["captures"][1:]:
        prefix=capture["key"]+"="
        value=b.temp(x.lit(None))
        # Conditional parser capture: absent optional token does not advance
        # cursor. A malformed present token cannot be consumed.
        begin=len(b.rows)
        b.guard(x.ge(x.length(rest),x.lit(len(prefix))))
        b.guard(x.eq(b.cut(rest,x.lit(0),x.lit(len(prefix))),x.lit(prefix)))
        token,next_tail=_split_first(b,rest)
        item=b.tail(token,x.lit(len(prefix)))
        b.guard(x.eq(x.find(item,"="),x.lit(None)))
        b.set(value,item);b.set(rest,next_tail)
        b.finish(begin,drop=False)
        if capture["required"]:b.guard(x.ne(value,x.lit(None)))
        captures[capture["name"]]=value
    b.guard(x.eq(rest,x.lit("")))
    b.finish(0,drop=True)
    return captures


def compile_parser(b,parser,normalizer,components=None):
    from . import mp_xp_export as x
    mode=check_parser(parser,normalizer,components)
    if mode=="literal-template":return x._parse(b,parser)
    if mode=="ordered-kv":return _ordered_kv(b,parser)
    if mode=="ascii-graph-kv":return _graph_kv(b,parser,components)
    if mode=="fixed-graph-json":return _graph_json(b,parser,components)
    _require(False,"xp.unsupported_codec_or_format")


def parser_condition(parser):
    from . import mp_xp_export as x
    raw=x.var("$ares_raw");cond=x.ne(raw,x.lit(None))
    if parser["codec"]=="literal-template":
        prefix=parser["template"]["parts"][0]["literal"]
        if prefix:cond=x.allof(cond,x.eq(x.find(raw,prefix),x.lit(0)))
    return cond


def _key_pointer(pointer):
    # Known token keys only. No dynamic dictionary traversal or target
    # shorthand can invent a field identity.
    _require(type(pointer) is str and pointer.startswith("/") and token(pointer[1:]),"xp.graph_pointer")
    return pointer[1:]


def graph_kv_proof(parser,components):
    """Prove the exact two-layer native closure and a finite resource envelope.

    Unlike a blanket ASCII filter for arbitrary parsers, the source graph
    explicitly enforces its ASCII class before any KV decoding. Resource
    errors on successful parse paths must be excluded by static upper
    bounds from that very owner-pinned GraphLimits; never assume ample work.
    """
    from .domains.parser_graph import graph_program,parser_graph_limits,graph_capture_path
    _require(parser.get("format")=="ares.parser/1.1.0" and parser.get("codec")=="component-graph"
             and type(components) is list and len(components)==1,"xp.unsupported_graph")
    g=parser["graph"];layers=g["layers"]
    _require(len(layers)==2 and g["unmapped"]=="allow","xp.unsupported_graph")
    root,kv=layers;definition=components[0];matcher=definition.get("matcher",{})
    _require(root["source"]=={"kind":"raw"} and root["operation"]=={"kind":"component","component_ref":ref(definition)}
             and definition.get("kind")=="atom" and matcher.get("kind")=="ascii-class"
             and matcher.get("ranges")==[[32,126]] and matcher["min"]>=1,"xp.graph_ascii_root")
    op=kv["operation"];sep=op.get("separator")
    _require(kv["source"]=={"kind":"layer","layer":root["id"],"pointer":""} and op.get("kind")=="kv"
             and op.get("assignment")=="=" and op.get("quote") is None and type(sep)is str and len(sep)==1
             and _printable(sep) and sep not in ("=","\\"),"xp.graph_kv_codec")
    _require(all(x["layer"]==kv["id"] for x in g["exports"]),"xp.graph_pointer")
    exports={x["key"]:_key_pointer(x["pointer"]) for x in g["exports"]}
    for x in g["selectors"]:
        _require(x["layer"]==kv["id"] and _printable(x["value"]),"xp.graph_selector")
        _key_pointer(x["pointer"])
    graph_program(parser,components) # exact source closure and native shape/static cost
    policy=parser_graph_limits(parser)
    width=min(parser["max_bytes"],policy.max_input_bytes,matcher["max"])
    _require(width>=matcher["min"],"xp.graph_ascii_root")
    # Minimal nonempty KV key plus '=' plus separator between pairs: 3K-1.
    max_pairs=(width+1)//3
    count=len(parser["captures"])
    skeleton={c["name"]:{"state":"present","path":graph_capture_path(parser,c["key"]),"value":""} for c in parser["captures"]}
    # Each printable ASCII char takes at most two canonical JSON bytes
    # (quote/backslash). Key/value syntax contributes <=6 bytes/pair.
    # Root string charged twice; capture values can alias source substrings.
    value_bytes=2*(2*width+2)+(2*width+6*max_pairs+2)+len(canonical_json(skeleton))+2*count*width
    items=2+(1+2*max_pairs)+(1+8*count)
    trace_rows=[
        {"kind":"component","layer":root["id"],"component_ref":ref(definition),"byte_start":0,"byte_length":width,"status":"matched"},
        {"kind":"layer","layer":root["id"],"codec":"component","status":"matched","byte_length":width},
        {"kind":"layer","layer":kv["id"],"codec":"kv","status":"matched","byte_length":width},
    ]
    # Native graph work: two layer raw charges, component entry, atom
    # lexical scan and one range test/char; metered canonical values and
    # selector/capture visits. Independent upper bound, not observed maxima.
    work=5*width+value_bytes+len(g["selectors"])+count
    bounds={"max_component_visits":1,"max_layers":2,"max_depth":2,"max_items":items,
            "max_value_bytes":value_bytes,"max_trace_rows":len(trace_rows),
            "max_trace_bytes":sum(len(canonical_json(row)) for row in trace_rows),"max_work":work}
    _require(all(getattr(policy,key)>=bound for key,bound in bounds.items()),"xp.graph_resource_proof")
    return {"min":matcher["min"],"max":width,"separator":sep,"exports":exports,"bounds":bounds}


def _graph_kv(b,parser,components):
    """Strict unquoted KV decoder over the already native-enforced ASCII domain.

    Never call the opaque KEYVALUE decoder. Check raw pair syntax, duplicate
    keys and bounded output with list operations whose intended behavior is
    documented. Unknown keys remain allowed (native graph unmapped=allow).
    """
    from . import mp_xp_export as x
    proof=graph_kv_proof(parser,components);raw=x.var("$ares_raw");sep=proof["separator"]
    b.guard(x.nonempty(raw));b.guard(x.ge(x.length(raw),x.lit(proof["min"])))
    b.guard(x.le(x.length(raw),x.lit(proof["max"])));b.guard(x.digits(raw,"[ -~]"))
    # Native unquoted KV grammar forbids backslash inside any key/value.
    b.guard(x.eq(x.call("find_substr",raw,x.call("hex_to_string",x.lit("5c"))),x.lit(None)))
    b.guard(x.ne(b.cut(raw,x.lit(0),x.lit(1)),x.lit(sep)))
    b.guard(x.ne(b.cut(raw,x.sub(x.length(raw),x.lit(1)),x.lit(1)),x.lit(sep)))
    b.guard(x.eq(x.find(raw,sep+sep),x.lit(None)))
    pairs=b.temp(x.call("split",raw,x.lit(sep)))
    b.guard(x.eq(x.call("join",pairs,x.lit(sep)),raw)) # full reconstruction, no discarded token
    item=x.list_item()
    # Exactly one assignment char in each pair, nonempty key at left.
    valid=b.temp(x.list_each("filter",pairs,x.eq(x.sub(x.length(item),x.length(x.call("replace",item,x.lit(""),x.lit("=")))),x.lit(1))))
    b.guard(x.eq(x.length(valid),x.length(pairs)))
    valid_key=b.temp(x.list_each("filter",pairs,x.ge(x.find(item,"="),x.lit(1))))
    b.guard(x.eq(x.length(valid_key),x.length(pairs)))
    keys=b.temp(x.list_each("map",pairs,x.call("substr",item,x.lit(0),x.find(item,"="))))
    # Native ASCII key whitespace restriction; arbitrary unknown keys allowed.
    valid_keys=b.temp(x.list_each("filter",keys,x.eq(x.find(item," "),x.lit(None))))
    b.guard(x.eq(x.length(valid_keys),x.length(keys)))
    b.guard(x.eq(x.length(x.call("unique",keys)),x.length(keys)))
    by_key={}
    def locate(key):
        if key in by_key:return by_key[key]
        prefix=key+"=";value=b.temp(x.lit(None))
        hits=b.temp(x.list_each("filter",pairs,x.eq(x.find(item,prefix),x.lit(0))))
        b.guard(x.le(x.length(hits),x.lit(1)))
        begin=len(b.rows);b.guard(x.eq(x.length(hits),x.lit(1)))
        pair=b.temp(x.list_at(hits,0))
        b.set(value,b.tail(pair,x.lit(len(prefix))))
        b.finish(begin,drop=False)
        by_key[key]=value
        return value
    for selector in parser["graph"]["selectors"]:
        value=locate(_key_pointer(selector["pointer"]))
        b.guard(x.ne(value,x.lit(None)));b.guard(x.eq(value,x.lit(selector["value"])))
    captures={}
    for c in parser["captures"]:
        value=locate(proof["exports"][c["key"]])
        if c["required"]:b.guard(x.ne(value,x.lit(None)))
        captures[c["name"]]=value
    b.finish(0,drop=True)
    return captures


def _json_class_patterns(ranges):
    # Only documented simple literal patterns or alphanumeric ranges.
    # The native grammar itself excludes escapes/quotes/control characters.
    patterns=[]
    for lo,hi in ranges:
        _require(32<=lo<=hi<=126 and not lo<=34<=hi and not lo<=92<=hi,"xp.graph_json_class")
        a,b=chr(lo),chr(hi)
        if lo==hi:
            _require(a.isascii() and (a.isalnum() or a in " -._:/+@,"),"xp.graph_json_class")
            patterns.append(a)
        else:
            _require(a.isalnum() and b.isalnum(),"xp.graph_json_class")
            patterns.append("["+a+"-"+b+"]")
    return patterns


def graph_json_proof(parser,components):
    """Prove a native variable-value but fixed flat JSON grammar.

    Recognize only a closed regular AST sequence of literal fragments and
    bounded single-character class repetitions. Each repetition must occupy
    exactly a complete string value inside a unique fixed JSON key, never a
    key fragment, structure, nested object, or part of an escape. This is
    not a translation of unrestricted json-object or vendor JSON semantics.
    """
    from .domains.parser_graph import graph_program,parser_graph_limits,graph_capture_path
    _require(parser.get("format")=="ares.parser/1.1.0" and parser.get("codec")=="component-graph"
             and type(components)is list and len(components)==1,"xp.unsupported_graph")
    g=parser["graph"];layers=g["layers"];_require(len(layers)==2 and g["unmapped"]=="allow","xp.unsupported_graph")
    root,decoded=layers;definition=components[0];matcher=definition.get("matcher",{})
    _require(root["source"]=={"kind":"raw"} and root["operation"]=={"kind":"component","component_ref":ref(definition)}
             and definition.get("kind")=="atom" and matcher.get("kind")=="regular","xp.graph_json_root")
    _require(decoded["source"]=={"kind":"layer","layer":root["id"],"pointer":""}
             and decoded["operation"]=={"kind":"json","root":"object"},"xp.graph_json_codec")
    expr=matcher["expression"];_require(expr.get("op")=="seq","xp.graph_json_grammar")
    nodes=expr["items"];_require(len(nodes)>=3 and len(nodes)%2==1,"xp.graph_json_grammar")
    prefix="__ARES_XP_SLOT_";sample=[];markers=[];patterns=[];min_len=max_len=0
    for i,node in enumerate(nodes):
        if i%2==0:
            value=node.get("value")
            _require(node.get("op")=="literal" and _printable(value) and bool(value) and "\\" not in value and prefix not in value
                     and not ('"' in value and "'" in value),"xp.graph_json_grammar")
            if i>0:_require(value.startswith('"'),"xp.graph_json_grammar")
            if i+1<len(nodes):_require(value.endswith('"'),"xp.graph_json_grammar")
            sample.append(value);min_len+=len(value);max_len+=len(value)
        else:
            _require(node.get("op")=="repeat" and node.get("node",{}).get("op")=="class","xp.graph_json_grammar")
            marker=prefix+str(len(markers))+"__";markers.append(marker);sample.append(marker)
            patterns.append(_json_class_patterns(node["node"]["ranges"]))
            min_len+=node["min"];max_len+=node["max"]
    # This exact native skeleton is strict JSON (unique keys, full consume).
    # No literal contains markers/escapes and all variable ranges exclude
    # quotes/backslash/control: substituting any member leaves the same
    # object structure, key set, order and exact string value boundaries.
    try:shape=load_json("".join(sample))
    except ContractError:_require(False,"xp.graph_json_skeleton")
    _require(type(shape)is dict and bool(shape) and all(token(k) and _printable(v) for k,v in shape.items()),"xp.graph_json_skeleton")
    _require(all(sum(v==marker for v in shape.values())==1 for marker in markers),"xp.graph_json_skeleton")
    exports={x["key"]:_key_pointer(x["pointer"]) for x in g["exports"]}
    _require(all(x["layer"]==decoded["id"] for x in g["exports"]),"xp.graph_pointer")
    for x in g["selectors"]:
        _require(x["layer"]==decoded["id"] and _printable(x["value"]),"xp.graph_selector");_key_pointer(x["pointer"])
    graph_program(parser,components)
    policy=parser_graph_limits(parser);width=min(parser["max_bytes"],policy.max_input_bytes,max_len)
    _require(width>=min_len,"xp.graph_json_grammar")
    # Meter of restricted successful native regular execution. Each literal
    # following a repetition begins with a quote, excluded by that class:
    # at most one repetition endpoint can continue. Every repeat child is
    # one character, so one current position per iteration. Memoization can
    # only reduce the costs bounded here. Ignore rejected raw for output
    # equivalence, as neither side emits on rejection.
    regular_work=len(canonical_json(expr))+1;regular_items=1;paths=1
    for i,node in enumerate(nodes):
        if i%2==0:
            regular_items+=paths
            regular_work+=paths*(len(canonical_json(node))+1+len(node["value"])+2)
            paths=1
        else:
            steps=min(node["max"],width+1)
            paths=min(node["max"],width)+1
            regular_items+=1+steps
            regular_work+=(len(canonical_json(node))+1)+(steps+1)+steps*(len(canonical_json(node["node"]))+1+len(node["node"]["ranges"])+2)+1+paths
    fields=len(shape);count=len(parser["captures"])
    skeleton={c["name"]:{"state":"present","path":graph_capture_path(parser,c["key"]),"value":""} for c in parser["captures"]}
    value_bytes=2*(2*width+2)+(2*width+6*fields+2)+len(canonical_json(skeleton))+2*count*width
    items=4+2*fields+8*count+regular_items
    trace=[
        {"kind":"component","layer":root["id"],"component_ref":ref(definition),"byte_start":0,"byte_length":width,"status":"matched"},
        {"kind":"layer","layer":root["id"],"codec":"component","status":"matched","byte_length":width},
        {"kind":"layer","layer":decoded["id"],"codec":"json","status":"matched","byte_length":width},
    ]
    work=4*width+regular_work+value_bytes+count+len(g["selectors"])
    bounds={"max_component_visits":1,"max_layers":2,"max_depth":3,"max_items":items,
            "max_value_bytes":value_bytes,"max_trace_rows":3,"max_trace_bytes":sum(len(canonical_json(row)) for row in trace),"max_work":work}
    _require(all(getattr(policy,key)>=bound for key,bound in bounds.items()),"xp.graph_resource_proof")
    return {"min":min_len,"max":width,"nodes":nodes,"patterns":patterns,"markers":markers,"shape":shape,"exports":exports,"bounds":bounds}


def _graph_json(b,parser,components):
    from . import mp_xp_export as x
    proof=graph_json_proof(parser,components);raw=x.var("$ares_raw")
    b.guard(x.nonempty(raw));b.guard(x.ge(x.length(raw),x.lit(proof["min"])))
    b.guard(x.le(x.length(raw),x.lit(proof["max"])));b.guard(x.digits(raw,"[ -~]"))
    rest=b.temp(raw);values={}
    for i,node in enumerate(proof["nodes"]):
        if i%2==0:
            value=node["value"];b.guard(x.ge(x.length(rest),x.lit(len(value))))
            b.guard(x.eq(b.cut(rest,x.lit(0),x.lit(len(value))),x.lit(value)))
            b.set(rest,b.tail(rest,x.lit(len(value))))
        else:
            index=i//2;pos=b.temp(x.find(rest,'"'))
            b.guard(x.ne(pos,x.lit(None)));b.guard(x.ge(pos,x.lit(node["min"])));b.guard(x.le(pos,x.lit(node["max"])))
            v=b.cut(rest,x.lit(0),pos);remaining=v
            for pattern in proof["patterns"][index]:
                remaining=b.temp(x.call("replace",remaining,x.lit(""),x.lit(pattern)))
            b.guard(x.eq(remaining,x.lit("")))
            values[proof["markers"][index]]=v
            b.set(rest,b.tail(rest,pos))
    b.guard(x.eq(rest,x.lit("")))
    decoded={k:values[v] if v in values else x.lit(v) for k,v in proof["shape"].items()}
    for selector in parser["graph"]["selectors"]:
        v=decoded.get(_key_pointer(selector["pointer"]),x.lit(None))
        b.guard(x.ne(v,x.lit(None)));b.guard(x.eq(v,x.lit(selector["value"])))
    captures={}
    for c in parser["captures"]:
        v=decoded.get(proof["exports"][c["key"]],x.lit(None))
        if c["required"]:b.guard(x.ne(v,x.lit(None)))
        captures[c["name"]]=v
    b.finish(0,drop=True)
    return captures
