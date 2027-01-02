"""Deterministic ARES -> MP SIEM 28.0 normalization XP candidate only.

Closed AST, exact native admission and independently frozen target projection.
No arbitrary XP, old converter import, network/provider, product import.
"""
from __future__ import annotations
import argparse
import ipaddress
import json
import os
import re
import stat
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Protocol
from .bundle_registry import BundleError,BundleRegistry,_require
from .contracts import canonical_json,content_digest,digest_bytes,load_json
from .contracts_schema import MAX_INT
from .domains import RuleSet,ref
from .domains.rules import TYPES
from .f07_pilot import RustRuntime,runtime_binary
from .rules_export import _publish
from .siem_handoff import HandoffPolicy,build_siem_handoff,_snapshot
from .normalization_chain import CHAIN_RULE_FORMAT
from .mp_xp_chain import chain_authority,require_chain,normalize_chain_ast,terminal_domain,identity_chain
from .mp_xp_taxonomy import ENUMS as DOCUMENTED_ENUMS,CATEGORY_TRIPLES,STRINGS as DOCUMENTED_STRINGS,NUMERIC_TYPES
from .mp_xp_class_gate import selected_class,emit_class_gate,matches_frozen_class

FORMAT="ares.mp-siem-xp-candidate/1.0.0"
MAPPING_FORMAT="ares.mp-siem-xp-mapping/1.0.0"
MAPPING_FORMAT_EXTENDED="ares.mp-siem-xp-mapping/1.1.0"
CAPABILITY_FORMAT="ares.mp-siem-xp-capabilities/1.0.0"
SDK_FORMAT="ares.mp-siem-xp-sdk-receipt/1.0.0"
PRODUCT_VERSION="28.0"
_DIGEST=re.compile(r"[a-f0-9]{64}\Z")
_VARIABLE=re.compile(r"\$[a-z][a-z0-9_]*\Z")
_FIELD_LABEL=re.compile(r"[a-z0-9_]+\Z")
_RULE_ID=re.compile(r"[A-Za-z][A-Za-z0-9]*(?:_[A-Za-z0-9]+){4,}\Z")
LEGACY_ENUMS={"action":frozenset(("access","allow","deny","read","connect","login","logout","info")),
       "object":frozenset(("account","connection","file","process","rule","system")),
       "status":frozenset(("success","failure","ongoing")),
       "subject":frozenset(("account","host","process","rule","service","system")),
       "event_src.category":frozenset(("Firewall","File service","Other")),
       "importance":frozenset(("info","low","medium","high","critical"))}
MANDATORY=frozenset(("time","event_src.title","event_src.vendor","action","object","status","event_src.category","importance","id"))
LEGACY_TARGET_TYPES={**{f:"string" for f in LEGACY_ENUMS},"time":"timestamp","event_src.title":"string","event_src.vendor":"string",
              "id":"string","src.ip":"ipv4","dst.ip":"ipv4","event_src.ip":"ipv4","src.port":"port","dst.port":"port",
              **{f"datafield{i}":"string" for i in range(1,5)}}
ENUMS=DOCUMENTED_ENUMS
TARGET_TYPES={**LEGACY_TARGET_TYPES,**{f:"string" for f in DOCUMENTED_STRINGS},**{f"datafield{i}":"string" for i in range(1,21)},**NUMERIC_TYPES}

def _cap(native,rust,xp,guards,blocked=False):
    return {"native":native,"rust":rust,"xp":xp,"guards":guards,"status":"blocked" if blocked else "candidate_unverified"}
def capability_matrix(*,chain=False,extended=False,parser_profiles=False):
    return {"format":("ares.mp-siem-xp-capabilities/1.1.1" if extended else "ares.mp-siem-xp-capabilities/1.1.0" if chain or parser_profiles else CAPABILITY_FORMAT),"target":"mp_siem","product_version":PRODUCT_VERSION,
        "official_doc_root":"https://help.ptsecurity.com/ru-RU/projects/siem/28.0/help/",
        "rows":[
            _cap("literal-template","bounded printable ASCII/full consumption","TEXT REST, COND, length/substr/find_substr/replace/drop [511735563,735707915,343488267,345396747,345437707,1256747275,3607594123]","one exact source/parser; byte bound, first delimiter, suffix; REST whitespace unverified"),
            _cap("literal-template/token,uint,ipv4,hex,words","exact lexical constraints","substring/replace class/strip_all [6528210059]","preserve lexemes, no NUMBER token, no shorthand"),
            _cap("json-object","strict closed JSON, duplicate rejection","JSON [735751307]","duplicates, scalar types, null/missing/extra not proved",True),
            *([
            _cap("ordered-kv/ASCII-success-subset","exact ordered tokens, optional absence/empty, first bare token",
                 "TEXT REST, length/substr/find_substr/replace/drop [511735563,343488267,345396747,345437707,1256747275,3607594123]",
                 "every capture has a required native ASCII-domain normalization witness; no loss of successful output; exact source isolation"),
            _cap("ordered-kv/general","ordered keys and Unicode token semantics","TEXT / KEYVALUE [511302027,347137419]",
                 "documented length counts chars, not UTF-8; no Unicode raw success-domain proof",True),
            _cap("parser graph/ASCII-root unquoted KV","native exact ASCII-class root, strict unquoted KV, unique keys, scalar exports",
                 "TEXT REST, split/join/map/filter/unique [511735563,6524713483,1519476235,12132175883,6524712075]",
                 "exact two-layer component closure; static native resource proof; single source; no dictionary duplicate assumption"),
            _cap("parser graph/fixed-flat JSON string grammar","native exact literal/class regular root then strict JSON object",
                 "TEXT REST, exact literal/substr/replace class [511735563,345396747,1256747275]",
                 "flat fixed unique object skeleton, whole string value variables, no escapes, bounded native regular resource proof"),
            _cap("parser graph/general or JSON nested layers","unique alternatives, component provenance","submessage/subformula [735274379,898652811]","general nested failure/ambiguity/resource and JSON strict closure not proved",True)
            ] if parser_profiles else [
                _cap("ordered-kv","ordered keys and Unicode token semantics","TEXT","UTF-8 byte bound/Unicode whitespace not proved",True),
                _cap("parser graph and nested layers","unique alternatives, component provenance","submessage/subformula [735274379,898652811]","nested failure/ambiguity/resource not proved",True)]),
            _cap("multiple parsers","all candidates; ambiguity fails","COND first match [735707915,12570079371]","no precedence approximation",True),
            _cap("nonempty-string","exact string","assignment","no string() coercion"),
            _cap("uint-bytes/uint-port/uint-count","canonical unsigned 0..2^53-1/65535","number [344993547]","digits, no sign/leading zero/prefix, length/range/null; precision unverified"),
            _cap("enum","exact inline dictionary","equality/if [342620939,346622603]","no fallback; optional omit; collation unverified"),
            _cap("utc-timestamp","strict explicit-zone seconds/calendar/UTC","datetime/epoch [347019403,345613067,345567499]","lexical/calendar/zone/range; verify endpoint behavior"),
            _cap("syslog-year-timestamp","explicit fixed offset English month","words and guarded ISO/epoch [6528210059,347019403,345613067,345567499]","four words/year/day/clock, no host clock"),
            _cap("target IPv4","canonical native IPv4 identity string","ipv4 [345140363]","exact capture provenance and null guard, installed target schema unverified"),
            *([_cap("ordered typed chains/1.1.0","exact published profile + transform/dictionary closure","guarded sequenced operations using documented functions [344993547,343488267,1256747275,346622603]","ASCII literal source; before/after string byte bounds; every step, no failed intermediate fallback; owner pinned closure")] if chain else []),
            _cap("new primitives and external lookup","separate native asset operations","not implemented","no table-list approximation",True),
            *([_cap("documented MP 28.0 mapping 1.1.0","owner explicit semantic target projection","typed fields and enum/category tables [737430539,1084849419,1084831115,2203906443,1084763531]","exact documented Enum subset; Host-based firewall confirmed by supplied SDK taxonomy 28.0.904 (documentation typo rejected); explicit complete category tuple; byte/count units; no inferred status/category or enrichment"),
                _cap("explicit native class filter","all competing classes, core roles and typed module applicability","guarded equality/presence/drop [342620939,346622603,3607594123]","literal ASCII parser only; explicit selected rule; optional false skip, unknown reject; timestamp applicability equals blocked; no automatic MP category inference")] if extended else []),
            _cap("target mapping","owner explicit mapping","mandatory fields [737430539,1084849419,1084831115]","all mandatory fields, enum/type, no guessed status"),
            _cap("regex/match","not normalization","regex/match [346478347,348205195]","vendor correlation/enrichment only; never emitted",True)]}

@dataclass(frozen=True)
class Expr:
    kind:str
    value:object
    args:tuple["Expr",...]=()
@dataclass(frozen=True)
class Stmt:
    kind:str
    target:str|None=None
    expr:Expr|None=None
    body:tuple["Stmt",...]=()
_FN={"length":1,"substr":3,"find_substr":2,"replace":3,"strip_all":3,"number":1,"datetime":1,
     "datetime_to_epoch":1,"epoch_to_datetime":1,"ipv4":1,"split":2,"join":2,"unique":1,"hex_to_string":1}
_BIN=frozenset(("+","-","mod","<","<=",">",">=","==","!=","and","or"))
def lit(v):
    _require(v is None or type(v) in (str,int),"xp.literal")
    if type(v) is str:_require(all(32<=ord(c)<=126 for c in v) and "\\" not in v and not ('"' in v and "'" in v),"xp.unsupported_literal")
    if type(v) is int:_require(-MAX_INT<=v<=MAX_INT,"xp.literal")
    return Expr("literal",v)
def var(v):
    _require(type(v) is str and _VARIABLE.fullmatch(v),"xp.variable");return Expr("var",v)
def call(fn,*args):
    _require(fn in _FN and len(args)==_FN[fn],"xp.function");return Expr("call",fn,args)
def binary(op,l,r):
    _require(op in _BIN,"xp.operator");return Expr("bin",op,(l,r))
def inv(x):return Expr("not","not",(x,))
def _combine(op,xs):
    _require(bool(xs),"xp.condition");result=xs[0]
    for x in xs[1:]:result=binary(op,result,x)
    return result
def allof(*xs):return _combine("and",xs)
def anyof(*xs):return _combine("or",xs)
def eq(l,r):return binary("==",l,r)
def ne(l,r):return binary("!=",l,r)
def le(l,r):return binary("<=",l,r)
def ge(l,r):return binary(">=",l,r)
def add(l,r):return binary("+",l,r)
def sub(l,r):return binary("-",l,r)
def length(x):return call("length",x)
def find(v,s):return call("find_substr",v,lit(s))
def digits(v,pattern="[0-9]"):return eq(call("replace",v,lit(""),lit(pattern)),lit(""))
def nonempty(v):return allof(ne(v,lit(None)),ne(v,lit("")))
def list_item():
    # The special expression is only renderable within map/filter, never an
    # arbitrary variable name supplied by a source rule.
    return Expr("item","_")
def list_at(values,index):
    _require(type(index) is int and 0<=index<=MAX_INT,"xp.list_index");return Expr("list_at",index,(values,))
def list_each(kind,values,body):
    _require(kind in ("map","filter"),"xp.list_operator");return Expr(kind,None,(values,body))
def _render(e,item_scope=False):
    if e.kind=="literal":
        v=e.value
        if v is None:return "null"
        if type(v) is int:return str(v)
        lit(v);q="'" if '"' in v else '"';return q+v+q
    if e.kind=="var":return var(e.value).value
    if e.kind=="auto_body":
        # Exactly one read-only automatic service field; not a caller field.
        _require(not item_scope and e.value=="body" and not e.args,"xp.raw_body_scope")
        return "body"
    if e.kind=="item":
        _require(item_scope and e.value=="_" and not e.args,"xp.list_item_scope");return "_"
    if e.kind=="list_at":
        _require(not item_scope and len(e.args)==1,"xp.list_scope")
        list_at(e.args[0],e.value);return _render(e.args[0])+"["+str(e.value)+"]"
    if e.kind in ("map","filter"):
        _require(not item_scope and len(e.args)==2,"xp.list_scope")
        return "("+_render(e.args[0])+" "+e.kind+" "+_render(e.args[1],True)+")"
    if e.kind=="call":
        _require(not item_scope or e.value not in ("split","join","unique"),"xp.list_scope")
        call(e.value,*e.args);return e.value+"("+", ".join(_render(arg,item_scope) for arg in e.args)+")"
    if e.kind=="bin":
        binary(e.value,*e.args)
        # XP 28.0 modulo has call syntax. Preserve AST semantics.
        if e.value=="mod":return "mod("+_render(e.args[0],item_scope)+", "+_render(e.args[1],item_scope)+")"
        return "("+_render(e.args[0],item_scope)+" "+e.value+" "+_render(e.args[1],item_scope)+")"
    if e.kind=="not":return "(not "+_render(e.args[0],item_scope)+")"
    raise BundleError("xp.syntax")
def _statements(rows,depth=0):
    lines=[];i="    "*depth
    for s in rows:
        if s.kind=="assign":
            _require(s.target in TARGET_TYPES or _VARIABLE.fullmatch(s.target),"xp.target")
            lines.append(i+s.target+" = "+_render(s.expr))
        elif s.kind=="if":
            lines.append(i+"if "+_render(s.expr)+" then");lines.extend(_statements(s.body,depth+1));lines.append(i+"endif")
        elif s.kind=="drop":lines.append(i+"drop")
        else:raise BundleError("xp.syntax")
    return lines
class Builder:
    def __init__(self):self.rows=[];self.counter=0
    def temp(self,expr=None):
        self.counter+=1;v=var("$v"+str(self.counter))
        if expr is not None:self.set(v,expr)
        return v
    def set(self,v,expr):self.rows.append(Stmt("assign",v.value if isinstance(v,Expr) else v,expr))
    def when(self,x,body):self.rows.append(Stmt("if",expr=x,body=tuple(body)))
    def guard(self,x):self.rows.append(Stmt("guard",expr=x))
    def cut(self,v,start,n):
        if n.kind=="literal" and n.value==0:return lit("")
        if n.kind=="literal":return self.temp(call("substr",v,start,n))
        out=self.temp(lit(""));self.when(binary(">",n,lit(0)),[Stmt("assign",out.value,call("substr",v,start,n))]);return out
    def tail(self,v,start):return self.cut(v,start,sub(length(v),start))
    def finish(self,begin,*,drop):
        rows=self.rows[begin:];del self.rows[begin:]
        if drop:
            for row in rows:
                if row.kind=="guard":self.when(inv(row.expr),[Stmt("drop")])
                else:self.rows.append(row)
        else:
            tail=[]
            for row in reversed(rows):
                if row.kind=="guard":tail=[Stmt("if",expr=row.expr,body=tuple(tail))]
                else:tail=[row,*tail]
            self.rows.extend(tail)
def _unsigned(b,v,ceiling):
    b.guard(nonempty(v));b.guard(digits(v));b.guard(le(length(v),lit(len(str(ceiling)))))
    b.guard(anyof(eq(length(v),lit(1)),ne(b.cut(v,lit(0),lit(1)),lit("0"))))
    n=b.temp(call("number",v));b.guard(ne(n,lit(None)));b.guard(ge(n,lit(0)));b.guard(le(n,lit(ceiling)));return n
def _ipv4_guard(b,value):
    rest=value
    for i in range(4):
        pos=b.temp(find(rest,"."))
        if i<3:
            b.guard(ne(pos,lit(None)));b.guard(binary(">",pos,lit(0)));octet=b.cut(rest,lit(0),pos)
        else:b.guard(eq(pos,lit(None)));octet=rest
        _unsigned(b,octet,255)
        if i<3:rest=b.tail(rest,add(pos,lit(1)))
def _word(b,value):
    b.guard(nonempty(value));b.guard(ne(b.cut(value,lit(0),lit(1)),lit(" ")))
    pos=b.temp(find(value," "));b.guard(ne(pos,lit(None)));out=b.cut(value,lit(0),pos)
    tail=b.temp(call("strip_all",b.tail(value,pos),lit(" "),lit(None)));b.guard(nonempty(tail));return out,tail
def _parse(b,p):
    raw=var("$ares_raw");b.guard(nonempty(raw));b.guard(le(length(raw),lit(p["max_bytes"])));b.guard(digits(raw,"[ -~]"))
    cursor=b.temp(lit(0));captures={};parts=p["template"]["parts"]
    for i,part in enumerate(parts):
        prefix=part["literal"];delimiter=parts[i+1]["literal"] if i+1<len(parts) else p["template"]["suffix"]
        b.guard(ge(sub(length(raw),cursor),lit(len(prefix))));b.guard(eq(b.cut(raw,cursor,lit(len(prefix))),lit(prefix)))
        start=b.temp(add(cursor,lit(len(prefix))));rem=b.tail(raw,start);b.guard(nonempty(rem))
        if part["mode"]=="words":
            tail=rem
            for _ in range(part["words"]-1):_,tail=_word(b,tail)
            b.guard(nonempty(tail));b.guard(ne(b.cut(tail,lit(0),lit(1)),lit(" ")))
            found=b.temp(find(tail," "));endword=b.temp(length(tail));b.when(ne(found,lit(None)),[Stmt("assign",endword.value,found)])
            size=b.temp(add(sub(length(rem),length(tail)),endword));value=b.cut(raw,start,size)
        else:
            size=b.temp(find(rem,delimiter) if delimiter else length(rem))
            b.guard(ne(size,lit(None)));b.guard(binary(">",size,lit(0)));value=b.cut(raw,start,size)
            b.guard(eq(find(value," "),lit(None)));mode=part["mode"]
            if mode=="uint":b.guard(digits(value))
            elif mode=="hex":
                b.guard(binary(">",length(value),lit(2)));b.guard(eq(b.cut(value,lit(0),lit(2)),lit("0x")))
                hexd=b.temp(call("replace",b.tail(value,lit(2)),lit(""),lit("[0-9]")))
                hexd2=b.temp(call("replace",hexd,lit(""),lit("[a-f]")));b.guard(digits(hexd2,"[A-F]"))
            elif mode=="ipv4":_ipv4_guard(b,value)
            else:_require(mode=="token","xp.parser_mode")
        b.guard(nonempty(value));b.set(cursor,add(start,length(value)));captures[part["key"]]=value
    b.guard(eq(b.tail(raw,cursor),lit(p["template"]["suffix"])));b.finish(0,drop=True)
    return {c["name"]:captures[c["key"]] for c in p["captures"]}
def _part(b,v,start,n):
    chunk=b.cut(v,lit(start),lit(n));b.guard(digits(chunk));number=b.temp(call("number",chunk));b.guard(ne(number,lit(None)));return chunk,number
def _calendar(b,y,m,d,h,mi,s):
    b.guard(allof(ge(y,lit(1)),le(y,lit(9999)),ge(m,lit(1)),le(m,lit(12)),ge(d,lit(1)),le(h,lit(23)),le(mi,lit(59)),le(s,lit(59))))
    days=b.temp(lit(31));b.when(anyof(*(eq(m,lit(n)) for n in (4,6,9,11))),[Stmt("assign",days.value,lit(30))])
    b.when(eq(m,lit(2)),[Stmt("assign",days.value,lit(28))])
    leap=allof(eq(m,lit(2)),eq(binary("mod",y,lit(4)),lit(0)),anyof(ne(binary("mod",y,lit(100)),lit(0)),eq(binary("mod",y,lit(400)),lit(0))))
    b.when(leap,[Stmt("assign",days.value,lit(29))]);b.guard(le(d,days))
def _clock(b,v):
    b.guard(eq(length(v),lit(8)));b.guard(eq(b.cut(v,lit(2),lit(1)),lit(":")));b.guard(eq(b.cut(v,lit(5),lit(1)),lit(":")))
    _,h=_part(b,v,0,2);_,mi=_part(b,v,3,2);_,s=_part(b,v,6,2);return h,mi,s
def _timestamp(b,value,field):
    if field["operation"]=="syslog-year-timestamp":
        month,tail=_word(b,value);day,tail=_word(b,tail);year,clock=_word(b,tail)
        b.guard(allof(ge(length(day),lit(1)),le(length(day),lit(2)),eq(length(year),lit(4))))
        b.guard(digits(day));b.guard(digits(year));d=b.temp(call("number",day));y=b.temp(call("number",year))
        b.guard(ne(d,lit(None)));b.guard(ne(y,lit(None)));m=b.temp(lit(0));monthstr=b.temp(lit(""))
        for i,name in enumerate(("Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"),1):
            b.when(eq(month,lit(name)),[Stmt("assign",m.value,lit(i)),Stmt("assign",monthstr.value,lit(f"{i:02}"))])
        b.guard(ne(m,lit(0)));daystr=b.temp(day);b.when(eq(length(day),lit(1)),[Stmt("assign",daystr.value,add(lit("0"),day))])
        iso=add(add(add(add(add(add(year,lit("-")),monthstr),lit("-")),daystr),lit("T")),clock)
        offset=lit(field["mapping"]["offset"]);h,mi,s=_clock(b,clock)
    else:
        b.guard(anyof(eq(length(value),lit(20)),eq(length(value),lit(25))))
        for idx,char in ((4,"-"),(7,"-"),(10,"T")):b.guard(eq(b.cut(value,lit(idx),lit(1)),lit(char)))
        _,y=_part(b,value,0,4);_,m=_part(b,value,5,2);_,d=_part(b,value,8,2)
        clock=b.cut(value,lit(11),lit(8));h,mi,s=_clock(b,clock);iso=b.cut(value,lit(0),lit(19));offset=b.tail(value,lit(19))
        validzone=b.temp(lit(0));b.when(eq(offset,lit("Z")),[Stmt("assign",validzone.value,lit(1))])
        begin=len(b.rows);b.guard(eq(length(offset),lit(6)));sign=b.cut(offset,lit(0),lit(1))
        b.guard(anyof(eq(sign,lit("+")),eq(sign,lit("-"))));b.guard(eq(b.cut(offset,lit(3),lit(1)),lit(":")));b.guard(ne(offset,lit("-00:00")))
        _,oh=_part(b,offset,1,2);_,om=_part(b,offset,4,2);b.guard(allof(le(oh,lit(23)),le(om,lit(59))))
        b.set(validzone,lit(1));b.finish(begin,drop=False);b.guard(eq(validzone,lit(1)))
    _calendar(b,y,m,d,h,mi,s);stamp=b.temp(call("datetime",add(iso,offset)));b.guard(ne(stamp,lit(None)))
    epoch=b.temp(call("datetime_to_epoch",stamp));b.guard(ne(epoch,lit(None)));b.guard(allof(ge(epoch,lit(-62135596800)),le(epoch,lit(253402300799))))
    utc=b.temp(call("epoch_to_datetime",epoch));b.guard(ne(utc,lit(None)));return utc
def _normalize(b,n,captures):
    if n["format"]==CHAIN_RULE_FORMAT:return normalize_chain_ast(b,n,captures)
    normalized={}
    for f in n["fields"]:
        result=b.temp(lit(None));v=captures[f["capture"]];op=f["operation"];begin=len(b.rows);b.guard(nonempty(v))
        if op=="nonempty-string":b.set(result,v)
        elif op in ("uint-port","uint-bytes","uint-count"):b.set(result,_unsigned(b,v,65535 if op=="uint-port" else MAX_INT))
        elif op=="enum":
            for k,target in sorted(f["mapping"].items()):b.when(eq(v,lit(k)),[Stmt("assign",result.value,lit(target))])
        elif op in ("utc-timestamp","syslog-year-timestamp"):b.set(result,_timestamp(b,v,f))
        else:raise BundleError("xp.unsupported_operation")
        b.finish(begin,drop=False)
        if f["required"]:b.when(eq(result,lit(None)),[Stmt("drop")])
        normalized[f["name"]]=result
    return normalized

def _target_value(field,v,*,extended=True):
    types=TARGET_TYPES if extended else LEGACY_TARGET_TYPES;enums=ENUMS if extended else LEGACY_ENUMS
    if field not in types:return False
    typ=types[field]
    if typ=="string":
        ok=type(v) is str and bool(v) and (field not in enums or v in enums[field])
        if field in ("event_src.vendor","event_src.title"):ok=ok and bool(_FIELD_LABEL.fullmatch(v))
        if field=="id":ok=ok and bool(_RULE_ID.fullmatch(v))
        return ok
    if typ=="port":return type(v) is int and 0<=v<=65535
    if typ in ("bytes","count"):return type(v) is int and 0<=v<=MAX_INT
    if typ=="ipv4":
        try:return type(v) is str and str(ipaddress.IPv4Address(v))==v
        except ValueError:return False
    if typ=="timestamp" and type(v) is str and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z",v):
        try:datetime.fromisoformat(v);return True
        except ValueError:pass
    return False
def _checked_mapping(p,n,mapping):
    _require(type(mapping) is dict and set(mapping)==({"format","product_version","source_id","parser","normalization","fields"}|({"class_filter"} if mapping.get("format")==MAPPING_FORMAT_EXTENDED and "class_filter" in mapping else set()))
        and mapping["format"] in (MAPPING_FORMAT,MAPPING_FORMAT_EXTENDED) and mapping["product_version"]==PRODUCT_VERSION
        and mapping["source_id"]==p["source"] and mapping["parser"]==ref(p) and mapping["normalization"]==ref(n),"xp.mapping_pin")
    extended=mapping["format"]==MAPPING_FORMAT_EXTENDED;target_types=TARGET_TYPES if extended else LEGACY_TARGET_TYPES;enums=ENUMS if extended else LEGACY_ENUMS
    fields=mapping["fields"];_require(type(fields) is list and 0<len(fields)<=len(target_types),"xp.mapping")
    names=[];nf={f["name"]:f for f in n["fields"]};nc={c["name"]:c["key"] for c in p["captures"]}
    from .mp_xp_parser import capture_modes
    modes=capture_modes(p)
    for row in fields:
        _require(type(row) is dict and row.get("target") in target_types and type(row.get("required")) is bool,"xp.mapping")
        t=row["target"];names.append(t);_require(t not in MANDATORY or row["required"],"xp.mandatory")
        kind=row.get("kind");base={"target","required","kind"}
        if kind=="constant":
            _require(set(row)==base|{"value"} and target_types[t]=="string" and not t.startswith("datafield") and _target_value(t,row["value"],extended=extended),"xp.mapping_constant");lit(row["value"])
        else:
            _require(kind in ("normalized","lookup") and row.get("field") in nf,"xp.mapping_field")
            f=nf[row["field"]];op=f["operation"];typ=TYPES.get(op);target=target_types[t];domain=terminal_domain(f)
            if kind=="lookup":
                pairs=row.get("mapping")
                _require(set(row)==base|{"field","mapping"} and domain is not None and bool(domain) and target=="string" and type(pairs) is dict
                    and set(pairs)==domain and all(_target_value(t,v,extended=extended) for v in pairs.values()),"xp.mapping_lookup")
                for k,v in pairs.items():lit(k);lit(v)
            else:
                _require(set(row)==base|{"field"} and ((target=="timestamp" and typ=="timestamp") or (target=="port" and op=="uint-port") or (target=="bytes" and op=="uint-bytes" and f["unit"]=="bytes") or (target=="count" and op=="uint-count" and f["unit"] is None)
                    or (target=="ipv4" and identity_chain(f) and modes[nc[f["capture"]]]=="ipv4") or (target=="string" and typ=="string")),"xp.mapping_type")
                _require(t not in ("event_src.title","event_src.vendor","id"),"xp.mapping_identity")
                if t in enums:_require(domain is not None and bool(domain) and all(_target_value(t,v,extended=extended) for v in domain),"xp.mapping_enum")
        if t=="time":_require(kind=="normalized","xp.mapping_time")
    _require(names==sorted(set(names)) and MANDATORY<=set(names),"xp.mandatory")
    category=("category.generic","category.high","category.low")
    if any(t in names for t in category):
        selected={r["target"]:r for r in fields if r["target"] in category}
        _require(set(selected)==set(category) and all(r["kind"]=="constant" and r["required"] for r in selected.values()) and
                 tuple(selected[t]["value"] for t in category) in CATEGORY_TRIPLES,"xp.mapping_category_tuple")
    return fields
def _map(b,fields,normalized):
    pending=[]
    for row in fields:
        t=row["target"];kind=row["kind"]
        if kind=="constant":res=lit(row["value"])
        else:
            value=normalized[row["field"]];res=b.temp(lit(None));begin=len(b.rows);b.guard(ne(value,lit(None)))
            if kind=="lookup":
                for k,v in sorted(row["mapping"].items()):b.when(eq(value,lit(k)),[Stmt("assign",res.value,lit(v))])
            elif TARGET_TYPES[t]=="ipv4":b.set(res,call("ipv4",value))
            else:b.set(res,value)
            b.finish(begin,drop=False)
        if row["required"]:b.when(eq(res,lit(None)),[Stmt("drop")])
        pending.append((t,res,row["required"]))
    for t,res,required in pending:
        if required:b.set(t,res)
        else:b.when(ne(res,lit(None)),[Stmt("assign",t,res)])
def _compile(rules,mapping,*,chain_authority=None):
    d=rules.to_dict();_require(len(d["parsers"])==len(d["normalizers"])==1,"xp.parser_ambiguity")
    p=d["parsers"][0];n=d["normalizers"][0]
    _require(n.get("format") in ("ares.normalization/1.0.0",CHAIN_RULE_FORMAT),"xp.unsupported_codec_or_format")
    _require(n["parser"]==ref(p) and p["capture_schema"]==n["capture_schema"],"xp.mapping_pin")
    # Chain byte/resource proof and class applicability proof are scoped to
    # literal captures. The separate parser lowering does not authorize any
    # new cross-product of codecs, chain profiles or class filters.
    if n["format"]==CHAIN_RULE_FORMAT:
        _require(p.get("codec")=="literal-template" and p.get("format")=="ares.parser/1.0.0","xp.unsupported_codec_or_format")
        require_chain(chain_authority,rules,mapping_digest=content_digest(mapping))
    else:_require(chain_authority is None,"xp.chain_approval")
    from .mp_xp_parser import check_parser,compile_parser,parser_condition
    components=d.get("parser_components")
    check_parser(p,n,components)
    fields=_checked_mapping(p,n,mapping);selected=selected_class(rules,mapping)
    b=Builder()
    # REST alone is not a strict outer-whitespace fidelity boundary. Compare
    # against the automatic raw-event body before parsing; fail closed if
    # the original body is absent or different from the capture.
    original=Expr("auto_body","body");captured=var("$ares_raw")
    b.guard(ne(original,lit(None)))
    b.guard(eq(length(original),length(captured)))
    b.guard(eq(original,captured))
    b.finish(0,drop=True)
    captures=compile_parser(b,p,n,components);normalized=_normalize(b,n,captures)
    if selected is not None:emit_class_gate(b,rules,normalized,selected)
    _map(b,fields,normalized)
    return parser_condition(p),tuple(b.rows)
def compile_xp(rules,mapping,*,chain_authority=None):
    try:
        _require(type(rules) is RuleSet,"xp.rules");cond,rows=_compile(rules,_snapshot(mapping),chain_authority=chain_authority)
        return "\n".join(["TEXT = '{$ares_raw=REST}'","COND = "+_render(cond),*_statements(rows)])+"\n"
    except BundleError:raise
    except (TypeError,KeyError,ValueError,AttributeError,RecursionError):raise BundleError("xp.invalid") from None

def _mapped_projection(stage,fields):
    if stage["outcome"]!="normalized":return None
    out={}
    for row in fields:
        field=row["target"];kind=row["kind"]
        if kind=="constant":v=row["value"]
        else:
            found=stage["fields"].get(row["field"]);v=found["value"] if found else None
            if kind=="lookup" and v is not None:v=row["mapping"].get(v)
        if v is None or not _target_value(field,v):
            if row["required"]:return None
        else:out[field]=v
    return out
def _target_controls(stage_rows,controls,fields,*,rules=None,examples=None,selected=None):
    _require(type(controls) is list and len(controls)==len(stage_rows),"xp.controls");checked=[]
    for index,(stage,row) in enumerate(zip(stage_rows,controls)):
        _require(type(row) is dict and set(row)=={"id","raw_sha256","expected"} and row["id"]==stage["id"] and row["raw_sha256"]==stage["raw_sha256"],"xp.control_binding")
        x=row["expected"]
        _require(x is None or (type(x) is dict and MANDATORY<=set(x)<={f["target"] for f in fields}
            and all(_target_value(k,v) for k,v in x.items())),"xp.controls")
        actual=_mapped_projection(stage["expected"],fields)
        if selected is not None:
            _require(examples[index]["id"]==row["id"],"xp.class_filter_control")
            if not matches_frozen_class(rules,examples[index],selected):actual=None
        _require(canonical_json(x)==canonical_json(actual),"xp.target_control_mismatch")
        checked.append({"id":row["id"],"raw_sha256":row["raw_sha256"],"raw":stage["raw"],"stage_category":stage["category"],"expected":x})
    _require(any(x["expected"] is None for x in checked) and any(x["expected"] is not None for x in checked),"xp.target_coverage");return checked
@dataclass(frozen=True)
class XPPolicy:
    handoff:HandoffPolicy
    mapping_digest:str
    target_controls_digest:str
    chain_approval_digest:str|None=None
def build_candidate(registry,pin,policy,stage_controls,mapping,target_controls,*,knowledge_reader=None,chain_approval=None):
    _require(type(registry) is BundleRegistry and registry.mode=="read_export" and type(policy) is XPPolicy
        and type(policy.handoff) is HandoffPolicy and policy.handoff.target_vendor=="mp_siem"
        and policy.handoff.requested_product_version==PRODUCT_VERSION,"xp.policy")
    mapping=_snapshot(mapping);target_controls=_snapshot(target_controls)
    _require(content_digest(mapping)==policy.mapping_digest and content_digest(target_controls)==policy.target_controls_digest,"xp.policy")
    rules=RuleSet.from_dict(registry.rules(pin));authority=None;data=rules.to_dict()
    if any(n["format"]==CHAIN_RULE_FORMAT for n in data["normalizers"]):
        _require(knowledge_reader is not None and chain_approval is not None and policy.chain_approval_digest is not None,"xp.chain_authority_required")
        authority=chain_authority(knowledge_reader,rules,pin,chain_approval,approved_digest=policy.chain_approval_digest,
            mapping_digest=policy.mapping_digest,stage_controls_digest=policy.handoff.stage_controls_digest,target_controls_digest=policy.target_controls_digest)
    else:_require(knowledge_reader is None and chain_approval is None and policy.chain_approval_digest is None,"xp.chain_approval")
    handoff=build_siem_handoff(registry,pin,policy.handoff,stage_controls,_chain_authority=authority)
    _require(rules.digest==handoff["manifest"]["admitted_rules_digest"],"xp.policy")
    formula=compile_xp(rules,mapping,chain_authority=authority);d=rules.to_dict()
    selected=selected_class(rules,mapping)
    controls=_target_controls(handoff["stage_controls"],target_controls,_checked_mapping(d["parsers"][0],d["normalizers"][0],mapping),rules=rules,examples=registry.evidence(pin)["examples"] if selected is not None else None,selected=selected);matrix=capability_matrix(chain=authority is not None,extended=mapping["format"]==MAPPING_FORMAT_EXTENDED,parser_profiles=d["parsers"][0]["codec"]!="literal-template")
    m={"format":FORMAT,"target_vendor":"mp_siem","product_version":PRODUCT_VERSION,"source_id":policy.handoff.source_id,
       "native_handoff_id":handoff["manifest"]["handoff_id"],"bundle_id":handoff["manifest"]["admitted_bundle_id"],"rules_digest":rules.digest,
       "examples_digest":policy.handoff.examples_digest,"stage_controls_digest":policy.handoff.stage_controls_digest,
       "mapping_digest":policy.mapping_digest,"target_controls_digest":policy.target_controls_digest,"formula_sha256":digest_bytes(formula.encode()),
       "capability_matrix_digest":content_digest(matrix),"sdk_replay_cases_digest":content_digest(controls),"data_class":"owner_attested_synthetic_only",
       "status":"candidate_unverified","sdk_verified":False,"product_imported":False,"product_behavior_verified":False,"community_delivery":False,
       "deployment_prerequisites":["exact source routing and isolated graph","owner-approved installed taxonomy/schema/macros/appendix and SDK versions",
          "official compile plus exact frozen replay on all cases","isolated product import and behavior verification"]}
    if selected is not None:m["native_class_filter"]=mapping["class_filter"]
    if authority is not None:m["chain_proof"]=require_chain(authority,rules,pin=pin,mapping_digest=policy.mapping_digest,stage_controls_digest=policy.handoff.stage_controls_digest,target_controls_digest=policy.target_controls_digest)
    m["candidate_id"]=content_digest(m)
    return {"manifest":m,"formula":formula,"mapping":mapping,"sdk_replay_cases":controls,"capability_matrix":matrix,"local_validation":handoff["local_validation"]}
def export_candidate(registry,pin,policy,stage_controls,mapping,target_controls,directory,*,knowledge_reader=None,chain_approval=None):
    c=build_candidate(registry,pin,policy,stage_controls,mapping,target_controls,knowledge_reader=knowledge_reader,chain_approval=chain_approval);directory=Path(directory)
    try:
        directory.mkdir(mode=0o700,parents=True,exist_ok=True);info=directory.lstat()
        _require(stat.S_ISDIR(info.st_mode) and (os.name!="posix" or (info.st_uid==os.getuid() and not info.st_mode&0o077)),"xp.destination")
    except OSError:raise BundleError("xp.destination") from None
    m=c["manifest"];stem=m["candidate_id"];a=_publish(directory,stem+".xp",c["formula"].encode());b=_publish(directory,stem+".mp-xp-candidate.json",canonical_json(c)+b"\n")
    return {"candidate_id":stem,"status":"candidate_unverified","sdk_verified":False,"formula_path":str(a),"package_path":str(b),"formula_sha256":m["formula_sha256"]}
class OfficialSDKAdapter(Protocol):
    def compile_and_replay(self,*,sdk_binding:dict,formula:str,inputs:list,projection_fields:list[str])->dict:...
_SDK_KEYS=frozenset(("product_version","rcc_sha256","normalizer_cli_sha256","taxonomy_sha256","schema_sha256","appendix_sha256","macros_digest","rcc_version","normalizer_cli_version"))
def _sdk_binding(x):
    _require(type(x) is dict and set(x)==_SDK_KEYS and x["product_version"]==PRODUCT_VERSION,"xp.sdk_binding")
    for k in ("rcc_sha256","normalizer_cli_sha256","taxonomy_sha256","schema_sha256","macros_digest"):_require(type(x[k]) is str and _DIGEST.fullmatch(x[k]),"xp.sdk_binding")
    _require(x["appendix_sha256"] is None or (type(x["appendix_sha256"]) is str and _DIGEST.fullmatch(x["appendix_sha256"])),"xp.sdk_binding")
    for k in ("rcc_version","normalizer_cli_version"):_require(type(x[k]) is str and 0<len(x[k])<=128,"xp.sdk_binding")
    return x
def verify_official_sdk(candidate,sdk_binding,adapter,*,approved_binding_digest,approved_candidate_id):
    c=_snapshot(candidate);b=_sdk_binding(_snapshot(sdk_binding));_require(content_digest(b)==approved_binding_digest,"xp.sdk_authorization")
    m=c["manifest"];formula=c["formula"];cases=c["sdk_replay_cases"]
    _require(m["format"]==FORMAT and m["status"]=="candidate_unverified" and m["candidate_id"]==approved_candidate_id
        and approved_candidate_id==content_digest({k:v for k,v in m.items() if k!="candidate_id"})
        and m["formula_sha256"]==digest_bytes(formula.encode()) and m["mapping_digest"]==content_digest(c["mapping"])
        and m["sdk_replay_cases_digest"]==content_digest(cases),"xp.sdk_candidate")
    inputs=[]
    for row in cases:
        _require(row["raw_sha256"]==digest_bytes(row["raw"].encode()),"xp.sdk_candidate")
        _require(not any(ch in row["raw"] for ch in ("\r","\n","\x00")),"xp.sdk_input_framing")
        inputs.append({k:row[k] for k in ("id","raw_sha256","raw")})
    receipt=_snapshot(adapter.compile_and_replay(sdk_binding=b,formula=formula,inputs=inputs,projection_fields=[r["target"] for r in c["mapping"]["fields"]]))
    _require(type(receipt) is dict and set(receipt)=={"format","sdk_binding_digest","formula_sha256","graph_sha256","compiled","cases"}
        and receipt["format"]==SDK_FORMAT and receipt["sdk_binding_digest"]==approved_binding_digest and receipt["formula_sha256"]==m["formula_sha256"]
        and receipt["compiled"] is True and type(receipt["graph_sha256"]) is str and _DIGEST.fullmatch(receipt["graph_sha256"])
        and type(receipt["cases"]) is list and len(receipt["cases"])==len(cases),"xp.sdk_receipt")
    for observed,expected in zip(receipt["cases"],cases):
        _require(type(observed) is dict and set(observed)=={"id","raw_sha256","event_count","actual"} and observed["id"]==expected["id"]
            and observed["raw_sha256"]==expected["raw_sha256"] and type(observed["event_count"]) is int
            and observed["event_count"]==int(expected["expected"] is not None)
            and canonical_json(observed["actual"])==canonical_json(expected["expected"]),"xp.sdk_replay_mismatch")
    return {"status":"sdk_replay_verified_by_trusted_adapter","candidate_id":approved_candidate_id,"receipt_digest":content_digest(receipt),
        "sdk_binding_digest":approved_binding_digest,"sdk_verified":True,"product_imported":False,"product_behavior_verified":False,
        "community_delivery":False,"case_count":len(cases)}
def run_demo(directory,*,runtime=None):
    from .mp_xp_demo import fixture_suite
    rules,scope,examples,stage,mapping,target=fixture_suite();binary=runtime_binary(runtime);_require(binary is not None,"xp.runtime_missing")
    sd,md,td=map(content_digest,(stage,mapping,target))
    with TemporaryDirectory(prefix="ares-mp-xp-") as tmp:
        path=Path(tmp)/"bundles.db";reg=BundleRegistry(path,RustRuntime(binary).gate);suite=reg.freeze_examples(scope,mapping["source_id"],examples)
        pin=reg.admit(scope,mapping["source_id"],rules,suite);owner=HandoffPolicy(scope,mapping["source_id"],rules.digest,suite,sd,"mp_siem",PRODUCT_VERSION,True)
        return export_candidate(BundleRegistry(path,None,mode="read_export"),pin,XPPolicy(owner,md,td),stage,mapping,target,directory)
def run_approved_request(registry_path,request_path,request_sha256,directory,*,synthetic_authorized,knowledge_reader=None,_stand_identity=None):
    _require(synthetic_authorized is True and type(request_sha256) is str and _DIGEST.fullmatch(request_sha256),"xp.request_authority")
    try:
        fd=os.open(request_path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,"rb") as f:
            i=os.fstat(f.fileno());_require(stat.S_ISREG(i.st_mode) and i.st_nlink==1 and (os.name!="posix" or (i.st_uid==os.getuid() and not i.st_mode&0o077)),"xp.request_private")
            _require(0<i.st_size<=8*1024*1024,"xp.request_size");raw=f.read(8*1024*1024+1)
        _require(len(raw)==i.st_size and digest_bytes(raw)==request_sha256,"xp.request_digest");r=load_json(raw.decode())
        keys={"format","pin","rules_digest","examples_digest","stage_controls","mapping","target_controls"}
        _require(type(r) is dict and ((r.get("format")=="ares.mp-siem-xp-request/1.0.0" and set(r)==keys and knowledge_reader is None) or
            (r.get("format")=="ares.mp-siem-xp-request/1.1.0" and set(r)==keys|{"chain_approval"} and knowledge_reader is not None)),"xp.request")
        pin=r["pin"];stage=r["stage_controls"];mapping=r["mapping"];target=r["target_controls"];db=Path(registry_path)
        if _stand_identity is not None:_require((pin.get("scope"),pin.get("source_id"))==_stand_identity,"xp.stand_scope")
        ri=db.parent.lstat();di=db.lstat()
        _require(stat.S_ISDIR(ri.st_mode) and stat.S_ISREG(di.st_mode) and di.st_nlink==1 and (os.name!="posix" or (ri.st_uid==di.st_uid==os.getuid() and not ri.st_mode&0o077)),"xp.registry_private")
        owner=HandoffPolicy(pin["scope"],pin["source_id"],r["rules_digest"],r["examples_digest"],content_digest(stage),"mp_siem",PRODUCT_VERSION,True)
        approval=r.get("chain_approval")
        return export_candidate(BundleRegistry(db,None,mode="read_export"),pin,XPPolicy(owner,content_digest(mapping),content_digest(target),content_digest(approval) if approval is not None else None),stage,mapping,target,directory,knowledge_reader=knowledge_reader,chain_approval=approval)
    except BundleError:raise
    except Exception:raise BundleError("xp.request_invalid") from None
def run_stand_chain_request(root,request_path,request_sha256,directory,*,synthetic_authorized,runtime=None):
    """Owner's existing private stand lock + existing K01 reader; no publish/activate/replay."""
    _require(synthetic_authorized is True,"xp.request_authority")
    from .runtime_stand import RuntimeStand,_private_dir,_owned_file
    from .stand_research import StandResearch
    try:
        with RuntimeStand.open(root,runtime_binary=runtime) as stand:
            # Never create an empty research registry to make an export appear
            # authorized. Existing owner knowledge is required.
            research=_private_dir(stand.root/"research")
            os.close(_owned_file(research/"knowledge.db",writable=False))
            with StandResearch(stand) as svc:
                return run_approved_request(stand.root/"bundles.db",request_path,request_sha256,directory,
                    synthetic_authorized=True,knowledge_reader=svc.reader,_stand_identity=(stand.scope,stand.source))
    except BundleError:raise
    except Exception:raise BundleError("xp.stand_chain_request") from None

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False);mode=p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--demo",action="store_true");mode.add_argument("--registry",type=Path);mode.add_argument("--stand-root",type=Path);p.add_argument("--request",type=Path)
    p.add_argument("--request-sha256");p.add_argument("--approve-synthetic-export",action="store_true");p.add_argument("--output-dir",required=True,type=Path);p.add_argument("--runtime",type=Path)
    a=p.parse_args(argv)
    try:
        if a.demo:
            _require(a.request is None and a.request_sha256 is None and not a.approve_synthetic_export,"xp.request")
            r=run_demo(a.output_dir,runtime=a.runtime)
        elif a.stand_root is not None:
            _require(a.request is not None,"xp.request")
            r=run_stand_chain_request(a.stand_root,a.request,a.request_sha256,a.output_dir,synthetic_authorized=a.approve_synthetic_export,runtime=a.runtime)
        else:
            _require(a.registry is not None and a.runtime is None and a.request is not None,"xp.request")
            r=run_approved_request(a.registry,a.request,a.request_sha256,a.output_dir,synthetic_authorized=a.approve_synthetic_export)
        print(canonical_json(r).decode());return 0
    except BundleError as e:print(json.dumps({"status":"blocked","reason":str(e)}));return 1
    except Exception:print(json.dumps({"status":"blocked","reason":"xp.failed_closed"}));return 1
if __name__=="__main__":raise SystemExit(main())
