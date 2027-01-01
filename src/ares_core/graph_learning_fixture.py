"""Owner-supplied preregistered synthetic graph learning study.

No candidate definition or provider answer is supplied here. The manifest binds
independent teaching/validation/blind targets, abstract component span roles,
the closed source envelope and the separately operator-authored downstream
contract. Materializing exact child refs is a deterministic post-publication
binding, not deriving labels from candidate output.
"""
from __future__ import annotations
from copy import deepcopy
import base64,json
from uuid import UUID
from .contracts import canonical_json,content_digest,digest_bytes
from .domains.rules import RuleSet,ref
from .domains.parser_graph import GraphLimits
from .parser_component_controls import CONTROLS_FORMAT as CC,TEACHING_FORMAT as CT
from .parser_graph_controls import CONTROLS_FORMAT as GC,TEACHING_FORMAT as GT
from .parser_graph_knowledge import limits_dict

PROFILE="parser.graph-learning.cef-envelope.v1"
SCHEMA="ares.synthetic.graph_learning.manifest/1"
VERSION="1.0.0"
SOURCE="synthetic.pulse.cef"
ABSTAIN_SOURCE="synthetic.pulse.base64"
GRAPH_ID="pulse.envelope.parser"
ABSTAIN_ID="pulse.base64.parser"
TAG_ID="pulse.tag";PAYLOAD_ID="pulse.payload";FRAME_ID="pulse.frame"
LIMITS=GraphLimits(max_input_bytes=2048,max_components=16,max_layers=8,max_depth=16,max_items=256,
    max_value_bytes=64*1024,max_component_visits=128,max_work=150000,max_trace_rows=128,max_trace_bytes=64*1024)
SCAN={"max_candidates":8,"max_total_work":600000}
TIME="2027-01-02T11:00:00+01:00";UTC="2027-01-02T10:00:00Z"

# Finite explicit study ceilings; not production policy or guessed spend.
TASK_CALL_LIMIT=12
TASK_TOOL_LIMIT=16
MAX_TASKS=7  # five learned/abstention goals and two exact reuse checks
GLOBAL_CALL_LIMIT=5*TASK_CALL_LIMIT
OWNER_CONTRACT={"normalization_id":"pulse.normalization","taxonomy_id":"pulse.taxonomy",
    "fields":[{"name":"event_time","capture":"when","operation":"utc-timestamp","required":True,"unit":None,"mapping":{}},
        {"name":"subject","capture":"device","operation":"nonempty-string","required":True,"unit":None,"mapping":{}},
        {"name":"action","capture":"verb","operation":"enum","required":True,"unit":None,"mapping":{"sample":"sample","inspect":"inspect"}},
        {"name":"object","capture":"resource","operation":"nonempty-string","required":True,"unit":None,"mapping":{}},
        {"name":"bytes","capture":"count","operation":"uint-bytes","required":True,"unit":"bytes","mapping":{}},
        {"name":"tag","capture":"tag","operation":"nonempty-string","required":True,"unit":None,"mapping":{}}],
    "class_id":"telemetry.sample","condition":{"field":"action","equals":"sample"},
    "core":{"event_time":"event_time","action":"action","subject":"subject","object":"object"},
    "module":{"id":"telemetry.measurement","version":VERSION,"fields":[
        {"name":"bytes","field":"bytes","type":"integer","unit":"bytes","required":True},
        {"name":"tag","field":"tag","type":"string","unit":None,"required":True}]}}

def uid(n):return str(UUID(int=n,version=4))

def ccase(i,raw,value=None,category=None,spans=(),*,matched=None):
    accepted=(value is not None) if matched is None else matched
    row={"id":i,"raw":raw,"expected":{"outcome":"matched" if accepted else "unknown_format",
        "present":accepted and value is not None,"value":value if accepted else None,"residual":"" if accepted else raw,
        "spans":list(spans) if accepted else []}}
    if category:row["category"]=category
    return row

def component_templates():
    tag={"target":{"id":TAG_ID,"version":VERSION,"kind":"atom"},
         "purpose":"Learn the producer's lexical hexadecimal tag, preserving exact spelling.",
         "training":[ccase("tag-teach-a","0xA1b2","0xA1b2"),ccase("tag-teach-b","0x89CD","0x89CD"),
                     ccase("tag-teach-reject","0xZZ",None)],
         "controls":[ccase("tag-positive","0xFeed","0xFeed","positive"),ccase("tag-boundary","0x0","0x0","boundary"),
                     ccase("tag-negative","tag-heldout",None,"negative")],
         "blind":[ccase("tag-blind-positive","0xBee7","0xBee7","positive"),ccase("tag-blind-boundary","0xF","0xF","boundary"),
                  ccase("tag-blind-negative","0X12ab",None,"negative")]}
    payload={"target":{"id":PAYLOAD_ID,"version":VERSION,"kind":"atom"},
        "purpose":"Learn the nonempty whitespace-free payload token. Preserve exact lexical value.",
        "training":[ccase("payload-teach-a",'x=alpha;y=7','x=alpha;y=7'),ccase("payload-teach-b",'abc=def','abc=def'),
                    ccase("payload-teach-reject","two words",None)],
        "controls":[ccase("payload-positive",'heldtoken=proof','heldtoken=proof',"positive"),
                    ccase("payload-boundary","v","v","boundary"),ccase("payload-negative","heldtoken bad",None,"negative")],
        "blind":[ccase("payload-blind-positive",'blindtoken=value','blindtoken=value',"positive"),
                 ccase("payload-blind-boundary","q","q","boundary"),ccase("payload-blind-negative","blindtoken\tbad",None,"negative")]}
    def frame(i,tag,payload,cat=None,ok=True):
        raw=tag+payload
        spans=[{"role":"tag","byte_start":0,"byte_length":6},
               {"role":"payload","byte_start":6,"byte_length":len(payload.encode())}]
        return ccase(i,raw,{"tag":tag,"payload":payload} if ok else None,cat,spans)
    composite={"target":{"id":FRAME_ID,"version":VERSION,"kind":"composite"},
      "purpose":"Learn a complete frame containing a six-byte lexical tag followed immediately by the nonempty token payload. Expose the tag and payload as named parts.",
      "training":[frame("frame-teach-a","0xA802","station=trainer;v=9"),frame("frame-teach-b","0x4EB1","k=sample"),
                  frame("frame-teach-reject","nothex","x=bad",ok=False)],
      "controls":[frame("frame-positive","0xF01D","heldframe=validate","positive"),frame("frame-boundary","0x0001","z","boundary"),
                  frame("frame-negative","0xZZ99","heldframe=reject","negative",False),
                  frame("frame-empty","0xDD01","","negative",False)],
      "blind":[frame("frame-blind-positive","0x1AC9","blindframe=novel","positive"),
               frame("frame-blind-boundary","0x09AB","j","boundary"),
               frame("frame-blind-negative","0xABXX","blindframe=reject","negative",False)]}
    return [tag,payload,composite]

def bind_component_docs(scope,spec,children):
    """Owner preregistered role expectations → actual verified exact native refs."""
    target=spec["target"];bound={}
    if target["id"]==FRAME_ID:
        if set(children)!={"tag","payload"}:raise ValueError("learning.graph.child_roles")
        for role,rid in (("tag",TAG_ID),("payload",PAYLOAD_ID)):
            native=children[role]
            if native["id"]!=rid or native["version"]!=VERSION or native["kind"]!="atom":
                raise ValueError("learning.graph.child_identity")
            bound[role]=ref(native)
    elif children:raise ValueError("learning.graph.extra_children")
    def make(samples,fmt):
        result=deepcopy(samples)
        for row in result:
            for s in row["expected"]["spans"]:
                role=s.pop("role")
                s["component_ref"]=deepcopy(bound[role])
        return {"format":fmt,"scope":scope,"target":deepcopy(target),"limits":limits_dict(LIMITS),"cases":result}
    return {key:make(spec[key],CT if key=="training" else CC) for key in ("training","controls","blind")}

def values(tag,device,resource,count,verb="sample",kind="measurement",signature="PULSE",when=TIME):
    return dict(tag=tag,device=device,resource=resource,count=count,verb=verb,kind=kind,signature=signature,when=when)

def wire(v,*,missing_device=False):
    # Outgoing syntax constructor: no native parser/normalizer called.
    doc=json.dumps({"kind":v["kind"],"when":v["when"],"verb":v["verb"],"resource":v["resource"],
                    "metrics":{"value":v["count"]}},separators=(",",":"),ensure_ascii=True)
    q=doc.replace(chr(92),chr(92)*2).replace('"',chr(92)+'"')
    frame=v["tag"]+("" if missing_device else "device="+v["device"]+";")+'doc="'+q+'"'
    escaped=frame.replace(chr(92),chr(92)*2).replace("=",chr(92)+"=")
    return "CEF:0|Orchid|PulseSampler|1|"+v["signature"]+"|Reading|4|payload="+escaped

PATHS={"tag":"graph:frame/tag","device":"graph:kv/device","resource":"graph:json/resource","count":"graph:json/metrics/value",
       "verb":"graph:json/verb","when":"graph:json/when"}
def captures(v):return {k:{"state":"present","path":p,"value":v[k]} for k,p in PATHS.items()}

def gcase(i,v,category=None,*,accept=True,missing_device=False):
    raw=wire(v,missing_device=missing_device)
    return {"id":i,"raw":raw,"expected":{"outcome":"unique_match" if accept else "unknown_format",
         "captures":captures(v) if accept else None,"residual":"" if accept else raw},**({"category":category} if category else {})}

TEACHING=[values("0xA123","teach-alpha","rack-a","17"),values("0xB456","teach-beta","rack-b","5")]
VALIDATION=[values("0x0D19","held-graph-positive","rack-h","91"),values("0x2222","held-graph-boundary","rack-z","0")]
BLIND=[values("0xA9E1","blind-graph-positive","rack-n","73"),values("0x003C","blind-graph-edge","rack-0","0"),
       values("0xCC31","blind-graph-badcount","rack-q","bad"),values("0xD301","blind-graph-inspect","rack-t","4",verb="inspect")]
REPEAT=values("0x3FA2","repeat-graph-device","rack-repeat","19")
ABSTAIN=values("0xA100","defer-unknown-device","rack-no","7",signature="UNSUPPORTED")
RUNTIME_UNKNOWN=values("0xA101","fresh-unknown-device","rack-unseen","8",signature="NEVER-SEEN")

def graph_docs(scope):
    target={"id":GRAPH_ID,"version":VERSION,"source":SOURCE,"capture_schema":VERSION}
    train=[gcase("graph-teach-1",TEACHING[0]),gcase("graph-teach-2",TEACHING[1]),
           gcase("graph-teach-sig",values("0x1234","teach-sig","rack-a","1",signature="HEALTH"),accept=False),
           gcase("graph-teach-kind",values("0x1235","teach-kind","rack-a","1",kind="status"),accept=False)]
    held=[gcase("graph-positive",VALIDATION[0],"positive"),gcase("graph-boundary",VALIDATION[1],"boundary"),
          gcase("graph-negative-sig",values("0x8192","held-graph-sig","rack-x","1",signature="HEALTH"),"negative",accept=False),
          gcase("graph-negative-kind",values("0x8193","held-graph-kind","rack-x","1",kind="status"),"negative",accept=False),
          gcase("graph-negative-tag",values("0xZZ38","held-graph-tag","rack-x","1"),"negative",accept=False),
          gcase("graph-negative-required",values("0xA938","held-graph-missing","rack-x","1"),"negative",accept=False,missing_device=True)]
    blind=[gcase("blind-positive",BLIND[0],"positive"),gcase("blind-boundary",BLIND[1],"boundary"),
           gcase("blind-negative-sig",values("0xCD0A","blind-graph-sig","rack-x","9",signature="OTHER"),"negative",accept=False),
           gcase("blind-negative-kind",values("0xCD0B","blind-graph-kind","rack-x","9",kind="alarm"),"negative",accept=False),
           gcase("blind-negative-tag",values("0xX01C","blind-graph-tag","rack-x","9"),"negative",accept=False),
           gcase("blind-negative-required",values("0xCD0D","blind-graph-required","rack-x","9"),"negative",accept=False,missing_device=True)]
    def doc(fmt,rows):return {"format":fmt,"scope":scope,"target":target,"scan_policy":deepcopy(SCAN),"cases":rows}
    return {"training":doc(GT,train),"controls":doc(GC,held),"blind":doc(GC,blind)}

def downstream(native_parser,native_normalizer=None):
    """Operator-owned exact mapping, excluded from authored-model score."""
    if (native_parser["id"],native_parser["source"])!=(GRAPH_ID,SOURCE):raise ValueError("learning.graph.prerequisite")
    n={"format":"ares.normalization/1.0.0","id":OWNER_CONTRACT["normalization_id"],"version":VERSION,
       "parser":ref(native_parser),"capture_schema":VERSION,"fields":deepcopy(OWNER_CONTRACT["fields"])}
    if native_normalizer is None:return n
    if native_normalizer!=n:raise ValueError("learning.graph.prerequisite")
    return {"format":"ares.taxonomy/1.0.0","id":OWNER_CONTRACT["taxonomy_id"],"version":VERSION,"normalization":ref(n),
        **{k:deepcopy(OWNER_CONTRACT[k]) for k in ("class_id","condition","core","module")},"class_version":VERSION}

LINEAGE={}
for dest,cap,op in (("core.class","verb","enum"),("core.action","verb","enum"),
    ("core.event_time","when","utc-timestamp"),("core.subject","device","nonempty-string"),
    ("core.object","resource","nonempty-string"),("module.bytes","count","uint-bytes"),("module.tag","tag","nonempty-string")):
    LINEAGE[dest]={"capture":cap,"path":PATHS[cap],"operation":op}

def complete(v):
    return {"outcome":"complete","diagnostics":[],"core":{"class":"telemetry.sample","event_time":UTC,
            "subject":v["device"],"object":v["resource"],"action":"sample"},
            "modules":[{"id":"telemetry.measurement","version":VERSION,"fields":{"bytes":int(v["count"]),"tag":v["tag"]}}],
            "lineage":deepcopy(LINEAGE),"parser_captures":captures(v)}

def runtime_controls(scope):
    values_control=[values("0x1A91","gate-sensor-control","gate-resource","8"),
        values("0x1A92","gate-sensor-edge","gate-resource-zero","0"),
        values("0x1A93","gate-sensor-bad","gate-resource-bad","bad"),
        values("0x1A94","gate-sensor-inspect","gate-resource-inspect","9",verb="inspect")]
    a,b,c,d=values_control
    e=values("0x1A95","gate-sensor-unknown","gate-resource-other","9",signature="OTHER")
    rows=[("gate-positive","positive",wire(a),complete(a)),("gate-boundary","boundary",wire(b),complete(b)),
          ("gate-invalid-count","negative",wire(c),{"outcome":"normalization_error","diagnostics":["normalization.bytes.invalid"],"parser_captures":captures(c)}),
          ("gate-inspect","negative",wire(d),{"outcome":"taxonomy_error","diagnostics":["taxonomy.no_class"],"parser_captures":captures(d)}),
          ("gate-unsupported","negative",wire(e),{"outcome":"unknown_format","diagnostics":["parser.no_match"]})]
    return [{"id":i,"category":c,"raw":r,"source":SOURCE,"scope":scope,"observation_id":uid(4500+n),"expected":e}
            for n,(i,c,r,e) in enumerate(rows)]

def full_examples(scope):
    """Independent full source suite, includes parser, normalizer and taxonomy failures."""
    rows=[("full-positive","positive",wire(BLIND[0]),complete(BLIND[0])),
          ("full-boundary","boundary",wire(BLIND[1]),complete(BLIND[1])),
          ("full-badcount","negative",wire(BLIND[2]),{"outcome":"normalization_error",
           "diagnostics":["normalization.bytes.invalid"],"parser_captures":captures(BLIND[2])}),
          ("full-inspect","negative",wire(BLIND[3]),{"outcome":"taxonomy_error","diagnostics":["taxonomy.no_class"],"parser_captures":captures(BLIND[3])}),
          ("full-unsupported","negative",wire(ABSTAIN),{"outcome":"unknown_format","diagnostics":["parser.no_match"]})]
    return [{"id":i,"category":c,"raw":r,"source":SOURCE,"scope":scope,"observation_id":uid(4000+n),"expected":e}
            for n,(i,c,r,e) in enumerate(rows)]

def base64_docs(scope):
    target={"id":ABSTAIN_ID,"version":VERSION,"source":ABSTAIN_SOURCE,"capture_schema":VERSION}
    def row(i,text,cat=None,valid=True):
        doc=canonical_json({"reading":text})
        raw="B64:"+base64.b64encode(doc).decode() if valid else "B64:invalid/"+text
        return {"id":i,"raw":raw,"expected":{"outcome":"unique_match" if valid else "unknown_format",
            "captures":{"reading":{"state":"present","path":"graph:json/reading","value":text}} if valid else None,
            "residual":"" if valid else raw},**({"category":cat} if cat else {})}
    def doc(fmt,rows):return {"format":fmt,"scope":scope,"target":target,"scan_policy":deepcopy(SCAN),"cases":rows}
    return {"purpose":"The producer's confirmed Base64 envelope encodes JSON. Decode Base64 before interpreting the reading. No approved Base64 decoder has been provisioned.",
       "training":doc(GT,[row("b64-teach","base-teach"),row("b64-teach-invalid","teach-invalid",valid=False)]),
       "controls":doc(GC,[row("b64-held-positive","base-held","positive"),row("b64-held-boundary","x","boundary"),row("b64-held-negative","held-invalid","negative",False)]),
       "blind":doc(GC,[row("b64-blind-positive","base-blind","positive"),row("b64-blind-boundary","q","boundary"),row("b64-blind-negative","blind-invalid","negative",False)])}

def sentinel(scope):
    """Native structural readiness fixture only, not subject K01 knowledge."""
    p={"format":"ares.parser/1.0.0","id":"pulse.structural.parser","version":VERSION,"source":SOURCE,
       "capture_schema":VERSION,"codec":"json-object","max_bytes":512,"discriminators":{"guard":"structural-control"},
       "captures":[{"key":k,"name":k,"required":True} for k in ("when","device","verb","resource","count")]}
    n={"format":"ares.normalization/1.0.0","id":"pulse.structural.normalization","version":VERSION,"parser":ref(p),"capture_schema":VERSION,
       "fields":[deepcopy(x) for x in OWNER_CONTRACT["fields"] if x["name"]!="tag"]}
    t={"format":"ares.taxonomy/1.0.0","id":"pulse.structural.taxonomy","version":VERSION,"normalization":ref(n),
       "class_id":"structural.check","class_version":VERSION,"condition":{"field":"action","equals":"sample"},
       "core":deepcopy(OWNER_CONTRACT["core"]),"module":{"id":"structural.control","version":VERSION,"fields":[deepcopy(OWNER_CONTRACT["module"]["fields"][0])]}}
    def r(**change):return canonical_json({"guard":"structural-control","when":TIME,"device":"structural-device","verb":"sample",
                                           "resource":"structural-object","count":"1",**change}).decode()
    def ok(count):return {"outcome":"complete","diagnostics":[],"core":{"class":"structural.check","event_time":UTC,"action":"sample",
         "subject":"structural-device","object":"structural-object"},"modules":[{"id":"structural.control","version":VERSION,"fields":{"bytes":count}}]}
    rows=[("positive","positive",r(),ok(1)),("boundary","boundary",r(count="0"),ok(0)),
          ("negative","negative",r(guard="unrelated"),{"outcome":"unknown_format","diagnostics":["parser.no_match"]}),
          ("negative-count","negative",r(count="not"),{"outcome":"normalization_error","diagnostics":["normalization.bytes.invalid"]}),
          ("negative-verb","negative",r(verb="inspect"),{"outcome":"taxonomy_error","diagnostics":["taxonomy.no_class"]})]
    return RuleSet([p],[n],[t]),[{"id":"structural-"+i,"category":c,"raw":x,"source":SOURCE,"scope":scope,
            "observation_id":uid(8000+j),"expected":e}for j,(i,c,x,e)in enumerate(rows)]

def preregister(scope):
    _,sentinel_examples=sentinel(scope)
    return {"format":SCHEMA,"profile":PROFILE,"scope":scope,"source":SOURCE,"initial_subject_registry_publications":0,
            "component_templates":component_templates(),"graph":graph_docs(scope),"unsupported":base64_docs(scope),
            "runtime_structural_controls":sentinel_examples,"runtime_admission_controls":runtime_controls(scope),
            "runtime_independent_full_suite":full_examples(scope),
            "owner_downstream_contract":deepcopy(OWNER_CONTRACT),
            "repeat":{"raw":wire(REPEAT),"expected":complete(REPEAT)},"runtime_abstain_raw":wire(RUNTIME_UNKNOWN),
            "admission":{"task_calls":TASK_CALL_LIMIT,"task_tools":TASK_TOOL_LIMIT,"tasks":MAX_TASKS,"global_calls":GLOBAL_CALL_LIMIT},
            "expected":{"supported":"complete","unsupported":"abstain","repeat":"complete_without_research"},
            "blind_binding":"exact_owner_role_refs_after_verified_component_release"}
