"""K19 preregistered owner-side synthetic learning fixtures.

No candidate decisions are here. Teaching and blind fixture expectations are
declared independently, before research; only the authorized domain ports
project observations to the scripted peer. No actual vendor/customer data.
"""
from dataclasses import dataclass
from copy import deepcopy
from uuid import UUID
from .contracts import canonical_json,content_digest
from .domains.rules import RuleSet, capture_path, ref
from .domains.pipeline import module_lineage_key

VERSION="1.0.0"
TIME="2026-11-19T13:14:15+03:00"
UTC="2026-11-19T10:14:15Z"
SEMANTICS=("event_time","actor","action","document","size_bytes")
TYPES=("timestamp","string","string","string","integer")
UNITS=(None,None,None,None,"bytes")
OPERATIONS=("utc-timestamp","nonempty-string","enum","nonempty-string","uint-bytes")
REQUIRED=(True,False,True,True,True)
CLASS_ID="learning.document.read"
ALIAS="learning.document.access"
MODULE_ID="learning.measurement"
# Owner semantic goal, distinct from native source mappings.
MEANINGS=("Canonical UTC timestamp","Identity of acting person","Canonical document action",
          "Identity of accessed object","Size measured in bytes")
SLOTS=[{"name":"operation","type":"string","unit":None},
       {"name":"size","type":"integer","unit":"bytes"}]
SEMANTIC_CHOICES=[{"type":"string","unit":None},{"type":"timestamp","unit":None},{"type":"integer","unit":"bytes"}]
SEMANTIC_TEACHING={"timestamp":"2018-06-21T00:00:07Z","string":"teaching-identity","integer":128}
VOCAB=[{"value":"read","meaning":"read access"},{"value":"list","meaning":"listing"}]
TRANSFORM_MEANINGS={"utc-timestamp":"Canonical UTC timestamp","nonempty-string":"Nonempty identity text",
                    "enum":"Owner-defined action vocabulary","uint-bytes":"Unsigned measurement in bytes"}
TRANSFORM_TEACHING={"utc-timestamp":"2024-04-15T12:22:43+02:00","nonempty-string":"teaching-identity",
                    "uint-bytes":"128","enum":"read"}

def _id(n):return str(UUID(int=n,version=4))
def present(v):return {"state":"present","value":v}
def missing():return {"state":"missing"}
def accepted(v):return {"outcome":"accepted","value":v}
def rejected(r):return {"outcome":"rejected","reason":r}
def error(outcome,*diagnostics):return {"outcome":outcome,"diagnostics":list(diagnostics)}

@dataclass(frozen=True)
class Source:
    name:str
    codec:str
    family:str
    keys:tuple
    ordinal:int
    @property
    def source(self):return "learning."+self.name
    def rule_id(self,domain):return self.source+"."+domain
    @property
    def contract(self):
        return ({"discriminator":"family","optional":[self.keys[1]]} if self.codec=="json-object"
                else {"first_capture":self.keys[0],"optional":[self.keys[1]]})
    def values(self,*,actor="actor-teach",action="read",obj="object-teach",size="128"):
        return (TIME,actor,action,obj,size)
    def wire(self,v,*,other_family=False,extra=False):
        if self.codec=="json-object":
            body={"family":("another" if other_family else self.family)}
            body.update({k:x for k,x in zip(self.keys,v) if x is not None})
            if extra:body["unrecognized"]="extra"
            return canonical_json(body).decode()
        row=" ".join([v[0],*(k+"="+x for k,x in zip(self.keys[1:],v[1:]) if x is not None)])
        return row+(" extra" if extra else "")
    @property
    def teaching(self):
        return self.values(),self.values(actor="actor-teach2",action="list",obj="object-teach2",size="73")
    @property
    def repeat(self):return self.values(actor="actor-repeat",obj="object-repeat",size="819")
    @property
    def blind(self):
        return (self.values(actor="actor-blind",obj="object-blind",size="306"),
                self.values(actor="actor-boundary",obj="object-boundary",size="0"),
                self.values(actor=None,obj="object-blind2",size="412"),
                self.values(actor="actor-blind3",obj="object-blind3",size="bad"),
                self.values(actor="actor-blind4",action="rename",obj="object-blind4",size="53"),
                self.values(actor="actor-blind5",action="list",obj="object-blind5",size="52"))
    def captures(self,v):
        return {k:({"state":"present","value":x,"path":capture_path(self.codec,k)} if x is not None else
                   {"state":"missing","path":capture_path(self.codec,k)}) for k,x in zip(self.keys,v)}
    def parser_controls(self):
        return [
            *[{"id":i,"category":c,"raw":self.wire(v),"expected":{"outcome":"unique_match","captures":self.captures(v),"residual":""}}
              for i,c,v in (("positive","positive",self.blind[0]),("zero","boundary",self.blind[1]),("missing-optional","boundary",self.blind[2]))],
            *[{"id":i,"category":"negative","raw":raw,"expected":{"outcome":"unknown_format","captures":None,"residual":raw}}
               for i,raw in (("unstructured","unrecognized line"),("extra",self.wire(self.blind[0],extra=True)),
                             ("wrong-family",self.wire(self.blind[0],other_family=True) if self.codec=="json-object" else "wrong token"))]]
    def envelope(self,scope,pin,stage,v,index):
        return {"scope":scope,"upstream_ref":pin,"observation_id":_id(self.ordinal*1000+index),"stage":stage(self.wire(v))}
    def normalization_expected(self,v):
        if v[4]=="bad":return error("normalization_error","normalization.size_bytes.invalid")
        if v[2]=="rename":return error("normalization_error","normalization.action.unknown_enum")
        fields={}
        for name,typ,unit,op,key,value in zip(SEMANTICS,TYPES,UNITS,OPERATIONS,self.keys,
                (UTC,v[1],v[2],v[3],int(v[4]))):
            if value is not None:fields[name]={"value":value,"type":typ,"unit":unit,"capture":key,"operation":op}
        return {"outcome":"normalized","diagnostics":[] if v[1] is not None else ["normalization.actor.missing"],"fields":fields}
    def normalization_controls(self,scope,pin,observe):
        train=[self.envelope(scope,pin,observe,v,10+i) for i,v in enumerate(self.teaching)]
        frozen=[{"id":i,"category":c,"upstream":self.envelope(scope,pin,observe,v,30+n),
                 "expected":self.normalization_expected(v)} for n,(i,c,v) in enumerate(zip(
                 ("valid","zero","missing-optional","bad-number","bad-enum","other-action"),
                 ("positive","boundary","boundary","negative","negative","boundary"),self.blind))]
        return train,frozen
    def lineage(self,module):
        f={name:(key,op) for name,key,op in zip(SEMANTICS,self.keys,OPERATIONS)}
        roles={"core.class":"action","core.action":"action","core.event_time":"event_time","core.subject":"actor","core.object":"document",
               module_lineage_key(MODULE_ID,"bytes"):"size_bytes"}
        result={k:{"capture":f[v][0],"path":capture_path(self.codec,f[v][0]),"operation":f[v][1]} for k,v in roles.items()}
        result[module_lineage_key(MODULE_ID,"bytes")]["module_definition"]=ref(module)
        return result
    def taxonomy_expected(self,v,module):
        if v[1] is None:return error("taxonomy_error","taxonomy.missing_capability")
        if v[2]!="read":return error("taxonomy_error","taxonomy.no_class")
        line=self.lineage(module)
        return {"outcome":"classified","diagnostics":[],"class_version":VERSION,
                "core":{"class":CLASS_ID,"event_time":UTC,"action":"read","subject":v[1],"object":v[3]},
                "modules":[{"id":MODULE_ID,"version":VERSION,"definition_ref":ref(module),"fields":{"bytes":int(v[4])}}],
                "sources":{k:x["capture"] for k,x in line.items()},"lineage":line}
    def taxonomy_controls(self,scope,pin,observe,module):
        train=[self.envelope(scope,pin,observe,v,100+i) for i,v in enumerate(self.teaching)]
        cases=(("valid","positive",self.blind[0]),("zero","boundary",self.blind[1]),
               ("missing-actor","negative",self.blind[2]),("other-action","negative",self.blind[5]))
        frozen=[{"id":i,"category":c,"upstream":self.envelope(scope,pin,observe,v,120+j),
                 "expected":self.taxonomy_expected(v,module)} for j,(i,c,v) in enumerate(cases)]
        return train,frozen
    def runtime_examples(self,scope,module):
        def full(v):
            if v[4]=="bad" or v[2]=="rename":return self.normalization_expected(v)
            e=self.taxonomy_expected(v,module)
            if e["outcome"]=="classified":return {"outcome":"complete",**{k:e[k] for k in ("diagnostics","core","modules","lineage")}}
            if v[1] is None:return error("taxonomy_error","normalization.actor.missing","taxonomy.missing_capability")
            return e
        rows=[(i,c,self.wire(v),full(v)) for i,c,v in zip(
            ("read","zero","missing-actor","invalid-size","unknown-action","no-class"),
            ("positive","boundary","negative","negative","negative","negative"),self.blind)]
        # Use a valid non-subject JSON record to make parser no_match stable
        # regardless of whether the source now has a second, ordered codec.
        rows.append(("near-miss","negative",canonical_json({"unrelated":"signal"}).decode(),error("unknown_format","parser.no_match")))
        return [{"id":"learn-"+i,"category":c,"raw":raw,"source":self.source,"scope":scope,
                 "observation_id":_id(self.ordinal*1000+200+n),"expected":e} for n,(i,c,raw,e) in enumerate(rows)]

SOURCES=(Source("alpha-json","json-object","archive-read",("ts","actor","verb","item","nbytes"),1),
         Source("beta-kv","ordered-kv","",("when","user","operation","target","size"),2))

def sentinel(source,scope):
    """Native F07 structural self-test only. Never a K01 knowledge release."""
    prefix="bootstrap."+source.name
    keys=("clock","principal","state","resource","count")
    p={"format":"ares.parser/1.0.0","id":prefix+".parser","version":VERSION,"source":source.source,
       "capture_schema":VERSION,"codec":"json-object","max_bytes":4096,"discriminators":{"guard":"bootstrap-control"},
       "captures":[{"name":k,"key":k,"required":True} for k in keys]}
    fields=[("clock","clock","utc-timestamp",None,{}),("principal","principal","nonempty-string",None,{}),
            ("state","state","enum",None,{"check":"check","skip":"skip"}),
            ("resource","resource","nonempty-string",None,{}),("count","count","uint-bytes","bytes",{})]
    n={"format":"ares.normalization/1.0.0","id":prefix+".normalization","version":VERSION,"parser":ref(p),"capture_schema":VERSION,
       "fields":[{"name":a,"capture":b,"operation":op,"required":True,"unit":u,"mapping":m} for a,b,op,u,m in fields]}
    t={"format":"ares.taxonomy/1.0.0","id":prefix+".taxonomy","version":VERSION,"normalization":ref(n),
       "class_id":"bootstrap.check","class_version":VERSION,"condition":{"field":"state","equals":"check"},
       "core":{"event_time":"clock","action":"state","subject":"principal","object":"resource"},
       "module":{"id":"bootstrap.control","version":VERSION,"fields":[{"name":"count","field":"count","type":"integer","unit":"bytes","required":True}]}}
    def wire(**change):
        return canonical_json({"guard":"bootstrap-control","clock":TIME,"principal":"bootstrap-system","state":"check",
                 "resource":"bootstrap-resource","count":"1",**change}).decode()
    def expected(count):
        return {"outcome":"complete","diagnostics":[],"core":{"class":"bootstrap.check","event_time":UTC,
                 "action":"check","subject":"bootstrap-system","object":"bootstrap-resource"},
                "modules":[{"id":"bootstrap.control","version":VERSION,"fields":{"count":count}}]}
    examples=[("positive","positive",wire(),expected(1)),("zero","boundary",wire(count="0"),expected(0)),
              ("wrong-guard","negative",wire(guard="wrong"),error("unknown_format","parser.no_match")),
              ("wrong-count","negative",wire(count="bad"),error("normalization_error","normalization.count.invalid")),
              ("wrong-action","negative",wire(state="skip"),error("taxonomy_error","taxonomy.no_class"))]
    return RuleSet([p],[n],[t]),[{"id":"guard-"+i,"category":c,"raw":raw,"source":source.source,"scope":scope,
               "observation_id":_id(source.ordinal*1000+300+j),"expected":e} for j,(i,c,raw,e) in enumerate(examples)]

def scalar_controls(typ):
    good,edge,bad,reason={"string":("frozen-text","x",None,"null"),"timestamp":(UTC,"2000-02-29T00:00:00Z","not-time","timestamp_context_or_format"),
                          "integer":(503,0,-1,"range")}[typ]
    return [{"id":i,"category":i,"input":present(v),"expected":e} for i,v,e in
            (("positive",good,accepted(good)),("boundary",edge,accepted(edge)),("negative",bad,rejected(reason)))]

def transform_controls(operation):
    if operation=="enum":rows=(("positive","read",accepted("read")),("boundary","list",accepted("list")),("negative","unknown",rejected("unknown_enum")))
    elif operation=="uint-bytes":rows=(("positive","43",accepted(43)),("boundary","0",accepted(0)),("negative","-1",rejected("range")))
    elif operation=="utc-timestamp":rows=(("positive",TIME,accepted(UTC)),("boundary","2000-02-29T00:00:00Z",accepted("2000-02-29T00:00:00Z")),
                                         ("negative","2026-01-01T00:00:00",rejected("timestamp_context_or_format")))
    else:return scalar_controls("string")
    return [{"id":i,"category":i,"input":present(v),"expected":e} for i,v,e in rows]

def module_controls(scope):
    def row(i,c,a,s,status,fields=None):
        return {"id":i,"category":c,"slots":{"operation":a,"size":s},"expected":{"status":status,**({"fields":fields} if fields is not None else {})}}
    return {"format":"ares.taxonomy.module-controls/1.0.0","scope":scope,"target":{"id":MODULE_ID,"version":VERSION},
            "cases":[row("positive","positive",present("read"),present(306),"applied",{"bytes":306}),
                     row("zero","boundary",present("read"),present(0),"applied",{"bytes":0}),
                     row("excluded","negative",present("list"),present(52),"not_applicable"),
                     row("unknown","negative",missing(),present(2),"unknown"),
                     row("missing","negative",present("read"),missing(),"missing_required")]}

def class_controls(scope,module):
    relations=[{"module_ref":ref(module),"required":True}]
    def row(i,c,a,action,positive):
        return {"id":i,"category":c,"alias":a,"action":action,"expected":
                {"status":"matched","class_id":CLASS_ID,"module_relations":relations} if positive else {"status":"not_match"}}
    return {"format":"ares.taxonomy.class-controls/1.0.0","scope":scope,"target":{"id":CLASS_ID,"version":VERSION},
            "cases":[row("id","positive",CLASS_ID,"read",True),row("alias","boundary",ALIAS,"read",True),
                     row("other-action","negative",CLASS_ID,"list",False),row("wrong-alias","negative","unrelated","read",False)]}

def preregister(scope):
    """Commit to material facts, controls and all expectations before any dispatch.
    Candidate-dependent exact pins are intentionally absent; final controls bind
    these authoritative releases without changing the predeclared semantics.
    """
    fixtures=[]
    for s in SOURCES:
        _,base=sentinel(s,scope)
        fixtures.append({"source":s.source,"codec":s.codec,"contract":s.contract,"teaching":[list(v) for v in s.teaching],"blind":[list(v) for v in s.blind],"repeat":list(s.repeat),
                         "parser":s.parser_controls(),"sentinel":base,
                         "normalized": [s.normalization_expected(v) for v in s.blind],
                         "class_goal":CLASS_ID,"module_goal":MODULE_ID})
    return {"format":"ares.synthetic.learning.manifest/1","scope":scope,"sources":fixtures,
            "semantic_fields":[dict(zip(("name","type","unit","meaning"),x)) for x in zip(SEMANTICS,TYPES,UNITS,MEANINGS)],
            "scalar_controls":{t:scalar_controls(t) for t in sorted(set(TYPES))},
            "transforms":{op:transform_controls(op) for op in sorted(set(OPERATIONS))},
            "semantic_choices":SEMANTIC_CHOICES,"semantic_teaching":SEMANTIC_TEACHING,"lookup_vocabulary":VOCAB,
            "transform_meanings":TRANSFORM_MEANINGS,"transform_teaching":TRANSFORM_TEACHING,
            "module_controls":module_controls(scope),"class_goal":{"id":CLASS_ID,"alias":ALIAS,"action":"read","module_id":MODULE_ID,
            "required":True,"controls":[{"alias":CLASS_ID,"action":"read","status":"matched"},
               {"alias":ALIAS,"action":"read","status":"matched"},{"alias":CLASS_ID,"action":"list","status":"not_match"},
               {"alias":"unrelated","action":"read","status":"not_match"}]},"blind_runtime_expected":"positive+zero complete; missing actor/bad integer/unknown enum/list/near miss fail closed"}
