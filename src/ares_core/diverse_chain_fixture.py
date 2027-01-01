"""Owner-only preregistration for the additional plain-KV/typed-chain case.

Independent expected semantics, capture paths, lexical conversion contracts and
negative outcomes are fixed before research. Exact transform/module release
pins are bound only after their independent owner gates, not read from a
candidate output. The finite local peer never imports this file.
"""
from copy import deepcopy
from . import learning_fixture as base
from .contracts import canonical_json,content_digest
from .domains.rules import ref
from .domains.parser_graph import GraphLimits
from .parser_graph_knowledge import limits_dict
from .parser_graph_controls import CONTROLS_FORMAT,TEACHING_FORMAT
from .normalization_chain import catalog_pin

PROFILE="plain-kv-graph-two-step-enum.v1"
VERSION=base.VERSION
CHAIN_POLICY={"max_steps":2,"max_total_steps":6,"max_intermediate_utf8_bytes":128}
GRAPH_LIMITS=GraphLimits(max_input_bytes=4096,max_components=4,max_layers=4,max_depth=8,max_items=96,
    max_value_bytes=16*1024,max_component_visits=32,max_work=100000,max_trace_rows=32,max_trace_bytes=32768)
SCAN={"max_candidates":4,"max_total_work":300000}
RAW_ACTIONS={"read":"OPEN","list":"SHOW","rename":"MUTATE"}
INTERMEDIATE={"OPEN":"access","SHOW":"enumerate"}
CANONICAL={"access":"read","enumerate":"list"}
LOOKUP_PAIRS=(("source-to-intermediate",INTERMEDIATE),("intermediate-to-canonical",CANONICAL))
OWNER_ACTION_MEANINGS={"OPEN":"read access","access":"read access","read":"read access",
                      "SHOW":"listing","enumerate":"listing","list":"listing"}
# Role expectation expressed in independently declared semantic names.
ROLE_TO_FIELD={"core.class":"action","core.action":"action","core.event_time":"event_time",
               "core.subject":"actor","core.object":"document","module/"+base.MODULE_ID+"/bytes":"size_bytes"}

def enum_controls(mapping):
    a,b=list(mapping.items())
    return [{"id":i,"category":i,"input":base.present(raw),"expected":expected}
            for i,raw,expected in (("positive",a[0],base.accepted(a[1])),("boundary",b[0],base.accepted(b[1])),
                                   ("negative","unmapped",base.rejected("unknown_enum")))]

def vocab_contract(name,mapping):
    return {"meaning":"Owner-authorized "+name+" action vocabulary",
            "keys":[{"value":k,"meaning":OWNER_ACTION_MEANINGS[k]} for k in mapping],
            "values":[{"value":v,"meaning":OWNER_ACTION_MEANINGS[v]} for v in reversed(tuple(mapping.values()))]}

class PlainKV(base.Source):
    """An unordered top-level KV producer. No bare leading timestamp."""
    def __init__(self):
        super().__init__("gamma-plain-kv","component-graph","ledger-audit",
                         ("clock","principal","operation","resource","octets"),3)
        # Exact owner-approved pins, written once after independent gates.
        self._chains={}
    def values(self,*,actor="actor-teach",action="read",obj="object-teach",size="128"):
        return (base.TIME,actor,RAW_ACTIONS[action],obj,size)
    @property
    def contract(self):
        return {"codec":"kv","separator":";","assignment":"=","quote":"\"","selector":{"family":self.family},
                "optional":[self.keys[1]],"unmapped":"allow"}
    @staticmethod
    def _encode(x):
        return '"'+x.replace("\\","\\\\").replace('"','\\"')+'"' if any(c in x for c in (';','"','\\')) else x
    def wire(self,v,*,other_family=False,extra=False):
        rows=[("family","other-family" if other_family else self.family),*((k,x) for k,x in zip(self.keys,v) if x is not None)]
        # Order is deliberately not a grammar convention. First teaching is
        # family-first, second and different heldouts use another order.
        if v[2]=="SHOW" or v[4]=="0":rows=rows[::-1]
        raw=";".join(k+"="+self._encode(x) for k,x in rows)
        return raw+(";operation=OPEN" if extra else "")
    def captures(self,v):
        return {k:({"state":"present","value":x,"path":"graph:kv/"+k} if x is not None else
                   {"state":"missing","path":"graph:kv/"+k}) for k,x in zip(self.keys,v)}
    @property
    def teaching(self):
        return self.values(),self.values(actor="actor-teach2",action="list",obj="object;teach2",size="73")
    @property
    def extra_teaching(self):
        return self.values(actor=None,obj="object-teach-optional",size="66")
    @property
    def untouched(self):
        return (self.values(actor="actor-final-a",obj="object;final-a",size="703"),
                self.values(actor="actor-final-z",obj="object-final-z",size="0"),
                self.values(actor=None,obj="object-final-missing",size="18"),
                self.values(actor="actor-final-bad",obj="object-final-bad",size="bad"),
                self.values(actor="actor-final-enum",action="rename",obj="object-final-enum",size="53"),
                self.values(actor="actor-final-list",action="list",obj="object-final-list",size="14"))
    def _row(self,i,v,category=None,*,accept=True,other_family=False,extra=False):
        raw=self.wire(v,other_family=other_family,extra=extra)
        return {"id":i,"raw":raw,"expected":{"outcome":"unique_match" if accept else "unknown_format",
               "captures":self.captures(v) if accept else None,"residual":"" if accept else raw},
                **({"category":category} if category else {})}
    def graph_documents(self,scope):
        target={"id":self.rule_id("parser"),"version":VERSION,"source":self.source,"capture_schema":VERSION}
        def doc(fmt,rows):return {"format":fmt,"scope":scope,"target":deepcopy(target),"scan_policy":deepcopy(SCAN),"cases":rows}
        training=[self._row("teach-a",self.teaching[0]),self._row("teach-b",self.teaching[1]),self._row("teach-optional",self.extra_teaching),
                  self._row("teach-other-family",self.values(obj="object-teach-negative",size="17"),accept=False,other_family=True)]
        held=[self._row("valid",self.blind[0],"positive"),self._row("zero",self.blind[1],"boundary"),
              self._row("optional",self.blind[2],"boundary"),
              self._row("family",self.values(obj="object-graph-held-foreign",size="57"),"negative",accept=False,other_family=True),
              self._row("duplicate",self.values(obj="object-graph-held-duplicate",size="82"),"negative",accept=False,extra=True)]
        blind=[self._row("new",self.values(actor="actor-graph-blind",obj="object;graph-blind",size="37"),"positive"),
               self._row("edge",self.values(actor=None,obj="object;graph-boundary",size="0"),"boundary"),
               self._row("unknown",self.values(obj="object-graph-blind-foreign",size="49"),"negative",accept=False,other_family=True)]
        return {"training":doc(TEACHING_FORMAT,training),"controls":doc(CONTROLS_FORMAT,held),"blind":doc(CONTROLS_FORMAT,blind)}
    @staticmethod
    def canonical_action(raw):return CANONICAL.get(INTERMEDIATE.get(raw),"rename")
    def canon(self,v):return (v[0],v[1],self.canonical_action(v[2]),v[3],v[4])
    def bind_chains(self,by_field):
        if self._chains or set(by_field)!=set(base.SEMANTICS):raise ValueError("learning.chain_binding")
        for field,steps in by_field.items():
            expected=["enum","enum"] if field=="action" else [base.OPERATIONS[base.SEMANTICS.index(field)]]
            if [s["operation"] for s in steps]!=expected:raise ValueError("learning.chain_binding")
            self._chains[field]={"catalog":catalog_pin(),"steps":deepcopy(steps)}
    def normalization_expected(self,v):
        expected=super().normalization_expected(self.canon(v))
        if expected["outcome"]=="normalized":
            if set(self._chains)!=set(base.SEMANTICS):raise ValueError("learning.chain_unbound")
            for field,data in expected["fields"].items():data["chain"]=deepcopy(self._chains[field])
        return expected
    def lineage(self,module):
        if set(self._chains)!=set(base.SEMANTICS):raise ValueError("learning.chain_unbound")
        data={}
        for role,field in ROLE_TO_FIELD.items():
            index=base.SEMANTICS.index(field);cap=self.keys[index]
            data[role]={"capture":cap,"path":"graph:kv/"+cap,"operation":base.OPERATIONS[index],"chain":deepcopy(self._chains[field])}
        data["module/"+base.MODULE_ID+"/bytes"]["module_definition"]=ref(module)
        return data
    def taxonomy_expected(self,v,module):return super().taxonomy_expected(self.canon(v),module)
    def taxonomy_controls(self,scope,pin,observe,module):
        training,frozen=super().taxonomy_controls(scope,pin,observe,module)
        # K04 independently verifies chain lineage against actual input, but
        # its stage projection (not the Rust event) omits the chain member.
        for row in frozen:
            for line in row["expected"].get("lineage",{}).values():line.pop("chain")
        return training,frozen
    def runtime_examples(self,scope,module):
        rows=[]
        for i,(name,cat,v) in enumerate(zip(("valid","zero","missing-actor","invalid-size","unmapped-action","wrong-class"),
                ("positive","boundary","negative","negative","negative","negative"),self.untouched)):
            n=self.normalization_expected(v)
            if n["outcome"]=="normalization_error":expected=n
            else:
                t=self.taxonomy_expected(v,module)
                if t["outcome"]=="classified":
                    expected={"outcome":"complete",**{k:t[k] for k in ("diagnostics","core","modules","lineage")}}
                elif v[1] is None:expected=base.error("taxonomy_error","normalization.actor.missing","taxonomy.missing_capability")
                else:expected=t
            expected["parser_captures"]=self.captures(v)
            rows.append({"id":"diverse-"+name,"category":cat,"raw":self.wire(v),"scope":scope,"source":self.source,
                         "observation_id":base._id(3200+i),"expected":expected})
        rows.append({"id":"diverse-other-family","category":"negative","raw":self.wire(self.values(obj="object-final-foreign",size="55"),other_family=True),
                     "scope":scope,"source":self.source,"observation_id":base._id(3208),
                     "expected":base.error("unknown_format","parser.no_match")})
        return rows

def semantic_expected(source,v):
    """Predeclare value/type/unit/roles before relation pins exist."""
    return base.Source.normalization_expected(source,source.canon(v))

def preregister(scope):
    s=PlainKV();_,sentinel=base.sentinel(s,scope)
    return {"format":"ares.synthetic.diverse_chain.manifest/1","profile":PROFILE,"scope":scope,"source":s.source,
            "contract":s.contract,"graph_limits":limits_dict(GRAPH_LIMITS),"graph":s.graph_documents(scope),
            "teaching":[list(v) for v in s.teaching],"owner_controls":[list(v) for v in s.blind],
            "untouched_runtime":[{"values":list(v),"expected_normalized":semantic_expected(s,v)} for v in s.untouched],
            "repeat":list(s.repeat),"semantic_fields":[dict(zip(("name","type","unit","meaning"),x))
                 for x in zip(base.SEMANTICS,base.TYPES,base.UNITS,base.MEANINGS)],
            "semantic_choices":base.SEMANTIC_CHOICES,"semantic_teaching":base.SEMANTIC_TEACHING,
            "scalar_controls":{t:base.scalar_controls(t) for t in sorted(set(base.TYPES))},
            "transform_controls":{op:base.transform_controls(op) for op in sorted(set(base.OPERATIONS)-{"enum"})},
            "enum_stages":[{"id":name,"contract":vocab_contract(name,m),"controls":enum_controls(m)} for name,m in LOOKUP_PAIRS],
            "primitive_catalog":catalog_pin(),"chain_policy":CHAIN_POLICY,"role_to_field":ROLE_TO_FIELD,
            "action_sequence":["source-to-intermediate","intermediate-to-canonical"],
            "module_controls":base.module_controls(scope),"class_goal":{"id":base.CLASS_ID,"alias":base.ALIAS,"action":"read","module":base.MODULE_ID},
            "structural_controls":sentinel,"expected_runtime":["complete","complete","taxonomy_error","normalization_error","normalization_error","taxonomy_error","unknown_format"]}
