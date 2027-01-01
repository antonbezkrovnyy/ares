"""Recovery independent synthetic native primitive cases; actual Rust gate if supplied."""
import json
from copy import deepcopy
from uuid import uuid4
import unittest
from ares_core.compiler import compile_bundle, validate_bundle_examples, EXTENDED_NORMALIZATION
from ares_core.domains.examples import demo_rules,demo_scope
from ares_core.domains.rules import DomainError, RuleSet, TYPES, ref
from ares_core.f07_pilot import RustRuntime,runtime_binary
from ares_core.normalization_primitives import *
from ares_core.normalization_chain_preview import ChainPreview
from ares_core.llm_provider import response_schema
from ares_core.downstream_inspection import inspection_tools
import test_normalization_knowledge as h

MISSING=object()
BASE={"kind":"document_access","timestamp":"2026-03-10T11:15:00+01:00","user":"demo-7",
      "op":"read","object":"doc-12","bytes":"2048","port":"443","count":"7"}
NORMAL={"timestamp":"2026-03-10T10:15:00Z","op":"read","object":"doc-12","bytes":2048,"port":443,"count":7}
CASES={
"nonempty-string":[("positive","a","a",None),("boundary"," "," ",None),("negative","",None,"empty"),("negative",False,None,"type"),("negative",None,None,"null"),("negative",MISSING,None,"missing")],
"utc-timestamp":[("positive","2026-03-10T11:15:00+01:00","2026-03-10T10:15:00Z",None),("boundary","0001-01-01T00:00:00Z","0001-01-01T00:00:00Z",None),
                 ("negative","2026-03-10T10:15:00",None,"timestamp_context_or_format"),("negative","2026-03-10T10:15:00-00:00",None,"timestamp_context_or_format"),
                 ("negative","2026-02-29T10:15:00Z",None,"invalid"),("negative","2026-03-10T10:15:00+00:60",None,"invalid"),("negative",MISSING,None,"missing")],
"syslog-year-timestamp":[("positive","Mar 10 2026 11:15:00","2026-03-10T10:15:00Z",None),("boundary","Feb 29 2000 01:00:00","2000-02-29T00:00:00Z",None),
                         ("negative","Mar 10 11:15:00",None,"timestamp_context_or_format"),("negative","Feb 29 2026 01:00:00",None,"invalid"),
                         ("negative","Jan 1 0001 00:00:00",None,"invalid"),("negative",MISSING,None,"missing")],
"uint-bytes":[("positive","64",64,None),("boundary","9007199254740991",9007199254740991,None),("boundary","0",0,None),("negative","9007199254740992",None,"range"),
              ("negative","-1",None,"range"),("negative","01",None,"invalid"),("negative","12x",None,"invalid"),("negative",0,None,"type"),("negative",None,None,"null"),
              ("negative","",None,"empty"),("negative",MISSING,None,"missing")],
"uint-port":[("positive","443",443,None),("boundary","65535",65535,None),("boundary","0",0,None),("negative","65536",None,"range"),
             ("negative","443/tcp",None,"invalid"),("negative","-1",None,"range"),("negative",MISSING,None,"missing")],
"uint-count":[("positive","10",10,None),("boundary","9007199254740991",9007199254740991,None),("boundary","0",0,None),("negative","9007199254740992",None,"range"),
              ("negative","1.0",None,"invalid"),("negative","١",None,"invalid"),("negative",MISSING,None,"missing")],
"enum":[("positive","read","read",None),("boundary","READ","read",None),("negative","Read",None,"unknown_enum"),
        ("negative","unknown",None,"unknown_enum"),("negative",None,None,"null"),("negative",MISSING,None,"missing")]}
KEYS={"nonempty-string":"object","utc-timestamp":"timestamp","syslog-year-timestamp":"timestamp","uint-bytes":"bytes","uint-port":"port","uint-count":"count","enum":"op"}

def fixture(local):
    d=demo_rules().to_dict();p,n,t=[d[k][0] for k in ("parsers","normalizers","taxonomies")]
    p["captures"]=[{"name":k,"key":k,"required":False} for k in BASE if k!="kind"];n["parser"]=ref(p)
    if local:n["fields"][0].update(operation="syslog-year-timestamp",mapping={"offset":"+01:00"})
    n["fields"][2]["mapping"]["READ"]="read"
    for name,op in (("port","uint-port"),("count","uint-count")):
        n["fields"].append({"name":name,"capture":name,"operation":op,"required":True,"unit":None,"mapping":{}})
        t["module"]["fields"].append({"name":name,"field":name,"type":"integer","unit":None,"required":True})
    t["normalization"]=ref(n);return RuleSet.from_dict(d)

def expected(v):return {"outcome":"complete","diagnostics":[],"core":{"class":"document.read","event_time":v["timestamp"],"action":v["op"],"subject":"demo-7","object":v["object"]},
                        "modules":[{"id":"document","version":"1.0.0","fields":{"size":v["bytes"],"port":v["port"],"count":v["count"]}}]}

def controls(local):
    rules=fixture(local);d=rules.to_dict();fields={f["capture"]:f["name"] for f in d["normalizers"][0]["fields"]}
    base={**BASE,"timestamp":"Mar 10 2026 11:15:00"} if local else BASE;rows=[]
    def add(name,category,raw,want):rows.append({"id":name,"category":category,"raw":json.dumps(raw,ensure_ascii=False),
         "source":d["parsers"][0]["source"],"scope":demo_scope(),"observation_id":str(uuid4()),"expected":want})
    add("positive","positive",base,expected(NORMAL))
    for op in ("syslog-year-timestamp",) if local else tuple(o for o in OPERATIONS if o!="syslog-year-timestamp"):
        k=KEYS[op]
        for i,(category,value,want,reason) in enumerate(CASES[op]):
            raw=deepcopy(base)
            if value is MISSING:raw.pop(k)
            else:raw[k]=value
            out=expected({**NORMAL,k:want}) if reason is None else {"outcome":"normalization_error","diagnostics":["normalization."+fields[k]+"."+reason]}
            add(op+"."+str(i),category,raw,out)
    add("parser-negative","negative",{**base,"kind":"unknown"},{"outcome":"unknown_format","diagnostics":["parser.no_match"]})
    add("taxonomy-negative","negative",{**base,"op":"list"},{"outcome":"taxonomy_error","diagnostics":["taxonomy.no_class"]})
    return rules,rows

class PrimitiveTests(unittest.TestCase):
    def test_manifest_preview_and_schemas(self):
        self.assertEqual(set(CASES),set(OPERATIONS));self.assertEqual(TYPES,OUTPUT_TYPES)
        self.assertEqual(EXTENDED_NORMALIZATION,EXTENDED_OPERATIONS)
        self.assertEqual(next(row for row in inspection_tools("normalization") if row[0]=="operation_preview")[2]["operation"]["enum"],list(OPERATIONS))
        self.assertTrue(all(primitive(op)["targets"]["mp_siem_xp_28.0"]["status"]=="blocked_unverified" for op in OPERATIONS))
        def enums(x):
            if isinstance(x,dict):
                if "enum" in x:yield x["enum"]
                for v in x.values():yield from enums(v)
            elif isinstance(x,list):
                for v in x:yield from enums(v)
        self.assertTrue(any(set(e)==set(OPERATIONS) for e in enums(response_schema("normalization"))))
        for op,rows in CASES.items():
            mapping={"offset":"+01:00"} if op=="syslog-year-timestamp" else {"read":"read","READ":"read","list":"list"} if op=="enum" else {}
            for _,v,want,reason in rows:
                got=native_preview(op,mapping,{"state":"missing"} if v is MISSING else {"state":"present","value":v})
                self.assertEqual((got["value"],got["reason"]),(want,reason))
        with self.assertRaisesRegex(DomainError,"unsupported_transform"):native_preview("shell",{},{"state":"present","value":"x"})
    def test_same_frozen_controls_python_and_verified_rust(self):
        binary=runtime_binary()
        if binary is None:self.skipTest("verified native required")
        for local in (False,True):
            rules,examples=controls(local);bundle=compile_bundle(rules,examples)
            self.assertTrue(validate_bundle_examples(bundle,examples)["passed"])
            self.assertTrue(RustRuntime(binary).gate(bundle,examples)["passed"])

class ChainTests(unittest.TestCase):
    setUp=h.NormalizationRecoveryTests.setUp;bootstrap=h.NormalizationRecoveryTests.bootstrap;gate=h.NormalizationRecoveryTests.gate
    asset=h.NormalizationRecoveryTests.asset;prepare=h.NormalizationRecoveryTests.prepare
    def test_exact_preview_type_limits_and_reauthorization(self):
        self.prepare();string,enum,integer=[self.transforms[op] for op in ("nonempty-string","enum","uint-bytes")]
        policy={"max_steps":3,"max_intermediate_utf8_bytes":8}
        chain=ChainPreview(self.scope,[string,enum],policy,self.writer.read)
        r=chain.preview({"state":"present","value":"read"});self.assertEqual((r["outcome"],r["value"]),("accepted","read"))
        self.assertEqual(r["lineage"][1]["dictionary"],self.lookup)
        self.assertEqual(chain.preview({"state":"present","value":"unknown"})["failed_step"],1)
        self.assertEqual(chain.preview({"state":"missing"})["reason"],"missing")
        with self.assertRaisesRegex(DomainError,"chain_type_mismatch"):ChainPreview(self.scope,[integer,string],policy,self.writer.read)
        with self.assertRaisesRegex(DomainError,"chain_resource"):chain.preview({"state":"present","value":"x"*9})
        self.k._policy=lambda actor,action,target:not(action=="content.read" and target==self.lookup)
        with self.assertRaises(ValueError):chain.preview({"state":"present","value":"read"})

if __name__=="__main__":unittest.main()
