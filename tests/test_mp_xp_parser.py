"""Owner authored ordered-KV XP output controls; native gate plus AST semantics.

No vendor compiler is simulated or claimed. Positive/rejected raw controls and
exact field provenance are specified before either executor is invoked.
"""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4
import unittest
import json

from ares_core.bundle_registry import BundleError,BundleRegistry
from ares_core.contracts import content_digest,digest_bytes
from ares_core.domains import RuleSet,baseline_rules,demo_scope,ref,parse,normalize
from ares_core.f07_pilot import RustRuntime,runtime_binary
from ares_core.mp_xp_export import MAPPING_FORMAT,PRODUCT_VERSION,compile_xp,build_candidate,XPPolicy,_mapped_projection
from ares_core.mp_xp_parser import ordered_kv_ascii_proof
from ares_core.siem_handoff import HandoffPolicy,_stage_projection
from test_mp_xp_export import evaluate_ast

SOURCE="synthetic.xp.kv"


def rules_and_mapping():
    data=baseline_rules().to_dict();p,n,t=[data[k][0] for k in ("parsers","normalizers","taxonomies")]
    p.update(id="xp.ordered.parser",source=SOURCE,max_bytes=85)
    p["captures"].append({"name":"port","key":"port","required":True})
    n.update(id="xp.ordered.norm",parser=ref(p));t["id"]="xp.ordered.tax"
    for f in n["fields"]:
        if f["name"]=="actor":f.update(operation="enum",mapping={"alice":"alice","guest":"guest"},required=True)
        elif f["name"]=="document":f.update(operation="enum",mapping={"doc":"doc","file":"file"})
    n["fields"].append({"name":"source_port","capture":"port","operation":"uint-port","unit":None,"mapping":{},"required":True})
    t["normalization"]=ref(n);rules=RuleSet.from_dict(data)
    def const(target,value):return {"target":target,"kind":"constant","required":True,"value":value}
    def norm(target,field,required=True):return {"target":target,"kind":"normalized","required":required,"field":field}
    fields=[norm("time","event_time"),const("event_src.title","fixture"),const("event_src.vendor","fixture"),
            {"target":"action","kind":"lookup","field":"action","mapping":{"read":"read","list":"access"},"required":True},
            const("object","file"),const("status","success"),const("event_src.category","File service"),const("importance","low"),
            const("id","ARES_Fixture_Ordered_KV_Event"),norm("src.port","source_port"),norm("datafield1","actor"),norm("datafield2","document")]
    mapping={"format":MAPPING_FORMAT,"product_version":PRODUCT_VERSION,"source_id":SOURCE,
             "parser":ref(p),"normalization":ref(n),"fields":sorted(fields,key=lambda x:x["target"])}
    return rules,mapping


def controls():
    rules,mapping=rules_and_mapping();p,n=mapping["parser"],mapping["normalization"];scope=demo_scope()
    examples=[];stage=[];target=[]
    def put(id,category,raw,expected,st,out,stage_category=None):
        examples.append({"id":id,"category":category,"raw":raw,"source":SOURCE,"scope":scope,
                         "observation_id":str(uuid4()),"expected":expected})
        sha=digest_bytes(raw.encode());stage.append({"id":id,"raw_sha256":sha,"category":stage_category or category,"expected":st})
        target.append({"id":id,"raw_sha256":sha,"expected":out})
    def accepted(id,cat,raw,utc,user,action,obj,size,port):
        values=(("event_time","timestamp","utc-timestamp","timestamp",None,utc),
                ("actor","user","enum","string",None,user),("action","op","enum","string",None,action),
                ("document","object","enum","string",None,obj),("size_bytes","bytes","uint-bytes","integer","bytes",size),
                ("source_port","port","uint-port","integer",None,port))
        fields={name:{"value":value,"type":typ,"unit":unit,"capture":capture,"path":"token:"+capture,"operation":op}
                for name,capture,op,typ,unit,value in values}
        st={"outcome":"normalized","diagnostics":[],"parser":p,"normalization":n,"fields":fields}
        full={"outcome":"complete","diagnostics":[],"core":{"class":"document.read","event_time":utc,"action":action,
                 "subject":user,"object":obj},"modules":[{"id":"document","version":"1.0.0","fields":{"size":size}}]}
        if action=="list":full={"outcome":"taxonomy_error","diagnostics":["taxonomy.no_class"]}
        out={"time":utc,"event_src.title":"fixture","event_src.vendor":"fixture","action":"read" if action=="read" else "access",
             "object":"file","status":"success","event_src.category":"File service","importance":"low","id":"ARES_Fixture_Ordered_KV_Event",
             "src.port":port,"datafield1":user,"datafield2":obj}
        put(id,cat,raw,full,st,out,"boundary" if action=="list" else None)
    def failed(id,raw,outcome,diag):
        st={"outcome":outcome,"diagnostics":[diag],"parser":p if outcome=="normalization_error" else None,
            "normalization":n if outcome=="normalization_error" else None,"fields":None}
        put(id,"negative",raw,{"outcome":outcome,"diagnostics":[diag]},st,None)
    normal="2026-03-10T11:15:00+01:00 user=alice op=read object=doc bytes=2048 port=443"
    edge="2024-02-29T00:00:00Z user=guest op=read object=file bytes=9007199254740991 port=65535"
    assert len(edge.encode())==85
    accepted("known","positive",normal,"2026-03-10T10:15:00Z","alice","read","doc",2048,443)
    accepted("byte-boundary","boundary",edge,"2024-02-29T00:00:00Z","guest","read","file",9007199254740991,65535)
    accepted("zero-boundary","boundary",normal.replace("2048","0").replace("443","0"),"2026-03-10T10:15:00Z","alice","read","doc",0,0)
    accepted("other-class","negative",normal.replace("op=read","op=list"),"2026-03-10T10:15:00Z","alice","list","doc",2048,443)
    for id,raw in [
        ("reordered",normal.replace("user=alice op=read","op=read user=alice")),
        ("duplicate",normal.replace("user=alice","user=alice user=alice")),
        ("double-space",normal.replace(" op=","  op=")),("tab",normal.replace(" op=","\top=")),
        ("leading-space"," "+normal),("trailing-space",normal+" "),
        ("unknown-extra",normal+" z=x"),("bad-value",normal.replace("user=alice","user=a=b")),
        ("bare-equals",normal.replace("2026-03-10","2026=03-10")),
        ("unicode-space",normal.replace(" op=","\u00a0op=")),
    ]:
        # Duplicate/extra can encounter the raw byte bound before parsing.
        if len(raw.encode())>85:failed(id,raw,"parser_error","parser.resource")
        else:failed(id,raw,"unknown_format","parser.no_match")
    failed("missing-optional",normal.replace(" user=alice",""),"normalization_error","normalization.actor.missing")
    failed("empty-optional",normal.replace("user=alice","user="),"normalization_error","normalization.actor.empty")
    failed("unicode-value",normal.replace("user=alice","user=é"),"normalization_error","normalization.actor.unknown_enum")
    failed("control-value",normal.replace("user=alice","user=\x01"),"normalization_error","normalization.actor.unknown_enum")
    failed("byte-overflow",edge+"0","parser_error","parser.resource")
    failed("port-overflow",edge.replace("65535","65536"),"normalization_error","normalization.source_port.range")
    failed("canonical-int",normal.replace("bytes=2048","bytes=02048"),"normalization_error","normalization.size_bytes.invalid")
    return rules,scope,examples,stage,mapping,target


class OrderedXPTests(unittest.TestCase):
    def test_owner_frozen_exact_candidate_and_proof(self):
        rules,scope,examples,stage,mapping,target=controls()
        p,n=[rules.to_dict()[k][0] for k in ("parsers","normalizers")]
        self.assertEqual(set(ordered_kv_ascii_proof(p,n)),{c["name"] for c in p["captures"]})
        formula=compile_xp(rules,mapping)
        self.assertEqual(formula,compile_xp(rules,mapping))
        self.assertTrue(formula.startswith("TEXT = '{$ares_raw=REST}'\nCOND = "))
        self.assertNotIn("KEYVALUE",formula);self.assertNotIn("regex(",formula)
        for ex,st,t in zip(examples,stage,target):
            with self.subTest(ex["id"]):
                self.assertEqual(_stage_projection(rules,ex),st["expected"])
                self.assertEqual(evaluate_ast(rules,mapping,ex["raw"]),t["expected"])
    def test_no_success_domain_proof_refused(self):
        rules,mapping=rules_and_mapping();d=rules.to_dict()
        for mutate in (
            lambda n:next(f for f in n["fields"] if f["name"]=="actor").update(operation="nonempty-string",mapping={}),
            lambda n:next(f for f in n["fields"] if f["name"]=="actor").update(required=False),
            lambda n:next(f for f in n["fields"] if f["name"]=="actor")["mapping"].update({"é":"alice"}),
        ):
            bad=deepcopy(d);mutate(bad["normalizers"][0]);bad["taxonomies"][0]["normalization"]=ref(bad["normalizers"][0])
            r=RuleSet.from_dict(bad);m=deepcopy(mapping);m["normalization"]=ref(bad["normalizers"][0])
            with self.assertRaisesRegex(BundleError,"xp.ordered_kv_ascii_proof"):compile_xp(r,m)
        # An arbitrary string capture would accept Unicode at a known event;
        # an ASCII filter cannot preserve that success domain.
        unconstrained=baseline_rules()
        parsed=parse(unconstrained,"2026-03-10T10:15:00Z user=é op=read object=doc bytes=1","synthetic.audit")
        self.assertEqual(normalize(unconstrained,parsed)["outcome"],"normalized")
    def test_differential_empty_missing_and_unicode_mutations(self):
        rules,_,examples,_,mapping,_=controls();base=examples[0]["raw"]
        rows=[base[:i]+c+base[i+1:] for i in range(0,len(base),3) for c in (" ","=","é","\t","\x01")]
        rows.extend(base[:i]+base[i+1:] for i in range(0,len(base),2))
        for raw in rows:
            st=_stage_projection(rules,{"raw":raw,"source":SOURCE})
            self.assertEqual(evaluate_ast(rules,mapping,raw),_mapped_projection(st,mapping["fields"]))
    def test_actual_native_gate_and_candidate_readback(self):
        binary=runtime_binary()
        if binary is None:self.skipTest("exact verified native Rust required")
        rules,scope,examples,stage,mapping,target=controls()
        with TemporaryDirectory() as tmp:
            db=Path(tmp)/"bundle.db";reg=BundleRegistry(db,RustRuntime(binary).gate)
            suite=reg.freeze_examples(scope,SOURCE,examples);pin=reg.admit(scope,SOURCE,rules,suite)
            owner=HandoffPolicy(scope,SOURCE,rules.digest,suite,content_digest(stage),"mp_siem",PRODUCT_VERSION,True)
            c=build_candidate(BundleRegistry(db,None,mode="read_export"),pin,XPPolicy(owner,content_digest(mapping),content_digest(target)),stage,mapping,target)
            self.assertEqual(c["manifest"]["status"],"candidate_unverified")
            self.assertFalse(c["manifest"]["sdk_verified"])
            self.assertEqual(c["capability_matrix"]["format"],"ares.mp-siem-xp-capabilities/1.1.0")
            self.assertEqual(c["manifest"]["capability_matrix_digest"],content_digest(c["capability_matrix"]))
            self.assertTrue(c["local_validation"]["admitted_full_chain_gate_passed"])
            self.assertEqual(len(c["sdk_replay_cases"]),len(examples))
            self.assertEqual([x["expected"] for x in c["sdk_replay_cases"]],[x["expected"] for x in target])


GRAPH_SOURCE="synthetic.xp.graph.kv"


def graph_rules_and_mapping():
    rules,mapping=rules_and_mapping();data=rules.to_dict();p,n,t=[data[k][0] for k in ("parsers","normalizers","taxonomies")]
    component={"format":"ares.parser.component/1.0.0","id":"xp.graph.ascii","version":"1.0.0","description":"Native printable ASCII envelope",
               "kind":"atom","matcher":{"kind":"ascii-class","ranges":[[32,126]],"min":1,"max":128}}
    p.update(format="ares.parser/1.1.0",id="xp.graph.kv.parser",source=GRAPH_SOURCE,codec="component-graph",max_bytes=128,
             execution_limits={"max_input_bytes":128,"max_components":4,"max_layers":2,"max_depth":8,"max_items":512,
                "max_value_bytes":65536,"max_component_visits":4,"max_work":65536,"max_trace_rows":16,"max_trace_bytes":65536},
             graph={"layers":[{"id":"root","source":{"kind":"raw"},"operation":{"kind":"component","component_ref":ref(component)}},
                              {"id":"kv","source":{"kind":"layer","layer":"root","pointer":""},
                               "operation":{"kind":"kv","separator":";","assignment":"=","quote":None}}],
                    "exports":[{"key":c["key"],"layer":"kv","pointer":"/"+c["key"]} for c in sorted(p["captures"],key=lambda c:c["key"])],
                    "selectors":[{"layer":"kv","pointer":"/family","value":"doc"}],"unmapped":"allow"})
    for f in n["fields"]:
        if f["name"] in ("actor","document"):f.update(operation="nonempty-string",mapping={})
    n.update(id="xp.graph.kv.norm",parser=ref(p));t.update(id="xp.graph.kv.tax",normalization=ref(n))
    data["parser_components"]=[component]
    rules=RuleSet.from_dict(data);mapping.update(source_id=GRAPH_SOURCE,parser=ref(p),normalization=ref(n))
    return rules,mapping


def graph_controls():
    rules,mapping=graph_rules_and_mapping();pr,nr=mapping["parser"],mapping["normalization"];scope=demo_scope()
    examples=[];stage=[];target=[]
    def put(id,category,raw,full,st,out,stage_category=None):
        examples.append({"id":id,"category":category,"raw":raw,"source":GRAPH_SOURCE,"scope":scope,
                         "observation_id":str(uuid4()),"expected":full})
        sha=digest_bytes(raw.encode());stage.append({"id":id,"raw_sha256":sha,"category":stage_category or category,"expected":st})
        target.append({"id":id,"raw_sha256":sha,"expected":out})
    def capture_facts(values):
        return {k:{"state":"present","path":"graph:kv/"+k,"value":values[k]} if k in values else {"state":"missing","path":"graph:kv/"+k}
                for k in ("timestamp","user","op","object","bytes","port")}
    def accepted(id,category,raw,values,utc,user,action,obj,size,port):
        specs=(("event_time","timestamp","utc-timestamp","timestamp",None,utc),
                ("actor","user","nonempty-string","string",None,user),("action","op","enum","string",None,action),
                ("document","object","nonempty-string","string",None,obj),("size_bytes","bytes","uint-bytes","integer","bytes",size),
                ("source_port","port","uint-port","integer",None,port))
        fields={name:{"value":value,"type":typ,"unit":unit,"capture":capture,"path":"graph:kv/"+capture,"operation":op}
                for name,capture,op,typ,unit,value in specs}
        lineage={}
        for role,f in (("core.class","action"),("core.action","action"),("core.event_time","event_time"),
                       ("core.subject","actor"),("core.object","document"),("module.size","size_bytes")):
            lineage[role]={k:fields[f][k] for k in ("capture","path","operation")}
        st={"outcome":"normalized","diagnostics":[],"parser":pr,"normalization":nr,"fields":fields}
        full={"outcome":"complete","diagnostics":[],"core":{"class":"document.read","event_time":utc,"action":action,
                "subject":user,"object":obj},"modules":[{"id":"document","version":"1.0.0","fields":{"size":size}}],
                "lineage":lineage,"parser_captures":capture_facts(values)}
        if action=="list":full={"outcome":"taxonomy_error","diagnostics":["taxonomy.no_class"],"parser_captures":capture_facts(values)}
        out={"time":utc,"event_src.title":"fixture","event_src.vendor":"fixture","action":"read" if action=="read" else "access",
             "object":"file","status":"success","event_src.category":"File service","importance":"low","id":"ARES_Fixture_Ordered_KV_Event",
             "src.port":port,"datafield1":user,"datafield2":obj}
        put(id,category,raw,full,st,out,"boundary" if action=="list" else None)
    def failed(id,raw,outcome,diag,values=None):
        full={"outcome":outcome,"diagnostics":[diag]}
        if values is not None:full["parser_captures"]=capture_facts(values)
        st={"outcome":outcome,"diagnostics":[diag],"parser":pr if values is not None else None,
            "normalization":nr if values is not None else None,"fields":None}
        put(id,"negative",raw,full,st,None)
    base={"timestamp":"2026-03-10T11:15:00+01:00","user":"Alice Smith","op":"read","object":"report A","bytes":"2048","port":"443"}
    normal="family=doc;"+";".join(k+"="+v for k,v in base.items())+";extra=free"
    accepted("graph-known","positive",normal,base,"2026-03-10T10:15:00Z","Alice Smith","read","report A",2048,443)
    edge={"timestamp":"2024-02-29T00:00:00Z","user":"guest","op":"read","object":"file","bytes":"0","port":"65535"}
    # Independent reorder and two distinct unknown keys with case preserved.
    reordered="x=1;X=2;"+";".join(k+"="+edge[k] for k in reversed(tuple(edge)))+";family=doc"
    bound=reordered+";padding="+"z"*(128-len(reordered+";padding="))
    assert len(bound.encode())==128
    accepted("graph-reordered-bound","boundary",bound,edge,"2024-02-29T00:00:00Z","guest","read","file",0,65535)
    other={**base,"op":"list"}
    accepted("graph-other-class","negative",normal.replace("op=read","op=list"),other,
             "2026-03-10T10:15:00Z","Alice Smith","list","report A",2048,443)
    for id,raw in (
        ("graph-duplicate-known",normal+";user=x"),("graph-duplicate-unknown",normal+";extra=x"),
        ("graph-unknown-selector",normal.replace("family=doc","family=other")),
        ("graph-double-separator",normal.replace(";op=",";;op=")),("graph-leading-separator",";"+normal),
        ("graph-trailing-separator",normal+";"),("graph-key-space",normal.replace("extra=","ex tra=")),
        ("graph-key-empty",normal.replace("extra=","=")),("graph-extra-assignment",normal.replace("extra=free","extra=a=b")),
        ("graph-escape",normal.replace("extra=free","extra=\\x")),("graph-unicode",normal.replace("Alice","Élice")),
        ("graph-missing-selector",normal.replace("family=doc;","")),
        ("graph-missing-required",normal.replace(";port=443","")),
    ):
        assert len(raw.encode())<=128,(id,len(raw.encode()))
        failed(id,raw,"unknown_format","parser.no_match")
    failed("graph-byte-over",bound+"x","parser_error","parser.resource")
    empty={**base,"user":""}
    failed("graph-empty",normal.replace("Alice Smith",""),"normalization_error","normalization.actor.empty",empty)
    missing={k:v for k,v in base.items() if k!="user"}
    failed("graph-missing-optional",normal.replace("user=Alice Smith;",""),"normalization_error","normalization.actor.missing",missing)
    failed("graph-port-range",normal.replace("port=443","port=65536"),"normalization_error","normalization.source_port.range",{**base,"port":"65536"})
    return rules,scope,examples,stage,mapping,target


class GraphKVXPTests(unittest.TestCase):
    def test_independent_graph_stage_and_target_controls(self):
        from ares_core.mp_xp_parser import graph_kv_proof
        rules,scope,examples,stage,mapping,target=graph_controls()
        d=rules.to_dict();proof=graph_kv_proof(d["parsers"][0],d["parser_components"])
        self.assertTrue(all(d["parsers"][0]["execution_limits"][k]>=v for k,v in proof["bounds"].items()))
        formula=compile_xp(rules,mapping)
        for token in ("split(","unique("," map "," filter ","join("):self.assertIn(token,formula)
        for token in ("keyvalue(","KEYVALUE","regex(","match(","submessage("):self.assertNotIn(token,formula)
        for ex,st,t in zip(examples,stage,target):
            with self.subTest(ex["id"]):
                self.assertEqual(_stage_projection(rules,ex),st["expected"])
                self.assertEqual(evaluate_ast(rules,mapping,ex["raw"]),t["expected"])
    def test_resource_and_shape_proof_refused(self):
        rules,mapping=graph_rules_and_mapping();data=rules.to_dict()
        for mutate,code in (
            (lambda p:p["execution_limits"].update(max_work=100), "xp.graph_resource_proof"),
            (lambda p:p["graph"]["layers"][1]["operation"].update(quote='"'),"xp.graph_kv_codec"),
            (lambda p:p["graph"]["layers"][1].update(operation={"kind":"json","root":"object"}),"xp.graph_json_root"),
            (lambda p:p["graph"]["selectors"][0].update(value=True),"xp.graph_selector"),
            (lambda p:p["graph"]["exports"][0].update(pointer="/a/b"),"xp.graph_pointer"),
        ):
            bad=deepcopy(data);p=bad["parsers"][0];n=bad["normalizers"][0];mutate(p);n["parser"]=ref(p);bad["taxonomies"][0]["normalization"]=ref(n)
            m=deepcopy(mapping);m.update(parser=ref(p),normalization=ref(n))
            with self.assertRaisesRegex(BundleError,code):compile_xp(RuleSet.from_dict(bad),m)
        # Native lookups cannot be approximated by a target vendor first-match.
        other=deepcopy(data["parsers"][0]);other["id"]="xp.graph.peer"
        bad=deepcopy(data);bad["parsers"].append(other)
        with self.assertRaisesRegex(BundleError,"xp.parser_ambiguity"):compile_xp(RuleSet.from_dict(bad),mapping)
    def test_differential_pair_mutations(self):
        rules,_,examples,_,mapping,_=graph_controls();raw=examples[0]["raw"]
        variations=[raw[:i]+ch+raw[i+1:] for i in range(0,len(raw),4) for ch in (";","="," ","\\","é")]
        variations.extend(raw[:i]+raw[i+1:] for i in range(0,len(raw),3))
        for body in variations:
            st=_stage_projection(rules,{"raw":body,"source":GRAPH_SOURCE})
            self.assertEqual(evaluate_ast(rules,mapping,body),_mapped_projection(st,mapping["fields"]))
    def test_actual_native_gate_and_exact_graph_closure_handoff(self):
        from ares_core.siem_handoff import build_siem_handoff
        binary=runtime_binary()
        if binary is None:self.skipTest("new exact native Rust required")
        rules,scope,examples,stage,mapping,target=graph_controls()
        with TemporaryDirectory() as temp:
            db=Path(temp)/"bundles.db";reg=BundleRegistry(db,RustRuntime(binary).gate)
            suite=reg.freeze_examples(scope,GRAPH_SOURCE,examples);pin=reg.admit(scope,GRAPH_SOURCE,rules,suite)
            owner=HandoffPolicy(scope,GRAPH_SOURCE,rules.digest,suite,content_digest(stage),"mp_siem",PRODUCT_VERSION,True)
            reader=BundleRegistry(db,None,mode="read_export")
            h=build_siem_handoff(reader,pin,owner,stage)
            self.assertEqual(h["source_normalization_rules"]["parser_components"],rules.to_dict()["parser_components"])
            c=build_candidate(reader,pin,XPPolicy(owner,content_digest(mapping),content_digest(target)),stage,mapping,target)
            self.assertTrue(c["local_validation"]["admitted_full_chain_gate_passed"])
            self.assertFalse(c["manifest"]["sdk_verified"])
            self.assertEqual([t["expected"] for t in c["sdk_replay_cases"]],[t["expected"] for t in target])


JSON_SOURCE="synthetic.xp.graph.json"

def json_rules_and_mapping():
    rules,mapping=graph_rules_and_mapping();data=rules.to_dict()
    p,n,t=[data[k][0] for k in ("parsers","normalizers","taxonomies")];component=data["parser_components"][0]
    digits=[[48,57]]
    time_ranges=[[43,43],[45,45],[48,57],[58,58],[84,84],[90,90]]
    text_ranges=[[32,32],[45,45],[48,57],[65,90],[95,95],[97,122]]
    specs=(("timestamp",time_ranges,1,25),("user",text_ranges,0,20),("op",[[97,122]],1,8),
           ("object",text_ranges,1,20),("bytes",digits,1,16),("port",digits,1,6))
    items=[]
    for i,(key,ranges,minimum,maximum) in enumerate(specs):
        before=('{"family":"doc","' if i==0 else '","')+key+'":"'
        items.extend([{"op":"literal","value":before},{"op":"repeat","min":minimum,"max":maximum,"node":{"op":"class","ranges":ranges}}])
    items.append({"op":"literal","value":'"}'})
    component.update(id="xp.graph.json.grammar",description="Exact flat JSON string object grammar",
                     matcher={"kind":"regular","expression":{"op":"seq","items":items}})
    p.update(id="xp.graph.json.parser",source=JSON_SOURCE,max_bytes=256)
    p["execution_limits"].update(max_input_bytes=256,max_items=4096,max_work=200000)
    p["graph"]["layers"][0]["operation"]["component_ref"]=ref(component)
    p["graph"]["layers"][1].update(id="json",operation={"kind":"json","root":"object"})
    for row in p["graph"]["exports"]+p["graph"]["selectors"]:row["layer"]="json"
    n.update(id="xp.graph.json.norm",parser=ref(p));t.update(id="xp.graph.json.tax",normalization=ref(n))
    rules=RuleSet.from_dict(data);mapping.update(source_id=JSON_SOURCE,parser=ref(p),normalization=ref(n))
    return rules,mapping

def json_controls():
    rules,mapping=json_rules_and_mapping();pr,nr=mapping["parser"],mapping["normalization"];scope=demo_scope()
    examples=[];stage=[];target=[]
    def raw(values):return json.dumps({"family":"doc",**values},ensure_ascii=False,separators=(",",":"))
    def capture_facts(values):
        return {k:{"state":"present","path":"graph:json/"+k,"value":values[k]}for k in ("timestamp","user","op","object","bytes","port")}
    def put(id,category,body,full,st,out,stage_category=None):
        examples.append({"id":id,"category":category,"raw":body,"source":JSON_SOURCE,"scope":scope,
                         "observation_id":str(uuid4()),"expected":full})
        sha=digest_bytes(body.encode());stage.append({"id":id,"raw_sha256":sha,"category":stage_category or category,"expected":st})
        target.append({"id":id,"raw_sha256":sha,"expected":out})
    def accepted(id,category,values,utc,user,action,obj,size,port):
        specs=(("event_time","timestamp","utc-timestamp","timestamp",None,utc),
                ("actor","user","nonempty-string","string",None,user),("action","op","enum","string",None,action),
                ("document","object","nonempty-string","string",None,obj),("size_bytes","bytes","uint-bytes","integer","bytes",size),
                ("source_port","port","uint-port","integer",None,port))
        fields={name:{"value":value,"type":typ,"unit":unit,"capture":capture,"path":"graph:json/"+capture,"operation":op}
                for name,capture,op,typ,unit,value in specs}
        lineage={role:{k:fields[f][k] for k in ("capture","path","operation")} for role,f in
                 (("core.class","action"),("core.action","action"),("core.event_time","event_time"),
                  ("core.subject","actor"),("core.object","document"),("module.size","size_bytes"))}
        st={"outcome":"normalized","diagnostics":[],"parser":pr,"normalization":nr,"fields":fields}
        full={"outcome":"complete","diagnostics":[],"core":{"class":"document.read","event_time":utc,"action":action,
                "subject":user,"object":obj},"modules":[{"id":"document","version":"1.0.0","fields":{"size":size}}],
                "lineage":lineage,"parser_captures":capture_facts(values)}
        if action=="list":full={"outcome":"taxonomy_error","diagnostics":["taxonomy.no_class"],"parser_captures":capture_facts(values)}
        out={"time":utc,"event_src.title":"fixture","event_src.vendor":"fixture","action":"read"if action=="read" else "access",
             "object":"file","status":"success","event_src.category":"File service","importance":"low",
             "id":"ARES_Fixture_Ordered_KV_Event","src.port":port,"datafield1":user,"datafield2":obj}
        put(id,category,raw(values),full,st,out,"boundary"if action=="list"else None)
    def failed(id,body,outcome,diag,values=None):
        full={"outcome":outcome,"diagnostics":[diag]}
        if values is not None:full["parser_captures"]=capture_facts(values)
        st={"outcome":outcome,"diagnostics":[diag],"parser":pr if values is not None else None,
            "normalization":nr if values is not None else None,"fields":None}
        put(id,"negative",body,full,st,None)
    base={"timestamp":"2026-03-10T11:15:00+01:00","user":"Alice Smith","op":"read","object":"report A","bytes":"2048","port":"443"}
    accepted("json-known","positive",base,"2026-03-10T10:15:00Z","Alice Smith","read","report A",2048,443)
    edge={**base,"user":"A"*20,"object":"B"*20,"bytes":"9007199254740991","port":"65535"}
    accepted("json-class-bound","boundary",edge,"2026-03-10T10:15:00Z","A"*20,"read","B"*20,9007199254740991,65535)
    accepted("json-zero","boundary",{**base,"bytes":"0","port":"0"},"2026-03-10T10:15:00Z","Alice Smith","read","report A",0,0)
    accepted("json-other-class","negative",{**base,"op":"list"},"2026-03-10T10:15:00Z","Alice Smith","list","report A",2048,443)
    body=raw(base)
    for id,bad in (
        ("json-reorder",json.dumps({"family":"doc",**dict(reversed(list(base.items())))},separators=(",",":"))),
        ("json-extra",body[:-1]+',"extra":"x"}'),("json-duplicate",body[:-1]+',"user":"x"}'),
        ("json-escaped-body",body.replace("Alice Smith","Alice\\u0020Smith")),("json-extra-whitespace",body.replace('","user"','", "user"')),
        ("json-numeric",body.replace('"443"','443')),("json-bool",body.replace('"443"','true')),("json-null",body.replace('"443"','null')),
        ("json-nested",body.replace('"443"','{"port":443}')),("json-unicode",body.replace("Alice","Élice")),
        ("json-too-long",body.replace("Alice Smith","A"*21)),("json-bad-selector",body.replace('"doc"','"other"',1)),
        ("json-missing",body.replace(',"user":"Alice Smith"','')),("json-trailing",body+" "),
        ("json-unescaped-control",body.replace("Alice","A\x01")),("json-invalid-suffix",body[:-1]+"]"),
    ):failed(id,bad,"unknown_format","parser.no_match")
    failed("json-raw-resource",body+" "*257,"parser_error","parser.resource")
    empty={**base,"user":""};failed("json-empty",raw(empty),"normalization_error","normalization.actor.empty",empty)
    port={**base,"port":"65536"};failed("json-port-range",raw(port),"normalization_error","normalization.source_port.range",port)
    invalid={**base,"timestamp":"2026-02-29T10:15:00Z"}
    failed("json-date-invalid",raw(invalid),"normalization_error","normalization.event_time.invalid",invalid)
    return rules,scope,examples,stage,mapping,target


class GraphJSONXPTests(unittest.TestCase):
    def test_proven_flat_json_native_grammar_and_candidate(self):
        from ares_core.mp_xp_parser import graph_json_proof
        rules,scope,examples,stage,mapping,target=json_controls()
        d=rules.to_dict();proof=graph_json_proof(d["parsers"][0],d["parser_components"])
        self.assertEqual(len(proof["markers"]),6)
        self.assertTrue(all(d["parsers"][0]["execution_limits"][k]>=v for k,v in proof["bounds"].items()))
        formula=compile_xp(rules,mapping)
        self.assertTrue(formula.startswith("TEXT = '{$ares_raw=REST}'\nCOND = "))
        self.assertNotIn("json(",formula);self.assertNotIn("JSON =",formula);self.assertNotIn("regex(",formula)
        for ex,st,t in zip(examples,stage,target):
            with self.subTest(ex["id"]):
                self.assertEqual(_stage_projection(rules,ex),st["expected"])
                self.assertEqual(evaluate_ast(rules,mapping,ex["raw"]),t["expected"])
    def test_non_provable_json_grammars_refused(self):
        rules,mapping=json_rules_and_mapping();data=rules.to_dict()
        for change,code in (
            (lambda p,d:p["execution_limits"].update(max_work=100),"xp.graph_resource_proof"),
            (lambda p,d:d["matcher"]["expression"]["items"][1]["node"].update(ranges=[[34,34]]),"xp.graph_json_class"),
            (lambda p,d:d["matcher"]["expression"]["items"][0].update(value='{"family":"doc","family":"'),"xp.graph_json_skeleton"),
            (lambda p,d:d["matcher"]["expression"]["items"][0].update(value='{"family":"doc","timestamp":"prefix'),"xp.graph_json_grammar"),
            (lambda p,d:d["matcher"].update(kind="ascii-class",ranges=[[32,126]],min=1,max=256),"xp.graph_json_root"),
        ):
            bad=deepcopy(data);p=bad["parsers"][0];definition=bad["parser_components"][0]
            change(p,definition)
            if definition["matcher"]["kind"]=="ascii-class":definition["matcher"].pop("expression")
            p["graph"]["layers"][0]["operation"]["component_ref"]=ref(definition);n=bad["normalizers"][0];n["parser"]=ref(p);bad["taxonomies"][0]["normalization"]=ref(n)
            m=deepcopy(mapping);m.update(parser=ref(p),normalization=ref(n))
            with self.assertRaisesRegex(BundleError,code):compile_xp(RuleSet.from_dict(bad),m)
    def test_differential_fixed_json_raw_mutations(self):
        rules,_,examples,_,mapping,_=json_controls();raw=examples[0]["raw"]
        variations=[raw[:i]+ch+raw[i+1:] for i in range(0,len(raw),6) for ch in ('"',"\\","é"," ","}","0")]
        variations.extend(raw[:i]+raw[i+1:] for i in range(0,len(raw),4))
        for body in variations:
            st=_stage_projection(rules,{"raw":body,"source":JSON_SOURCE})
            self.assertEqual(evaluate_ast(rules,mapping,body),_mapped_projection(st,mapping["fields"]))

    def test_actual_native_json_graph_admission_and_candidate(self):
        binary=runtime_binary()
        if binary is None:self.skipTest("exact verified Rust runtime required")
        rules,scope,examples,stage,mapping,target=json_controls()
        with TemporaryDirectory() as tmp:
            db=Path(tmp)/"bundle.db";reg=BundleRegistry(db,RustRuntime(binary).gate)
            suite=reg.freeze_examples(scope,JSON_SOURCE,examples);pin=reg.admit(scope,JSON_SOURCE,rules,suite)
            owner=HandoffPolicy(scope,JSON_SOURCE,rules.digest,suite,content_digest(stage),"mp_siem",PRODUCT_VERSION,True)
            c=build_candidate(BundleRegistry(db,None,mode="read_export"),pin,XPPolicy(owner,content_digest(mapping),content_digest(target)),stage,mapping,target)
            self.assertTrue(c["local_validation"]["admitted_full_chain_gate_passed"])
            self.assertEqual(c["manifest"]["status"],"candidate_unverified")
            self.assertEqual([r["expected"]for r in c["sdk_replay_cases"]],[r["expected"]for r in target])

class GraphResourceProofTests(unittest.TestCase):
    def test_actual_native_success_envelopes_within_static_bounds(self):
        from ares_core.compiler import compile_parser_preview
        from ares_core.mp_xp_parser import graph_kv_proof,graph_json_proof
        binary=runtime_binary()
        if binary is None:self.skipTest("exact verified Rust runtime required")
        rt=RustRuntime(binary)
        for fixture,prove in ((graph_controls,graph_kv_proof),(json_controls,graph_json_proof)):
            rules,_,examples,_,_,_=fixture();d=rules.to_dict();p=d["parsers"][0];components=d["parser_components"]
            bound=prove(p,components)["bounds"];preview=compile_parser_preview([p],parser_components=components)
            rows=rt._call("inspect-graph",preview,[{k:e[k] for k in ("raw","source","scope","observation_id")}for e in examples])
            for row in rows:
                if row["outcome"]=="unique_match":
                    for metric,count in row["resource_usage"].items():
                        with self.subTest(codec=p["graph"]["layers"][1]["operation"]["kind"],metric=metric):
                            self.assertLessEqual(count,bound["max_"+metric])
            self.assertTrue(any(r["outcome"]=="unique_match" for r in rows))


if __name__=="__main__":unittest.main()


class CombinedXPBoundaryTests(unittest.TestCase):
    def test_legacy_matrix_immutable_extended_parser_matrix_versioned(self):
        from ares_core.mp_xp_export import capability_matrix
        self.assertEqual(content_digest(capability_matrix()),"17f895ee92ec117efd11dedd7d8fed0439525c6bb91adc07169e9fbd293833dd")
        profiles=capability_matrix(parser_profiles=True)
        self.assertEqual(profiles["format"],"ares.mp-siem-xp-capabilities/1.1.0")
        rows={r["native"]:r["status"] for r in profiles["rows"]}
        for key in ("ordered-kv/ASCII-success-subset","parser graph/ASCII-root unquoted KV","parser graph/fixed-flat JSON string grammar"):
            self.assertEqual(rows[key],"candidate_unverified")
        self.assertEqual(rows["ordered-kv/general"],"blocked")
        self.assertEqual(rows["parser graph/general or JSON nested layers"],"blocked")
    def test_class_filter_not_implicitly_extended_to_nonliteral_codecs(self):
        from ares_core.mp_xp_export import MAPPING_FORMAT_EXTENDED
        for factory in (rules_and_mapping,graph_rules_and_mapping,json_rules_and_mapping):
            with self.subTest(factory.__name__):
                rules,mapping=factory();t=rules.to_dict()["taxonomies"][0]
                mapping.update(format=MAPPING_FORMAT_EXTENDED,class_filter={"taxonomy":ref(t),"class_id":t["class_id"],"class_version":t["class_version"]})
                with self.assertRaisesRegex(BundleError,"xp.class_filter"):compile_xp(rules,mapping)
