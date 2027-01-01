"""Owner-frozen structural controls for the recovered graph kernel."""
import unittest
from copy import deepcopy
from dataclasses import asdict

from ares_core.domains.rules import ref, DomainError
from ares_core.domains.parser_graph import (
    GraphLimits, ComponentSet, GraphProgram, graph_program, graph_dispatch_plan, COMPONENT_FORMAT)


LIMITS=GraphLimits(max_input_bytes=4096,max_components=16,max_layers=8,max_depth=12,max_items=512,
    max_value_bytes=65536,max_component_visits=64,max_work=65536,max_trace_rows=64,max_trace_bytes=65536)

def definition(id,kind,**data):
    return {"format":COMPONENT_FORMAT,"id":id,"version":"1.0.0","description":id,"kind":kind,**data}

def fixture():
    lit=definition("prefix","literal",values=["IN#","IN:","IN|"])
    atom=definition("payload","atom",matcher={"kind":"text"})
    frame=definition("frame","composite",expression={"kind":"sequence","parts":[
        {"id":"prefix","component_ref":ref(lit),"take":{"kind":"literal"}},
        {"id":"payload","component_ref":ref(atom),"take":{"kind":"rest"}}]})
    defs=sorted((lit,atom,frame),key=lambda d:d["id"])
    rule={"format":"ares.parser/1.1.0","id":"invoice.graph","version":"1.0.0","source":"demo","capture_schema":"1.0.0",
          "codec":"component-graph","max_bytes":4096,"discriminators":{},"execution_limits":asdict(LIMITS),
          "captures":[{"name":"item","key":"item","required":True},{"name":"count","key":"count","required":True},
                      {"name":"size","key":"size","required":False}],
          "graph":{"layers":[
            {"id":"frame","source":{"kind":"raw"},"operation":{"kind":"component","component_ref":ref(frame)}},
            {"id":"json","source":{"kind":"layer","layer":"frame","pointer":"/payload"},"operation":{"kind":"json","root":"object"}},
            {"id":"csv","source":{"kind":"layer","layer":"json","pointer":"/data"},"operation":{"kind":"csv","delimiter":",","quote":'"',"columns":["item","count"]}}],
            "selectors":[{"layer":"json","pointer":"/family","value":"invoice"}],
            "exports":[{"key":"count","layer":"csv","pointer":"/count"},{"key":"item","layer":"csv","pointer":"/item"},{"key":"size","layer":"json","pointer":"/size"}],"unmapped":"allow"}}
    return rule,defs

class Kernel(unittest.TestCase):
    def test_layers_preserve_exact_strings_and_missing(self):
        rule,defs=fixture()
        result=GraphProgram(rule,defs,LIMITS).run('IN:{"family":"invoice","data":"paper,07"}')
        self.assertEqual(result["outcome"],"unique_match",result)
        self.assertEqual(result["captures"],{"item":{"state":"present","path":"graph:csv/item","value":"paper"},
            "count":{"state":"present","path":"graph:csv/count","value":"07"},"size":{"state":"missing","path":"graph:json/size"}})
        self.assertEqual(result["matched_parsers"],[ref(rule)])
        self.assertNotIn("paper",str(result["trace"]))
        self.assertEqual(result["resource_usage"]["layers"],3)

    def test_full_consumption_and_invalid_codec_selectors(self):
        rule,defs=fixture();p=GraphProgram(rule,defs,LIMITS)
        for raw in ('OUT:{"family":"invoice","data":"x,7"}','IN:{"family":"other","data":"x,7"}',
                    'IN:{"family":"invoice","data":"x,7,extra"}','IN:{"family":"invoice","family":"invoice","data":"x,7"}',
                    'IN:{"family":"invoice","data":"x,7"} trailing','IN:{"family":true,"data":"x,7"}'):
            with self.subTest(raw=raw):self.assertEqual(p.run(raw)["outcome"],"unknown_format")
        self.assertEqual(p.run('x'*4097)["outcome"],"parser_error")
        self.assertEqual(p.run('IN:{"family":"invoice","data":"paper,07"}',1)["outcome"],"parser_error")

    def test_exact_closure_references_and_ambiguity(self):
        rule,defs=fixture()
        tamper=deepcopy(defs);tamper[1]["description"]="tampered"
        with self.assertRaises(DomainError):GraphProgram(rule,tamper,LIMITS)
        extra=definition("zextra","literal",values=["x"])
        with self.assertRaises(DomainError):GraphProgram(rule,defs+[extra],LIMITS)
        choice=definition("choose","composite",expression={"kind":"choice","alternatives":[{"id":"a","component_ref":ref(defs[1])},{"id":"b","component_ref":ref(defs[1])}]})
        cs=ComponentSet(sorted([choice,defs[1]],key=lambda d:d["id"]),LIMITS)
        self.assertEqual(cs.inspect(ref(choice),"text")["outcome"],"parser_error")
        self.assertEqual(graph_dispatch_plan([rule],defs)["demo"]["graph_candidates"],1)

    def test_bounded_regular_and_codecs(self):
        regex=definition("digits","atom",matcher={"kind":"regular","expression":{"op":"repeat","min":1,"max":3,"node":{"op":"class","ranges":[[48,57]]}}})
        cs=ComponentSet([regex],LIMITS)
        self.assertEqual(cs.inspect(ref(regex),"007")["outcome"],"matched")
        self.assertEqual(cs.inspect(ref(regex),"0007")["outcome"],"unknown_format")
        from ares_core.domains.parser_graph_codecs import decode,CodecMismatch
        self.assertEqual(decode({"kind":"kv","separator":";","assignment":"=","quote":'"'},'x="a;b";y=7'),{"x":"a;b","y":"7"})
        self.assertEqual(decode({"kind":"csv","delimiter":",","quote":'"',"columns":["a","b"]},'"a,b",7'),{"a":"a,b","b":"7"})
        with self.assertRaises(CodecMismatch):decode({"kind":"kv","separator":";","assignment":"=","quote":None},"x=a;x=b")
        self.assertEqual(decode({"kind":"cef"},"CEF:0|v|p|1|s|n|5|a=one b=two")["extensions"],{"a":"one","b":"two"})

if __name__=="__main__":unittest.main()
