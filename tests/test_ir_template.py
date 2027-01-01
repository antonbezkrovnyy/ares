"""Independent synthetic guards for deterministic literal-template IR; no corpus data."""
import copy
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from jsonschema import Draft202012Validator
from ares_core.compiler import (compile_bundle, compile_parser_preview, validate_bundle,
                                validate_bundle_examples)
from ares_core.contracts import canonical_json, content_digest
from ares_core.domains.pipeline import evaluate, parse
from ares_core.domains.rules import DomainError, RuleSet, ref

ROOT = Path(__file__).resolve().parents[1]
SOURCE = 'synthetic.net.template'
SCOPE = dict(installation_id='00000000-0000-4000-8000-00000000000b',
             tenant_id='00000000-0000-4000-8000-00000000000c',
             environment_id='00000000-0000-4000-8000-00000000000d')

# This is an independent synthetic grammar, not the real corpus rule or records.
# The header has no implicit timezone; the test owner explicitly supplies +02:00.
def fixture():
    shape = [('<','priority','uint',1), ('>','time','words',4), (' ','host','token',1),
             (' : NET-OBS-','severity','uint',1), ('-42: flow ','policy','token',1),
             (' ','action','token',1), (' ','proto','token',1), (' ','src_zone','token',1),
             ('/','src_ip','ipv4',1), ('(','src_port','uint',1), (') -> ','dst_zone','token',1),
             ('/','dst_ip','ipv4',1), ('(','dst_port','uint',1), (') count ','hits','uint',1),
             (' ','status','words',2), (' [','tag','hex',1)]
    p = dict(format='ares.parser/1.0.0', id='synthetic.net.parser.template', version='1.0.0',
             source=SOURCE, capture_schema='1.0.0', codec='literal-template', max_bytes=4096,
             discriminators={}, captures=[dict(name=k,key=k,required=True) for _,k,_,_ in shape],
             template=dict(parts=[dict(literal=l,key=k,mode=m,words=w) for l,k,m,w in shape], suffix=']'))
    def field(name, capture, operation, mapping=None):
        return dict(name=name,capture=capture,operation=operation,required=True,unit=None,mapping=mapping or {})
    n=dict(format='ares.normalization/1.0.0', id='synthetic.net.norm.template', version='1.0.0', parser=ref(p),
           capture_schema='1.0.0', fields=[field('event_time','time','syslog-year-timestamp',{'offset':'+02:00'}),
               field('action','action','enum',{'allow':'allow','drop':'drop'}),
               field('src','src_ip','nonempty-string'),field('dst','dst_ip','nonempty-string'),
               field('src_port','src_port','uint-port'),field('dst_port','dst_port','uint-port'),field('hits','hits','uint-count')])
    t=dict(format='ares.taxonomy/1.0.0',id='synthetic.net.taxonomy.template',version='1.0.0',normalization=ref(n),
           class_id='traffic.allowed',class_version='1.0.0',condition=dict(field='action',equals='allow'),
           core=dict(event_time='event_time',action='action',subject='src',object='dst'),
           module=dict(id='network',version='1.0.0',fields=[dict(name=k,field=k,type='integer',unit=None,required=True)
                       for k in ('src_port','dst_port','hits')]))
    rules=dict(parsers=[p],normalizers=[n],taxonomies=[t])
    raw='<134>Mar  4 2024 05:06:07 192.0.2.10 : NET-OBS-6-42: flow test-policy allow tcp outside/192.0.2.1(120) -> inside/198.51.100.2(443) count 2 first seen [0xAbC]'
    edge='<131>Jan 1 2025 00:10:01 192.0.2.20 : NET-OBS-6-42: flow second-policy allow udp north/203.0.113.0(0) -> south/198.51.100.255(65535) count 9007199254740991 last seen [0x0]'
    def complete(utc,src,dst,sp,dp,hits):
        return dict(outcome='complete',diagnostics=[],core=dict(event_time=utc,action='allow',subject=src,object=dst,**{'class':'traffic.allowed'}),
                    modules=[dict(id='network',version='1.0.0',fields=dict(src_port=sp,dst_port=dp,hits=hits))])
    cases=[('positive',raw,complete('2024-03-04T03:06:07Z','192.0.2.1','198.51.100.2',120,443,2)),
           ('boundary',edge,complete('2024-12-31T22:10:01Z','203.0.113.0','198.51.100.255',0,65535,9007199254740991)),
           ('negative',raw+' tail',dict(outcome='unknown_format',diagnostics=['parser.no_match'])),
           ('negative',raw.replace('NET-OBS-6-42','NET-OBS-6-43'),dict(outcome='unknown_format',diagnostics=['parser.no_match'])),
           ('negative',raw.replace('192.0.2.1(120)','192.0.02.1(120)'),dict(outcome='unknown_format',diagnostics=['parser.no_match'])),
           ('negative',raw.replace('(443)','(65536)'),dict(outcome='normalization_error',diagnostics=['normalization.dst_port.range'])),
           ('negative',raw.replace('Mar  4','Feb  31'),dict(outcome='normalization_error',diagnostics=['normalization.event_time.invalid'])),
           ('negative',raw.replace(' allow ',' drop '),dict(outcome='taxonomy_error',diagnostics=['taxonomy.no_class']))]
    examples=[dict(id=f'template-{i}',category=cat,raw=row,source=SOURCE,scope=SCOPE,
                   observation_id=f'00000000-0000-4000-8000-{i:012x}',expected=expected)
              for i,(cat,row,expected) in enumerate(cases,1)]
    return rules,examples


def schema(name):
    return Draft202012Validator(json.loads((ROOT/'schemas/f07'/name).read_text()))


def project(result):
    out={k:result[k] for k in ('outcome','diagnostics')}
    if result['event'] is not None:
        out.update({k:result['event'][k] for k in ('core','modules')})
    return out


class TemplateCompilerTests(unittest.TestCase):
    def test_preview_and_full_bundle_are_distinct_and_deterministic(self):
        raw,examples=fixture()
        preview=compile_parser_preview(raw['parsers'])
        self.assertEqual(preview['parser_extension'],'1.1.0')
        self.assertEqual(preview['parsers'][0]['ref'],ref(raw['parsers'][0]))
        self.assertEqual(preview['rules_digest'],content_digest(raw['parsers']))
        schema('ir.parser-preview.schema.json').validate(preview)
        rules=RuleSet.from_dict(raw)
        bundle=compile_bundle(rules,examples)
        self.assertEqual(bundle['manifest']['extensions'],dict(parser='1.1.0',normalization='1.1.0',taxonomy='1.0.0'))
        schema('ir.bundle.schema.json').validate(bundle)
        self.assertEqual(compile_bundle(rules,examples),bundle)
        self.assertTrue(validate_bundle_examples(bundle,examples)['passed'])
        self.assertEqual(bundle,json.loads((ROOT/'schemas/f07/fixtures/template-bundle.json').read_text()))
        for example in examples:
            self.assertEqual(project(evaluate(rules,example['raw'],example['scope'],example['source'],example['observation_id'])),example['expected'])
        bad=copy.deepcopy(bundle); bad['manifest']['extensions']['parser']='1.0.0'
        m=bad['manifest']; m['bundle_id']=content_digest({k:v for k,v in m.items() if k!='bundle_id'})
        with self.assertRaises(DomainError): validate_bundle(bad)
        with self.assertRaises(DomainError): validate_bundle(preview)

    def test_preview_requires_unambiguous_closed_grammar(self):
        raw,examples=fixture(); p=raw['parsers'][0]
        for change in ('empty-literal','words-ambiguous','optional','extra','bad-mode','nonascii'):
            bad=copy.deepcopy(p)
            if change=='empty-literal': bad['template']['parts'][2]['literal']=''
            if change=='words-ambiguous': bad['template']['parts'][2]['literal']=':'
            if change=='optional': bad['captures'][0]['required']=False
            if change=='extra': bad['template']['extra']='x'
            if change=='bad-mode': bad['template']['parts'][0]['mode']='regex'
            if change=='nonascii': bad['template']['suffix']='λ'
            with self.subTest(change=change), self.assertRaises(DomainError): compile_parser_preview([bad])
        rules=RuleSet.from_dict(raw); r=parse(rules,examples[0]['raw'],SOURCE)
        self.assertEqual(r['outcome'],'unique_match')
        self.assertEqual(r['captures']['time'],dict(state='present',path='template:time',value='Mar  4 2024 05:06:07'))
        self.assertEqual(r['captures']['tag']['value'],'0xAbC')
        self.assertEqual(r['captures']['src_port']['value'],'120')

    def test_rust_preview_and_bundle_gate_when_native_binary_supplied(self):
        exe=os.environ.get('ARES_RUNTIME_BIN')
        if not exe: self.skipTest('provide newly built ARES_RUNTIME_BIN supporting parser extension 1.1.0')
        raw,examples=fixture(); rules=RuleSet.from_dict(raw)
        with tempfile.TemporaryDirectory() as d:
            d=Path(d); paths=[d/x for x in ('preview.json','bundle.json','examples.json')]
            for path,value in zip(paths,(compile_parser_preview(raw['parsers']),compile_bundle(rules,examples),examples)):
                path.write_bytes(canonical_json(value))
            rows=[{k:e[k] for k in ('raw','scope','source','observation_id')} for e in examples]
            p=subprocess.run([exe,'parse-preview',str(paths[0])],input=canonical_json(rows),capture_output=True,check=True)
            self.assertEqual(json.loads(p.stdout),[parse(rules,e['raw'],SOURCE) for e in examples])
            gate=subprocess.run([exe,'gate',str(paths[1]),str(paths[2])],capture_output=True,check=True)
            self.assertTrue(json.loads(gate.stdout)['passed'])
            out=subprocess.run([exe,'evaluate',str(paths[1])],input=canonical_json(rows),capture_output=True,check=True)
            self.assertEqual([project(x) for x in json.loads(out.stdout)],[e['expected'] for e in examples])


if __name__=='__main__': unittest.main()
