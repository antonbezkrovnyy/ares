"""Versioned independent module definitions with exact owner-held synthetic controls."""
from __future__ import annotations
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from jsonschema import Draft202012Validator
from ares_core.compiler import compile_bundle, validate_bundle, validate_bundle_examples
from ares_core.contracts import canonical_json, content_digest
from ares_core.domains.examples import baseline_rules, baseline_examples
from ares_core.domains.pipeline import evaluate, module_lineage_key
from ares_core.domains.rules import DomainError, RuleSet, ref
from ares_core.domains.validation import semantic_lineage, validate_rules

ROOT = Path(__file__).resolve().parents[1]
SCOPE = dict(installation_id='00000000-0000-4000-8000-00000000000b', tenant_id='00000000-0000-4000-8000-00000000000c', environment_id='00000000-0000-4000-8000-00000000000d')


def fixture():
    def slot(name, typ='string', unit=None):
        return dict(name=name,type=typ,unit=unit)
    def field(name,src,required=True):
        return dict(name=name,slot=src,required=required,description='Semantic output '+name)
    def definition(id, slots, fields, predicates):
        return dict(format='ares.taxonomy.module/1.0.0',id=id,version='1.0.0',description='Independent synthetic semantic group '+id,
                    slots=slots,fields=fields,applicability=dict(all_of=predicates))
    actor=definition('audit.actor',[slot('identity'),slot('kind')],[field('value','identity')],
                     [dict(slot='kind',op='equals',value='account')])
    obj=definition('audit.object',[slot('identity')],[field('value','identity')],[])
    optional=definition('audit.optional',[slot('flag'),slot('gate'),slot('payload')],[field('value','payload')],
                        [dict(slot='flag',op='equals',value='yes'),dict(slot='gate',op='present')])
    defs=[actor,obj,optional]
    raw=baseline_rules().to_dict(); examples=baseline_examples()
    raw['module_definitions']=defs
    for num,lane in enumerate(('a','b'),1):
        source='synthetic.mm.'+lane
        keys=('time','action','actor','actor_kind','resource','flag','gate','payload')
        must={'time','action','actor','resource'}
        p=dict(format='ares.parser/1.0.0',id='mm.'+lane+'.parser',version='1.0.0',source=source,capture_schema='1.0.0',codec='json-object',max_bytes=4096,
               discriminators={'kind':'record'},captures=[dict(name=k,key=k,required=k in must) for k in keys])
        # Same independent module definitions reused from two differently named semantic interfaces.
        name=lambda k: lane+'_'+k
        ns=[]
        for k in keys:
            op='utc-timestamp' if k=='time' else 'enum' if k=='action' else 'nonempty-string'
            ns.append(dict(name=name(k),capture=k,operation=op,required=k in must,unit=None,mapping={'read':'read','list':'list'} if k=='action' else {}))
        n=dict(format='ares.normalization/1.0.0',id='mm.'+lane+'.norm',version='1.0.0',parser=ref(p),capture_schema='1.0.0',fields=ns)
        def binding(d,required,slots):
            return dict(module_ref=ref(d),required=required,bindings=[dict(slot=s,field=name(k)) for s,k in sorted(slots.items())])
        t=dict(format='ares.taxonomy/1.1.0',id='mm.'+lane+'.tax',version='1.0.0',normalization=ref(n),class_id='record.read',class_version='1.0.0',
               condition=dict(field=name('action'),equals='read'),core=dict(event_time=name('time'),action=name('action'),subject=name('actor'),object=name('resource')),
               modules=[binding(actor,True,{'identity':'actor','kind':'actor_kind'}),binding(obj,True,{'identity':'resource'}),
                        binding(optional,False,{'flag':'flag','gate':'gate','payload':'payload'})])
        raw['parsers'].append(p);raw['normalizers'].append(n);raw['taxonomies'].append(t)
        def origin(c,op='nonempty-string',definition=None):
            out=dict(capture=c,path='/'+c,operation=op)
            if definition is not None:out['module_definition']=ref(definition)
            return out
        good=dict(kind='record',time='2026-01-01T10:00:00Z',action='read',actor=f'account-{lane}',actor_kind='account',resource=f'resource-{lane}',flag='yes',gate='ready',payload=f'note-{lane}')
        def complete(f,apply_optional,diagnostics=()):
            mods=[dict(id=actor['id'],version='1.0.0',definition_ref=ref(actor),fields={'value':f['actor']}),
                  dict(id=obj['id'],version='1.0.0',definition_ref=ref(obj),fields={'value':f['resource']})]
            lineage={'core.class':origin('action','enum'),'core.action':origin('action','enum'),'core.event_time':origin('time','utc-timestamp'),
                     'core.subject':origin('actor'),'core.object':origin('resource'),
                     'module/audit.actor/value':origin('actor',definition=actor),'module/audit.object/value':origin('resource',definition=obj)}
            if apply_optional:
                mods.append(dict(id=optional['id'],version='1.0.0',definition_ref=ref(optional),fields={'value':f['payload']}));lineage['module/audit.optional/value']=origin('payload',definition=optional)
            return dict(outcome='complete',diagnostics=list(diagnostics),core=dict(event_time=f['time'],action='read',subject=f['actor'],object=f['resource'],**{'class':'record.read'}),modules=mods,lineage=lineage)
        def error(outcome,*diagnostics):return dict(outcome=outcome,diagnostics=list(diagnostics))
        edge={**good,'actor':f'boundary-account-{lane}','resource':f'boundary-resource-{lane}'}
        false={**good,'flag':'no'}
        false_unknown={k:v for k,v in good.items() if k not in ('flag','gate')}
        unknown={k:v for k,v in good.items() if k!='flag'}
        missing_payload={k:v for k,v in good.items() if k!='payload'}
        cases=[('positive',good,complete(good,True)),('boundary',edge,complete(edge,True)),
               ('boundary',false,complete(false,False)),
               ('boundary',false_unknown,complete(false_unknown,False,(f'normalization.{name("flag")}.missing',f'normalization.{name("gate")}.missing'))),
               ('negative',{**good,'kind':'alien'},error('unknown_format','parser.no_match')),
               ('negative',{**good,'time':'unknown'},error('normalization_error',f'normalization.{name("time")}.timestamp_context_or_format')),
               ('negative',{**good,'actor_kind':'service'},error('taxonomy_error','taxonomy.module_required_not_applicable')),
               ('negative',unknown,error('taxonomy_error',f'normalization.{name("flag")}.missing','taxonomy.module_applicability_unknown')),
               ('negative',missing_payload,error('taxonomy_error',f'normalization.{name("payload")}.missing','taxonomy.module_missing_capability')),
               ('negative',{**good,'action':'list'},error('taxonomy_error','taxonomy.no_class'))]
        for i,(cat,row,expected) in enumerate(cases,1):
            examples.append(dict(id=f'mm-{lane}-{i}',category=cat,raw=json.dumps(row,separators=(',',':')),scope=SCOPE,source=source,
                                 observation_id=f'00000000-0000-4000-8000-{num*1000+i:012x}',expected=expected))
    return raw,examples


def project(out):
    row={k:out[k] for k in ('outcome','diagnostics')}
    if out['event'] is not None:
        event=out['event'];row.update(core=event['core'],modules=event['modules'])
        if event['schema_version']=='1.1.0':row['lineage']=semantic_lineage(event)
    return row


class MultiModuleTests(unittest.TestCase):
    def test_legacy_377d_golden_bytes_and_digest(self):
        # Frozen exact files from the pre-multimodule native release, not newly generated expectations.
        goldens={
            'baseline':('aa37cea389771f4ddf29e170799b9b20532d2b53f8c0fc14b99f48ac66d7508e','c62cab37380078000d2533c40620759479e1c8dbcaf8d6276c245de3d50fde8d'),
            'json':('9fe15486b5b5101e5e9ff3ade547c4d9e7b6206d94eb6cf1ceea0bc5c710f805','bd83918afd971ac9490c7ed02ef18f5141cf367ca886c0914748aed68fd35080'),
            'template':('92356fdee25c688ee58aa3c5864ac0abb3fa17d93d22581ac533d32fa53dbd80','150a392920bc2012b06552f78564ff9146bdb13c03a9e091d6934b16f01cd739'),
        }
        for name,(file_digest,canonical_digest) in goldens.items():
            fixture_file=ROOT/'schemas/f07/fixtures'/f'{name}-bundle.json'
            self.assertEqual(hashlib.sha256(fixture_file.read_bytes()).hexdigest(),file_digest)
            rules=RuleSet.from_dict(json.loads((ROOT/'schemas/f05/fixtures'/f'{name}-rules.json').read_text()))
            examples=json.loads((ROOT/'schemas/f05/fixtures'/f'{name}-examples.json').read_text())
            bundle=compile_bundle(rules,examples)
            self.assertEqual(content_digest(bundle),canonical_digest)
            self.assertEqual(bundle['manifest']['output_schema'],'1.0.0')
            self.assertEqual(bundle['manifest']['extensions']['taxonomy'],'1.0.0')

    def test_integer_equality_does_not_accept_bool_and_definition_tamper(self):
        from ares_core.domains.rules import module_definition_shape, typed_module_value
        raw,examples=fixture();d=copy.deepcopy(raw['module_definitions'][0]);d['slots'][1]['type']='integer';d['applicability']['all_of'][0]['value']=1
        module_definition_shape(d)
        self.assertFalse(typed_module_value('integer',True))
        d['applicability']['all_of'][0]['value']=True
        with self.assertRaises(DomainError):module_definition_shape(d)
        bundle=compile_bundle(RuleSet.from_dict(raw),examples);bad=copy.deepcopy(bundle)
        bad['artifact']['module_definitions'][0]['description']='forged description'
        m=bad['manifest'];m['artifact_digest']=content_digest(bad['artifact']);m['bundle_id']=content_digest({k:v for k,v in m.items() if k!='bundle_id'})
        with self.assertRaises(DomainError):validate_bundle(bad)

    def test_mixed_source_reuse_exact_legacy_and_qualified_lineage(self):
        raw,examples=fixture();rules=RuleSet.from_dict(raw)
        report=validate_rules(rules,examples)
        self.assertTrue(report['passed'],report)
        self.assertEqual(len(report['module_coverage']),6)
        bundle=compile_bundle(rules,examples)
        self.assertEqual(bundle['manifest']['extensions']['taxonomy'],'1.1.0')
        self.assertEqual(bundle['manifest']['output_schema'],'1.1.0')
        self.assertEqual(bundle['manifest']['validator_version'],'1.1.0')
        self.assertEqual(len(bundle['artifact']['module_definitions']),3)
        self.assertTrue(validate_bundle_examples(bundle,examples)['passed'])
        self.assertEqual(bundle,json.loads((ROOT/'schemas/f07/fixtures/multimodule-bundle.json').read_text()))
        for rel,value in [('schemas/f05/rules.schema.json',raw),('schemas/f07/ir.bundle.schema.json',bundle)]:
            schema=json.loads((ROOT/rel).read_text());Draft202012Validator.check_schema(schema);Draft202012Validator(schema).validate(value)
        legacy=baseline_rules();old=examples[0]
        original=evaluate(legacy,old['raw'],old['scope'],old['source'],old['observation_id'])
        mixed=evaluate(rules,old['raw'],old['scope'],old['source'],old['observation_id'])
        # Snapshot identity necessarily changes, not the legacy payload, version or lineage shape.
        changed=copy.deepcopy(original);changed['event']['rules_digest']=rules.digest
        self.assertEqual(mixed,changed)
        self.assertEqual(mixed['event']['schema_version'],'1.0.0')
        events={}
        for e in examples:
            actual=evaluate(rules,e['raw'],e['scope'],e['source'],e['observation_id'])
            self.assertEqual(project(actual),e['expected'],e['id'])
            if e['id'] in ('mm-a-1','mm-b-1'): events[e['id']]=actual['event']
        for event in events.values():
            self.assertEqual(event['schema_version'],'1.1.0')
            self.assertNotEqual(event['modules'][0]['fields']['value'],event['modules'][1]['fields']['value'])
            self.assertIn('module/audit.actor/value',event['lineage'])
            self.assertIn('module/audit.object/value',event['lineage'])
            self.assertEqual(event['lineage']['module/audit.actor/value']['module_definition'],ref(raw['module_definitions'][0]))
        self.assertEqual(events['mm-a-1']['modules'][0]['definition_ref'],events['mm-b-1']['modules'][0]['definition_ref'])
        self.assertNotEqual(events['mm-a-1']['normalization'],events['mm-b-1']['normalization'])
        self.assertNotEqual(module_lineage_key('a.b','c'),module_lineage_key('a','b.c'))

    def test_bad_definition_binding_order_refs_and_type_refused(self):
        raw,_=fixture()
        for change in ('duplicate-module','wrong-digest','duplicate-slot','wrong-type','old-shape','unreferenced','bool-equals','order'):
            bad=copy.deepcopy(raw); t=bad['taxonomies'][1];d=bad['module_definitions'][0]
            if change=='duplicate-module':t['modules'].insert(0,copy.deepcopy(t['modules'][0]))
            if change=='wrong-digest':t['modules'][0]['module_ref']['digest']='0'*64
            if change=='duplicate-slot':t['modules'][0]['bindings'][1]['slot']=t['modules'][0]['bindings'][0]['slot']
            if change=='wrong-type':t['modules'][0]['bindings'][0]['field']='a_time'
            if change=='old-shape':t['module']={'id':'x','version':'1.0.0','fields':[]}
            if change=='unreferenced':bad['module_definitions'].append({**d,'id':'zz'})
            if change=='bool-equals':d['applicability']['all_of'][0]['value']=True
            if change=='order':t['modules'].reverse()
            with self.subTest(change=change),self.assertRaises(DomainError):RuleSet.from_dict(bad)

    def test_heldout_lineage_and_module_coverage_cannot_be_stripped(self):
        raw,examples=fixture();rules=RuleSet.from_dict(raw)
        altered=copy.deepcopy(examples);row=next(e for e in altered if e['id']=='mm-a-1')
        row['expected']['lineage']['module/audit.actor/value']['capture']='resource'
        self.assertFalse(validate_rules(rules,altered)['passed'])
        altered=copy.deepcopy(examples);next(e for e in altered if e['id']=='mm-a-1')['expected'].pop('lineage')
        self.assertFalse(validate_rules(rules,altered)['passed'])
        altered=[e for e in examples if e['id']!='mm-a-2']
        self.assertFalse(validate_rules(rules,altered)['passed'])  # optional never applied on a boundary
        bundle=compile_bundle(rules,examples);bad=copy.deepcopy(bundle);m=bad['manifest'];m['output_schema']='1.0.0';m['bundle_id']=content_digest({k:v for k,v in m.items() if k!='bundle_id'})
        with self.assertRaises(DomainError):validate_bundle(bad)

    def test_optional_nonapplicable_can_be_empty_but_applied_empty_fails(self):
        raw,examples=fixture();p,n,t=(raw[k][1] for k in ('parsers','normalizers','taxonomies'))
        t=copy.deepcopy(t);t['modules']=[t['modules'][2]];d=copy.deepcopy(raw['module_definitions'][2]);
        rules=RuleSet([p],[n],[t],module_definitions=[d]);e=next(e for e in examples if e['id']=='mm-a-3')
        out=evaluate(rules,e['raw'],e['scope'],e['source'],e['observation_id'])
        self.assertEqual(out['event']['modules'],[])
        d['fields'][0]['required']=False;t['modules'][0]['module_ref']=ref(d)
        rules=RuleSet([p],[n],[t],module_definitions=[d]);e=next(e for e in examples if e['id']=='mm-a-9')
        out=evaluate(rules,e['raw'],e['scope'],e['source'],e['observation_id'])
        self.assertEqual(out['outcome'],'taxonomy_error');self.assertIn('taxonomy.module_empty',out['diagnostics'])

    def test_native_mixed_gate_and_python_parity(self):
        exe=os.environ.get('ARES_MULTIMODULE_RUNTIME_BIN')
        if not exe:self.skipTest('provide exact newly built multimodule Rust binary')
        raw,examples=fixture();rules=RuleSet.from_dict(raw)
        with tempfile.TemporaryDirectory() as d:
            path=Path(d);bundle=path/'bundle.json';suite=path/'examples.json'
            bundle.write_bytes(canonical_json(compile_bundle(rules,examples)));suite.write_bytes(canonical_json(examples))
            got=subprocess.run([exe,'gate',str(bundle),str(suite)],capture_output=True,check=True)
            self.assertTrue(json.loads(got.stdout)['passed'])
            inputs=[{k:e[k] for k in ('raw','scope','source','observation_id')} for e in examples]
            got=subprocess.run([exe,'evaluate',str(bundle)],input=canonical_json(inputs),capture_output=True,check=True)
            self.assertEqual([project(o) for o in json.loads(got.stdout)],[e['expected'] for e in examples])

if __name__=='__main__':unittest.main()
