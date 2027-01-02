"""Actual Rust taxonomy-only diagnostics from independently specified typed data."""
from copy import deepcopy
from uuid import uuid4
import unittest
import subprocess,json,tempfile
from pathlib import Path
from ares_core.contracts import content_digest
from ares_core.domains import demo_rules,demo_scope
from ares_core.domains.rules import ref,TYPES
from ares_core.f07_pilot import runtime_binary,RustRuntime
from ares_core.taxonomy_native_preview import compile_taxonomy_preview,native_taxonomy_stage
from test_multimodule_ir import fixture


def stage(p,n,values,missing=None):
    """Independent owner sample, not parser/normalizer/model output."""
    missing=missing or {};out={};diagnostics=[]
    for f in n['fields']:
        name=f['name'];c=next(c for c in p['captures'] if c['name']==f['capture'])
        if name not in values:
            diagnostics.append('normalization.'+name+'.'+missing.get(name,'missing'));continue
        out[name]={'value':values[name],'type':TYPES[f['operation']],'unit':f['unit'],
                   'lineage':{'parser':ref(p),'normalization':ref(n),'capture':c['name'],'operation':f['operation'],'path':'/'+c['key']}}
    return {'outcome':'normalized','diagnostics':diagnostics,'normalization':ref(n),'values':out}

@unittest.skipUnless(runtime_binary(),'requires actual Rust')
class NativeTaxonomy(unittest.TestCase):
    def setUp(self):
        self.rt=RustRuntime(runtime_binary());self.scope=demo_scope()
        d=demo_rules().to_dict();self.p,self.n,self.t=(d[k][0] for k in ('parsers','normalizers','taxonomies'))
        self.values={'event_time':'2027-01-01T10:00:00Z','actor':'independent-user','action':'read','document':'independent-doc','size_bytes':2048}
        self.st=stage(self.p,self.n,self.values)
    def row(self,s,p=None):return {'scope':self.scope,'source':(p or self.p)['source'],'observation_id':str(uuid4()),'stage':s}
    def eval(self,artifact,*rows):return self.rt._call('taxonomy-preview',artifact,list(rows))
    def test_exact_independent_legacy_stage_and_ambiguity(self):
        p,n,t=self.p,self.n,self.t;art=compile_taxonomy_preview(self.scope,p,n,t)
        miss=stage(p,n,{k:v for k,v in self.values.items() if k!='actor'})
        other=stage(p,n,{**self.values,'action':'list'})
        result=self.eval(art,self.row(self.st),self.row(miss),self.row(other))
        want={'class':'document.read','event_time':'2027-01-01T10:00:00Z','action':'read','subject':'independent-user','object':'independent-doc'}
        self.assertEqual(result[0]['core'],want);self.assertEqual(result[0]['module']['fields'],{'size':2048})
        self.assertEqual(result[0]['outcome'],'classified');self.assertEqual(result[0]['taxonomy'],ref(t));self.assertNotIn('event',result[0]);self.assertNotIn('bundle_id',result[0]);self.assertNotIn('passed',result[0])
        self.assertEqual(result[1:], [{'outcome':'taxonomy_error','diagnostics':['taxonomy.missing_capability']},{'outcome':'taxonomy_error','diagnostics':['taxonomy.no_class']}])
        dup={**t,'id':'independent.competing.class'};a=compile_taxonomy_preview(self.scope,p,n,[t,dup]);self.assertEqual(self.eval(a,self.row(self.st)),[{'outcome':'taxonomy_error','diagnostics':['taxonomy.multiple_classes']}])
        pin={'scope':self.scope,'domain':'normalization','kind':'rule','id':n['id'],'version':n['version'],'digest':'a'*64}
        env={'scope':self.scope,'upstream_ref':pin,'observation_id':str(uuid4()),'stage':self.st}
        py,digest=native_taxonomy_stage(self.rt,self.scope,p,n,t,pin,[env]);self.assertEqual(py,result[:1]);self.assertEqual(digest,art['artifact_digest'])
    def test_fail_closed_malformed_stage_and_artifact_even_with_rehashed_outer_digest(self):
        art=compile_taxonomy_preview(self.scope,self.p,self.n,self.t)
        def rehash(a):a['artifact_digest']=content_digest({k:v for k,v in a.items() if k!='artifact_digest'});return a
        for mutate in (
            lambda s:s['normalization'].update(digest='b'*64),
            lambda s:s['values']['size_bytes'].update(value=-1),
            lambda s:s['values']['size_bytes'].update(value=True),
            lambda s:s['values']['size_bytes'].update(value=2**53),
            lambda s:s['values']['actor'].update(value=''),
            lambda s:s['values']['action'].update(value='unbound'),
            lambda s:s['values']['event_time'].update(value='2027-02-31T10:00:00Z'),
            lambda s:s['values']['actor']['lineage'].update(path='/false'),
            lambda s:s['values']['actor']['lineage']['parser'].update(digest='c'*64),
            lambda s:s['values']['size_bytes'].update(unit=None),
            lambda s:s['values'].pop('size_bytes'),
            lambda s:s['diagnostics'].append('normalization.actor.missing'),
            lambda s:s.update(outcome='normalization_error'),
        ):
            st=deepcopy(self.st);mutate(st)
            with tempfile.TemporaryDirectory() as td:
                file=Path(td)/'preview.json';file.write_text(json.dumps(art))
                result=subprocess.run([str(self.rt.binary),'taxonomy-preview',str(file)],input=json.dumps([self.row(st)]).encode(),capture_output=True,timeout=10)
                self.assertEqual(result.returncode,2);self.assertEqual(result.stdout,b'')
        for mutate in (
            lambda a:a['taxonomies'][0]['ref'].update(digest='a'*64),
            lambda a:a['taxonomies'][0]['normalization'].update(digest='a'*64),
            lambda a:a['taxonomies'][0].update(modules=[]),
            lambda a:a['taxonomies'][0]['module']['fields'][0].pop('unit'),
            lambda a:a['scope'].update(tenant_id=str(uuid4())),
        ):
            a=deepcopy(art);mutate(a)
            with self.assertRaises(RuntimeError):self.eval(rehash(a),self.row(self.st))
        row=self.row(self.st);row['source']='wrong.source'
        with self.assertRaises(RuntimeError):self.eval(art,row)
    def test_independent_multi_module_preview_and_missing_vs_invalid(self):
        defs,_=fixture();p,n,t=(next(r for r in defs[k] if r['id'].startswith('mm.a.')) for k in ('parsers','normalizers','taxonomies'))
        modules=defs['module_definitions'];art=compile_taxonomy_preview(self.scope,p,n,t,module_definitions=modules)
        raw={'a_time':'2026-01-01T10:00:00Z','a_action':'read','a_actor':'user','a_actor_kind':'account','a_resource':'resource','a_flag':'yes','a_gate':'ready','a_payload':'note'}
        def without(*keys):return {k:v for k,v in raw.items() if k not in keys}
        samples=[stage(p,n,raw),stage(p,n,without('a_gate')),stage(p,n,without('a_gate'),{'a_gate':'empty'}),
                 stage(p,n,without('a_flag')),stage(p,n,without('a_payload')),stage(p,n,{**raw,'a_actor_kind':'service'}),
                 stage(p,n,{**without('a_gate'),'a_flag':'no'},{'a_gate':'empty'})]
        results=self.eval(art,*(self.row(x,p) for x in samples))
        self.assertEqual([x['id'] for x in results[0]['modules']],['audit.actor','audit.object','audit.optional'])
        self.assertEqual([x['id'] for x in results[1]['modules']],['audit.actor','audit.object'])
        self.assertEqual(results[2]['diagnostics'],['taxonomy.module_applicability_unknown'])
        self.assertEqual(results[3]['diagnostics'],['taxonomy.module_applicability_unknown'])
        self.assertEqual(results[4]['diagnostics'],['taxonomy.module_missing_capability'])
        self.assertEqual(results[5]['diagnostics'],['taxonomy.module_required_not_applicable'])
        self.assertEqual(results[6]['outcome'],'classified') # false dominates unknown
        self.assertEqual(results[0]['lineage']['module/audit.optional/value']['module_definition'],ref(modules[2]))
        pin={'scope':self.scope,'domain':'normalization','kind':'rule','id':n['id'],'version':n['version'],'digest':'a'*64}
        env=[{'scope':self.scope,'upstream_ref':pin,'observation_id':str(uuid4()),'stage':x} for x in samples]
        same,_=native_taxonomy_stage(self.rt,self.scope,p,n,t,pin,env,module_definitions=modules);self.assertEqual(same,results)

    def test_exact_chain_lineage_and_terminal_resource_bound(self):
        from ares_core.normalization_chain import catalog_pin
        n=deepcopy(self.n);n['format']='ares.normalization/1.1.0'
        n['chain_policy']={'max_steps':2,'max_total_steps':6,'max_intermediate_utf8_bytes':32}
        n['primitive_catalog']=catalog_pin()
        for f in n['fields']:
            op=f['operation'];pairs=[(op,f['mapping'])]
            if op=='enum':
                pairs=[('enum',{'read':'view','list':'enumerate'}),('enum',{'view':'read','enumerate':'list'})];f['mapping']=pairs[-1][1]
            f['steps']=[]
            for i,(operation,mapping) in enumerate(pairs):
                a={'scope':self.scope,'domain':'normalization','kind':'component','id':f['name']+'.transform.'+str(i),'version':'1.0.0','digest':content_digest([f['name'],i,'transform'])}
                b={**a,'kind':'dictionary','id':f['name']+'.dictionary.'+str(i),'digest':content_digest([f['name'],i,'dictionary'])} if operation=='enum' else None
                f['steps'].append({'transform':a,'dictionary':b,'operation':operation,'mapping':mapping})
        t={**self.t,'normalization':ref(n)};art=compile_taxonomy_preview(self.scope,self.p,n,t)
        st=stage(self.p,n,self.values)
        for f in n['fields']:
            st['values'][f['name']]['lineage']['chain']={'catalog':n['primitive_catalog'],'steps':[{k:v for k,v in x.items() if k!='mapping'} for x in f['steps']]}
        result=self.eval(art,self.row(st))[0];self.assertEqual(result['outcome'],'classified')
        self.assertEqual(result['lineage']['core.action']['chain'],st['values']['action']['lineage']['chain'])
        bad=deepcopy(st);bad['values']['action']['lineage']['chain']['steps'][0]['transform']['digest']='e'*64
        with self.assertRaises(RuntimeError):self.eval(art,self.row(bad))
        bad=deepcopy(st);bad['values']['actor']['value']='x'*33
        with self.assertRaises(RuntimeError):self.eval(art,self.row(bad))
