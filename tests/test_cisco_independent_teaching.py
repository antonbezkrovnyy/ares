"""Independent, synthetic-only parser controls and actual generic F05 execution."""
from collections import Counter
import hashlib,ipaddress,os,re,stat
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase,skipUnless
from uuid import uuid4
from ares_core.contracts import canonical_json
from ares_core.compiler import compile_parser_preview
from ares_core.domains.pipeline import parse
from ares_core.f07_pilot import RustRuntime,runtime_binary
from ares_core.parser_controls import evaluate_parser
from ares_core import cisco_independent_teaching as independent

SEED=b'local-only-independent-fixture-test-seed'
SOURCE='synthetic.asa.rare'
def uid():return str(uuid4())

def rule(family):
    """Test-only owner reference grammar, never supplied to a model."""
    parts=[('<','pri','uint',1),('>','date_local','words',3),(' ','clock_local','token',1)]
    if family=='asa-106023-numbered-hostless':
        parts += [(': %ASA-4-106023: Deny protocol ','protocol_number','uint',1),(' src ','src_zone','token',1),
                  (':','src_ip','ipv4',1),(' dst ','dst_zone','token',1),(':','dst_ip','ipv4',1),
                  (' by access-group "','acl','token',1),('" [','hash1','hex',1),(', ','hash2','hex',1)]
    else:
        if family=='asa-106100-interval-host':
            parts.append((' ','host','token',1));prefix=' : %ASA-'
        else:prefix=': %ASA-'
        parts += [(prefix,'severity','uint',1),('-106100: access-list ','acl','token',1),
                  (' denied ','protocol','token',1),(' ','src_zone','token',1),('/','src_ip','ipv4',1),
                  ('(','src_port','uint',1),(') -> ','dst_zone','token',1),('/','dst_ip','ipv4',1),
                  ('(','dst_port','uint',1),(') hit-cnt ','hit_count','uint',1),(' ','interval','uint',1),
                  ('-second interval [','hash1','hex',1),(', ','hash2','hex',1)]
    return {'format':'ares.parser/1.0.0','id':family+'.reference','source':SOURCE,'version':'1.0.0',
            'capture_schema':'1.0.0','codec':'literal-template','max_bytes':4096,'discriminators':{},
            'captures':[{'name':k,'key':k,'required':True} for _,k,_,_ in parts],
            'template':{'parts':[{'literal':literal,'key':k,'mode':mode,'words':words} for literal,k,mode,words in parts],'suffix':']'}}

class IndependentTests(TestCase):
    def test_exact_disjoint_lanes_and_owner_reference_acceptance(self):
        material=independent.material(SEED);self.assertEqual(material,independent.material(SEED))
        self.assertNotEqual(material,independent.material(b'alt-independent-fixture-seed-32'))
        self.assertEqual(set(material),set(independent.FAMILIES));seen=set()
        rules={k:rule(k) for k in material}
        for family,data in material.items():
            peers=[r for k,r in rules.items() if k!=family]
            lanes=[data['training'],[c['raw'] for c in data['controls']],[c['raw'] for c in data['blind_controls']]]
            for lane in lanes:
                self.assertEqual(len(set(lane)),len(lane));self.assertFalse(set(lane)&seen);seen.update(lane)
            self.assertEqual(len(data['training']),3)
            for x in data['training']:
                self.assertEqual(parse(type('R',(),{'to_dict':lambda self:{'parsers':list(rules.values())}})(),x,SOURCE)['outcome'],'unique_match')
            for controls in (data['controls'],data['blind_controls']):
                self.assertEqual(Counter(x['category'] for x in controls),{'positive':1,'boundary':1,'negative':2})
                result=evaluate_parser(rules[family],controls,competing_rules=peers)
                self.assertTrue(result['passed'],result)
                for x in controls:
                    self.assertNotIn(x['raw'],str(data['owner_contract']))
                    for ip in re.findall(r'(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])',x['raw']):
                        self.assertTrue(any(ipaddress.IPv4Address(ip) in ipaddress.IPv4Network(n+'.0/24') for n in independent.DOC_NETS))

    def test_owner_private_export_training_and_controls_separate(self):
        with TemporaryDirectory() as td:
            root=Path(td)/'out'
            with self.assertRaises(independent.IndependentTeachingError):independent.output(root,SEED,approve=False)
            manifest=independent.output(root,SEED,approve=True)
            self.assertEqual(manifest['format'],independent.FORMAT);self.assertFalse(manifest['owner_egress_approval'])
            self.assertEqual(manifest['blocked_formats'],['unreviewed-comma-delimited-wire-grammar'])
            self.assertEqual(stat.S_IMODE(root.stat().st_mode),0o700)
            for files in manifest['files'].values():
                for kind,x in files.items():
                    path=root/x['file'];self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o600)
                    self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),x['sha256'])
                training=(root/files['training']['file']).read_bytes()
                self.assertNotIn(b'expected',training);self.assertNotIn(b'INVALID-TRAILER',training)
                self.assertNotIn(b'candidate_rejected',training)
            self.assertEqual((root/'manifest.json').read_bytes(),canonical_json(manifest))
            with self.assertRaises(FileExistsError):independent.output(root,SEED,approve=True)

    @skipUnless(runtime_binary(),'actual Rust runtime required')
    def test_actual_rust_preview_agrees_with_independent_facts_and_peers(self):
        data=independent.material(SEED);rules={k:rule(k) for k in data}
        native=RustRuntime(runtime_binary(),isolated_environment=True);scope={k:uid() for k in ('installation_id','tenant_id','environment_id')}
        class Rules:
            def to_dict(self):return {'parsers':list(rules.values())}
        all_ir=compile_parser_preview(list(rules.values()))
        for family,p in data.items():
            for controls in (p['controls'],p['blind_controls']):
                inp=[{'raw':c['raw'],'scope':scope,'source':SOURCE,'observation_id':uid()} for c in controls]
                got=native._call('parse-preview',all_ir,inp)
                self.assertEqual(got,[parse(Rules(),c['raw'],SOURCE) for c in controls])
                alone=native._call('parse-preview',compile_parser_preview([rules[family]]),inp)
                for c,actual,own in zip(controls,got,alone):
                    exp=c['expected'];outcome=exp['outcome']
                    if outcome=='candidate_rejected':self.assertEqual(own['outcome'],'unknown_format')
                    else:
                        self.assertEqual(actual['outcome'],outcome)
                        self.assertEqual(actual['captures'],exp['captures'])
