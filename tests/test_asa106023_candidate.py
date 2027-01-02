"""Independent synthetic checks for the experimental observerless ASA rule."""
import unittest
from uuid import uuid4

from ares_core.asa106023_candidate import (candidate_rules, captures, facts, wire,
    synthetic_controls, REPORTED, NETWORK, DECISION, SOURCE)
from ares_core.asa106100_multimodule_fixture import owner_multimodule_rules
from ares_core.corpus_benchmark import synthetic_controls as old_controls, native_matches_reference
from ares_core.compiler import compile_bundle, validate_bundle_examples
from ares_core.domains.pipeline import evaluate, parse
from ares_core.domains.rules import DomainError
from ares_core.domains.validation import semantic_lineage
from ares_core.f07_pilot import RustRuntime, runtime_binary


class ASA106023CandidateTests(unittest.TestCase):
    def setUp(self):
        self.scope={k:str(uuid4()) for k in ('installation_id','tenant_id','environment_id')}
        self.observation=str(uuid4())

    def evaluate(self, rules, raw, source=SOURCE):
        return evaluate(rules,raw,self.scope,source,self.observation)

    def test_exact_capture_and_typed_modules_without_invented_observer(self):
        rules=candidate_rules('+00:00')
        f=facts(protocol='udp',src_zone='zone#4-test',dst_zone='dmz-2',src_port='0',dst_port='65535')
        msg=wire(f)
        self.assertEqual(parse(rules,msg,SOURCE)['captures'],captures(f))
        r=self.evaluate(rules,msg)
        self.assertEqual(r['outcome'],'complete')
        event=r['event']; mods={m['id']:m['fields'] for m in event['modules']}
        self.assertEqual(set(mods),{REPORTED,NETWORK,DECISION})
        self.assertNotIn('observer',mods[REPORTED]);self.assertNotIn('hit_count',mods[DECISION])
        self.assertEqual(mods[NETWORK]['source_port'],0)
        self.assertEqual(mods[NETWORK]['destination_port'],65535)
        self.assertIs(type(mods[NETWORK]['source_port']),int)
        self.assertEqual(mods[NETWORK]['transport_protocol'],'udp')
        self.assertEqual(len(semantic_lineage(event)),19)

    def test_unsupported_shapes_and_source_fail_closed(self):
        rules=candidate_rules('+00:00');raw=wire(facts())
        examples=[raw.replace(': %ASA-',' synthetic-observer : %ASA-'),
                  raw.replace(' tcp ',' icmp ').replace('/1234','').replace('/443','')
                      .replace(' by access-group',' (type 8, code 0) by access-group'),
                  wire(facts(acl='unsupported space')),raw+' trailing']
        for msg in examples:
            with self.subTest(msg=msg):
                out=self.evaluate(rules,msg)
                self.assertEqual(out['outcome'],'unknown_format');self.assertIsNone(out['event'])
        out=self.evaluate(rules,raw,'synthetic.other.source')
        self.assertEqual(out['outcome'],'unknown_format');self.assertIsNone(out['event'])

    def test_missing_source_timezone_fails_closed(self):
        rules=candidate_rules(None);out=self.evaluate(rules,wire(facts()))
        self.assertEqual(out['outcome'],'normalization_error')
        self.assertEqual(out['diagnostics'],['normalization.event_time.timestamp_context_or_format'])
        self.assertIsNone(out['event'])
        with self.assertRaises(DomainError):compile_bundle(rules,synthetic_controls(self.scope))

    def test_combined_preserves_existing_exact_pins_and_native_control_parity(self):
        old=owner_multimodule_rules('+00:00').to_dict()
        rules=candidate_rules('+00:00',include_existing=True);new=rules.to_dict()
        for kind in ('parsers','normalizers','taxonomies','module_definitions'):
            by_id={x['id']:x for x in new[kind]}
            for x in old[kind]:self.assertEqual(by_id[x['id']],x)
        cases=old_controls(self.scope)+synthetic_controls(self.scope)
        self.assertEqual(len(cases),15)
        bundle=compile_bundle(rules,cases)
        self.assertTrue(validate_bundle_examples(bundle,cases)['passed'])
        binary=runtime_binary()
        if binary is None:self.skipTest('explicit or locally built Rust runtime is required')
        rt=RustRuntime(binary,isolated_environment=True)
        self.assertTrue(rt.gate(bundle,cases)['passed'])
        rows=[{k:c[k] for k in ('scope','source','raw','observation_id')} for c in cases]
        native=rt.evaluate(bundle,rows);again=rt.evaluate(bundle,rows)
        self.assertEqual(native,again);self.assertEqual(len(native),len(cases))
        for c,n in zip(cases,native):
            ref=evaluate(rules,c['raw'],c['scope'],c['source'],c['observation_id'])
            self.assertTrue(native_matches_reference(n,ref,bundle['manifest']['bundle_id']),c['id'])


if __name__=='__main__':unittest.main()
