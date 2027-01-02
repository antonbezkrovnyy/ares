"""Static workflow fences and real local encrypted-envelope allowlist; no provider."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('cisco_artifacts',ROOT/'scripts/check-cisco-independent-live-artifacts.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

def write(path,value):
    from ares_core.contracts import canonical_json
    path.write_bytes(canonical_json(value));path.chmod(0o600)

def aggregate():
    return {'state':'staged','possible_handoffs':4,'model_calls_recorded':4,'tool_calls_recorded':10,
            'validation_passed':True,'blind_passed':True,'encrypted_owner_trace':True,
            'publication':False,'activation':False,'provider_calls_recorded':4,'settled_calls':4,
            'unsettled_calls':0,'feedback_count':2,'peer_regression_passed':True}

class WorkflowTests(unittest.TestCase):
    def test_exact_manual_fences_no_private_corpus_or_secret_build(self):
        text=(ROOT/'.github/workflows/cisco-independent-live.yml').read_text()
        self.assertIn('workflow_dispatch:',text)
        self.assertNotIn('pull_request:',text);self.assertNotIn('push:',text)
        self.assertIn("github.ref == 'refs/heads/integration/next-acceptance'",text)
        self.assertIn("github.repository == 'antonbezkrovnyy/ares'",text)
        self.assertIn("github.actor == 'antonbezkrovnyy' && github.triggering_actor == 'antonbezkrovnyy'",text)
        self.assertIn('github.run_attempt == 1',text)
        self.assertIn('github.sha == inputs.approved_source_commit',text)
        self.assertIn('inputs.confirm_external_independent_teaching == true',text)
        self.assertIn('inputs.confirm_included_chat_plan == true',text)
        self.assertIn('inputs.confirm_case_budget == true',text)
        self.assertIn('permissions: {}',text)
        self.assertIn('cancel-in-progress: false',text)
        self.assertIn('cargo +1.85.1 build --release --locked',text)
        self.assertNotIn('react-open-agent',text)
        self.assertNotIn('test_data/',text)
        self.assertNotIn('secrets.',text.split('- name: Execute one authorized independent synthetic case')[0])
        self.assertNotIn('secrets.',text.split('- name: Validate closed aggregate')[1])
        self.assertEqual(text.count('secrets.PARSER_AI_API_KEY'),1)
        self.assertIn('unset PARSER_AI_BASE_URL PARSER_AI_MODEL',text)
        self.assertIn('unset PARSER_AI_API_KEY',text)
        self.assertIn('--expected-sha "$GITHUB_SHA"',text)
        self.assertIn('> "$case_dir/output/aggregate.stdout" 2> "$case_dir/output/private.stderr"',text)
        self.assertIn('actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02',text)
        upload=text.split('- name: Retain only closed aggregate')[1].split('- name: Remove only')[0]
        self.assertIn('/aggregate.json',upload);self.assertIn('/owner-only.enc.json',upload)
        self.assertNotIn('/workspace',upload);self.assertNotIn('private.stderr',upload)

    def test_strict_aggregate_rejects_extra_free_text_and_false_success(self):
        good=aggregate();self.assertEqual(m.checked_aggregate(good),good)
        cases=[{**good,'raw':'PRIVATE_FAKE_PROVIDER_TEXT'},
               {**good,'model_calls_recorded':True},{**good,'publication':True},
               {**good,'possible_handoffs':121},{**good,'blind_passed':False},
               {**good,'encrypted_owner_trace':False},{**good,'state':'provider-error-raw'},
               {**good,'settled_calls':8}]
        for bad in cases:
            with self.subTest(case=list(bad)):
                with self.assertRaises(ValueError):m.checked_aggregate(bad)

    def test_failed_or_malformed_result_never_claims_zero_handoffs(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);inp=root/'aggregate';trace=root/'trace';out=root/'upload'
            write(inp,{'state':'failed_closed'})
            self.assertTrue(m.prepare(inp,trace,out))
            self.assertEqual(json.loads((out/'aggregate.json').read_text()),{'state':'failed_closed'})
            self.assertFalse((out/'owner-only.enc.json').exists())
            bad=root/'bad';bad.write_text('PRIVATE_FAKE_PROVIDER_TEXT');bad.chmod(0o600)
            out2=root/'upload2';self.assertFalse(m.prepare(bad,trace,out2))
            value=json.loads((out2/'aggregate.json').read_text())
            self.assertEqual(value['state'],'unverified');self.assertEqual(value['accounting'],'unknown')
            self.assertNotIn('possible_handoffs',value)
            self.assertNotIn('PRIVATE_FAKE_PROVIDER_TEXT',str(value))

    @unittest.skipUnless(importlib.util.find_spec('cryptography'),'real local envelope crypto required')
    def test_real_encrypted_envelope_recipient_and_aad_binding(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from ares_core.research_trace import seal,decrypt_owner
        import hashlib
        private=rsa.generate_private_key(public_exponent=65537,key_size=3072);public=private.public_key()
        fp=hashlib.sha256(public.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()
        payload={'format':'ares.cisco.owner-trace/1','private':'PRIVATE_FAKE_TRACE_MARKER'}
        enc=seal(m.AAD,payload,public,fp)
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);inp=root/'aggregate';trace=root/'trace';out=root/'upload'
            write(inp,aggregate());write(trace,enc)
            self.assertTrue(m.prepare(inp,trace,out,fingerprint=fp))
            self.assertEqual({p.name for p in out.iterdir()},{'aggregate.json','owner-only.enc.json'})
            sealed=json.loads((out/'owner-only.enc.json').read_text())
            self.assertEqual(sealed,enc)
            self.assertEqual(decrypt_owner(sealed,m.AAD,private,fp),payload)
            for path in out.iterdir():
                self.assertNotIn(b'PRIVATE_FAKE_TRACE_MARKER',path.read_bytes())
            bad=root/'bad';changed={**enc,'header':{**enc['header'],'recipient_sha256':'0'*64}}
            write(bad,changed);out2=root/'upload2'
            self.assertFalse(m.prepare(inp,bad,out2,fingerprint=fp))
            self.assertFalse((out2/'owner-only.enc.json').exists())
            self.assertEqual(json.loads((out2/'aggregate.json').read_text())['state'],'unverified')

    def test_valid_encrypted_owner_trace_survives_unknown_summary(self):
        if not importlib.util.find_spec('cryptography'):self.skipTest('crypto required')
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from ares_core.research_trace import seal
        import hashlib
        public=rsa.generate_private_key(public_exponent=65537,key_size=3072).public_key()
        fp=hashlib.sha256(public.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);inp=root/'missing';trace=root/'trace';out=root/'upload'
            write(trace,seal(m.AAD,{'format':'ares.cisco.owner-trace/1'},public,fp))
            self.assertFalse(m.prepare(inp,trace,out,fingerprint=fp))
            self.assertTrue((out/'owner-only.enc.json').is_file())
            self.assertEqual(json.loads((out/'aggregate.json').read_text())['state'],'unverified')
