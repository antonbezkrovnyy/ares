"""Actual K05/F04 and injected deterministic local mock, no sockets or real secrets."""
import os
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
from unittest import TestCase, mock
from ares_core.contracts import canonical_json,content_digest,digest_bytes,load_json
from ares_core._f04 import ControlError
from ares_core.provider_egress_gate import EgressError,resource
from ares_core.provider_egress_transport import LocalFixtureProvider
import test_provider_egress_gate as gate_fixture

class TransportTests(TestCase):
    def setUp(self):
        f=gate_fixture.EgressTests('test_default_and_classification_scope_context_denial')
        f.setUp();self.addCleanup(f.doCleanups);self.f=f
        f.install()
        self.root=f.path.parent/'secrets';self.root.mkdir(mode=0o700)
        self.file=self.root/(f.policy['secret_version']+'.key')
        self.file.write_bytes(b'fixture-only-test-key\n');self.file.chmod(0o600)
        self.mock_calls=[]
        self.provider=self.new_provider()
        f.gw.providers[resource(f.account)]=self.provider
        f.gw.context_access=self.provider.access

    def new_provider(self,**kwargs):
        f=self.f
        options=dict(policy_digest=content_digest(f.policy),secret_directory=self.root,
                     secret_version=f.policy['secret_version'],mock_exchange=self.exchange,
                     authorize_fixture=True,timeout_seconds=5)
        options.update(kwargs)
        return LocalFixtureProvider(f.gate,f.material,**options)

    def task(self):
        f=self.f;a,r,b=f.task()
        env={'view':{'domain':'parser','tools':[],'synthetic_sample':'local-fixture-unique'},'authoring':None}
        ref=f.material._open(f.material._binding(r),env)
        r=replace(r,context_ref=ref,estimated_input_tokens=16384)
        def guard(req,actual):
            self.assertEqual(req,r);self.assertEqual(actual,env)
        f.material._register_guard(r.task_ref['id'],guard)
        f.contexts[r.call_id]={'task_ref':r.task_ref,'route_ref':r.route_policy_ref,
            'context_ref_digest':content_digest(r.context_ref),'category':'synthetic'}
        # Gate's independent metadata port verifies actual K05 alongside the
        # transport's own reads; it never broadens the grant.
        def context_reader(req,_):
            f.material.context(req)
            return deepcopy(f.contexts[req.call_id])
        f.gate.context_reader=context_reader
        return a,r,b,env

    def exchange(self,**kw):
        self.mock_calls.append(dict(kw))
        self.assertEqual(kw['endpoint'],self.f.policy['endpoint'])
        self.assertEqual(kw['account_id'],self.f.account)
        self.assertEqual(kw['key'],'fixture-only-test-key')
        self.assertEqual(self.f.gate.status()['possible_handoffs'],1)
        payload=load_json(kw['payload'])
        self.assertEqual(payload['model'],self.f.policy['model'])
        self.assertEqual(payload['store'],False)
        return 200, canonical_json({'model':self.f.policy['model'],'usage':{'prompt_tokens':5,'completion_tokens':2,'total_tokens':7},
             'choices':[{'finish_reason':'stop','message':{'content':'{"decision":{"action":"defer","reason":"insufficient_information"}}'}}]})

    def test_exact_payload_durable_before_mock_and_actual_f04_settlement(self):
        f=self.f;a,r,b,env=self.task()
        self.assertTrue(self.provider.before_intent(r)['allowed'])
        with mock.patch('socket.socket',side_effect=AssertionError('network forbidden')):
            result=f.gw.invoke(r,admission_id=a['admission_id'])
            self.assertEqual(result['state'],'settled')
            self.assertEqual(f.gw.invoke(r,admission_id=a['admission_id']),result)
        self.assertEqual(len(self.mock_calls),1)
        sent=self.mock_calls[0]['payload']
        self.assertEqual(sent,canonical_json(self.provider._payload(env,r.estimated_output_tokens)))
        with f.session.atomic() as db:
            row=db.execute('SELECT body,digest FROM provider_egress_handoff').fetchone()
            receipt=load_json(row['body'])
        self.assertEqual(receipt['payload_digest'],digest_bytes(sent))
        self.assertEqual(content_digest(receipt),row['digest'])
        self.assertNotIn(b'fixture-only-test-key',canonical_json(receipt))
        self.assertNotIn(b'local-fixture-unique',canonical_json(receipt))

    def test_approval_secret_version_perms_and_fake_only(self):
        f=self.f;a,r,b,env=self.task()
        for kw in ({'authorize_fixture':False},{'policy_digest':'a'*64},{'secret_version':gate_fixture.uid()}):
            with self.assertRaises((EgressError,ValueError)):self.new_provider(**kw)
        bad=(b'real-looking-key',b'fixture-only-x\nother',b'fixture-only-'+b'x'*300)
        for data in bad:
            self.file.write_bytes(data)
            with self.assertRaises(EgressError):self.provider.before_intent(r)
        self.file.write_bytes(b'fixture-only-test-key\n');self.file.chmod(0o644)
        with self.assertRaises(EgressError):self.provider.before_intent(r)
        self.file.chmod(0o600);other=self.root/'link';os.link(self.file,other)
        with self.assertRaises(EgressError):self.provider.before_intent(r)
        other.unlink();self.file.rename(other);self.file.symlink_to(other)
        with self.assertRaises(EgressError):self.provider.before_intent(r)
        self.file.unlink();os.mkfifo(self.file,0o600)
        with self.assertRaises(EgressError):self.provider.before_intent(r)
        self.assertEqual(self.mock_calls,[]);self.assertEqual(f.gate.status()['possible_handoffs'],0)

    def test_tampered_k05_context_denied_before_receipt(self):
        f=self.f;a,r,b,env=self.task()
        with f.material._db:
            f.material._db.execute('UPDATE k05_turn SET context=?',(canonical_json({**env,'altered':True}).decode(),))
        with self.assertRaises(EgressError):self.provider.before_intent(r)
        self.assertEqual(f.gate.status()['possible_handoffs'],0);self.assertEqual(self.mock_calls,[])

    def test_revocation_after_receipt_blocks_mock_but_keeps_unknown(self):
        f=self.f;a,r,b,env=self.task()
        actual=f.gate.record_handoff
        def revoke(*args,**kwargs):
            receipt=actual(*args,**kwargs)
            f.material.revoke_task(r.task_ref['id'])
            return receipt
        with mock.patch.object(f.gate,'record_handoff',side_effect=revoke):
            with self.assertRaisesRegex(ControlError,'effect.unknown'):f.gw.invoke(r,admission_id=a['admission_id'])
        self.assertEqual(self.mock_calls,[])
        self.assertEqual(f.gate.status()['possible_handoffs'],1)
        self.assertEqual(f.gw.get(r.call_id)['state'],'unknown')

    def test_redirect_never_retry_or_log_payload(self):
        f=self.f;a,r,b,env=self.task()
        def bad(**kw):
            self.mock_calls.append(1)
            return 302,b'local-fixture-unique fixture-only-test-key'
        self.provider.exchange=bad
        with self.assertRaisesRegex(ControlError,'effect.unknown'):f.gw.invoke(r,admission_id=a['admission_id'])
        status=f.gw.get(r.call_id);self.assertEqual(status['state'],'unknown')
        self.assertNotIn('fixture-only-test-key',str(status))
        self.assertNotIn('local-fixture-unique',str(status))
        self.assertEqual(f.gate.status()['possible_handoffs'],1)
        with self.assertRaises(ControlError):f.gw.invoke(r,admission_id=a['admission_id'])
        self.assertEqual(self.mock_calls,[1])

    def test_expired_actual_k05_grant(self):
        f=self.f;a,r,b,env=self.task()
        f.clock.tick(241)
        with self.assertRaises(EgressError):self.provider.before_intent(r)
        self.assertEqual(self.mock_calls,[]);self.assertEqual(f.gate.status()['possible_handoffs'],0)

    def test_secret_file_change_after_receipt_never_sends_new_key(self):
        f=self.f;a,r,b,env=self.task();actual=f.gate.record_handoff
        def change(*args,**kwargs):
            receipt=actual(*args,**kwargs)
            self.file.write_bytes(b'fixture-only-replaced\n')
            return receipt
        with mock.patch.object(f.gate,'record_handoff',side_effect=change):
            with self.assertRaises(ControlError):f.gw.invoke(r,admission_id=a['admission_id'])
        self.assertEqual(self.mock_calls,[])
        self.assertEqual(f.gw.get(r.call_id)['state'],'unknown')
        self.assertEqual(f.gate.status()['possible_handoffs'],1)

    def test_mock_exception_unknown_not_retried_and_no_exception_text(self):
        f=self.f;a,r,b,env=self.task()
        def lost(**kw):
            self.mock_calls.append(1)
            raise RuntimeError('fixture-only-test-key local-fixture-unique')
        self.provider.exchange=lost
        with self.assertRaisesRegex(ControlError,'effect.unknown') as exc:
            f.gw.invoke(r,admission_id=a['admission_id'])
        self.assertEqual(f.gw.get(r.call_id)['state'],'unknown')
        self.assertNotIn('fixture-only-test-key',str(exc.exception))
        self.assertNotIn('local-fixture-unique',str(f.gw.get(r.call_id)))
        with self.assertRaises(ControlError):f.gw.invoke(r,admission_id=a['admission_id'])
        self.assertEqual(self.mock_calls,[1]);self.assertEqual(f.gate.status()['possible_handoffs'],1)

    def test_untrusted_usage_not_settled(self):
        f=self.f;a,r,b,env=self.task()
        def wrong(**kw):
            self.mock_calls.append(1)
            return 200, canonical_json({'model':'unexpected-model','usage':{'prompt_tokens':5,'completion_tokens':2}})
        self.provider.exchange=wrong
        with self.assertRaises(ControlError):f.gw.invoke(r,admission_id=a['admission_id'])
        self.assertEqual(f.gw.get(r.call_id)['state'],'unknown')
        self.assertEqual(self.mock_calls,[1]);self.assertEqual(f.gate.status()['possible_handoffs'],1)

    def test_owner_policy_revoked_after_receipt(self):
        f=self.f;a,r,b,env=self.task();actual=f.gate.record_handoff
        def revoke(*args,**kwargs):
            receipt=actual(*args,**kwargs);f.gate.revoke(authorize=True);return receipt
        with mock.patch.object(f.gate,'record_handoff',side_effect=revoke):
            with self.assertRaises(ControlError):f.gw.invoke(r,admission_id=a['admission_id'])
        self.assertEqual(self.mock_calls,[])
        self.assertEqual(f.gw.get(r.call_id)['state'],'unknown')
        self.assertEqual(f.gate.status()['possible_handoffs'],1)
        self.assertFalse(f.gate.status()['enabled'])
