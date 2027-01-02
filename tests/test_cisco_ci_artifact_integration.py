"""Actual native fake-SSE wrapper -> strict artifact validator, no network/real key."""
import importlib.util
from pathlib import Path
from unittest import TestCase,skipUnless,mock
from ares_core.f07_pilot import runtime_binary

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('cisco_artifact_validator',ROOT/'scripts/check-cisco-independent-live-artifacts.py')
validator=importlib.util.module_from_spec(spec);spec.loader.exec_module(validator)

@skipUnless(runtime_binary(),'actual Rust runtime required')
class ArtifactIntegrationTests(TestCase):
    def test_exact_fake_wrapper_result_and_envelope_validate(self):
        import test_cisco_independent_live as fixture
        from ares_core.contracts import canonical_json
        real=fixture.run;checked=[]
        def wrapped(workspace,runtime,family,key,public_key,fingerprint,encrypted,*,authorize):
            result=real(workspace,runtime,family,key,public_key,fingerprint,encrypted,authorize=authorize)
            parent=Path(workspace).parent;summary=parent/'ci-aggregate.json';summary.write_bytes(canonical_json(result));summary.chmod(0o600)
            export=parent/'ci-upload'
            self.assertTrue(validator.prepare(summary,encrypted,export,fingerprint=fingerprint))
            self.assertEqual({x.name for x in export.iterdir()},{'aggregate.json','owner-only.enc.json'})
            self.assertNotIn(key.encode(),(export/'aggregate.json').read_bytes())
            self.assertNotIn(key.encode(),(export/'owner-only.enc.json').read_bytes())
            self.assertEqual((export/'aggregate.json').read_bytes(),canonical_json(result))
            checked.append(True);return result
        with mock.patch.object(fixture,'run',side_effect=wrapped):
            fixture.IndependentLiveTests('test_fake_sse_encrypted_only').test_fake_sse_encrypted_only()
        self.assertEqual(checked,[True])
