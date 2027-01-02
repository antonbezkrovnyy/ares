"""Persistent control config and actual isolated Temporal namespace acceptance."""
import os,secrets,unittest
from dataclasses import asdict
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from ares_core.contracts import canonical_json
from ares_core.nats_transport import DeliveryPolicy
try:
    import ares_core.stand_temporal_compose as compose
    SDK=True
except ImportError:SDK=False


def config():
    p='ares-stand-'+secrets.token_hex(8)
    return {'format':'ares.stand.control.config/1','project':p,'namespace':'ares-control-'+p,'retention_seconds':86400,'poll_limits':{'poll_seconds':1,'collect_limit':32,'publish_limit':8},'control_limits':{'poll_seconds':3,'max_ticks':64,'activity_timeout_seconds':780},'docker_stop_seconds':900,'broker_policy':asdict(DeliveryPolicy())}

@unittest.skipUnless(SDK,'requires Temporal SDK')
class TemporalComposeConfigTests(unittest.TestCase):
    def test_namespace_configuration_has_no_nats_secret_requirement(self):
        with TemporaryDirectory() as td:
            path=Path(td)/'config.json';doc=config();path.write_bytes(canonical_json(doc));path.chmod(0o444)
            with patch.object(compose,'CONFIG',path),patch.object(compose,'SECRET_DIR',Path(td)/'no-secrets'):
                value,pl,cl,bp,url=compose.configured(broker_credentials=False)
                self.assertEqual(value,doc);self.assertEqual(bp,DeliveryPolicy());self.assertIsNone(url)
                with self.assertRaises((OSError,ValueError)):compose.configured()
                path.chmod(0o644)
                with self.assertRaisesRegex(compose.TemporalComposeError,'private_mount'):compose.configured(broker_credentials=False)

ADDR=os.environ.get('TEMPORAL_ADDRESS','')
LOCAL=ADDR.rsplit(':',1)[0] in ('127.0.0.1','localhost','temporal','[::1]')
@unittest.skipUnless(SDK and LOCAL,'requires isolated local real Temporal service')
class TemporalComposeNamespaceTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_namespace_registration_exact_retention_and_stable_id(self):
        doc=config()
        with patch.object(compose,'ADDRESS',ADDR):
            with self.assertRaisesRegex(compose.TemporalComposeError,'namespace_missing'):await compose.verified_client(doc)
            _,first=await compose.verified_client(doc,register=True)
            _,again=await compose.verified_client(doc)
            self.assertEqual(first,again);self.assertEqual(first['retention_seconds'],86400);self.assertTrue(first['id'])
            with self.assertRaisesRegex(compose.TemporalComposeError,'namespace_identity'):
                await compose.verified_client({**doc,'retention_seconds':86401},register=True)
