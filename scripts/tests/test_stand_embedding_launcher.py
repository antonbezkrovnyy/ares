import importlib.util,json,unittest
from pathlib import Path
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('stand_pilot',Path(__file__).resolve().parents[1]/'stand-pilot.py');p=importlib.util.module_from_spec(spec);spec.loader.exec_module(p)
class EmbeddingLauncherTests(unittest.TestCase):
    def test_explicit_approval_flags(self):
        a=p.parse(['provision-live-embedding','/tmp/stand','--delivery-v2','--disk-buffer','--control-profile','--approve-live-embedding','--expires-at-epoch','2000000000','--timeout-seconds','900','--lease-seconds','3600'])
        self.assertTrue(a.approve_live_embedding and a.control_profile)
    def test_app_only_internal_network_and_no_admin_mount(self):
        project='ares-stand-'+'a'*16;env={'ARES_K01_SECRET_DIR':'/private/k01'};compose=lambda *_a,**_k:b'a'*64+b'\n'
        nets=json.dumps({project+'_k01':{},project+'_live-provider-egress':{}}).encode()
        app={'Destination':'/run/k01/app','RW':False,'Source':'/private/k01/app'}
        for mounts,ok in (([app],True),([{**app,'RW':True}],False),([app,{'Destination':'/run/k01/admin'}],False)):
            with patch.object(p,'run',side_effect=[nets,b'true',json.dumps(mounts).encode()]):
                if ok:p.embedding_worker_network(project,env,compose,require=True)
                else:
                    with self.assertRaises(p.PilotError):p.embedding_worker_network(project,env,compose,require=True)
