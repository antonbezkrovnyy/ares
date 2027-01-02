
import importlib.util
import unittest
from pathlib import Path
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('ares_ops',Path(__file__).resolve().parents[1]/'ares-ops.py');ops=importlib.util.module_from_spec(spec);spec.loader.exec_module(ops)
class OpsTests(unittest.TestCase):
    def test_restarting_is_not_running(self):
        with patch.object(ops,'docker',return_value='restarting true true 1 4\n'):
            v=ops.inspect_state('a'*12);self.assertEqual(v,{'state':'restarting','running':False,'exit_code':1,'restart_count':4})
    def test_running_and_ambiguous(self):
        with patch.object(ops,'docker',return_value='running true false 0 0\n'):
            self.assertTrue(ops.inspect_state('b'*12)['running'])
        self.assertEqual(ops.statuses({'live-parser':['a'*12,'b'*12]})['live-parser']['state'],'ambiguous')
    def test_closed_logs(self):
        valid='{"format":"ares.live-parser.ops/1","event":"heartbeat","at_epoch":1,"active_futures":2,"publication_failures":0,"worker_failures":1,"prepare_failures":0,"busy_polls":0}'
        unsafe=valid[:-1]+',"raw":"SECRET"}'
        bad=valid.replace('"active_futures":2','"active_futures":"SECRET"')
        got=ops.safe_logs('\n'.join([valid,unsafe,bad,'SECRET','{}']))
        self.assertEqual(len(got),1);self.assertNotIn('SECRET',str(got))
