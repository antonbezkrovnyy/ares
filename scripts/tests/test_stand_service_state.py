
import importlib.util
import unittest
from pathlib import Path
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('stand_pilot',Path(__file__).resolve().parents[1]/'stand-pilot.py');p=importlib.util.module_from_spec(spec);spec.loader.exec_module(p)
class ServiceStateTests(unittest.TestCase):
    def test_restarting_is_not_running(self):
        with patch.object(p,'run',side_effect=[b'a'*12+b'\n',b'restarting true true 1 4\n']):
            self.assertEqual(p.service_state('a','live-parser',{}),{'state':'restarting','running':False,'exit_code':1,'restart_count':4})
    def test_missing_and_multiple(self):
        with patch.object(p,'run',return_value=b''):self.assertEqual(p.service_state('a','live-parser',{})['state'],'absent')
        with patch.object(p,'run',return_value=b'a'*12+b'\n'+b'b'*12+b'\n'):self.assertEqual(p.service_state('a','live-parser',{})['state'],'ambiguous')
