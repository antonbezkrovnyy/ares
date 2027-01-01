"""Actual recovered native XP -> exact converter handoff; fixture CLI is not vendor proof."""
import copy,hashlib,json,os,sys
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from ares_core.contracts import content_digest,digest_bytes
from ares_core.bundle_registry import BundleError
from ares_core.f07_pilot import runtime_binary
from ares_core.mp_xp_export import run_demo
from ares_core.logicore_export import (prepare_conversion,write_prepared,convert_prepared,write_converted,
    LocalConverterCLI,verify_runtime,CONVERSION_CONFIG)

@unittest.skipUnless(runtime_binary(),"actual Rust runtime required for input candidate")
class LogicoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=TemporaryDirectory();cls.addClassCleanup(cls.tmp.cleanup);cls.root=Path(cls.tmp.name)
        outcome=run_demo(cls.root/"xp",runtime=runtime_binary())
        cls.candidate=json.loads(Path(outcome["package_path"]).read_text())
        cls.id=outcome["candidate_id"]
    def prepared(self):return prepare_conversion(self.candidate,approved_candidate_id=self.id)
    def fixture(self,mode="success"):
        root=self.root/("fixture-"+mode);root.mkdir(exist_ok=True);exe=root/"converter"
        # Separate protocol fixture, always labeled non-converter proof.
        code=f"""#!{sys.executable}
import json,os,sys,pathlib
args=sys.argv[1:]
assert args[:3]==['dump','--type','normalization']
def path(name):return pathlib.Path(args[args.index(name)+1])
data=json.loads(path('--input').read_text())
assert set(data)=={{'rules'}} and len(data['rules'])==1
r=data['rules'][0];assert set(r)=={{'id','name','formula'}}
assert 'ARES_TEST_SECRET' not in os.environ
mode={mode!r}
result={{'id':r['id'],'name':r['name'],'status':'failure' if mode=='failure' else 'success','error_message':'fixture rejection' if mode=='failure' else None}}
path('--results').write_text(json.dumps({{'results':[result]}}))
if mode=='timeout':
 import time;time.sleep(5)
y={{'appendix':None,'rules':[{{'name':r['name'],'uuid':r['id'] if mode!='wrong-id' else 'wrong','subformulas':None,
 'rule_info':{{'grok':{{'kind':'TEXT','pattern':'{{$ares_raw=REST}}'}},'condition':'fixture condition','body':'fixture body mp_string()'}}}}]}}
if mode=='failure':y['rules']=[]
# JSON is YAML-compatible; this is deliberately NOT a translated rule.
path('--output').write_text(json.dumps(y) if mode!='duplicate' else 'appendix: null\\nappendix: null\\nrules: []\\n')
"""
        exe.write_text(code);exe.chmod(0o700);sha=digest_bytes(exe.read_bytes())
        return {"format":CONVERSION_CONFIG,"kind":"protocol_fixture","version":"test-fixture","source_revision":"not-vendor",
            "executable":str(exe),"installation_root":str(root),"installation_files":[{"path":"converter","sha256":sha}],
            "executable_sha256":sha,"timeout_seconds":1 if mode=="timeout" else 10,"max_output_bytes":1024*1024}
    def convert(self,prepared,config):
        return convert_prepared(prepared,config,LocalConverterCLI(),approved_handoff_id=prepared["manifest"]["handoff_id"],
                                approved_config_digest=content_digest(config))
    def test_actual_native_candidate_preparation(self):
        p=self.prepared();m=p["manifest"];self.assertEqual(m["status"],"awaiting_converter")
        self.assertEqual(p["converter_input"]["rules"],[{"id":self.id,"name":self.candidate["mapping"]["parser"]["id"],
            "formula":self.candidate["formula"]}]);self.assertEqual(len(p["replay_cases"]),17);self.assertFalse(m["logicore_runtime_verified"])
        directory=self.root/"prepared";a=write_prepared(p,directory);self.assertEqual(a,write_prepared(p,directory))
        self.assertFalse(any(x.suffix==".yml" for x in directory.iterdir()))
        bad=copy.deepcopy(self.candidate);bad["formula"]+="tamper"
        with self.assertRaisesRegex(BundleError,"logicore.xp_candidate"):prepare_conversion(bad,approved_candidate_id=self.id)
        with self.assertRaisesRegex(BundleError,"logicore.xp_candidate"):prepare_conversion(self.candidate,approved_candidate_id="0"*64)
    @unittest.skipUnless(__import__("importlib").util.find_spec("yaml"),"optional PyYAML validator")
    def test_exact_protocol_subprocess_nonpromotable_fixture(self):
        p=self.prepared();cfg=self.fixture()
        os.environ["ARES_TEST_SECRET"]="not-for-child"
        try:c=self.convert(p,cfg)
        finally:os.environ.pop("ARES_TEST_SECRET",None)
        self.assertEqual(c["manifest"]["status"],"protocol_fixture_not_converter_proof")
        self.assertEqual(c["manifest"]["potential_helper_identifiers"],["mp_string"])
        result=write_converted(c,self.root/"output");self.assertTrue(result["yaml_path"].endswith(".fixture-only.yml"))
        self.assertFalse(result["logicore_runtime_verified"])
        class Never:
            def replay(self,**x):raise AssertionError("fixture must not be replayed as target")
        b={"runtime_version":"fixture","runtime_sha256":"1"*64,"helpers_digest":"2"*64,"configuration_digest":"3"*64}
        with self.assertRaisesRegex(BundleError,"logicore.runtime_candidate"):
            verify_runtime(c,b,Never(),approved_candidate_id=c["manifest"]["logicore_candidate_id"],approved_binding_digest=content_digest(b))
    @unittest.skipUnless(__import__("importlib").util.find_spec("yaml"),"optional PyYAML validator")
    def test_failures_no_partial_yaml(self):
        p=self.prepared()
        for mode,reason in (("failure","logicore.converter_rule_failed"),("wrong-id","logicore.yaml_identity"),
            ("duplicate","logicore.yaml_shape"),("timeout","logicore.converter_timeout")):
            with self.subTest(mode=mode),self.assertRaisesRegex(BundleError,reason):self.convert(p,self.fixture(mode))
        config=self.fixture("tamper")
        Path(config["executable"]).write_text("not approved")
        with self.assertRaisesRegex(BundleError,"logicore.converter_installation"):self.convert(p,config)
        cfg=self.fixture("auth")
        with self.assertRaisesRegex(BundleError,"logicore.authorization"):
            convert_prepared(p,cfg,LocalConverterCLI(),approved_handoff_id=p["manifest"]["handoff_id"],approved_config_digest="0"*64)
