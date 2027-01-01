"""Actual local subprocess fixture only; never an official MP SDK claim."""
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

from ares_core.mp_sdk_adapter import (FIXTURE, RECEIPT, SDKConfig, SDKError,
    SDKLimits, LocalSDKAdapter, inspect_installation, config_document, _approved_file)


RCC = r'''
import json,os,pathlib,sys,time
assert not os.environ.get("TEST_PRIVATE_SECRET")
a=sys.argv[1:]
if a==["--version"]:
    print("fixture-rcc 0.0");sys.exit(0)
assert a[0]=="--lang=normalization"
assert a[1].startswith("--taxonomy=") and a[2].startswith("--schema=")
assert a[3].startswith("--formula-appendix=") and a[4].endswith("/formula.xp")
assert a[5].startswith("--output=") and a[6].startswith("--lib-path=")
for i in (1,2,3):assert pathlib.Path(a[i].split("=",1)[1]).is_file()
assert pathlib.Path(a[6].split("=",1)[1]).is_dir()
formula=pathlib.Path(a[4]).read_bytes();assert formula
if formula==b"sleep":time.sleep(20)
if formula==b"flood":print("q"*8192)
if formula==b"nonzero":print("private fixture diagnostic",file=sys.stderr);sys.exit(7)
pathlib.Path(a[5].split("=",1)[1]).write_text(json.dumps({"fixture_graph":True}))
'''

NORMALIZER = r'''
import json,os,pathlib,sys
assert not os.environ.get("TEST_PRIVATE_SECRET")
a=sys.argv[1:]
if a==["--version"]:
    print("fixture-normalizer 0.0");sys.exit(0)
assert a[:3]==["--raw","--mime=text/plain","--stat"]
assert a[3].startswith("--not-norm=") and len(a)==5
assert json.loads(pathlib.Path(a[4]).read_bytes())=={"fixture_graph":True}
wire=sys.stdin.buffer.read();assert wire.endswith(b"\n") and wire.count(b"\n")==1
raw=wire[:-1].decode("utf-8")
if raw=="reject":
    print("Normalized: 0 (0.00%)\nNot normalized: 1 (100.00%)\nTotal: 1",file=sys.stderr)
    pathlib.Path(a[3].split("=",1)[1]).write_text(json.dumps({"body":raw}));sys.exit(0)
if raw=="missing-rejection":
    print("Normalized: 0 (0.00%)\nNot normalized: 1 (100.00%)\nTotal: 1",file=sys.stderr);sys.exit(0)
print("Normalized: 1 (100.00%)\nNot normalized: 0 (0.00%)\nTotal: 1",file=sys.stderr)
if raw=="badstats":print("Total: 1",file=sys.stderr)
if raw=="duplicate":print('{"body":"duplicate","src.port":7,"src.port":8}');sys.exit(0)
if raw=="graphchange":pathlib.Path(a[4]).write_text("{}")
print(json.dumps({"body":"wrong" if raw=="mismatch" else raw,"time":"2027-01-01T00:00:00.000Z",
    "src.port":"7" if raw=="string" else 7,"extra":4,"nullable":None}))
'''

def script(path,body):
    path.write_text("#!"+sys.executable+"\n"+body)
    path.chmod(0o700)

def row(tag,raw):
    return {"id":tag,"raw":raw,"raw_sha256":hashlib.sha256(raw.encode()).hexdigest()}


@unittest.skipUnless(os.name=="posix", "local POSIX subprocess limits")
class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        p=Path(self.temp.name)
        script(p/"rcc",RCC);script(p/"normalizer-cli",NORMALIZER)
        for name in ("taxonomy.json","schema.json","appendix.xp"):(p/name).write_text("{}")
        for name in ("kb","macros","support"):
            (p/name).mkdir();(p/name/"manifest").write_text(name)
        self.cfg=SDKConfig(p/"rcc",p/"normalizer-cli",p/"taxonomy.json",p/"schema.json",p/"kb",
            p/"appendix.xp",p/"macros",(p/"support",),(("PATH","/usr/bin:/bin"),("LANG","C.UTF-8"),("TZ","UTC")),
            "fixture-rcc 0.0","fixture-normalizer 0.0",SDKLimits(2,30,8,4096,1024,8192,262144,1048576,32,4096,4096),
            mode="scripted_fixture")
        self.snap=inspect_installation(self.cfg)
    def adapter(self,cfg=None,snap=None,allow=True):
        return LocalSDKAdapter(cfg or self.cfg,approved_installation_digest=(snap or self.snap)["installation_digest"],authorize=lambda _:allow)
    def replay(self,adapter,inputs,formula="fixture"):
        return adapter.compile_and_replay(sdk_binding=self.snap["sdk_binding"],formula=formula,
            inputs=inputs,projection_fields=["missing","nullable","src.port","time"])
    def expect_error(self,raw,reason):
        adapter=self.adapter()
        with self.assertRaisesRegex(SDKError,reason):self.replay(adapter,[row("x",raw)])
        self.assertEqual(adapter.last_report["status"],"failed")
    def test_verified_fixture_processes_exact_projection_and_reject(self):
        a=self.adapter()
        prev=os.environ.get("TEST_PRIVATE_SECRET")
        os.environ["TEST_PRIVATE_SECRET"]="not inherited"
        try:r=self.replay(a,[row("positive","allow"),row("negative","reject"),row("typing","string")])
        finally:
            if prev is None:os.environ.pop("TEST_PRIVATE_SECRET",None)
            else:os.environ["TEST_PRIVATE_SECRET"]=prev
        self.assertEqual(r["format"],FIXTURE);self.assertNotEqual(r["format"],RECEIPT)
        self.assertEqual(r["cases"][0]["actual"],{"nullable":None,"src.port":7,"time":"2027-01-01T00:00:00Z"})
        self.assertEqual(r["cases"][1],{"id":"negative","raw_sha256":row("negative","reject")["raw_sha256"],"event_count":0,"actual":None})
        self.assertEqual(r["cases"][2]["actual"]["src.port"],"7")
        self.assertEqual(a.last_report["status"],"scripted_fixture_completed")
        self.assertEqual(a.last_report["external_acceptance"],"not_run")
        self.assertEqual(len(a.last_report["processes"]),6)
        self.assertNotIn("not inherited",json.dumps(a.last_report))
        self.assertNotIn("fixture_graph",json.dumps(a.last_report))
    def test_independent_approval_and_changed_binding_prevent_exec(self):
        a=self.adapter(allow=False)
        with self.assertRaisesRegex(SDKError,"authorization"):self.replay(a,[row("x","allow")])
        self.assertEqual(a.last_report["processes"],[])
        self.cfg.taxonomy.write_text("changed")
        a=self.adapter()
        with self.assertRaisesRegex(SDKError,"binding_changed"):self.replay(a,[row("x","allow")])
        self.assertEqual(a.last_report["processes"],[])
    def test_invalid_input_and_version_fail_closed(self):
        a=self.adapter()
        with self.assertRaisesRegex(SDKError,"evidence"):self.replay(a,[row("x","two\nlines")])
        self.assertEqual(a.last_report["processes"],[])
        bad=replace(self.cfg,rcc_version="not actual")
        self.snap=inspect_installation(bad)
        a=self.adapter(bad)
        with self.assertRaisesRegex(SDKError,"version_mismatch"):self.replay(a,[row("x","allow")])
        self.assertEqual(len(a.last_report["processes"]),1)
    def test_unverified_outputs(self):
        for raw,reason in (("mismatch","body_mismatch"),("missing-rejection","rejection_unproven"),
                           ("duplicate","json_duplicate"),("badstats","statistics_invalid"),("graphchange","graph_changed")):
            with self.subTest(raw=raw):self.expect_error(raw,reason)
    def test_process_nonzero_diagnostic_not_exposed(self):
        a=self.adapter()
        with self.assertRaisesRegex(SDKError,"process_compile_failed"):self.replay(a,[row("x","allow")],formula="nonzero")
        self.assertEqual(a.last_report["processes"][-1]["exit_code"],7)
        self.assertNotIn("private fixture diagnostic",json.dumps(a.last_report))
    def test_timeout_and_output_bound(self):
        for formula,reason in (("sleep","timeout_compile"),("flood","process_output_limit")):
            with self.subTest(formula=formula):
                a=self.adapter()
                with self.assertRaisesRegex(SDKError,reason):self.replay(a,[row("x","allow")],formula=formula)
                self.assertEqual(a.last_report["status"],"failed")
    def test_private_candidate_digest_readback(self):
        file=self.cfg.rcc.parent/"candidate.json";file.write_text("{}");file.chmod(0o644)
        digest=hashlib.sha256(file.read_bytes()).hexdigest()
        with self.assertRaisesRegex(SDKError,"path_unsafe"):_approved_file(file,digest,private=True)
        file.chmod(0o600);self.assertEqual(_approved_file(file,digest,private=True),{})
        file.write_text('{"changed":true}')
        with self.assertRaisesRegex(SDKError,"authorization"):_approved_file(file,digest,private=True)
    def test_unsafe_symlink_and_fixture_cli_relabel(self):
        target=self.cfg.rcc.with_name("actual-rcc")
        self.cfg.rcc.rename(target);self.cfg.rcc.symlink_to(target)
        with self.assertRaisesRegex(SDKError,"path_unsafe"):inspect_installation(self.cfg)
        with self.assertRaisesRegex(SDKError,"config"):config_document({"mode":"scripted_fixture"})

if __name__=="__main__":unittest.main()
