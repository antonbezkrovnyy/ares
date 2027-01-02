"""Local launcher argv and deny-path checks using an explicit fake Docker CLI.

No Docker service is simulated as healthy and no deployment claim is made.
Actual stand + HTTP behavior is tested in test_stand_dashboard.py.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase

SCRIPT=Path(__file__).resolve().parents[1]/"scripts"/"stand-dashboard.sh"
PROJECT="ares-stand-0123456789abcdef"
PASSWORD="1234567890abcdef"*3
FAKE=r'''
import json,os,sys
a=sys.argv[1:]
if a==["context","show"]:print("default")
elif a[:3]==["context","inspect","default"]:print(os.environ.get("FIXTURE_DOCKER_ENDPOINT","unix:///var/run/docker.sock"))
elif a[:2]==["info","--format"]:print("linux")
elif a[:2]==["volume","inspect"]:
    if 'com.docker.compose.project' in a[-1]:print(os.environ.get("FIXTURE_VOLUME_PROJECT","ares-stand-0123456789abcdef"))
    else:print("runtime-state")
elif a[:2]==["image","inspect"]:print("sha256:"+"a"*64)
elif a and a[0]=="run" and "-d" in a:
    with open(os.environ["FIXTURE_ARGS"]+".anchor","w") as f:json.dump(a,f)
    print("b"*64)
elif a[:2]==["exec","b"*64]:sys.exit(0)
elif a[:2]==["stop","--time"] and a[-1]=="b"*64:
    with open(os.environ["FIXTURE_ARGS"]+".stopped","w") as f:f.write(a[-1])
elif a and a[0]=="run":
    with open(os.environ["FIXTURE_ARGS"],"w") as f:json.dump(a,f)
    print("scripted launcher argv recorded")
else:sys.exit(9)
'''

class LauncherTests(TestCase):
    def setUp(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup);base=Path(tmp.name)
        self.root=base/"stand";self.root.mkdir(mode=0o700)
        self.envfile=self.root/"stand.env";self.envfile.write_text("ARES_STAND_PROJECT="+PROJECT+"\nARES_STAND_NATS_PASSWORD="+PASSWORD+"\n");self.envfile.chmod(0o600)
        bin=base/"bin";bin.mkdir()
        f=bin/"docker";f.write_text("#!"+sys.executable+"\n"+FAKE);f.chmod(0o700)
        self.args=base/"args.json"
        self.env={**os.environ,"PATH":str(bin)+":"+os.environ["PATH"],"FIXTURE_ARGS":str(self.args)}
        self.env.pop("DOCKER_CONTEXT",None);self.env.pop("DOCKER_HOST",None)
    def invoke(self,*,cidfile=None,**extra):
        env={**self.env,**extra}
        argv=["sh",str(SCRIPT),str(self.root),"8765"]
        if cidfile is not None:argv += ["--cidfile",str(cidfile)]
        return subprocess.run(argv,env=env,capture_output=True,text=True,timeout=20)
    def test_exact_readonly_host_loopback_container_launch(self):
        result=self.invoke()
        self.assertEqual(result.returncode,0,result.stderr)
        anchor=json.loads(Path(str(self.args)+".anchor").read_text())
        self.assertEqual(anchor[anchor.index("--network")+1],"none")
        self.assertEqual(anchor[anchor.index("--mount")+1],"type=volume,src="+PROJECT+"_runtime-state,dst=/var/lib/ares")
        self.assertEqual(Path(str(self.args)+".stopped").read_text(),"b"*64)
        self.assertNotIn(PASSWORD," ".join(anchor))
        args=json.loads(self.args.read_text())
        self.assertIn("--read-only",args);self.assertIn("--cap-drop",args);self.assertEqual(args[args.index("--network")+1],"host")
        self.assertEqual(args[args.index("--name")+1],PROJECT+"-dashboard-8765")
        self.assertEqual(args[args.index("--label")+1],"com.ares.dashboard.project="+PROJECT)
        self.assertEqual(args[args.index("--user")+1],"65532:65532")
        self.assertEqual(args[args.index("--log-driver")+1],"none")
        self.assertEqual(args[args.index("--mount")+1],"type=volume,src="+PROJECT+"_runtime-state,dst=/var/lib/ares,readonly")
        self.assertEqual(args[-8:],["python","sha256:"+"a"*64,"-m","ares_core.stand_dashboard","--root","/var/lib/ares","--port","8765"])
        for forbidden in ("--publish","-p","--privileged","--env","--env-file"):
            self.assertNotIn(forbidden,args)
            self.assertFalse(any(v.startswith(forbidden+"=") for v in args))
        for forbidden in ("docker.sock",PASSWORD):
            self.assertNotIn(forbidden," ".join(args))
        self.assertNotIn(PASSWORD,result.stdout+result.stderr)
    def test_private_new_container_id_receipt(self):
        cidfile=self.root/"ci-dashboard.cid"
        result=self.invoke(cidfile=cidfile)
        self.assertEqual(result.returncode,0,result.stderr)
        args=json.loads(self.args.read_text()); self.assertEqual(args[args.index("--cidfile")+1],str(cidfile))
        self.args.unlink()
        cidfile.write_text("existing");cidfile.chmod(0o600)
        self.assertNotEqual(self.invoke(cidfile=cidfile).returncode,0)
        self.assertFalse(self.args.exists())
        public=self.root.parent/"public";public.mkdir(mode=0o755)
        self.assertNotEqual(self.invoke(cidfile=public/"receipt").returncode,0)
        self.assertFalse(self.args.exists())

    def test_remote_engine_wrong_volume_and_private_file_are_denied(self):
        for extra in ({"DOCKER_HOST":"tcp://remote.example:2375"},{"FIXTURE_DOCKER_ENDPOINT":"ssh://remote.example"},
                      {"FIXTURE_VOLUME_PROJECT":"foreign-project"}):
            with self.subTest(extra=list(extra)):
                result=self.invoke(**extra)
                self.assertNotEqual(result.returncode,0)
                self.assertFalse(self.args.exists())
                self.assertNotIn(PASSWORD,result.stdout+result.stderr)
        self.envfile.chmod(0o644)
        self.assertNotEqual(self.invoke().returncode,0)
        self.assertFalse(self.args.exists())
