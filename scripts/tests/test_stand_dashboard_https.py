"""Local synthetic certificate/HTTP checks + scripted Docker contract, not Nginx deployment."""
import argparse
import contextlib
import http.server
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import tempfile
from threading import Thread
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "stand-dashboard-https.py"
spec = importlib.util.spec_from_file_location("stand_dashboard_https", SCRIPT)
p = importlib.util.module_from_spec(spec); spec.loader.exec_module(p)
PUBLIC, BIND = "192.0.2.23", "10.11.12.13"
IMAGE = "sha256:" + "a" * 64
CID = "b" * 64


class ContractTests(unittest.TestCase):
    def test_exact_template_and_argv(self):
        args = p.options([PUBLIC, BIND, "--self-signed"])
        self.assertEqual(args.port, 8443)
        conf = p.config_text(PUBLIC, BIND, 8443)
        for marker in (f"listen {BIND}:8443 ssl;", '"'+PUBLIC+':8443" 1;',
                       '"https://'+PUBLIC+':8443" "http://127.0.0.1:8765";',
                       "ssl_protocols TLSv1.2 TLSv1.3;", "access_log off;", "error_log /dev/null crit;",
                       "proxy_pass http://127.0.0.1:8765;", "proxy_pass_request_headers off;",
                       "proxy_set_header Authorization $http_authorization;", "proxy_set_header Host 127.0.0.1:8765;",
                       "if ($request_method != GET)", "if ($ares_route_ok = 0)",
                       "default 0; / 1; /dashboard.css 1; /dashboard.js 1; /api/snapshot 1; /api/results 1;"):
            self.assertIn(marker, conf)
        self.assertNotIn("@PUBLIC_IP@", conf); self.assertEqual(conf.count("listen "), 1)
        self.assertNotIn("Access-Control-Allow-Origin", conf)
        self.assertNotIn("X-Forwarded", conf)
        argv = p.container_args(IMAGE, Path("/tmp/private-proxy/tls"), "65532:65532", network="host")
        self.assertEqual(argv[argv.index("--network") + 1], "host")
        self.assertEqual(argv[argv.index("--pull") + 1], "never")
        self.assertIn("--read-only", argv); self.assertIn("--cap-drop", argv)
        self.assertIn("type=bind,src=/tmp/private-proxy/tls,dst=/run/ares-tls,readonly", argv)
        self.assertNotIn("--publish", argv); self.assertNotIn("--privileged", argv)
        self.assertNotIn("docker.sock", " ".join(argv)); self.assertNotIn("/var/lib/ares", " ".join(argv))
        self.assertIn("--log-driver", argv); self.assertEqual(argv[argv.index("--log-driver") + 1], "none")
        for i in [i for i,x in enumerate(argv) if x == "--env"]:
            self.assertTrue(argv[i+1].endswith("="))
        self.assertEqual(argv[-6:], ["nginx", IMAGE,"-e","/dev/null","-c","/run/ares-tls/nginx.conf"])

    def test_rejections_before_any_operation(self):
        for bad in ("0.0.0.0","127.0.0.1","224.1.1.1","192.0.2.01","192.0.2.1;foo", "example.com", "::1", "https://192.0.2.1"):
            with self.assertRaises(argparse.ArgumentTypeError): p.ipv4(bad)
        for bad in ("8765","443","08443","65536","8443;foo"):
            with self.assertRaises(argparse.ArgumentTypeError): p.port(bad)
        for bad in ("nginx:latest","some/image:1.2.3","nginx:stable", "-arg"):
            with self.assertRaises(argparse.ArgumentTypeError): p.image_tag(bad)
        for flags in ([], ["--self-signed", "--cert-dir", "/tmp/other"], ["--cert-dir", "/tmp/other", "--unknown"]):
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()): p.options([PUBLIC,BIND,*flags])

    def test_docker_context_identity_and_deny_paths_scripted(self):
        def docker(argv, reason):
            if argv[:2]==["context","show"]: return "default"
            if argv[:2]==["context","inspect"]: return "unix:///var/run/docker.sock"
            if argv[:1]==["info"]:
                return {"{{.OSType}}":"linux", "{{.OperatingSystem}}":"Ubuntu", "{{json .SecurityOptions}}":"[]"}[argv[-1]]
            if argv[:2]==["image","inspect"]: return IMAGE
            raise AssertionError(argv)
        with patch.dict(os.environ,{"DOCKER_HOST":"", "DOCKER_CONTEXT":""}), patch.object(p,"docker_text",side_effect=docker) as cli:
            self.assertEqual(p.local_image(p.DEFAULT_IMAGE),IMAGE)
            self.assertEqual(cli.call_args.args[0],["image","inspect",p.DEFAULT_IMAGE,"--format","{{.Id}}"])
        for override in ({"DOCKER_HOST":"ssh://elsewhere"},{"DOCKER_CONTEXT":"other"}):
            with patch.dict(os.environ,override), patch.object(p,"docker_text") as cli:
                with self.assertRaisesRegex(p.LaunchError,"local_linux"): p.local_image(p.DEFAULT_IMAGE)
                cli.assert_not_called()
        with patch.dict(os.environ,{"DOCKER_HOST":"", "DOCKER_CONTEXT":""}), patch.object(p,"docker_text",side_effect=["default","tcp://remote:2375"]):
            with self.assertRaisesRegex(p.LaunchError,"local_linux"): p.local_image(p.DEFAULT_IMAGE)

    def test_cleanup_exact_ephemeral_identity_only(self):
        name="ares-dashboard-https-"+"c"*32; label="c"*32
        with patch.object(p,"docker_text",return_value=f"{CID} {name} {label}"),patch.object(p,"call") as action:
            p.cleanup_owned(name,label)
            self.assertEqual(action.call_args.args[0],["docker","container","rm","--force",CID])
        with patch.object(p,"docker_text",return_value=f"{CID} {name} other"),patch.object(p,"call") as action:
            with self.assertRaisesRegex(p.LaunchError,"owner_mismatch"): p.cleanup_owned(name,label)
            action.assert_not_called()
        with patch.object(p,"docker_text",side_effect=p.LaunchError("docker unavailable")),patch.object(p,"call") as action:
            with self.assertRaises(p.LaunchError):p.cleanup_owned(name,label)
            action.assert_not_called()

    def test_launch_scripted_order_no_listener_before_config_and_scoped_cleanup(self):
        for fail_test, interrupt in ((False,False),(True,False),(False,True)):
            with self.subTest(fail_test=fail_test,interrupt=interrupt):
                args=p.options([PUBLIC,BIND,"--self-signed"]);events=[];roots=[]
                def cert(public,tls,**kw):
                    roots.append(tls.parent);(tls/"server.crt").write_text("PUBLIC FIXTURE CERTIFICATE\n");(tls/"server.key").write_text("PRIVATE FIXTURE KEY\n")
                    return ":".join(["AA"]*32)
                def call(argv,**kw):
                    events.append(("test",argv));self.assertIn("none",argv);self.assertEqual(argv[-1],"-t")
                    self.assertIn("listen 127.0.0.1:8443 ssl;",(roots[-1]/"tls/nginx-test.conf").read_text())
                    if fail_test:raise p.LaunchError("proxy.nginx_config_test_failed")
                    return b""
                def create(argv,reason):
                    events.append(("create",argv));self.assertEqual(argv[0],"create");self.assertIn("host",argv);self.assertIn("--restart",argv)
                    self.assertIn("listen "+BIND+":8443 ssl;",(roots[-1]/"tls/nginx.conf").read_text());return CID
                proc=SimpleNamespace(poll=lambda:0,wait=lambda **kw:0)
                def start(argv,**kw):events.append(("start",argv));self.assertEqual(argv,["docker","start","--attach",CID]);return proc
                def verify(*_):
                    events.append(("verify",None))
                    if interrupt: raise KeyboardInterrupt
                with patch.object(p,"local_image",return_value=IMAGE),patch.object(p,"backend_ready"),patch.object(p,"port_available"),patch.object(p,"certificate",side_effect=cert),patch.object(p,"owner_mount",return_value="65532:65532"),patch.object(p,"call",side_effect=call),patch.object(p,"docker_text",side_effect=create),patch.object(p,"inspect_owned",return_value=CID),patch.object(p.subprocess,"Popen",side_effect=start),patch.object(p,"verify_listener",side_effect=verify),patch.object(p,"cleanup_owned",side_effect=lambda *x:events.append(("cleanup",x))),contextlib.redirect_stdout(io.StringIO()) as out:
                    if fail_test:
                        with self.assertRaisesRegex(p.LaunchError,"config_test_failed"):p.launch(args)
                    elif interrupt:
                        with self.assertRaises(KeyboardInterrupt):p.launch(args)
                    else:self.assertEqual(p.launch(args),0)
                self.assertEqual([x[0] for x in events],["test"] if fail_test else ["test","create","start","verify","cleanup"])
                self.assertNotIn("PRIVATE FIXTURE KEY",out.getvalue());self.assertFalse(roots[-1].exists())


@unittest.skipUnless(shutil.which("openssl"),"actual OpenSSL required")
class ActualCertificateTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory(); self.addCleanup(t.cleanup); self.root=Path(t.name)
        self.source=self.root/"source"; self.source.mkdir(mode=0o700)
        self.fingerprint=p.certificate(PUBLIC,self.source,self_signed=True,source=None)

    def test_real_certificate_ip_match_and_private_copy(self):
        cert=self.source/"server.crt"
        good=subprocess.run(["openssl","verify","-trusted",str(cert),"-purpose","sslserver","-verify_ip",PUBLIC,str(cert)],capture_output=True)
        self.assertEqual(good.returncode,0,good.stderr)
        bad=subprocess.run(["openssl","verify","-trusted",str(cert),"-purpose","sslserver","-verify_ip","192.0.2.24",str(cert)],capture_output=True)
        self.assertNotEqual(bad.returncode,0)
        dst=self.root/"copy"; dst.mkdir(mode=0o700)
        self.assertEqual(p.certificate(PUBLIC,dst,self_signed=False,source=self.source),self.fingerprint)
        self.assertEqual((dst/"server.key").stat().st_mode & 0o777,0o600)
        dst=self.root/"wrong"; dst.mkdir(mode=0o700)
        with self.assertRaisesRegex(p.LaunchError,"ip_mismatch"):
            p.certificate("192.0.2.24",dst,self_signed=False,source=self.source)

    def test_private_key_symlink_hardlink_or_broad_permissions_refused(self):
        key=self.source/"server.key"; original=key.read_bytes()
        for variant in ("symlink","hardlink","broad"):
            with self.subTest(variant=variant):
                key.unlink(); other=self.root/(variant+".key");other.write_bytes(original);other.chmod(0o600)
                if variant=="symlink": key.symlink_to(other)
                elif variant=="hardlink":os.link(other,key)
                else:key.write_bytes(original);key.chmod(0o644)
                dst=self.root/variant;dst.mkdir(mode=0o700)
                with self.assertRaisesRegex(p.LaunchError,"private_cert_file_required"):p.copy_certificate(self.source,dst)

    def test_real_tls_verified_leaf_and_tokenless_denial_probe(self):
        seen=[]
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self,*_):pass
            def do_GET(self):
                seen.append((self.path,self.headers.get("Host"),self.headers.get("Origin"),self.headers.get("Authorization")))
                data=json.dumps({"format":"ares.local.dashboard/1.0.0","available":False,"reason":"access_capability_required"}).encode()
                self.send_response(403);self.send_header("Content-Length",str(len(data)));self.end_headers();self.wfile.write(data)
        class QuietServer(http.server.HTTPServer):
            def handle_error(self,*_):pass
        with QuietServer(("127.0.0.1",0),Handler) as srv:
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(str(self.source/"server.crt"),str(self.source/"server.key"))
            srv.socket=ctx.wrap_socket(srv.socket,server_side=True)
            thread=Thread(target=srv.serve_forever,daemon=True);thread.start()
            try:
                args=SimpleNamespace(bind_ip="127.0.0.1",public_ip=PUBLIC,port=srv.server_port)
                proc=SimpleNamespace(poll=lambda:None)
                p.verify_listener(args,self.source/"server.crt",self.fingerprint,proc)
                self.assertEqual(seen,[("/api/snapshot",f"{PUBLIC}:{srv.server_port}",f"https://{PUBLIC}:{srv.server_port}",None)])
                with self.assertRaisesRegex(p.LaunchError,"fingerprint_mismatch"):
                    p.verify_listener(args,self.source/"server.crt",": ".join(["AA"]*32).replace(" ",""),proc)
            finally:srv.shutdown();thread.join(5)


if __name__ == "__main__": unittest.main()
