#!/usr/bin/env python3
"""Actual pinned native Vector disk queue recovery, synthetic loopback only."""
import base64
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import importlib.util
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
from threading import Lock,Thread
import time
from uuid import UUID

REPO=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(REPO/'src'))
from ares_core import stand_vector_disk as disk
SPEC=importlib.util.spec_from_file_location('pilot',REPO/'scripts/stand-pilot.py')
pilot=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(pilot)


def wait(fn,timeout=30):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        try:
            if value:=fn():return value
        except (OSError,disk.DiskError):pass
        time.sleep(.2)
    raise RuntimeError('disk.native_probe_timeout')


def port():
    with socket.socket() as s:
        s.bind(('127.0.0.1',0))
        return s.getsockname()[1]


def main():
    vector=Path(sys.argv[1]).resolve();version=subprocess.check_output([vector,'--version']).decode()
    assert version.startswith('vector 0.64.0 '),version
    rows={};accepted={};errors=[];lock=Lock();up=[False]
    class Peer(BaseHTTPRequestHandler):
        def log_message(self,*a):pass
        def do_GET(self):
            self.send_response(200 if self.path=='/health' else 404);self.end_headers()
        do_HEAD=do_GET
        def do_POST(self):
            try:
                assert self.path=='/v2/events'
                body=self.rfile.read(int(self.headers['Content-Length']))
                with lock:
                    for raw in body.splitlines():
                        j=json.loads(raw);assert set(j)=={'id','received_at_ms','raw_b64'}
                        ident=UUID(j['id']);assert int.from_bytes(ident.bytes[:6],'big')==j['received_at_ms']
                        event=base64.b64decode(j['raw_b64'],validate=True)
                        assert rows.setdefault(str(ident),event)==event
                        if up[0]:accepted[str(ident)]=event
                    status=200 if up[0] else 503
                self.send_response(status);self.end_headers()
            except Exception as e:
                errors.append(type(e).__name__);self.send_response(400);self.end_headers()
    server=ThreadingHTTPServer(('127.0.0.1',0),Peer);t=Thread(target=server.serve_forever,daemon=True);t.start()
    p=None
    try:
        with tempfile.TemporaryDirectory(prefix='ares-native-vector-disk-') as td:
            root=Path(td);data=root/'spool';data.mkdir(mode=0o700)
            source_port=port();metrics_port=port();disk.METRICS_PORT=metrics_port
            c={'source':'synthetic.audit','listen':'127.0.0.1','port':source_port,'trusted_private_link':False,
               'batch_rows':1,'frame_bytes':4096,'vector_events':1,'idle_seconds':1,
               'http_timeout_seconds':60,'retry_attempts':200,'local_processing_authorized':True}
            b=pilot.render(c,v2=True,disk={'max_bytes':pilot.MIN_DISK})
            b=b.replace(b'/var/lib/vector',str(data).encode()).replace(b'0.0.0.0:5514',f'127.0.0.1:{source_port}'.encode()).replace(b'http://ingress:5515',f'http://127.0.0.1:{server.server_port}'.encode()).replace(b'127.0.0.1:9598',f'127.0.0.1:{metrics_port}'.encode())
            cfg=root/'vector.toml';cfg.write_bytes(b)
            subprocess.run([vector,'validate','--deny-warnings','--no-environment',cfg],check=True,capture_output=True,timeout=30)
            log=root/'vector.log'
            def launch():
                with log.open('ab') as out:
                    return subprocess.Popen([vector,'--config',cfg,'--require-healthy','true','--graceful-shutdown-limit-secs','5'],stdout=out,stderr=out)
            def ready():
                with socket.create_connection(('127.0.0.1',source_port),timeout=.5):return True
            p=launch();wait(ready)
            events=[f'private synthetic queue record {i}'.encode() for i in range(8)]
            with socket.create_connection(('127.0.0.1',source_port),timeout=2) as s:
                s.sendall(b'\n'.join(events[:-1])+b'\n')
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
                s.sendto(events[-1],('127.0.0.1',source_port))
            def queued():
                m=disk.metrics()['observed_metrics']
                with lock:attempted=bool(rows)
                return m if attempted and (m['buffer_size_events'] or 0)>0 else None
            metric=wait(queued,30)
            assert metric['buffer_size_events']>0
            time.sleep(1) # Vector documents periodic disk synchronization; not a sender ACK.
            assert any(f.is_file() for f in data.rglob('*'))
            p.kill();p.wait(timeout=10);p=None
            with lock:up[0]=True
            p=launch();wait(ready)
            def delivered():
                with lock:return set(accepted.values())==set(events)
            wait(delivered,45)
            with lock:
                assert len(accepted)==len(events) and set(accepted)==set(rows) and not errors
            wait(lambda:disk.metrics()['observed_metrics']['buffer_size_events']==0,30)
            p.terminate();assert p.wait(timeout=10)==0;p=None
            print('Actual native Vector 0.64 validated; synced synthetic TCP/UDP disk queue recovered after forced process death with stable UUIDs and empty observed gauge.')
    finally:
        if p is not None:p.kill();p.wait(timeout=10)
        server.shutdown();server.server_close();t.join()


if __name__=='__main__':main()
