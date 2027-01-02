"""Private authenticated Prometheus scrape endpoint, no Docker socket or writes."""
import argparse,hmac,os,re,socket
from http.server import HTTPServer,BaseHTTPRequestHandler
from pathlib import Path
from .runtime_stand import _owned_file
from .stand_ops_metrics import identity,observe,render

class MetricsServerError(ValueError):pass
def need(ok):
    if not ok:raise MetricsServerError('metrics_server.configuration')
def credential(path):
    fd=_owned_file(Path(path),writable=False)
    with os.fdopen(fd,'rb') as f:raw=f.read(66)
    need(re.fullmatch(rb'[0-9a-f]{64}\n',raw) is not None)
    return raw[:-1]

class Source:
    def __init__(self,root):
        self.root,_,self.pin=identity(root)
    def scrape(self):return render(observe(self.root,expected_identity=self.pin)).encode('ascii')

class Server(HTTPServer):
    allow_reuse_address=True
    address_family=socket.AF_INET
    request_queue_size=8
    def __init__(self,source,token,*,bind='127.0.0.1',port=9464,approve_private_network=False):
        need(type(source) is Source and type(token) is bytes and re.fullmatch(rb'[0-9a-f]{64}',token) is not None)
        need(type(port) is int and 0<=port<=65535 and (bind=='127.0.0.1' or bind=='0.0.0.0' and approve_private_network is True))
        self.source=source;self._header=b'Bearer '+token
        super().__init__((bind,port),Handler)
    def authorized(self,headers):
        values=headers.get_all('Authorization') or []
        if len(values)!=1 or len(values[0])>80 or not values[0].isascii():return False
        return hmac.compare_digest(values[0].encode('ascii'),self._header)
    def get_request(self):
        sock,peer=super().get_request();sock.settimeout(3);return sock,peer
    def handle_error(self,*_):return

class Handler(BaseHTTPRequestHandler):
    protocol_version='HTTP/1.0'
    server_version='ARES-private-metrics'
    sys_version=''
    def log_message(self,*_):return
    def send_error(self,code,*_,**__):self._send(code,b'')
    def _send(self,code,body):
        self.close_connection=True
        self.send_response_only(code)
        self.send_header('Content-Type','text/plain; version=0.0.4; charset=utf-8')
        self.send_header('Content-Length',str(len(body)))
        self.send_header('Cache-Control','no-store')
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Connection','close')
        self.end_headers()
        if body:self.wfile.write(body)
    def do_GET(self):
        if not self.server.authorized(self.headers):return self._send(401,b'')
        if self.path!='/metrics':return self._send(404,b'')
        if self.headers.get_all('Transfer-Encoding') or any(x!='0' for x in (self.headers.get_all('Content-Length') or [])):
            return self._send(400,b'')
        try:body=self.server.source.scrape()
        except Exception:return self._send(503,b'')
        return self._send(200,body)
    def do_POST(self):return self._send(405,b'')
    do_HEAD=do_POST
    do_PUT=do_POST
    do_DELETE=do_POST

def main(argv=None):
    p=argparse.ArgumentParser(allow_abbrev=False);p.add_argument('--root',type=Path,required=True);p.add_argument('--token-file',type=Path,required=True);p.add_argument('--bind',choices=('127.0.0.1','0.0.0.0'),default='127.0.0.1');p.add_argument('--port',type=int,default=9464);p.add_argument('--approve-private-network',action='store_true');a=p.parse_args(argv)
    try:
        with Server(Source(a.root),credential(a.token_file),bind=a.bind,port=a.port,approve_private_network=a.approve_private_network) as server:
            server.serve_forever()
        return 0
    except Exception:print('metrics_server.failed_closed');return 1
if __name__=='__main__':raise SystemExit(main())
