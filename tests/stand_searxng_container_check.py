"""Disposable internal SearXNG fixture; never a provider or public query."""
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import http.client
import json
import sys
import time
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

from ares_core.contracts import canonical_json
from ares_core.domains.examples import demo_scope
from ares_core.parser_searxng import FORMAT, PublicSearch, SearchPolicyError

QUERY="ARES synthetic public documentation fixture"
URL="https://docs.example.com/public-fixture"
TOPIC="public.fixture"
COUNT={"queries":0,"unexpected":0}

class Peer(BaseHTTPRequestHandler):
    def log_message(self,*_):pass
    def reply(self,value,status=200):
        b=canonical_json(value);self.send_response(status);self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(b)));self.end_headers();self.wfile.write(b)
    def do_GET(self):
        target=urlsplit(self.path)
        if target.path=="/health":return self.reply({"ready":True})
        if target.path=="/count":return self.reply(dict(COUNT))
        if target.path!="/search" or parse_qs(target.query)!={"q":[QUERY]} or self.headers.get("Authorization"):
            COUNT["unexpected"]+=1;return self.reply({},400)
        COUNT["queries"]+=1
        self.reply({"results":[{"url":URL,"title":"Public fixture","content":"Untrusted external reference fixture."}]})

def count():
    c=http.client.HTTPConnection("search-fixture",8090,timeout=5)
    try:
        c.request("GET","/count");r=c.getresponse();assert r.status==200;return json.loads(r.read())
    finally:c.close()

def probe():
    ident={"scope":demo_scope(),"source":"synthetic.search","operator_id":str(uuid4())}
    p={"format":FORMAT,**ident,"expires_at_epoch":int(time.time())+60,"public_query_egress_authorized":True,
       "max_queries":1,"max_results":2,"timeout_seconds":10,"max_response_bytes":65536,
       "max_result_chars":256,"topics":[{"id":TOPIC,"label":"Public fixture","public_query":QUERY}]}
    body=canonical_json(p)
    s=PublicSearch(body,hashlib.sha256(body).hexdigest(),ident,verify=lambda:True)
    before=count()
    summary,material=s.search(TOPIC)
    assert summary=={"topic":TOPIC,"status":"results","result_count":1},summary
    assert material["classification"]=="untrusted_public_search_result"
    assert material["results"][0]["url"]==URL
    assert "Untrusted external reference fixture" in material["results"][0]["snippet"]
    assert s.search(TOPIC)==(summary,material)
    try:s.search("unapproved.topic")
    except SearchPolicyError:pass
    else:raise AssertionError("unapproved topic accepted")
    after=count()
    assert after=={"queries":before["queries"]+1,"unexpected":0},after
    print(json.dumps({"searxng_actual_image_internal_query":True,"fake_upstream_queries":1,
                      "untrusted_reference_marked":True,"external_search_queries":0,"model_calls":0},sort_keys=True))

if __name__=="__main__":
    assert len(sys.argv)==2 and sys.argv[1] in ("peer","probe")
    if sys.argv[1]=="peer":ThreadingHTTPServer(("0.0.0.0",8090),Peer).serve_forever()
    else:probe()
