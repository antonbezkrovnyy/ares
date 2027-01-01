"""K17 synthetic local scripted exact vendor reference, real F03 readback."""
from datetime import timedelta
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
from ares_core._f04 import timestamp
from ares_core.knowledge_registry import KnowledgeRegistry
from ares_core.reference_gateway import (OfficialDocument,ReferenceCatalog,ReferenceBudget,ReferenceJournal,ReferenceGateway,
                                          ReferenceError,ScriptedReferencePeer,ScriptedResponse)
from ares_core.reference_research_tools import ReferenceResearchTools
from ares_core.engine_types import EngineError
from test_research_gateway import Harness,HELD,TRAINING
URL="https://docs.vendor.example/messages/M100";URL2="https://docs.vendor.example/messages/M200";BODY=b"Synthetic public reference."
def document(url=URL,id_="M100",expected=None):return OfficialDocument("fixture-vendor","product","1.0","message_id",id_,url,expected)
def response(body=BODY,url=URL):return ScriptedResponse(200,url,"text/plain; charset=utf-8",body)
class ReferenceTests(TestCase):
    def setUp(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup);self.root=Path(tmp.name);self.views=[]
        def choose(v):
            self.views.append(v);h=v["history"]
            if not h:return {"action":"tool","tool_id":"parser.reference_catalog","args":{"kind":"all"}}
            if h[-1].get("tool_id")=="parser.reference_catalog":return {"action":"tool","tool_id":"parser.reference_read","args":{"slot":0}}
            return {"action":"defer","reason":"insufficient_information"}
        self.h=Harness(self.root,script=choose);self.addCleanup(self.h.close)
        self.k=KnowledgeRegistry(self.root/"k.db");self.addCleanup(self.k.close)
        self.owner=self.k.session(self.h.scope,"owner",roles=("owner",),domain="parser");self.j=ReferenceJournal(self.root/"ref.db");self.addCleanup(self.j.close)
        self.peer=ScriptedReferencePeer({URL:response()});self.catalog=ReferenceCatalog((document(),document(URL2,"M200")),("docs.vendor.example",))
        self.budget=ReferenceBudget(1,256,256,5);self.allow=True;self.disclose=True
    def service(self,peer=None,journal=None,catalog=None):
        h=self.h;return ReferenceGateway(h.session,h.scheduler,h.store,self.owner,journal or self.j,catalog or self.catalog,self.budget,peer or self.peer,
            admission_id=h.adm["admission_id"],route_ref=h.route,authorize_egress=lambda *_:self.allow,authorize_disclosure=lambda *_:self.disclose)
    def grant(self,s):return s.approve(confirmed_public_catalog=True,available_until=timestamp(self.h.scheduler.clock()+timedelta(seconds=100)))
    def err(self,code,fn,*a,**kw):
        with self.assertRaises(ReferenceError) as e:fn(*a,**kw)
        self.assertEqual(str(e.exception),code)
    def test_url_bounds(self):
        for v in ("http://docs.vendor.example/a","https://docs.vendor.example/a?raw=secret","https://user:password@docs.vendor.example/a","https://docs.vendor.example/%2e/a","https://127.0.0.1/a","https://docs.vendor.example/../a"):
            self.err("reference.config",document,v)
    def test_exact_grant_budget_evidence_review(self):
        s=self.service();self.err("reference.denied",s.fetch,0);self.grant(s)
        self.allow=False;self.err("reference.denied",s.fetch,0);self.allow=True
        r=s.fetch(0);self.assertEqual(r["state"],"settled");self.assertEqual(s.fetch(0),r);self.err("reference.budget_exhausted",s.fetch,1)
        self.assertEqual(len(self.peer.requests),1);self.err("reference.not_available",s.readback,0)
        self.assertEqual(s.review_material(0)["document"]["body_sha256"],sha256(BODY).hexdigest())
        s.approve_model_read(0,evidence_ref=r["evidence_ref"],confirmed_public_excerpt=True)
        self.assertEqual(s.readback(0)["excerpt"],BODY.decode());self.assertEqual(self.h.calls(),[])
        s.revoke_model_read(0);self.err("reference.not_available",s.readback,0)
    def test_unknown_no_retry(self):
        p=ScriptedReferencePeer({URL:"unknown"});s=self.service(peer=p);self.grant(s);r=s.fetch(0)
        self.assertEqual(r["state"],"unknown");self.assertIsNone(s.usage()["confirmed_total_body_bytes"]);self.assertEqual(s.fetch(0),r);self.assertEqual(len(p.requests),1)
    def test_crash_after_k01_recover(self):
        s=self.service();self.grant(s);old=self.owner.record_evidence
        class Lost(BaseException):pass
        def fail(*a,**kw):old(*a,**kw);raise Lost()
        with patch.object(self.owner,"record_evidence",side_effect=fail):
            with self.assertRaises(Lost):s.fetch(0)
        self.assertEqual(s.fetch(0)["state"],"received");j=ReferenceJournal(self.root/"ref.db");self.addCleanup(j.close)
        self.assertEqual(self.service(journal=j).reconcile(0)["state"],"settled");self.assertEqual(len(self.peer.requests),1);self.assertEqual(len(self.owner.history(kind="research")),1)
    def test_concurrent_one_request(self):
        s=self.service();self.grant(s);j=ReferenceJournal(self.root/"ref.db");self.addCleanup(j.close)
        o=self.service(journal=j)
        with ThreadPoolExecutor(max_workers=2) as ex:list(ex.map(lambda port:port.fetch(0),[s,o]))
        self.assertEqual(len(self.peer.requests),1);self.assertEqual(s.usage()["request_reservations"],1)
    def test_actual_k05_local_read(self):
        s=self.service();self.grant(s);r=s.fetch(0);s.approve_model_read(0,evidence_ref=r["evidence_ref"],confirmed_public_excerpt=True)
        h=self.h;w=ReferenceResearchTools(h.domain,s);h.domain=w;h.policy.permissions|=w.tool_permissions;h.bridge=h.bridge_for()
        with patch.object(self.peer,"fetch",side_effect=AssertionError("model fetch")):
            result=h.run()
        self.assertEqual((result.model_calls,result.tool_calls),(3,2));self.assertEqual(self.views[2]["history"][-1]["observation"]["material"]["excerpt"],BODY.decode())
        self.assertNotIn(HELD,str(self.views));self.assertNotIn(TRAINING,str(self.views));self.assertEqual(len(self.peer.requests),1)
    def test_revoked_prior_read_stops_next_dispatch(self):
        s=self.service();self.grant(s);r=s.fetch(0);s.approve_model_read(0,evidence_ref=r["evidence_ref"],confirmed_public_excerpt=True)
        h=self.h;w=ReferenceResearchTools(h.domain,s);h.domain=w;h.policy.permissions|=w.tool_permissions;h.bridge=h.bridge_for();h.run(1)
        s.revoke_model_read(0)
        try:h.run(1)
        except EngineError:pass
        self.assertEqual(len(self.views),1)
