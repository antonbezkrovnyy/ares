"""Actual F03/F04/K05 local scripted summary search, never source raw."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from ares_core.knowledge_registry import KnowledgeRegistry,KnowledgeSession
from ares_core.knowledge_maintenance import KnowledgeMaintenance
from ares_core.summary_research_tools import SummaryResearchTools
from ares_core.engine_types import EngineError
from test_research_gateway import Harness,HELD,TRAINING
from test_knowledge_maintenance import verdict

class SummaryTools(TestCase):
    def setUp(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup);self.root=Path(tmp.name);self.views=[]
        def choose(v):
            self.views.append(v);h=v["history"]
            if not h:return {"action":"tool","tool_id":"parser.search_research","args":{"query":0}}
            if h[-1].get("tool_id")=="parser.search_research":
                return {"action":"tool","tool_id":"parser.get_research_summary","args":{"slot":0}}
            return {"action":"defer","reason":"insufficient_information"}
        self.h=Harness(self.root,script=choose);self.addCleanup(self.h.close)
        self.k=KnowledgeRegistry(self.root/"k.db",gate=verdict);self.addCleanup(self.k.close)
        self.m=KnowledgeMaintenance(self.k,self.root/"m.db",policy=lambda *_:True);self.addCleanup(self.m.close)
        owner=self.m.session(self.h.scope,"owner",roles=("owner",),domain="parser");self.owner=owner
        self.reader=self.m.session(self.h.scope,"reader",roles=("researcher",),domain="parser")
        writer=self.k.session(self.h.scope,"owner",roles=("owner",),domain="parser")
        ref=writer.record_evidence("source",kind="research",content={"raw":"PROTECTED_SOURCE"},operation_id="source")
        r=self.reader.propose_summary(title="Capture",lesson="Approved lesson",limitations=["Check controls"],tags=["capture"],
                       outcome="blocked",research_refs=[ref],release_refs=[],audience=["reader"],operation_id="summary")
        a=owner.review_summary(r,decision="approve",safe_for_reuse=True,expected_revision=0,operation_id="approve")
        self.pin={"ref":r,"approval_digest":a["digest"]}
    def install(self,domain=None):
        h=self.h;w=SummaryResearchTools(domain or h.domain,self.reader,h.store,h.adm["task_ref"],h.route,queries=["capture"],
                 disclosures=[self.pin],authorize_disclosure=lambda *a:True,synthetic_authorized=True)
        h.domain=w;h.policy.permissions|=w.tool_permissions;h.bridge=h.bridge_for();return w
    def test_actual_script_and_no_raw(self):
        w=self.install()
        with patch.object(KnowledgeSession,"read_evidence",side_effect=AssertionError("raw read")):
            result=self.h.run()
        self.assertEqual((result.model_calls,result.tool_calls),(3,2))
        self.assertEqual(self.views[2]["history"][-1]["observation"]["material"]["lesson"],"Approved lesson")
        for text in ("PROTECTED_SOURCE",HELD,TRAINING):self.assertNotIn(text,str(self.views))
    def test_revocation_blocks_next_model(self):
        self.install();self.h.run(1)
        self.owner.review_summary(self.pin["ref"],decision="revoke",safe_for_reuse=False,expected_revision=1,operation_id="revoke")
        try:self.h.run(1)
        except EngineError:pass
        self.assertEqual(len(self.views),1)
