"""Recovered K05/F04/F03 asset authoring, no network or real model."""
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4
import unittest

from ares_core.engine import AgentEngine
from ares_core.engine_fixture import FixturePolicy
from ares_core.engine_types import Limits
from ares_core.gateway import ModelGateway,RoutePolicy,Limits as GatewayLimits
from ares_core.llm_provider import LEGACY_RULE_FORMATS,response_schema,ProposalError
from ares_core.normalization_asset_wire import ASSET_FORMATS,TASK_KIND,materialize_asset
from ares_core.normalization_asset_research import NormalizationAssetResearch
from ares_core.normalization_knowledge import SEMANTIC,LOOKUP,TRANSFORM,PROFILE
from ares_core.research_gateway import ResearchBridge,ResearchScriptProvider
from ares_core.research_material import ResearchMaterial
from ares_core.scheduler import Scheduler
from ares_core.orchestration import LocalWorkflow
from ares_core.domains.examples import demo_rules
import test_normalization_knowledge as h

ID=lambda:str(uuid4())
def tool(n,**a):return {"action":"tool","tool_id":"normalization.asset."+n,"args":a}
def propose(n,i,wire,*,base=None):return {"action":"propose","tool_id":"normalization.asset."+n,
            "args":{"slot":i,**({} if base is None else {"base":base})},"rule":wire}

class AssetTests(unittest.TestCase):
    setUp=h.NormalizationRecoveryTests.setUp;bootstrap=h.NormalizationRecoveryTests.bootstrap;gate=h.NormalizationRecoveryTests.gate
    args=h.NormalizationRecoveryTests.args;asset=h.NormalizationRecoveryTests.asset;prepare=h.NormalizationRecoveryTests.prepare

    def run_asset(self,d,decision,formats=(*LEGACY_RULE_FORMATS,*ASSET_FORMATS)):
        t=self.state.create_task(ID(),owner_domain="normalization",kind=TASK_KIND,operation_id=ID(),
                                 goal_criteria=d.goal_criteria,input_refs=d.task_inputs)
        t=self.state.transition_task(t["task_id"],"READY",expected_revision=t["revision"],operation_id=ID())
        scheduler=Scheduler(self.state,{"research":1});ad=scheduler.start(t["task_id"],ID(),expected_revision=t["revision"],operation_id=ID())
        with ResearchMaterial(self.path/("turns."+ID()),self.scope) as mat:
            provider=ResearchScriptProvider(mat,decision,supported_rule_formats=formats)
            gw=ModelGateway(self.state,scheduler,providers={"asset":provider},context_access=provider.access,platform_admin=True)
            lim=GatewayLimits(1,32,2_000_000,100_000,{"currency":"USD","amount":"0"})
            if not getattr(self,"_limits_set",False):
                for k,v in (("provider","asset"),("tenant",self.scope["tenant_id"]),("payer","ares")):gw.set_limits(k,v,lim)
                self._limits_set=True
            route=gw.install_route(RoutePolicy(ID(),"normalization","asset",provider.config.model,provider.config.route_kind,
                               provider.config.payer,("synthetic",),lim))
            mat.authorize_task(ad["task_ref"],route,"normalization",synthetic_authorized=True)
            pol=FixturePolicy(self.scope);pol.permissions|=d.tool_permissions
            w=LocalWorkflow(self.state,scheduler,gw)
            bridge=ResearchBridge(w,mat,d,ad,route,provider,policy=pol)
            result=w.run_engine(AgentEngine(self.state,d,bridge,policy=pol,limits=Limits(max_model_calls=16,max_tool_calls=16)),
                                t["task_id"],ad,max_steps=16)
            return result,self.state.get_task(t["task_id"]),w.reconcile(t["task_id"])["calls"]
    def make(self,fmt,id,contract,controls,refs=(),reuse=()):
        d=NormalizationAssetResearch(self.sessions["normalization"], rule_format=fmt,asset_id=id,asset_version="1.0.0",
             contract=contract,controls=controls,state_path=self.path/("asset."+ID()),synthetic_authorized=True,
             model_catalog_refs=list(refs),reuse_refs=list(reuse))
        self.addCleanup(d.close);self.trusted.append(d.controls_ref);return d
    def publish(self,d,wire,repair=None):
        def decide(view):
            hist=view["history"]
            assert "authoring" not in view and "expected" not in view
            if not hist:return tool("inspect")
            if len(hist)==1:return tool("search",mode="approved")
            if len(hist)==2:return propose("draft",0,wire)
            if len(hist)==3:return tool("test",target="draft",slot=0)
            if repair is not None:
                if len(hist)==4:
                    assert not hist[-1]["observation"]["data"]["passed"]
                    return propose("repair",1,repair,base=0)
                if len(hist)==5:return tool("test",target="draft",slot=1)
                if len(hist)==6:return tool("stage",slot=1)
                return {"action":"finish","target":"draft","slot":1}
            if len(hist)==4:
                assert hist[-1]["observation"]["data"]["passed"];return tool("stage",slot=0)
            return {"action":"finish","target":"draft","slot":0}
        r,t,ledger=self.run_asset(d,decide)
        self.assertEqual(r.state,"SUCCEEDED",r)
        self.assertTrue(all(c["state"]=="settled" for c in ledger))
        pin=self.writer.resolve_version(t["result_refs"][0]);self.assertIsNone(self.writer.head(pin["kind"],pin["id"]))
        return self.publishers["normalization"].publish(pin,expected_head=None,operation_id=ID())
    def test_all_four_scoped_authoring_types_actual_bridge(self):
        self.prepare()
        sem_contract={"field":"event_time","meaning":"Canonical UTC timestamp.","choices":[{"type":"string","unit":None},{"type":"timestamp","unit":None}]}
        sem=self.make(SEMANTIC,"semantic.new",sem_contract,h.scalar_cases("timestamp"))
        # Time type really fits; a string-only choice fails held-out timestamp-specific evidence.
        # The negative string case for timestamp ensures incorrect string semantics is rejected.
        semantic=self.publish(sem,{"type_slot":0},repair={"type_slot":1})
        lookup_context={"meaning":"Read, list vocabulary.","keys":[{"value":"read","meaning":"read"},{"value":"list","meaning":"list"}],
             "values":[{"value":"read","meaning":"read"},{"value":"list","meaning":"list"}]}
        lookup=self.publish(self.make(LOOKUP,"lookup.new",lookup_context,h.transform_cases("enum")),
                            {"entries":[{"key_slot":0,"value_slot":0},{"key_slot":1,"value_slot":1}]})
        tr_context={"meaning":"Canonical source action.","operations":["enum"],"dictionaries":[lookup],"offsets":[]}
        transform=self.publish(self.make(TRANSFORM,"transform.new",tr_context,h.transform_cases("enum"),[lookup]),
                               {"operation":"enum","dictionary_slot":0})
        fields=demo_rules().to_dict()["normalizers"][0]["fields"];semantics=[];transforms=[]
        for f in fields:
            semantics.append({"ref":semantic if f["name"]=="event_time" else self.sems[f["name"]],"required":f["required"]})
            tr=transform if f["operation"]=="enum" else self.transforms[f["operation"]]
            if tr not in transforms:transforms.append(tr)
        contract={"meaning":"Source-bound archive normalization.","parser":self.p_ref,"capture_schema":"1.0.0",
                  "captures":[f["capture"] for f in fields],"semantics":semantics,"transforms":transforms}
        refs={}
        for p in [self.p_ref,*[x["ref"] for x in semantics],*transforms]:
            for row in self.catalog.closure(p):refs[row["ref"]["digest"]]=row["ref"]
        a=self.args("normalization")
        profile=self.make(PROFILE,"archive.authored",contract,{"training":a["training"],"frozen":a["frozen"]},refs.values())
        pin=self.publish(profile,{"bindings":[{"semantic_slot":i,"capture_slot":i,
                   "transform_slot":transforms.index(transform if f["operation"]=="enum" else self.transforms[f["operation"]])}
                   for i,f in enumerate(fields)]})
        row,native=self.catalog.profile(pin);self.assertEqual(row["content"]["parser"],self.p_ref)
        self.assertEqual(native["id"],"archive.authored")
        again=self.make(PROFILE,"archive.authored",contract,{"training":a["training"],"frozen":a["frozen"]},refs.values())
        r,t,ledger=self.run_asset(again,lambda _:self.fail("reuse must make no call"))
        self.assertEqual((r.state,r.model_calls),("SUCCEEDED",0));self.assertFalse(ledger)
    def test_legacy_provider_rejects_before_dispatch(self):
        self.prepare()
        d=self.make(SEMANTIC,"semantic.blocked",{"field":"actor","meaning":"Actor.","choices":[{"type":"string","unit":None}]},h.scalar_cases("string"))
        r,t,ledger=self.run_asset(d,lambda _:self.fail("legacy route saw asset"),LEGACY_RULE_FORMATS)
        self.assertEqual(r.state,"BLOCKED");self.assertFalse(ledger)
        with self.assertRaises(ProposalError):response_schema("normalization",rule_format=SEMANTIC)

if __name__=="__main__":unittest.main()
