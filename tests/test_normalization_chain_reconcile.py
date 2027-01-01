"""K06 exact chain profile closure, real Rust admission/activate and durable replay."""
from copy import deepcopy
import json
import unittest
from uuid import uuid4

from ares_core.bundle_registry import BundleRegistry
from ares_core.domains.rules import ref
from ares_core.domains.pipeline import parse,normalize
from ares_core.downstream_checks import _Stage
from ares_core.downstream_research import DownstreamResearchDomain,document_plan
from ares_core.downstream_examples import document_cases
from ares_core.f07_pilot import RustRuntime,runtime_binary
from ares_core.knowledge_registry import KnowledgeError
from ares_core.normalization_knowledge import source_controls,lower_profile
from ares_core.research_reconcile import ResearchReconciler,ReconcileError,admit_releases
from ares_core.runtime_flow import RuntimeFlow
from ares_core.runtime_stand import _verify_event_artifact
import test_normalization_native_chain as c

ID=lambda:str(uuid4())

class ChainReconcile(unittest.TestCase):
    setUp=c.NativeChainTests.setUp;bootstrap=c.NativeChainTests.bootstrap;gate=c.NativeChainTests.gate
    args=c.NativeChainTests.args;asset=c.NativeChainTests.asset;prepare=c.NativeChainTests.prepare
    run_script=c.NativeChainTests.run_script;prepare_chain=c.NativeChainTests.prepare_chain;examples=c.NativeChainTests.examples

    def deploy_profile(self,profile,args):
        sourceproof=self.writer.record_evidence(ID(),kind="controls",content=source_controls(self.scope,None,profile,
                training=args["training"],frozen=args["frozen"]),operation_id=ID())
        self.trusted.append(sourceproof)
        candidate=self.catalog.stage_asset(profile,evidence_ref=sourceproof,operation_id=ID(),title=profile["id"],description="Independent chain source definition.")
        profile_pin=self.publishers["normalization"].publish(candidate,expected_head=None,operation_id=ID())
        native=lower_profile(profile,self.scope,self.catalog.current)
        proof=self.writer.record_evidence(ID(),kind="controls",content=source_controls(self.scope,profile_pin,profile,
                training=args["training"],frozen=args["frozen"],native=True),operation_id=ID())
        self.trusted.append(proof)
        candidate=self.writer.stage(kind="rule",id=native["id"],version=native["version"],title=native["id"],
             description="Exact chain native materialization.",tags=["chain"],content=native,
             dependencies=[profile["parser"],profile_pin],evidence=[proof],operation_id=ID())
        native_pin=self.publishers["normalization"].publish(candidate,expected_head=None,operation_id=ID())
        return native,native_pin,profile_pin

    def taxonomy(self,p,normalizer,nref,family,id):
        reader=self.sessions["taxonomy"]
        def observe(row):
            row={**row,"family":family}
            stage=_Stage(p,normalizer)
            return normalize(stage,parse(stage,json.dumps(row,separators=(",",":")),p["source"]))
        training,frozen=document_cases("taxonomy",reader.read(nref),observe)
        d=DownstreamResearchDomain(reader,owner="taxonomy",rule_id=id,upstream_ref=nref,catalog_refs=self.catalogs["taxonomy"],
                          training=training,frozen=frozen,state_path=self.path/("tax."+ID()),allow_model_material=True)
        self.addCleanup(d.close)
        r,t,_=self.run_script(d,document_plan(d));self.assertEqual(r.state,"SUCCEEDED",r)
        pin=d.registry_ref;self.trusted.append(d.controls_ref)
        return self.publishers["taxonomy"].publish(pin,expected_head=None,operation_id=ID())

    def test_actual_admission_activation_replay_and_missing_stale_pins(self):
        binary=runtime_binary()
        if binary is None:self.skipTest("exact chain native binary required")
        rt=RustRuntime(binary);profile,args=self.prepare_chain()
        n,nref,pref=self.deploy_profile(profile,args);tref=self.taxonomy(self.p,n,nref,"archive-read","archive.chain.tax")
        rules,examples=self.examples(n);source=self.p["source"]
        bundles=BundleRegistry(self.path/"chain-bundles.db",rt.gate)
        suite=bundles.freeze_examples(self.scope,source,examples)
        def evaluator(pin,raw,scope,src,obs):
            bundle=bundles.artifact(pin)
            result=rt.evaluate(bundle,[{"raw":raw,"scope":scope,"source":src,"observation_id":obs}])[0]
            _verify_event_artifact(result,bundle);return result
        flow=RuntimeFlow(self.path/"chain-flow.db",self.path/"chain-output",bundles.pin,evaluator)
        self.addCleanup(flow.close)
        session=self.db.session(self.scope,ID(),roles=("operator","control"))
        rec=ResearchReconciler(session,flow);reader=self.writer
        releases=[self.p_ref,nref,tref]
        class Stale:
            scope=reader.scope
            def __getattr__(_,name):return getattr(reader,name)
            def head(_,kind,id,*,domain):
                return None if id==pref["id"] else reader.head(kind,id,domain=domain)
        with self.assertRaisesRegex(ReconcileError,"release.stale_dependency"):
            rec.admit(Stale(),bundles,source,releases,suite_digest=suite,previous_pin=None)
        # Denying an actually selected profile read prevents assembly, not a
        # fabricated new gate or a fallback to terminal-only interpretation.
        self.k._policy=lambda actor,action,target:not(action=="content.read" and target==pref)
        with self.assertRaises(KnowledgeError):rec.admit(reader,bundles,source,releases,suite_digest=suite,previous_pin=None)
        self.k._policy=None
        first=rec.admit(reader,bundles,source,releases,suite_digest=suite,previous_pin=None)
        self.assertIn(pref,first["closure"])
        with self.assertRaisesRegex(ReconcileError,"release.stale_dependency"):
            rec.activate(Stale(),bundles,first["pin"],expected_bundle_id=None,operation_id=ID())
        rec.activate(reader,bundles,first["pin"],expected_bundle_id=None,operation_id=ID())
        item=json.loads(examples[0]["raw"]);item["family"]="archive-other";raw=json.dumps(item)
        failure=flow.ingest(self.scope,source,ID(),0,raw);self.assertEqual(failure["outcome"],"unknown_format")

        # New independent source binding reuses the same exact semantic and
        # transform/dictionary refs, no replacing old published chain.
        p2=deepcopy(self.p);p2.update(id="archive.other.parser",discriminators={"family":"archive-other"})
        p2ref=self.bootstrap("parser",kind="rule",id=p2["id"],version=p2["version"],title="Other source variant",
                          description="Independent synthetic Parser fixture.",tags=[],content=p2)
        p2profile={**deepcopy(profile),"id":"archive.other.chain","parser":p2ref}
        def observe(row):
            return parse(_Stage(p2,None),json.dumps({**row,"family":"archive-other"},separators=(",",":")),p2["source"])
        training,frozen=document_cases("normalization",reader.read(p2ref),observe)
        for row in frozen:
            for k,v in row["expected"].get("fields",{}).items():v["chain"]=deepcopy(self.chain_expected[k])
        n2,n2ref,pr2=self.deploy_profile(p2profile,{"training":training,"frozen":frozen})
        tax2=self.taxonomy(p2,n2,n2ref,"archive-other","archive.other.tax")
        extra=[]
        for e in examples:
            q=deepcopy(e);q["id"]="other."+q["id"];q["observation_id"]=ID()
            q["raw"]=q["raw"].replace("archive-read","archive-other")
            extra.append(q)
        new_suite=bundles.freeze_examples(self.scope,source,[*examples,*extra])
        with self.assertRaisesRegex(ReconcileError,"release.chain_profile_not_selected"):
            rec.admit(reader,bundles,source,[p2ref,n2ref,tax2],suite_digest=new_suite,previous_pin=first["pin"])
        second=rec.admit(reader,bundles,source,[*releases,p2ref,n2ref,tax2],suite_digest=new_suite,previous_pin=first["pin"])
        rec.activate(reader,bundles,second["pin"],expected_bundle_id=first["pin"]["bundle_id"],operation_id=ID())
        replay=flow.replay(self.scope,failure["observation_id"],ID(),expected_pin=second["pin"])
        self.assertEqual((replay["outcome"],replay["observation_id"],replay["attempt"]),("complete",failure["observation_id"],2))
        self.assertEqual(flow.interpretation_versions(self.scope,replay["observation_id"],2)["normalization"],ref(n2))

if __name__=="__main__":unittest.main()
