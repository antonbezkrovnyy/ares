"""Actual stand semantic owner imports, native Rust closure and exact XP metadata.

Synthetic owner-authored controls only. Real F07 gate; no provider or SDK.
"""
from copy import deepcopy
from contextlib import redirect_stdout
import hashlib
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4

from ares_core.asa106100_fixture import SOURCE,owner_rules,declared_captures
from ares_core.bundle_registry import BundleRegistry,BundleError
from ares_core.contracts import canonical_json,content_digest
from ares_core.domains import RuleSet,parse,normalize,ref
from ares_core.domains.rules import TYPES
from ares_core.f07_pilot import runtime_binary
from ares_core.knowledge_registry import KnowledgeError
from ares_core.mp_xp_demo import fixture_suite,fixture_facts,fixture_raw,fixture_mapping
from ares_core.mp_xp_export import build_candidate,XPPolicy
from ares_core.mp_xp_class_metadata import verify_class_target_metadata,APPROVAL_FORMAT
from ares_core.runtime_stand import RuntimeStand
from ares_core.semantic_class import CLASS_FORMAT,SOURCE_FORMAT,CONTROLS_FORMAT,class_id
from ares_core.siem_handoff import HandoffPolicy
from ares_core.stand_research import StandResearch,main
from ares_core.stand_class_catalog import CLASS_PURPOSE,SOURCE_PURPOSE

def uid():return str(uuid4())
def raw_doc(doc):
    b=canonical_json(doc);return b,hashlib.sha256(b).hexdigest()
def header(stand):return {"scope":stand.scope,"source":stand.source,"operator_id":stand.operator_id}
def release(svc,owner,rule,controls,deps=()):
    w,p=svc._actor(owner,"researcher"),svc._actor(owner,"publisher")
    proof=w.record_evidence(uid(),kind="controls",content=controls,operation_id=uid())
    svc._trust(proof,"owner_controls")
    r=w.stage(kind="rule",id=rule["id"],version=rule["version"],title=rule["id"],
        description="Synthetic local owner fixture",tags=[],content=rule,dependencies=deps,evidence=[proof],operation_id=uid())
    return p.publish(r,expected_head=None,operation_id=uid())
def module():
    return {"format":"ares.taxonomy.module/1.0.0","id":"measurement.hit-count","version":"1.0.0",
        "description":"Reported dimensionless observation count","slots":[{"name":"count","type":"integer","unit":None}],
        "fields":[{"name":"value","slot":"count","required":True,"description":"Reported observation count"}],
        "applicability":{"all_of":[]}}
def module_doc(stand):
    m=module();cases=[
        {"id":"positive","category":"positive","slots":{"count":{"state":"present","value":7}},"expected":{"status":"applied","fields":{"value":7}}},
        {"id":"boundary","category":"boundary","slots":{"count":{"state":"present","value":0}},"expected":{"status":"applied","fields":{"value":0}}},
        {"id":"negative","category":"negative","slots":{"count":{"state":"missing"}},"expected":{"status":"missing_required"}}]
    return {**header(stand),"definition":m,"controls":{"format":"ares.taxonomy.module-controls/1.0.0",
        "scope":stand.scope,"target":{k:m[k] for k in ("id","version")},"cases":cases}}
def class_doc(stand,mr):
    m=module();d={"format":CLASS_FORMAT,"id":"network.acl.denied","version":"1.0.0",
        "description":"Denied network access observation","aliases":["network.access-denied"],"actions":["deny"],
        "module_relations":[{"module_ref":ref(m),"required":True}]}
    accepted={"status":"matched","class_id":d["id"],"module_relations":deepcopy(d["module_relations"])}
    cases=[
        {"id":"canonical","category":"positive","alias":d["id"],"action":"deny","expected":accepted},
        {"id":"alias","category":"boundary","alias":d["aliases"][0],"action":"deny","expected":accepted},
        {"id":"other-action","category":"negative","alias":d["id"],"action":"allow","expected":{"status":"not_match"}},
        {"id":"unknown-alias","category":"negative","alias":"unrelated","action":"deny","expected":{"status":"not_match"}}]
    return {**header(stand),"definition":d,"module_refs":[mr],"controls":{"format":CONTROLS_FORMAT,"scope":stand.scope,
        "target":{k:d[k] for k in ("id","version")},"cases":cases}}
def multi_expected(old,m):
    if old["outcome"]!="complete":return deepcopy(old)
    count=old["modules"][0]["fields"]["hit_count"]
    def origin(capture,operation,definition=None):
        v={"capture":capture,"path":"template:"+capture,"operation":operation}
        if definition:v["module_definition"]=ref(definition)
        return v
    return {"outcome":"complete","diagnostics":[],"core":deepcopy(old["core"]),
        "modules":[{"id":m["id"],"version":m["version"],"definition_ref":ref(m),"fields":{"value":count}}],
        "lineage":{"core.class":origin("action","enum"),"core.action":origin("action","enum"),
            "core.event_time":origin("event_time_local","syslog-year-timestamp"),"core.subject":origin("src_ip","nonempty-string"),
            "core.object":origin("dst_ip","nonempty-string"),"module/"+m["id"]+"/value":origin("hit_count","uint-count",m)}}

@unittest.skipUnless(runtime_binary(),"actual Rust runtime required")
class StandSemanticClass(unittest.TestCase):
    def setUp(self):
        self.tmp=TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.dir=Path(self.tmp.name);self.root=self.dir/"stand"
    def cli(self,args):
        out=io.StringIO()
        with redirect_stdout(out):code=main(["--root",str(self.root),"--runtime",str(runtime_binary()),*args])
        return code,json.loads(out.getvalue())
    def test_private_cli_class_import_idempotent_gate(self):
        with RuntimeStand.create(self.root,SOURCE,demo_profile=True) as stand,StandResearch(stand) as svc:
            mr=svc.publish_module(*raw_doc(module_doc(stand)))["published"]
            doc=class_doc(stand,mr);body,digest=raw_doc(doc);scope=stand.scope
            wrong=deepcopy(doc);wrong["controls"]["cases"][0]["expected"]={"status":"not_match"}
            with self.assertRaises(Exception):svc.publish_semantic_class(*raw_doc(wrong))
            self.assertIsNone(svc.reader.head("dictionary",class_id(doc["definition"]["id"]),domain="taxonomy"))
        path=self.dir/"class.json";path.write_bytes(body);path.chmod(0o644)
        args=["publish-semantic-class","--semantic-class",str(path),"--semantic-class-sha256",digest]
        self.assertEqual(self.cli(args)[0],1)
        path.chmod(0o600)
        bad=[*args[:-1],"0"*64];self.assertEqual(self.cli(bad)[0],1)
        code,result=self.cli(args);self.assertEqual(code,0,result);self.assertEqual(self.cli(args),(0,result))
        self.assertEqual((result["model_calls"],result["activated"]),(0,False))
        with RuntimeStand.open(self.root,runtime_binary=runtime_binary()) as stand,StandResearch(stand) as svc:
            pin=result["published"];self.assertEqual(pin["scope"],scope)
            self.assertEqual(svc.reader.read(pin)["content"],doc["definition"])
            self.assertEqual(svc.reader.release_receipt(pin)["validator"],"taxonomy-class/1.0.0")
            self.assertEqual(len(svc._trusted(CLASS_PURPOSE)),1);self.assertIsNone(stand.active_pin())

    def asa_full(self,stand,svc):
        legacy,_,examples,stage,mapping,target=fixture_suite()
        p,n,t=(legacy.to_dict()[k][0] for k in ("parsers","normalizers","taxonomies"));m=module()
        t=deepcopy(t);t.pop("module");t.update(format="ares.taxonomy/1.1.0",version="1.1.0",
            modules=[{"module_ref":ref(m),"required":True,"bindings":[{"slot":"count","field":"hit_count"}]}])
        rules=RuleSet([p],[n],[t],module_definitions=[m])
        by={e["id"]:e for e in examples};st={e["id"]:e["expected"] for e in stage}
        for e in examples:e["scope"]=stand.scope;e["expected"]=multi_expected(e["expected"],m)
        # Actual parser gate with independent owner capture facts, not an
        # expected projection derived by running the candidate.
        known=fixture_facts()
        boundary=fixture_facts(event_time_local="Feb  9 2024 00:00:00",host="fw01-P/Internet",
            src_ip="203.0.113.3",src_port="65535",dst_port="0",hit_count="9007199254740991",hash2="0x00000000",hit_status="first   hit")
        def pcase(id,cat,f):
            return {"id":id,"category":cat,"raw":fixture_raw(f),"expected":{"outcome":"unique_match","captures":declared_captures(f),"residual":""}}
        pc={"target":p["id"],"cases":[pcase("positive","positive",known),pcase("limits","boundary",boundary),
            {"id":"negative","category":"negative","raw":by["other-message"]["raw"],
             "expected":{"outcome":"unknown_format","captures":None,"residual":by["other-message"]["raw"]}}]}
        pr=release(svc,"parser",p,pc)
        # The legacy Normalization owner catalog expresses exact operations,
        # including the explicit local timestamp offset.
        cap={"format":"ares.research.capability/1.0.0","family":"capabilities",
             "fields":[{**f,"type":TYPES[f["operation"]]} for f in n["fields"]]}
        enum={"format":"ares.research.dictionary/1.0.0","family":"enum","field":"action","mapping":{"denied":"deny","permitted":"allow"}}
        catalog=[{"kind":k,"id":id,"version":"1.0.0","title":id,"description":"Exact local owner normalization contract","tags":[],"content":d}
                 for k,id,d in (("capability","asa.fields",cap),("dictionary","asa.action",enum))]
        ncat=svc.publish_catalog(*raw_doc({**header(stand),"owner":"normalization","catalog":catalog}))["published"]
        def penv(raw):
            return {"scope":stand.scope,"upstream_ref":pr,"observation_id":uid(),"stage":parse(legacy,raw,SOURCE)}
        teach=fixture_raw(fixture_facts(hit_count="3",src_port="4711",acl="teaching-acl"))
        def nc(id,cat):
            row=st[id];expect={"outcome":row["outcome"],"diagnostics":row["diagnostics"]}
            if row["outcome"]=="normalized":
                expect["fields"]={k:{a:b for a,b in f.items() if a!="path"} for k,f in row["fields"].items()}
            return {"id":id,"category":cat,"upstream":penv(by[id]["raw"]),"expected":expect}
        ncontrol={"format":"ares.downstream.controls/1.0.0","scope":stand.scope,"target":{k:n[k] for k in ("id","version")},
            "owner":"normalization","upstream_ref":pr,"catalog_refs":ncat,"training":[penv(teach)],
            "frozen":[nc("known","positive"),nc("limits","boundary"),nc("bad-port","negative")] }
        nr=release(svc,"normalization",n,ncontrol,[pr,*ncat])
        mr=svc.publish_module(*raw_doc(module_doc(stand)))["published"]
        cd=class_doc(stand,mr);cr=svc.publish_semantic_class(*raw_doc(cd))["published"]
        cls=cd["definition"]
        src={"format":SOURCE_FORMAT,"family":"class","id":cls["id"],"version":cls["version"],
             "contract_id":"asa.semantic-class.binding","contract_version":"1.0.0","source_id":SOURCE,
             "normalization_ref":ref(n),"class_ref":ref(cls),"condition":t["condition"],"roles":t["core"],"modules":t["modules"]}
        srcdoc={**header(stand),"owner":"taxonomy","class":src,"class_release_ref":cr,"module_refs":[mr],
            "normalization_release_ref":nr}
        bad=deepcopy(srcdoc);bad["class"]["modules"][0]["required"]=False
        with self.assertRaises(Exception):svc.publish_catalog(*raw_doc(bad))
        bad=deepcopy(srcdoc);bad["class"]["normalization_ref"]["digest"]="0"*64
        with self.assertRaises(Exception):svc.publish_catalog(*raw_doc(bad))
        self.assertIsNone(svc.reader.head("dictionary",src["contract_id"],domain="taxonomy"))
        pub=svc.publish_catalog(*raw_doc(srcdoc));self.assertEqual(svc.publish_catalog(*raw_doc(srcdoc)),pub)
        sr=pub["published"][0]
        self.assertEqual(svc.reader.release_receipt(sr)["validator"],"local.semantic.class.source.exact")
        self.assertEqual(len(svc._trusted(SOURCE_PURPOSE)),1)
        def nenv(raw):
            return {"scope":stand.scope,"upstream_ref":nr,"observation_id":uid(),"stage":normalize(legacy,parse(legacy,raw,SOURCE))}
        def tc(id,cat):
            expect=deepcopy(by[id]["expected"])
            if expect["outcome"]=="complete":
                expect["outcome"]="classified";expect["class_version"]=cls["version"]
                expect["sources"]={k:v["capture"] for k,v in expect["lineage"].items()}
            return {"id":id,"category":cat,"upstream":nenv(by[id]["raw"]),"expected":expect}
        refs=[sr,cr,mr]
        tcontrol={"format":"ares.downstream.controls/1.1.0","scope":stand.scope,"owner":"taxonomy",
            "target":{k:t[k] for k in ("id","version")},"upstream_ref":nr,"catalog_refs":refs,
            "training":[nenv(teach)],"frozen":[tc("known","positive"),tc("limits","boundary"),tc("other-class","negative")]}
        tr=release(svc,"taxonomy",t,tcontrol,[nr,*refs])
        assembly=stand.admit_knowledge(svc.reader,[pr,nr,tr],examples,previous_pin=None);pin=assembly["pin"]
        self.assertTrue(all(r in assembly["closure"] for r in [sr,cr,mr,nr]));self.assertIsNone(stand.active_pin())
        reader=BundleRegistry(stand.bundles.path,None,mode="read_export");ev=reader.evidence(pin)
        policy=HandoffPolicy(stand.scope,SOURCE,rules.digest,ev["manifest"]["examples_digest"],content_digest(stage),"mp_siem","28.0",True)
        candidate=build_candidate(reader,pin,XPPolicy(policy,content_digest(mapping),content_digest(target)),stage,mapping,target)
        approval={"format":APPROVAL_FORMAT,"scope":stand.scope,"source_id":SOURCE,"bundle_id":pin["bundle_id"],
            "xp_candidate_id":candidate["manifest"]["candidate_id"],"mapping_digest":content_digest(mapping),
            "taxonomy_release_ref":tr,"source_catalog_ref":sr,"class_release_ref":cr,"module_release_refs":[mr],
            "normalization_release_ref":nr,"source_wide_action":False}
        return reader,pin,candidate,approval,srcdoc

    def test_actual_source_gate_native_xp_metadata_no_broadening(self):
        with RuntimeStand.create(self.root,SOURCE,demo_profile=True) as stand,StandResearch(stand) as svc:
            reader,pin,candidate,a,srcdoc=self.asa_full(stand,svc)
            check=lambda x:verify_class_target_metadata(svc.reader,reader,pin,candidate,x,approved_approval_digest=content_digest(x))
            result=check(a);self.assertEqual(result["status"],"class_target_metadata_verified")
            self.assertFalse(result["source_wide_action_claim"]);self.assertFalse(result["condition_exhaustive"])
            self.assertEqual(result["frozen_target_events"],4);self.assertEqual(result["frozen_target_events_outside_class"],1)
            self.assertFalse(result["native_taxonomy_equivalence"]);self.assertFalse(result["sdk_verified"])
            bad=deepcopy(a);bad["source_wide_action"]=True
            with self.assertRaisesRegex(BundleError,"xp.class_scope_not_proven"):check(bad)
            bad=deepcopy(a);bad["module_release_refs"]=[]
            with self.assertRaises(BundleError):check(bad)
            bad=deepcopy(a);bad["class_release_ref"]["digest"]="0"*64
            with self.assertRaises(BundleError):check(bad)
            with self.assertRaisesRegex(BundleError,"xp.class_approval"):
                verify_class_target_metadata(svc.reader,reader,pin,candidate,a,approved_approval_digest="0"*64)
            # A candidate formula or target mapping changed after approval is
            # not silently rebound, even if only its text status changed.
            badc=deepcopy(candidate);badc["formula"]+="tamper"
            with self.assertRaises(BundleError):
                verify_class_target_metadata(svc.reader,reader,pin,badc,a,approved_approval_digest=content_digest(a))
            # Even an internally rehashed false owner package cannot assert
            # target-case semantics inconsistent with actual native projection.
            badc=deepcopy(candidate);badc["sdk_replay_cases"][0]["expected"]["src.port"]=42
            bm=badc["manifest"];bm["sdk_replay_cases_digest"]=content_digest(badc["sdk_replay_cases"])
            bm["target_controls_digest"]=content_digest([{k:r[k] for k in ("id","raw_sha256","expected")} for r in badc["sdk_replay_cases"]])
            bm["candidate_id"]=content_digest({k:v for k,v in bm.items() if k!="candidate_id"})
            bada={**deepcopy(a),"xp_candidate_id":bm["candidate_id"]}
            with self.assertRaisesRegex(BundleError,"xp.class_target_control_mismatch"):
                verify_class_target_metadata(svc.reader,reader,pin,badc,bada,approved_approval_digest=content_digest(bada))
            doc={**header(stand),"pin":pin,"candidate":candidate,"approval":a}
            body,digest=raw_doc(doc);source_body,source_digest=raw_doc(srcdoc)
            self.assertIsNone(stand.active_pin())
        # Actual process-facing private owner CLI after stand reopen.
        p=self.dir/"class-metadata.json";p.write_bytes(body);p.chmod(0o600)
        code,res=self.cli(["verify-xp-class","--metadata",str(p),"--metadata-sha256",digest])
        self.assertEqual(code,0,res);self.assertEqual(res,result)
        s=self.dir/"source.json";s.write_bytes(source_body);s.chmod(0o644)
        args=["publish-catalog","--catalog",str(s),"--catalog-sha256",source_digest]
        self.assertEqual(self.cli(args)[0],1)
        s.chmod(0o600);self.assertEqual(self.cli(args)[0],0)
