"""Actual K01 owner gates, frozen independent chain expectations and Rust F07;
private XP AST interpretation is not official vendor execution."""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase,skipUnless
from unittest.mock import patch
from uuid import uuid4
from ares_core.bundle_registry import BundleRegistry,BundleError
from ares_core.contracts import content_digest,digest_bytes
from ares_core.domains import RuleSet,demo_scope,ref,parse,demo_rules
from ares_core.domains.rules import TYPES
from ares_core.downstream_checks import _Stage
from ares_core.f07_pilot import RustRuntime,runtime_binary
from ares_core.knowledge_registry import KnowledgeRegistry
from ares_core.normalization_knowledge import (SEMANTIC,LOOKUP,TRANSFORM,NormalizationCatalog,asset_controls,
    source_controls,normalization_publication_gate,lower_profile)
from ares_core.normalization_chain import CHAIN_PROFILE_FORMAT,catalog_pin,step_lineage
from ares_core.mp_xp_chain import APPROVAL_FORMAT,chain_authority,terminal_domain
from ares_core.mp_xp_export import MAPPING_FORMAT,XPPolicy,build_candidate,compile_xp,_compile
from ares_core.siem_handoff import HandoffPolicy,build_siem_handoff
from test_normalization_knowledge import case,accepted,rejected,scalar_cases,transform_cases
from test_mp_xp_export import evaluate_ast

uid=lambda:str(uuid4())
SOURCE="synthetic.transfer"
V="1.0.0"
LONG="a"*65
KEYS=("stamp","verb","user","doc","bytes","note")
SPECS=(# field, capture, ordered transform names, required, output type, unit
    ("event_time","stamp",("identity","utc"),True,"timestamp",None),
    ("action","verb",("aliases","canonical"),True,"string",None),
    ("actor","user",("identity",),True,"string",None),
    ("document","doc",("identity",),True,"string",None),
    ("size_bytes","bytes",("identity","bytes"),True,"integer","bytes"),
    ("note","note",("note","identity"),False,"string",None))
BASE={"stamp":"2026-09-11T12:00:00+02:00","verb":"R","user":"test-user","doc":"test-doc","bytes":"17","note":"N"}

def fields(**changes):return {**BASE,**changes}
def raw(f):return "REC t={stamp} op={verb} user={user} doc={doc} bytes={bytes} note={note} DONE".format(**f)

@skipUnless(runtime_binary(),"actual chain-capable Rust binary required")
class XPChains(TestCase):
    def setUp(self):
        self.tmp=TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name);self.scope=demo_scope();self.trusted=[]
        self.k=KnowledgeRegistry(self.root/"knowledge.db",gate=self.gate);self.addCleanup(self.k.close)
        self.writer=self.k.session(self.scope,uid(),roles=("researcher",),domain="normalization")
        self.publisher=self.k.session(self.scope,uid(),roles=("publisher",),domain="normalization")
        self.reader=self.k.session(self.scope,uid(),roles=("auditor",));self.cat=NormalizationCatalog(self.writer)
        self.p={"format":"ares.parser/1.0.0","id":"transfer.parser","version":V,"source":SOURCE,"capture_schema":V,"codec":"literal-template","max_bytes":4096,"discriminators":{},
                "captures":[{"name":k,"key":k,"required":True} for k in KEYS],
                "template":{"parts":[{"literal":prefix,"key":k,"mode":"token","words":1} for k,prefix in zip(KEYS,("REC t="," op="," user="," doc="," bytes="," note="))],"suffix":" DONE"}}
        self.p_ref=self.publish_parser();self.native,self.nref,self.pref=self.publish_profile()
        t=demo_rules().to_dict()["taxonomies"][0];t["normalization"]=ref(self.native);self.rules=RuleSet([self.p],[self.native],[t]);self.t=t
        self.mapping=self.make_mapping();self.examples,self.stage,self.target=self.controls()
        db=self.root/"bundles.db";bundles=BundleRegistry(db,RustRuntime(runtime_binary()).gate)
        suite=bundles.freeze_examples(self.scope,SOURCE,self.examples);self.pin=bundles.admit(self.scope,SOURCE,self.rules,suite);self.bundles=BundleRegistry(db,None,mode="read_export")
        self.approval={"format":APPROVAL_FORMAT,"scope":self.scope,"source_id":SOURCE,"bundle_id":self.pin["bundle_id"],"rules_digest":self.rules.digest,
            "normalization_release_ref":self.nref,"profile_release_ref":self.pref,"mapping_digest":content_digest(self.mapping),"stage_controls_digest":content_digest(self.stage),"target_controls_digest":content_digest(self.target)}
        self.policy=XPPolicy(HandoffPolicy(self.scope,SOURCE,self.rules.digest,suite,content_digest(self.stage),"mp_siem","28.0",True),content_digest(self.mapping),content_digest(self.target),content_digest(self.approval))
    def gate(self,ctx):
        if ctx["candidate"]["ref"]["domain"]!="parser":return normalization_publication_gate(ctx,trusted_controls=self.trusted)
        # Independent Parser owner controls: exact captures and reject, never read the proposed mapping.
        p=ctx["candidate"]["content"];view=_Stage(p,None)
        evidence=next(e["content"] for e in ctx["evidence"] if e["ref"] in self.trusted)
        checks={}
        for row in evidence["cases"]:
            got=parse(view,row["raw"],SOURCE);checks[row["category"]]=(got["outcome"]==row["outcome"] and (got["outcome"]!="unique_match" or {k:v["value"] for k,v in got["captures"].items()}==row["captures"]))
        checks["regression"]=ctx["previous"] is None and not ctx["impacted"]
        return {"passed":all(checks.values()),"validator":"fixture-parser-controls/1","policy":"fixture-owner/1","checks":checks}
    def publish_parser(self):
        writer=self.k.session(self.scope,uid(),roles=("researcher",),domain="parser");pub=self.k.session(self.scope,uid(),roles=("publisher",),domain="parser")
        edge=fields(bytes="0",user="u")
        controls=[{"category":"positive","raw":raw(BASE),"outcome":"unique_match","captures":BASE},{"category":"boundary","raw":raw(edge),"outcome":"unique_match","captures":edge},{"category":"negative","raw":"unrelated","outcome":"unknown_format","captures":None}]
        e=writer.record_evidence(uid(),kind="controls",content={"cases":controls},operation_id=uid());self.trusted.append(e)
        r=writer.stage(kind="rule",id=self.p["id"],version=V,title="Transfer parser",description="Independent synthetic parser",tags=[],content=self.p,evidence=[e],operation_id=uid())
        return pub.publish(r,expected_head=None,operation_id=uid())
    def asset(self,doc,cases):
        proof=self.writer.record_evidence(uid(),kind="controls",content=asset_controls(self.scope,doc,cases),operation_id=uid());self.trusted.append(proof)
        cand=self.cat.stage_asset(doc,evidence_ref=proof,operation_id=uid(),title=doc["id"],description="Independent synthetic normalization asset")
        return self.publisher.publish(cand,expected_head=None,operation_id=uid())
    def publish_profile(self):
        transform={};dictionary={};sem={}
        for name,op,unit in (("identity","nonempty-string",None),("utc","utc-timestamp",None),("bytes","uint-bytes","bytes")):
            transform[name]=self.asset({"format":TRANSFORM,"id":"transform."+name,"version":V,"input":"scalar","operation":op,"type":TYPES[op],"unit":unit,"parameters":{},"dictionary":None},transform_cases(op));dictionary[name]=None
        for name,m in (("aliases",{"R":"alias.read","D":"alias.deny","G":"alias.gap","L":LONG}),
                       ("canonical",{"alias.read":"read","alias.deny":"deny","alias.extra":"create"}),
                       ("note",{"N":"note.ok","B":"note.bad"})):
            controls=[case("good"+str(i),"positive" if i==0 else "boundary",k,accepted(v)) for i,(k,v) in enumerate(m.items())]+[case("unknown","negative","unmapped",rejected("unknown_enum"))]
            dictionary[name]=self.asset({"format":LOOKUP,"id":"lookup."+name,"version":V,"input":"string","output":"string","mapping":m,"unknown":"reject"},controls)
            transform[name]=self.asset({"format":TRANSFORM,"id":"transform."+name,"version":V,"input":"scalar","operation":"enum","type":"string","unit":None,"parameters":{},"dictionary":dictionary[name]},controls)
        for name,_,_,_,typ,unit in SPECS:
            sem[name]=self.asset({"format":SEMANTIC,"id":"semantic."+name,"version":V,"field":name,"meaning":"Total bytes returned by fixture file-service response" if name=="size_bytes" else "Owner-approved synthetic field: "+name,"type":typ,"unit":unit},scalar_cases(typ))
        profile={"format":CHAIN_PROFILE_FORMAT,"id":"transfer.chain","version":V,"parser":self.p_ref,"capture_schema":V,
              "bindings":[{"capture":capture,"required":req,"semantic":sem[name],"transforms":[transform[x] for x in steps]} for name,capture,steps,req,_,_ in SPECS],
              "chain_policy":{"max_steps":2,"max_total_steps":10,"max_intermediate_utf8_bytes":64},"primitive_catalog":catalog_pin()}
        n=lower_profile(profile,self.scope,self.cat.current)
        # Independent expectations attach declared step identities but never execute candidate to derive values.
        training=[self.envelope(fields(user="training-user",doc="training-doc",bytes="12"))]
        frozen=[]
        for id,category,f,diag,values in self.rows(stage_only=True):
            expected={"outcome":"normalized" if values is not None else "normalization_error","diagnostics":diag}
            if values is not None:expected["fields"]={k:{a:v for a,v in row.items() if a!="path"} for k,row in self.expected_fields(n,values).items()}
            frozen.append({"id":id,"category":category,"upstream":self.envelope(f),"expected":expected})
        def controls(pin,native=False):
            proof=self.writer.record_evidence(uid(),kind="controls",content=source_controls(self.scope,pin,profile,training=training,frozen=frozen,native=native),operation_id=uid());self.trusted.append(proof);return proof
        cand=self.cat.stage_asset(profile,evidence_ref=controls(None),operation_id=uid(),title="Transfer profile",description="Exact chain profile")
        pr=self.publisher.publish(cand,expected_head=None,operation_id=uid())
        cand=self.writer.stage(kind="rule",id=n["id"],version=n["version"],title="Exact native chain",description="Exact lowering",tags=[],content=n,dependencies=[self.p_ref,pr],evidence=[controls(pr,True)],operation_id=uid())
        nr=self.publisher.publish(cand,expected_head=None,operation_id=uid());return n,nr,pr
    def envelope(self,f):return {"observation_id":uid(),"scope":self.scope,"upstream_ref":self.p_ref,"stage":parse(_Stage(self.p,None),raw(f),SOURCE)}
    def rows(self,stage_only=False):
        def valid(f,action="read",size=17,note="note.ok"):
            return {"event_time":"2026-09-11T10:00:00Z","action":action,"actor":f["user"],"document":f["doc"],"size_bytes":size,**({"note":note} if note is not None else {})}
        rows=[]
        for name,category,f,diag,values in (("known","positive",BASE,[],valid(BASE)),
            ("zero","boundary",fields(bytes="0",note="bad"),["normalization.note.unknown_enum"],valid(fields(),size=0,note=None)),
            ("denied","boundary",fields(verb="D"),[],valid(fields(),"deny")),
            ("first-miss","negative",fields(verb="X"),["normalization.action.unknown_enum"],None),
            ("second-miss","negative",fields(verb="G"),["normalization.action.unknown_enum"],None),
            ("intermediate-resource","negative",fields(verb="L"),["normalization.action.resource"],None),
            ("numeric-prefix","negative",fields(bytes="17x"),["normalization.size_bytes.invalid"],None),
            ("leading-zero","negative",fields(bytes="01"),["normalization.size_bytes.invalid"],None),
            ("timestamp-invalid","negative",fields(stamp="2026-09-11T12:00:00"),["normalization.event_time.timestamp_context_or_format"],None)):
            rows.append((name,category,f,diag,values))
        return rows
    def expected_fields(self,n,values):
        result={}
        for f in n["fields"]:
            if f["name"] not in values:continue
            result[f["name"]]={"value":values[f["name"]],"type":TYPES[f["operation"]],"unit":f["unit"],"capture":f["capture"],
                                "path":"template:"+f["capture"],"operation":f["operation"],"chain":step_lineage(n,f)}
        return result
    def make_mapping(self):
        def c(t,v):return {"target":t,"kind":"constant","required":True,"value":v}
        def n(t,f,required=True):return {"target":t,"kind":"normalized","required":required,"field":f}
        return {"format":MAPPING_FORMAT,"product_version":"28.0","source_id":SOURCE,"parser":ref(self.p),"normalization":ref(self.native),"fields":sorted([
            n("time","event_time"),n("action","action"),c("object","file"),c("event_src.title","transfer"),c("event_src.vendor","fixture"),
            c("event_src.category","File service"),c("importance","low"),c("id","ARES_Fixture_Transfer_text_read"),n("datafield1","note",False),
            {"target":"status","kind":"lookup","field":"action","required":True,"mapping":{"read":"success","deny":"failure"}}],key=lambda r:r["target"])}
    def controls(self):
        examples=[];stage=[];target=[]
        def put(id,category,r,full,st,mp,sc):
            sha=digest_bytes(r.encode());examples.append({"id":id,"category":category,"raw":r,"source":SOURCE,"scope":self.scope,"observation_id":uid(),"expected":full})
            stage.append({"id":id,"raw_sha256":sha,"category":sc,"expected":st});target.append({"id":id,"raw_sha256":sha,"expected":mp})
        for id,cat,f,diag,values in self.rows():
            r=raw(f);st={"outcome":"normalized" if values is not None else "normalization_error","diagnostics":diag,"parser":ref(self.p),"normalization":ref(self.native),"fields":None};mp=None
            if values is None:full={"outcome":"normalization_error","diagnostics":diag}
            else:
                st["fields"]=self.expected_fields(self.native,values);act=values["action"]
                if act=="read":
                    fields=st["fields"]
                    line={key:{k:fields[name][k] for k in ("capture","path","operation","chain")} for key,name in {"core.class":"action","core.action":"action","core.event_time":"event_time","core.subject":"actor","core.object":"document","module.size":"size_bytes"}.items()}
                    full={"outcome":"complete","diagnostics":diag,"core":{"class":"document.read","action":act,"event_time":values["event_time"],"subject":values["actor"],"object":values["document"]},"modules":[{"id":"document","version":V,"fields":{"size":values["size_bytes"]}}],"lineage":line}
                else:cat="negative";full={"outcome":"taxonomy_error","diagnostics":[*diag,"taxonomy.no_class"]}
                mp={"time":values["event_time"],"action":act,"object":"file","event_src.title":"transfer","event_src.vendor":"fixture","event_src.category":"File service","importance":"low","id":"ARES_Fixture_Transfer_text_read","status":"success" if act=="read" else "failure"}
                if "note" in values:mp["datafield1"]=values["note"]
            put(id,cat,r,full,st,mp,"boundary" if id=="denied" else cat)
        fail={"outcome":"unknown_format","diagnostics":["parser.no_match"]};put("other-source","negative","different",fail,{**fail,"parser":None,"normalization":None,"fields":None},None,"negative")
        return examples,stage,target
    def authority(self):
        return chain_authority(self.reader,self.rules,self.pin,self.approval,approved_digest=self.policy.chain_approval_digest,mapping_digest=self.policy.mapping_digest,stage_controls_digest=self.policy.handoff.stage_controls_digest,target_controls_digest=self.policy.target_controls_digest)
    def test_full_native_chain_and_xp_ordered_guards(self):
        auth=self.authority();c=build_candidate(self.bundles,self.pin,self.policy,self.stage,self.mapping,self.target,knowledge_reader=self.reader,chain_approval=self.approval)
        self.assertEqual(c["manifest"]["status"],"candidate_unverified");self.assertFalse(c["manifest"]["sdk_verified"])
        self.assertEqual(c["manifest"]["chain_proof"],auth.proof);self.assertTrue(c["local_validation"]["admitted_full_chain_gate_passed"])
        self.assertEqual(terminal_domain(next(f for f in self.native["fields"] if f["name"]=="action")),{"read","deny"})
        self.assertIn('"alias.read"',c["formula"]);self.assertIn('"alias.gap"',c["formula"])
        self.assertEqual(compile_xp(self.rules,self.mapping,chain_authority=auth),c["formula"])
        with patch("test_mp_xp_export._compile",side_effect=lambda r,m:_compile(r,m,chain_authority=auth)):
            for ex,T in zip(self.examples,self.target):
                with self.subTest(ex["id"]):self.assertEqual(evaluate_ast(self.rules,self.mapping,ex["raw"]),T["expected"])
    def test_missing_denied_pins_and_wrong_controls_fail_closed(self):
        with self.assertRaisesRegex(BundleError,"chain_authority_required"):compile_xp(self.rules,self.mapping)
        with self.assertRaisesRegex(BundleError,"chain_unverified"):build_siem_handoff(self.bundles,self.pin,self.policy.handoff,self.stage)
        bad=deepcopy(self.approval);bad["profile_release_ref"]=self.nref
        with self.assertRaises(BundleError):build_candidate(self.bundles,self.pin,self.policy,self.stage,self.mapping,self.target,knowledge_reader=self.reader,chain_approval=bad)
        auth=self.authority();self.k._policy=lambda actor,action,target:not(action=="content.read" and target==self.pref)
        try:
            with self.assertRaises(BundleError):compile_xp(self.rules,self.mapping,chain_authority=auth)
        finally:self.k._policy=None
        bad=deepcopy(self.stage);bad[0]["expected"]["fields"]["action"]["chain"]["steps"].pop(0)
        policy=XPPolicy(HandoffPolicy(self.scope,SOURCE,self.rules.digest,self.policy.handoff.examples_digest,content_digest(bad),"mp_siem","28.0",True),self.policy.mapping_digest,self.policy.target_controls_digest,"")
        approval={**self.approval,"stage_controls_digest":content_digest(bad)};policy=XPPolicy(policy.handoff,policy.mapping_digest,policy.target_controls_digest,content_digest(approval))
        with self.assertRaisesRegex(BundleError,"handoff.control_mismatch"):build_candidate(self.bundles,self.pin,policy,bad,self.mapping,self.target,knowledge_reader=self.reader,chain_approval=approval)
    def test_extended_documented_target_and_class_filter(self):
        from ares_core.mp_xp_export import MAPPING_FORMAT_EXTENDED,run_approved_request
        from ares_core.mp_xp_taxonomy import ENUMS,CATEGORY_TRIPLES
        m=deepcopy(self.mapping);m["format"]=MAPPING_FORMAT_EXTENDED
        m["class_filter"]={"taxonomy":ref(self.t),"class_id":self.t["class_id"],"class_version":self.t["class_version"]}
        for target,field in (("count.bytes","size_bytes"),("subject.account.name","actor"),("object.name","document")):
            m["fields"].append({"target":target,"kind":"normalized","field":field,"required":True})
        category=("Network Interaction","Network Interaction","Application")
        self.assertIn(category,CATEGORY_TRIPLES);self.assertIn("create",ENUMS["action"]);self.assertIn("Windows",ENUMS["event_src.category"])
        for target,value in zip(("category.generic","category.high","category.low"),category):
            m["fields"].append({"target":target,"kind":"constant","value":value,"required":True})
        m["fields"].sort(key=lambda row:row["target"])
        targets=deepcopy(self.target)
        for row in targets:
            if row["id"]=="denied":row["expected"]=None
            if row["expected"] is not None:
                row["expected"].update({"count.bytes":0 if row["id"]=="zero" else 17,"subject.account.name":"test-user","object.name":"test-doc",
                    **dict(zip(("category.generic","category.high","category.low"),category))})
        approval={**self.approval,"mapping_digest":content_digest(m),"target_controls_digest":content_digest(targets)}
        policy=XPPolicy(self.policy.handoff,content_digest(m),content_digest(targets),content_digest(approval))
        c=build_candidate(self.bundles,self.pin,policy,self.stage,m,targets,knowledge_reader=self.reader,chain_approval=approval)
        self.assertEqual(c["manifest"]["native_class_filter"],m["class_filter"])
        self.assertEqual(sum(row["expected"] is not None for row in c["sdk_replay_cases"]),2)
        auth=chain_authority(self.reader,self.rules,self.pin,approval,approved_digest=policy.chain_approval_digest,mapping_digest=policy.mapping_digest,
                        stage_controls_digest=policy.handoff.stage_controls_digest,target_controls_digest=policy.target_controls_digest)
        with patch("test_mp_xp_export._compile",side_effect=lambda r,m:_compile(r,m,chain_authority=auth)):
            for ex,T in zip(self.examples,targets):self.assertEqual(evaluate_ast(self.rules,m,ex["raw"]),T["expected"])
        # A source-bound owner request binds exact original file SHA and K01 proof.
        req={"format":"ares.mp-siem-xp-request/1.1.0","pin":self.pin,"rules_digest":self.rules.digest,"examples_digest":policy.handoff.examples_digest,
            "stage_controls":self.stage,"mapping":m,"target_controls":targets,"chain_approval":approval}
        import json
        path=self.root/"chain-request.json";path.write_text(json.dumps(req));path.chmod(0o600)
        out=run_approved_request(self.root/"bundles.db",path,digest_bytes(path.read_bytes()),self.root/"export",synthetic_authorized=True,knowledge_reader=self.reader)
        self.assertEqual(out["candidate_id"],c["manifest"]["candidate_id"])
        # Refuse wrong unit even for valid MP Number field, incomplete/guessed
        # category triple, or action role not bound to native class.
        for mutate in (lambda x:next(r for r in x["fields"] if r["target"]=="count.bytes").update(field="actor"),
                       lambda x:next(r for r in x["fields"] if r["target"]=="category.low").update(value="Invented"),
                       lambda x:x["fields"].pop(next(i for i,r in enumerate(x["fields"]) if r["target"]=="category.high")),
                       lambda x:x["class_filter"].update(class_id="other")):
            bad=deepcopy(m);mutate(bad);a={**approval,"mapping_digest":content_digest(bad)}
            aauth=chain_authority(self.reader,self.rules,self.pin,a,approved_digest=content_digest(a),mapping_digest=a["mapping_digest"],stage_controls_digest=a["stage_controls_digest"],target_controls_digest=a["target_controls_digest"])
            with self.assertRaises(BundleError):compile_xp(self.rules,bad,chain_authority=aauth)

class ClassFilterSemantics(TestCase):
    def test_multimodule_false_dominates_unknown_on_literal_source(self):
        from ares_core.asa106100_fixture import owner_rules
        from ares_core.mp_xp_demo import fixture_mapping,fixture_raw,fixture_facts
        from ares_core.mp_xp_export import MAPPING_FORMAT_EXTENDED
        from ares_core.domains import normalize,classify
        for required,equals,port,want in ((False,"udp","65536",True),(False,"tcp","65536",False),(True,"udp","123",False),(True,"tcp","123",True)):
            with self.subTest(required=required,equals=equals,port=port):
                d=owner_rules("+05:30").to_dict();n=d["normalizers"][0];next(f for f in n["fields"] if f["name"]=="source_port")["required"]=False
                definition={"format":"ares.taxonomy.module/1.0.0","id":"source.port","version":V,"description":"Source port when applicable",
                    "slots":[{"name":"port","type":"integer","unit":None},{"name":"protocol","type":"string","unit":None}],
                    "fields":[{"name":"port","slot":"port","required":True,"description":"Exact source port"}],
                    "applicability":{"all_of":[{"slot":"port","op":"present"},{"slot":"protocol","op":"equals","value":equals}]}}
                t=d["taxonomies"][0];t.pop("module");t.update(format="ares.taxonomy/1.1.0",normalization=ref(n),modules=[{"module_ref":ref(definition),"required":required,"bindings":[{"slot":"port","field":"source_port"},{"slot":"protocol","field":"protocol"}]}]);d["module_definitions"]=[definition]
                rules=RuleSet.from_dict(d);m=fixture_mapping(rules);m["format"]=MAPPING_FORMAT_EXTENDED;m["class_filter"]={"taxonomy":ref(t),"class_id":t["class_id"],"class_version":t["class_version"]}
                next(r for r in m["fields"] if r["target"]=="src.port")["required"]=False
                body=fixture_raw(fixture_facts(src_port=port));native=classify(rules,normalize(rules,parse(rules,body,d["parsers"][0]["source"])))
                self.assertEqual(native["outcome"]=="classified",want)
                self.assertEqual(evaluate_ast(rules,m,body) is not None,want)
