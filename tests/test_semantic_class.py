"""Reconstructed semantic class, real K01/F03 and K06/Rust closure tests."""
from copy import deepcopy
import json
import unittest
from ares_core.contracts import canonical_json
from ares_core.domains.rules import DomainError,ref
from ares_core.knowledge_registry import KnowledgeError
from ares_core.engine_types import Decision
from ares_core.downstream_checks import check_catalog
from ares_core.semantic_class import (CLASS_FORMAT,SOURCE_FORMAT,CONTROLS_FORMAT,class_id,
    verify_class_definition,check_source_binding,class_definition_shape)
from ares_core.research_reconcile import admit_releases,ReconcileError
from ares_core.bundle_registry import BundleRegistry
from ares_core.f07_pilot import runtime_binary,RustRuntime
import test_multimodule_research as multi
uid=multi.uid
import test_downstream_research as support

class SemanticClass(unittest.TestCase):
    setUp=multi.MultiModuleResearch.setUp;bootstrap=multi.MultiModuleResearch.bootstrap;create=multi.MultiModuleResearch.create
    run_script=multi.MultiModuleResearch.run_script;stage_module=multi.MultiModuleResearch.stage_module
    published_modules=multi.MultiModuleResearch.published_modules;solve=multi.MultiModuleResearch.solve
    def gate(self,ctx):
        f=ctx["candidate"]["content"].get("format")
        if f==CLASS_FORMAT:
            self.contexts.append(ctx);return verify_class_definition(ctx,trusted_controls=self.trusted)
        if f==SOURCE_FORMAT:
            self.contexts.append(ctx)
            try:
                check_catalog("taxonomy",[ctx["candidate"],*ctx["dependencies"]])
                ok=ctx["candidate"]["content"]==self.assets.get(ctx["candidate"]["ref"]["id"]) and not ctx["impacted"]
            except (DomainError,TypeError,ValueError,KeyError):ok=False
            return {"passed":ok,"validator":"test-source-owner/1","policy":"test-owner/1","checks":{k:ok for k in ("positive","negative","boundary","regression")}}
        return multi.MultiModuleResearch.gate(self,ctx)
    def definition(self,ds,id="document.read",alias="document.access"):
        return {"format":CLASS_FORMAT,"id":id,"version":"1.0.0","description":"Independent semantic document read",
            "aliases":[alias],"actions":["read"],"module_relations":[{"module_ref":ref(d),"required":i==0} for i,d in enumerate(ds)]}
    def controls(self,definition):
        def row(i,cat,alias,action,positive):
            return {"id":i,"category":cat,"alias":alias,"action":action,"expected":
                {"status":"matched","class_id":definition["id"],"module_relations":deepcopy(definition["module_relations"])}
                if positive else {"status":"not_match"}}
        return {"format":CONTROLS_FORMAT,"scope":self.scope,"target":{k:definition[k] for k in ("id","version")},
            "cases":[row("canonical","positive",definition["id"],"read",True),
                     row("alias","boundary",definition["aliases"][0],"read",True),
                     row("wrong-action","negative",definition["id"],"list",False),
                     row("wrong-alias","negative","unrelated","read",False)]}
    def stage_class(self,d,pins,*,trusted=True):
        writer=self.sessions["taxonomy"];proof=writer.record_evidence(uid(),kind="controls",content=self.controls(d),operation_id=uid())
        if trusted:self.trusted.append(proof)
        return writer.stage(kind="dictionary",id=class_id(d["id"]),version=d["version"],title=d["id"],
            description="Independent semantic class",tags=["class"],content=d,dependencies=pins,evidence=[proof],operation_id=uid())
    def publish_class(self,ds,pins):
        d=self.definition(ds);pin=self.publishers["taxonomy"].publish(self.stage_class(d,pins),operation_id=uid());return d,pin
    def source(self,tag,ds,pins,d,cpin):
        rule,args=multi.MultiModuleResearch.source(self,tag,ds,pins)
        writer=self.sessions["taxonomy"];old=writer.read(args["catalog_refs"][0])["content"];n=writer.read(args["upstream_ref"])["content"]
        src={**old,"format":SOURCE_FORMAT,"contract_id":tag+".semantic-binding","source_id":tag+".source",
            "normalization_ref":ref(n),"class_ref":ref(d)}
        cr=self.bootstrap("taxonomy",kind="dictionary",id=src["contract_id"],version=src["contract_version"],
            title=src["contract_id"],description="Owner exact source binding",tags=[],content=src,dependencies=[cpin,*pins])
        args["catalog_refs"]=[cr,cpin,*pins]
        return rule,args,src,cr
    def test_independent_class_alias_controls_and_refs(self):
        ds,pins=self.published_modules();d=self.definition(ds)
        pub=self.publishers["taxonomy"]
        with self.assertRaisesRegex(KnowledgeError,"knowledge.gate_rejected"):pub.publish(self.stage_class(d,pins,trusted=False),operation_id=uid())
        with self.assertRaises(KnowledgeError):self.stage_class(d,pins[:1])
        pin=pub.publish(self.stage_class(d,pins),operation_id=uid())
        self.assertNotEqual(pin["digest"],ref(d)["digest"]);self.assertEqual(pin["id"],"class:document.read")
        self.assertEqual(self.sessions["taxonomy"].read(pin)["content"],d)
        other=self.definition(ds,id="other.read")
        with self.assertRaisesRegex(KnowledgeError,"knowledge.gate_rejected"):pub.publish(self.stage_class(other,pins),operation_id=uid())
        self.assertIsNone(self.sessions["taxonomy"].head("dictionary","class:other.read"))
    def test_cross_source_reuse_owner_bindings_and_missing_class(self):
        ds,pins=self.published_modules();d,cpin=self.publish_class(ds,pins);releases=[]
        for tag in ("sourcea","sourceb"):
            rule,args,src,cr=self.source(tag,ds,pins,d,cpin);rel,domain=self.solve(rule,args);releases.append(rel)
            self.assertIn(cpin,self.sessions["taxonomy"].read(rel)["dependencies"])
            reader=self.sessions["taxonomy"];docs=[reader.read(r) for r in args["catalog_refs"]]
            self.assertEqual(check_catalog("taxonomy",docs)["semantic_class"],d)
            with self.assertRaises(DomainError):check_catalog("taxonomy",[r for r in docs if r["ref"]!=cpin])
            bad=deepcopy(docs);next(r for r in bad if r["ref"]==cr)["content"]["class_ref"]["digest"]=cpin["digest"]
            with self.assertRaises(DomainError):check_catalog("taxonomy",bad)
            up=reader.read(args["upstream_ref"])["content"];cat=check_catalog("taxonomy",docs)
            with self.assertRaises(DomainError):check_source_binding(cat,{**up,"version":"2.0.0"})
            bad=deepcopy(rule);bad["modules"][0]["required"]=False
            with self.assertRaises(KnowledgeError):reader.stage(kind="rule",id=bad["id"],version=bad["version"],title="wrong",
                description="wrong relationship",tags=[],content=bad,dependencies=[args["upstream_ref"],*args["catalog_refs"]],
                evidence=[domain.controls_ref],operation_id=uid())
        self.assertNotEqual(*releases)
    @unittest.skipUnless(runtime_binary(),"actual Rust binary")
    def test_actual_k06_assembly(self):
        ds,pins=self.published_modules();d,cpin=self.publish_class(ds,pins);tag="sourcec"
        rule,args,src,cr=self.source(tag,ds,pins,d,cpin);release,domain=self.solve(rule,args)
        def raw(**changes):
            data={"family":tag,"timestamp":"2026-09-11T12:00:00+02:00","user":"frozen-actor","op":"read","object":"frozen-object","bytes":"13","count":"9","marker":"yes",**changes}
            return json.dumps({k:v for k,v in data.items() if v is not None},separators=(",",":"))
        def full(row):
            v=deepcopy(row["expected"])
            if v["outcome"]=="classified":v={"outcome":"complete",**{k:v[k] for k in ("diagnostics","core","modules","lineage")}}
            # Full-chain outcome includes upstream optional normalization
            # omissions/unknowns; K04 stage controls intentionally omit these.
            extra={"false":"count.missing","unknown":"marker.missing","invalid":"marker.unknown_enum",
                   "missing-required":"count.missing"}.get(row["id"])
            if extra:v["diagnostics"]=["normalization."+tag+"."+extra,*v["diagnostics"]]
            return v
        overrides=[{},{"bytes":"0","count":"0"},{"marker":"no","count":None},{"marker":None},{"marker":"unknown"},{"count":None},{"op":"list"}]
        examples=[{"id":e["id"],"category":e["category"],"raw":raw(**change),"source":src["source_id"],"scope":self.scope,
                  "observation_id":uid(),"expected":full(e)} for e,change in zip(args["frozen"],overrides)]
        examples.extend([{"id":"parser-reject","category":"negative","raw":raw(family="different"),"source":src["source_id"],"scope":self.scope,
            "observation_id":uid(),"expected":{"outcome":"unknown_format","diagnostics":["parser.no_match"]}},
            {"id":"norm-reject","category":"negative","raw":raw(bytes="-1"),"source":src["source_id"],"scope":self.scope,
            "observation_id":uid(),"expected":{"outcome":"normalization_error","diagnostics":["normalization."+tag+".bytes.range"]}}])
        reg=BundleRegistry(self.path/"native.db",RustRuntime(runtime_binary()).gate);suite=reg.freeze_examples(self.scope,src["source_id"],examples)
        reader=self.sessions["taxonomy"]
        from ares_core.domains import RuleSet, validate_rules
        nr=reader.read(args["upstream_ref"]);pr=next(reader.read(r) for r in nr["dependencies"] if r["domain"]=="parser" and r["kind"]=="rule")
        report=validate_rules(RuleSet([pr["content"]],[nr["content"]],[rule],module_definitions=ds),examples)
        self.assertTrue(report["passed"],report)
        out=admit_releases(reader,reg,self.scope,src["source_id"],[release],suite_digest=suite,previous_pin=None)
        self.assertTrue(all(r in out["closure"] for r in [cpin,cr,*pins]));self.assertEqual(reg.rules(out["pin"])["module_definitions"],ds)
        self.assertEqual(reg.evidence(out["pin"])["gate"]["passed"],True)
