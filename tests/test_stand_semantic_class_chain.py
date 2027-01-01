"""Exact class source metadata over real K01 normalization chain owners.

Uses K06 chain harness; no terminal-operation execution approximation.
Full chain runtime tests remain in its owning integration suite.
"""
import importlib.util
import unittest
from copy import deepcopy
from uuid import uuid4
from ares_core.domains import ref,RuleSet,demo_rules
from ares_core.bundle_registry import BundleError
from ares_core.mp_xp_export import compile_xp
from ares_core.semantic_class import CLASS_FORMAT,SOURCE_FORMAT,CONTROLS_FORMAT,class_id,verify_class_definition
from ares_core.downstream_module_catalog import verify_module_definition
from ares_core.stand_class_catalog import source_view,current_closure

if importlib.util.find_spec("test_normalization_chain_reconcile") is not None:
    import test_normalization_chain_reconcile as c
else:c=None
uid=lambda:str(uuid4())

@unittest.skipUnless(c is not None,"K06 normalization chain harness required")
class ChainSemanticClass(unittest.TestCase):
    def setUp(self):
        for name in ("bootstrap","args","asset","prepare","run_script","prepare_chain","deploy_profile"):
            setattr(self,name,getattr(c.ChainReconcile,name).__get__(self,type(self)))
        c.ChainReconcile.setUp(self)
    def gate(self,ctx):
        fmt=ctx["candidate"]["content"].get("format")
        if fmt==CLASS_FORMAT:return verify_class_definition(ctx,trusted_controls=self.trusted)
        if fmt=="ares.taxonomy.module/1.0.0":return verify_module_definition(ctx,trusted_controls=self.trusted)
        return c.ChainReconcile.gate(self,ctx)
    def publish(self,body,proof,*,deps=(),id=None):
        w,p=self.sessions["taxonomy"],self.publishers["taxonomy"]
        e=w.record_evidence(uid(),kind="controls",content=proof,operation_id=uid());self.trusted.append(e)
        r=w.stage(kind="dictionary",id=id or body["id"],version=body["version"],title=body["id"],
            description=body["description"],tags=[],content=body,dependencies=deps,evidence=[e],operation_id=uid())
        return p.publish(r,expected_head=None,operation_id=uid())
    def test_current_chain_class_metadata_not_terminal_only_execution(self):
        profile,args=self.prepare_chain();n,nr,pref=self.deploy_profile(profile,args)
        m={"format":"ares.taxonomy.module/1.0.0","id":"measurement.bytes","version":"1.0.0","description":"Exact byte measure",
            "slots":[{"name":"size","type":"integer","unit":"bytes"}],"fields":[{"name":"size","slot":"size","required":True,"description":"Observed bytes"}],
            "applicability":{"all_of":[]}}
        def case(id,cat,slot,result):return {"id":id,"category":cat,"slots":{"size":slot},"expected":result}
        mr=self.publish(m,{"format":"ares.taxonomy.module-controls/1.0.0","scope":self.scope,"target":{k:m[k] for k in ("id","version")},
            "cases":[case("p","positive",{"state":"present","value":7},{"status":"applied","fields":{"size":7}}),
                     case("b","boundary",{"state":"present","value":0},{"status":"applied","fields":{"size":0}}),
                     case("n","negative",{"state":"missing"},{"status":"missing_required"})]})
        t=demo_rules().to_dict()["taxonomies"][0]
        d={"format":CLASS_FORMAT,"id":t["class_id"],"version":t["class_version"],"description":"Reusable document read",
            "aliases":["document.access"],"actions":["read"],"module_relations":[{"module_ref":ref(m),"required":True}]}
        accepted={"status":"matched","class_id":d["id"],"module_relations":d["module_relations"]}
        cr=self.publish(d,{"format":CONTROLS_FORMAT,"scope":self.scope,"target":{k:d[k] for k in ("id","version")},
            "cases":[{"id":"p","category":"positive","alias":d["id"],"action":"read","expected":accepted},
                     {"id":"b","category":"boundary","alias":d["aliases"][0],"action":"read","expected":accepted},
                     {"id":"n","category":"negative","alias":d["id"],"action":"list","expected":{"status":"not_match"}}]},
                     deps=[mr],id=class_id(d["id"]))
        src={"format":SOURCE_FORMAT,"family":"class","id":d["id"],"version":d["version"],"contract_id":"chain.class-binding","contract_version":"1.0.0",
             "source_id":self.p["source"],"normalization_ref":ref(n),"class_ref":ref(d),"condition":t["condition"],"roles":t["core"],
             "modules":[{"module_ref":ref(m),"required":True,"bindings":[{"slot":"size","field":"size_bytes"}]}]}
        pseudo={"ref":{"scope":self.scope,"domain":"taxonomy","kind":"dictionary","id":src["contract_id"],"version":src["contract_version"]},
            "content":src,"dependencies":[cr,mr]}
        reader=self.sessions["taxonomy"]
        cat,normal,parser=source_view(reader,pseudo,cr,[mr],nr,scope=self.scope,source=self.p["source"])
        self.assertEqual(cat["semantic_class"],d);self.assertEqual(normal["content"],n);self.assertEqual(parser["content"],self.p)
        self.assertIn(pref,[r["ref"] for r in current_closure(reader,nr,scope=self.scope).values()])
        # Currentness of the actual profile/transform/dictionary closure is
        # necessary, not just the terminal enum's typed output.
        class Stale:
            scope=reader.scope
            def __getattr__(_,name):return getattr(reader,name)
            def head(_,kind,id,*,domain):
                value=reader.head(kind,id,domain=domain)
                return None if value==pref else value
        with self.assertRaises(ValueError):source_view(Stale(),pseudo,cr,[mr],nr,scope=self.scope,source=self.p["source"])
        t["normalization"]=ref(n)
        with self.assertRaisesRegex(BundleError,"xp.unsupported_codec_or_format"):
            compile_xp(RuleSet([self.p],[n],[t]),{})
