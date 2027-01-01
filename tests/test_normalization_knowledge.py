"""Recovery acceptance: exact K01 assets, independent source controls, actual F03.
These are new synthetic checks; not a claim to restore lost test bytes.
"""
import copy
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from ares_core.domains.rules import DomainError, TYPES
from ares_core.domains.examples import demo_rules
from ares_core.knowledge_registry import KnowledgeError, to_version_ref
from ares_core.normalization_knowledge import *
from ares_core.normalization_profile_research import NormalizationProfileResearch
from ares_core.engine_types import Decision, ToolCall
import test_downstream_research as fixtures

ID=lambda:str(uuid4())
VERSION="1.0.0"

def case(id,category,value,expected):
    return {"id":id,"category":category,"input":{"state":"present","value":value},"expected":expected}
def accepted(v):return {"outcome":"accepted","value":v}
def rejected(r):return {"outcome":"rejected","reason":r}
def scalar_cases(typ):
    good,edge,bad,reason={"string":("alice","a",None,"null"),"integer":(10,0,-1,"range"),
        "timestamp":("2026-03-10T00:00:00Z","2000-02-29T00:00:00Z","not-timestamp","timestamp_context_or_format")}[typ]
    return [case("positive","positive",good,accepted(good)),case("boundary","boundary",edge,accepted(edge)),
            case("negative","negative",bad,rejected(reason))]
def transform_cases(op):
    if op=="enum":
        return [case("read","positive","read",accepted("read")),case("list","boundary","list",accepted("list")),
                case("unknown","negative","unknown",rejected("unknown_enum"))]
    if op=="uint-bytes":
        return [case("positive","positive","14",accepted(14)),case("boundary","boundary","0",accepted(0)),
                case("negative","negative","-1",rejected("range"))]
    if op=="utc-timestamp":
        return [case("positive","positive","2026-03-10T01:00:00+01:00",accepted("2026-03-10T00:00:00Z")),
                case("boundary","boundary","2000-02-29T00:00:00Z",accepted("2000-02-29T00:00:00Z")),
                case("negative","negative","2026-03-10T00:00:00",rejected("timestamp_context_or_format"))]
    return scalar_cases("string")

class NormalizationRecoveryTests(unittest.TestCase):
    setUp=fixtures.Research.setUp;bootstrap=fixtures.Research.bootstrap;args=fixtures.Research.args;run_script=fixtures.Research.run_script
    def gate(self,ctx):
        if handles_reusable_normalization(ctx):
            return normalization_publication_gate(ctx,trusted_controls=self.trusted)
        return fixtures.Research.gate(self,ctx)
    def asset(self,doc,cases):
        proof=self.writer.record_evidence(ID(),kind="controls",content=asset_controls(self.scope,doc,cases),operation_id=ID())
        self.trusted.append(proof)
        cand=self.catalog.stage_asset(doc,evidence_ref=proof,operation_id=ID(),title=doc["id"],description="Synthetic reusable owner asset.")
        return self.publishers["normalization"].publish(cand,expected_head=None,operation_id=ID())
    def prepare(self):
        self.writer=self.sessions["normalization"];self.catalog=NormalizationCatalog(self.writer)
        self.sems={};self.transforms={}
        for f in demo_rules().to_dict()["normalizers"][0]["fields"]:
            op=f["operation"];typ=TYPES[op]
            self.sems[f["name"]]=self.asset({"format":SEMANTIC,"id":"semantic."+f["name"],"version":VERSION,
                "field":f["name"],"meaning":"Canonical synthetic field.","type":typ,"unit":f["unit"]},scalar_cases(typ))
        self.lookup=self.asset({"format":LOOKUP,"id":"lookup.activity","version":VERSION,"input":"string","output":"string",
                               "mapping":{"read":"read","list":"list"},"unknown":"reject"},transform_cases("enum"))
        for f in demo_rules().to_dict()["normalizers"][0]["fields"]:
            op=f["operation"]
            if op in self.transforms:continue
            self.transforms[op]=self.asset({"format":TRANSFORM,"id":"transform."+op,"version":VERSION,
                   "input":"scalar","operation":op,"type":TYPES[op],"unit":f["unit"],"parameters":{},
                   "dictionary":self.lookup if op=="enum" else None},transform_cases(op))
    def profile(self,id):
        p={"format":PROFILE,"id":id,"version":VERSION,"parser":self.p_ref,"capture_schema":"1.0.0",
           "bindings":[{"capture":f["capture"],"required":f["required"],"semantic":self.sems[f["name"]],
                         "transform":self.transforms[f["operation"]]} for f in demo_rules().to_dict()["normalizers"][0]["fields"]]}
        args=self.args("normalization")
        proof=self.writer.record_evidence(ID(),kind="controls",content=source_controls(self.scope,None,p,
                training=args["training"],frozen=args["frozen"]),operation_id=ID())
        self.trusted.append(proof)
        pin=self.catalog.stage_asset(p,evidence_ref=proof,operation_id=ID(),title=id,description="Independent source binding.")
        return self.publishers["normalization"].publish(pin,expected_head=None,operation_id=ID())
    def domain(self,pin):
        args=self.args("normalization")
        d=NormalizationProfileResearch(self.writer,profile_ref=pin,training=args["training"],frozen=args["frozen"],
               state_path=self.path/("profile."+ID()),synthetic_authorized=True,
               model_material_refs=[r["ref"] for r in self.catalog.closure(pin) if r["ref"]["domain"]=="normalization"])
        self.addCleanup(d.close);self.trusted.append(d.controls_ref);return d
    def test_owner_assets_profile_and_actual_f03_reuse(self):
        self.prepare();p=self.profile("archive.native");d=self.domain(p)
        self.assertEqual(d.native["parser"],self.catalog.profile(p)[1]["parser"])
        r,t,_=self.run_script(d,[Decision.tools(ToolCall("normalization.profile_get",{})),
            Decision.tools(ToolCall("normalization.profile_check",{})),
            Decision.tools(ToolCall("normalization.profile_materialize",{})),
            lambda ctx:Decision.finish(d.candidate_for_slot(ctx.task_id,0))])
        self.assertEqual(r.state,"SUCCEEDED",r)
        t=self.state.get_task(t["task_id"])
        pin=self.writer.resolve_version(t["result_refs"][0]);self.assertIsNone(self.writer.head("rule",d.rule_id))
        released=self.publishers["normalization"].publish(pin,expected_head=None,operation_id=ID())
        nextd=self.domain(p);r,t,_=self.run_script(nextd,[])
        self.assertEqual((r.state,r.model_calls),("SUCCEEDED",0));self.assertEqual(self.writer.resolve_version(self.state.get_task(t["task_id"])["result_refs"][0]),released)
    def test_incomplete_lookup_and_foreign_ref_rejected(self):
        self.prepare()
        source={"format":LOOKUP,"id":"lookup.incomplete","version":VERSION,"input":"string","output":"string",
                "mapping":{"read":"read","list":"list"},"unknown":"reject"}
        with self.assertRaises(DomainError):self.asset(source,transform_cases("enum")[:1])
        source={"format":TRANSFORM,"id":"transform.foreign","version":VERSION,"input":"scalar","operation":"enum",
                "type":"string","unit":None,"parameters":{},"dictionary":{**self.lookup,"scope":{**self.scope,"tenant_id":ID()}}}
        with self.assertRaises((DomainError,KnowledgeError)):dependencies(source,self.scope)

if __name__=="__main__":unittest.main()
