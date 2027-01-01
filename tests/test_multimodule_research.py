"""Real K01 and F03, independently authored controls; no external model or RAW egress."""
import copy
import json
import unittest

from ares_core.contracts import canonical_json
from ares_core.domains.rules import ref, DomainError
from ares_core.domains import normalize, parse
from ares_core.downstream_checks import check_catalog
from ares_core.downstream_module_catalog import (MODULE_FORMAT, RULE_FORMAT, CLASS_FORMAT, CONTROLS_FORMAT,
                                                verify_module_definition)
from ares_core.downstream_research import verify_staged
from ares_core.engine_types import Decision, ToolCall
from ares_core.knowledge_registry import KnowledgeError
import test_downstream_research as support


def uid():
    return support.uid()


def present(v):
    return {"state": "present", "value": v}


def absent(state="missing"):
    return {"state": state}


def definitions():
    # Same output field name in both modules is deliberate: only qualified
    # lineage may distinguish the different observations.
    a = {"format": MODULE_FORMAT, "id": "measurement.bytes", "version": "1.0.0",
         "description": "Measured size in bytes.", "slots": [{"name": "size", "type": "integer", "unit": "bytes"}],
         "fields": [{"name": "value", "slot": "size", "required": True, "description": "Measured byte count."}],
         "applicability": {"all_of": []}}
    b = {"format": MODULE_FORMAT, "id": "measurement.count", "version": "1.0.0",
         "description": "Count explicitly indicated by the source.",
         "slots": [{"name": "amount", "type": "integer", "unit": None},
                   {"name": "indication", "type": "string", "unit": None}],
         "fields": [{"name": "value", "slot": "amount", "required": True, "description": "Observed count."}],
         "applicability": {"all_of": [{"slot": "indication", "op": "equals", "value": "yes"}]}}
    return [a, b]


def module_cases(d):
    def row(name, cat, slots, status, fields=None):
        return {"id": name, "category": cat, "slots": slots,
                "expected": {"status": status, **({"fields": fields} if fields is not None else {})}}
    if d["id"] == "measurement.bytes":
        return [row("positive", "positive", {"size": present(13)}, "applied", {"value": 13}),
                row("zero", "boundary", {"size": present(0)}, "applied", {"value": 0}),
                row("absent", "negative", {"size": absent()}, "missing_required")]
    return [row("positive", "positive", {"amount": present(9), "indication": present("yes")}, "applied", {"value": 9}),
            row("zero", "boundary", {"amount": present(0), "indication": present("yes")}, "applied", {"value": 0}),
            row("explicit-false", "negative", {"amount": present(9), "indication": present("no")}, "not_applicable"),
            row("unknown", "negative", {"amount": present(9), "indication": absent()}, "unknown"),
            row("required-missing", "negative", {"amount": absent(), "indication": present("yes")}, "missing_required")]


class MultiModuleResearch(unittest.TestCase):
    setUp = support.Research.setUp
    bootstrap = support.Research.bootstrap
    create = support.Research.create
    run_script = support.Research.run_script

    def gate(self, ctx):
        self.contexts.append(ctx)
        entry = ctx["candidate"]
        content = entry["content"]
        if content.get("format") == MODULE_FORMAT:
            return verify_module_definition(ctx, trusted_controls=self.trusted)
        if content.get("format") == CLASS_FORMAT:
            # Test-only owner-approved source contract; independent runtime
            # semantic controls belong to mapping and module gates.
            try:
                check_catalog("taxonomy", [entry, *ctx["dependencies"]])
                ok = (entry["ref"]["id"] in self.assets and content == self.assets[entry["ref"]["id"]]
                      and not ctx["previous"] and not ctx["impacted"])
            except (DomainError, KeyError, TypeError, ValueError):
                ok = False
            return {"passed": ok, "validator": "test-class-contract/1", "policy": "test-owner/1",
                    "checks": {k: ok for k in ("positive", "negative", "boundary", "regression")}}
        return support.Research.gate(self, ctx)

    def stage_module(self, d, *, trusted=True, cases=None):
        writer = self.sessions["taxonomy"]
        proof = writer.record_evidence(uid(), kind="controls",
            content={"format": CONTROLS_FORMAT, "scope": self.scope,
                     "target": {"id": d["id"], "version": d["version"]},
                     "cases": module_cases(d) if cases is None else cases}, operation_id=uid())
        if trusted:
            self.trusted.append(proof)
        return writer.stage(kind="dictionary", id=d["id"], version=d["version"],
                            title=d["id"], description="Independent synthetic definition", tags=["measurement"],
                            content=d, evidence=[proof], operation_id=uid())

    def published_modules(self):
        ds = definitions()
        pins = [self.publishers["taxonomy"].publish(self.stage_module(d), operation_id=uid()) for d in ds]
        return ds, pins

    def source(self, tag, ds, pins):
        # Same class and module semantics, intentionally different normalized names.
        pref = tag + "."
        caps = [("timestamp", True), ("user", True), ("op", True), ("object", True),
                ("bytes", True), ("count", False), ("marker", False)]
        p = {"format":"ares.parser/1.0.0","id":pref+"parser","version":"1.0.0",
             "source":pref+"source","capture_schema":"1.0.0","codec":"json-object","max_bytes":4096,
             "discriminators":{"family":tag},
             "captures":[{"name":k,"key":k,"required":r} for k,r in caps]}
        pr = self.bootstrap("parser", kind="rule", id=p["id"], version=p["version"], title=p["id"],
                            description="Source fixture parser",tags=[],content=p)
        fields = []
        for key, op, required, unit, mapping in [
            ("timestamp","utc-timestamp",True,None,{}),("user","nonempty-string",True,None,{}),
            ("op","enum",True,None,{"read":"read","list":"list"}),
            ("object","nonempty-string",True,None,{}),("bytes","uint-bytes",True,"bytes",{}),
            ("count","uint-count",False,None,{}),("marker","enum",False,None,{"yes":"yes","no":"no"})]:
            fields.append({"name":pref+key,"capture":key,"operation":op,"required":required,
                           "unit":unit,"mapping":mapping})
        n = {"format":"ares.normalization/1.0.0","id":pref+"normalizer","version":"1.0.0",
             "parser":ref(p),"capture_schema":p["capture_schema"],"fields":fields}
        nr = self.bootstrap("normalization", kind="rule", id=n["id"], version=n["version"], title=n["id"],
                            description="Source fixture normalization", tags=[],content=n,dependencies=[pr])
        roles = dict(event_time=pref+"timestamp", action=pref+"op", subject=pref+"user", object=pref+"object")
        bindings = [{"module_ref":ref(ds[0]),"required":True,"bindings":[{"slot":"size","field":pref+"bytes"}]},
                    {"module_ref":ref(ds[1]),"required":False,"bindings":[{"slot":"amount","field":pref+"count"},
                                                                        {"slot":"indication","field":pref+"marker"}]}]
        cls = {"format":CLASS_FORMAT,"family":"class","id":"document.read","version":"1.0.0",
               "contract_id":pref+"class-binding","contract_version":"1.0.0",
               "condition":{"field":pref+"op","equals":"read"}, "roles":roles,"modules":bindings}
        cr = self.bootstrap("taxonomy", kind="dictionary",id=cls["contract_id"],version=cls["contract_version"],
                            title=cls["contract_id"],description="Owner source binding contract",tags=[],
                            content=cls,dependencies=pins)
        rule = {"format":RULE_FORMAT,"id":pref+"taxonomy","version":"1.0.0","normalization":ref(n),
                "class_id":cls["id"],"class_version":cls["version"],"condition":cls["condition"],
                "core":roles,"modules":bindings}
        view = support.View(p,n)
        def envelope(**changes):
            raw = {"family":tag,"timestamp":"2026-09-11T12:00:00+02:00","user":"frozen-actor",
                   "op":"read","object":"frozen-object","bytes":"13","count":"9","marker":"yes"}
            raw.update(changes)
            raw = {k:v for k,v in raw.items() if v is not None}
            stage = normalize(view, parse(view, json.dumps(raw,separators=(",",":")),p["source"]))
            assert stage["outcome"] == "normalized", stage
            return {"scope":self.scope,"upstream_ref":nr,"observation_id":uid(),"stage":stage}

        def expected(size, count, *, include=True):
            mods = [{"id":ds[0]["id"],"version":ds[0]["version"],"definition_ref":ref(ds[0]),"fields":{"value":size}}]
            sources = {"core.event_time":"timestamp","core.action":"op","core.class":"op","core.subject":"user",
                       "core.object":"object","module/measurement.bytes/value":"bytes"}
            if include:
                mods.append({"id":ds[1]["id"],"version":ds[1]["version"],"definition_ref":ref(ds[1]),"fields":{"value":count}})
                sources["module/measurement.count/value"] = "count"
            operations = dict(timestamp="utc-timestamp",op="enum",user="nonempty-string",object="nonempty-string",
                              bytes="uint-bytes",count="uint-count")
            lineage = {key:{"capture":field,"path":"/"+field,"operation":operations[field]} for key,field in sources.items()}
            lineage["module/measurement.bytes/value"]["module_definition"] = ref(ds[0])
            if include:
                lineage["module/measurement.count/value"]["module_definition"] = ref(ds[1])
            return {"outcome":"classified","diagnostics":[],"class_version":"1.0.0",
                    "core":{"class":"document.read","event_time":"2026-09-11T10:00:00Z","action":"read",
                            "subject":"frozen-actor","object":"frozen-object"},
                    "modules":mods,"sources":sources,"lineage":lineage}
        def error(code):
            return {"outcome":"taxonomy_error","diagnostics":["taxonomy."+code]}
        cases = [
            ("both","positive",envelope(),expected(13,9)),
            ("zero","boundary",envelope(bytes="0",count="0"),expected(0,0)),
            ("false","boundary",envelope(marker="no",count=None),expected(13,0,include=False)),
            ("unknown","negative",envelope(marker=None),error("module_applicability_unknown")),
            ("invalid","negative",envelope(marker="unknown"),error("module_applicability_unknown")),
            ("missing-required","negative",envelope(count=None),error("module_missing_capability")),
            ("wrong-class","negative",envelope(op="list"),error("no_class"))]
        args = dict(owner="taxonomy",rule_id=rule["id"],upstream_ref=nr,catalog_refs=[cr,*pins],
                    training=[envelope(user="teaching-actor",object="teaching-object",bytes="77",count="5")],
                    frozen=[{"id":i,"category":c,"upstream":e,"expected":x} for i,c,e,x in cases],
                    state_path=self.path/(tag+".sqlite"),allow_model_material=True)
        return rule,args

    def solve(self, rule, args):
        d=self.create("taxonomy",args)
        self.assertEqual(d.descriptor.interface_version,"1.0.0")
        self.assertEqual(d._tool["taxonomy.draft"].version,"1.1.0")
        metadata=d.proposal_context(None)
        self.assertEqual(d.rule_format,RULE_FORMAT)
        self.assertEqual(metadata["rule_format"],RULE_FORMAT)
        self.assertEqual(metadata["module_refs"],[a["module_ref"] for a in rule["modules"]])
        self.assertNotIn("module_definitions",metadata)
        self.assertNotIn("bindings",metadata)
        def call(name, **kw):
            return Decision.tools(ToolCall("taxonomy."+name,kw))
        def propose(ctx):
            d.bind_proposal(ctx.task_id,ctx.step_id,0,rule)
            return call("draft",slot=0)
        steps=[call("catalog_find",kind="module_field",mode="all"),
               call("catalog_get",kind="module",index=1),call("case_status",sample=0),
               propose,call("preview",slot=0),call("test",slot=0),call("stage",slot=0),
               lambda ctx:Decision.finish(d.candidate_for_slot(ctx.task_id,0))]
        result,task,gw=self.run_script(d,steps)
        self.assertEqual(result.state,"SUCCEEDED",result)
        self.assertIsNone(self.sessions["taxonomy"].head("rule",rule["id"]))
        proof=d.validate(task,d.candidate_ref)
        self.assertTrue(proof.passed)
        self.trusted.append(d.controls_ref)
        release=self.publishers["taxonomy"].publish(d.registry_ref,operation_id=uid())
        self.assertTrue(verify_staged(self.contexts[-1],trusted_controls=self.trusted)["passed"])
        # Actual inspection selectors and safe protected readback; no held-out values.
        receipt=next(r["result_ref"] for c in gw.contexts for r in c.results if r["tool_id"]=="taxonomy.catalog_find")
        material=d.model_material(task["task_id"],receipt)
        self.assertEqual([r["name"] for r in material["entries"]],
                         ["module/measurement.bytes/value","module/measurement.count/value"])
        checkpoint=canonical_json(self.state.get_checkpoint(task["task_id"]))
        self.assertNotIn(b"frozen-actor",checkpoint)
        self.assertNotIn(b"teaching-actor",checkpoint)
        return release,d

    def test_module_controls_gate_rejects_untrusted_and_wrong_expectations(self):
        d=definitions()[0]
        pub=self.publishers["taxonomy"]
        with self.assertRaisesRegex(KnowledgeError,"knowledge.gate_rejected"):
            pub.publish(self.stage_module(d,trusted=False),operation_id=uid())
        bad=module_cases(d)
        bad[0]["expected"]["fields"]["value"]=999
        with self.assertRaisesRegex(KnowledgeError,"knowledge.gate_rejected"):
            pub.publish(self.stage_module(d,cases=bad),operation_id=uid())
        self.assertIsNone(self.sessions["taxonomy"].head("dictionary",d["id"]))
        pin=pub.publish(self.stage_module(d),operation_id=uid())
        self.assertNotEqual(pin["digest"],ref(d)["digest"])
        self.assertEqual(self.sessions["taxonomy"].read(pin)["content"],d)

    def test_same_exact_modules_reused_between_different_sources_and_regression_fail_closed(self):
        ds,pins=self.published_modules()
        releases=[]
        for tag in ("sourcea","sourceb"):
            rule,args=self.source(tag,ds,pins)
            release,d=self.solve(rule,args)
            releases.append(release)
            self.assertEqual(self.sessions["taxonomy"].read(release)["content"]["class_id"],"document.read")
            self.assertTrue(all(p in self.sessions["taxonomy"].read(release)["dependencies"] for p in pins))
            recovered=self.create("taxonomy",args)
            result,_,_=self.run_script(recovered,[])
            self.assertEqual((result.state,result.model_calls),("SUCCEEDED",0))
            # The scope/pin and native digests are independent; replacing native
            # content hash with manifest hash is never acceptable.
            bad=copy.deepcopy(rule)
            bad["modules"][0]["module_ref"]["digest"]=pins[0]["digest"]
            with self.assertRaises(KnowledgeError):
                self.sessions["taxonomy"].stage(kind="rule",id=bad["id"],version=bad["version"],
                    title="Wrong pin",description="Wrong native identity",tags=[],content=bad,
                    dependencies=[args["upstream_ref"],*args["catalog_refs"]],
                    evidence=[d.controls_ref],operation_id=uid())
        self.assertNotEqual(releases[0],releases[1])
        changed=copy.deepcopy(ds[0]);changed["version"]="1.1.0";changed["description"]="Revised description"
        with self.assertRaisesRegex(KnowledgeError,"knowledge.gate_rejected"):
            self.publishers["taxonomy"].publish(self.stage_module(changed),expected_head=pins[0],operation_id=uid())
        self.assertEqual(self.sessions["taxonomy"].head("dictionary",ds[0]["id"]),pins[0])

    def test_catalog_missing_wrong_scope_or_binding_ref_fails(self):
        ds,pins=self.published_modules()
        rule,args=self.source("sourcea",ds,pins)
        records=[self.sessions["taxonomy"].read(p) for p in args["catalog_refs"]]
        self.assertEqual(check_catalog("taxonomy",records)["module_definitions"],ds)
        for change in ("missing","scope","native","class_contract","binding","class_edges","hidden_module_deps"):
            bad=copy.deepcopy(records)
            if change=="missing": bad.pop()
            elif change=="scope": bad[-1]["ref"]["scope"]["tenant_id"]=uid()
            elif change=="native": bad[0]["content"]["modules"][0]["module_ref"]["digest"]=pins[0]["digest"]
            elif change=="class_contract": bad[0]["content"]["contract_id"]="other.contract"
            elif change=="class_edges": bad[0]["dependencies"]=[]
            elif change=="hidden_module_deps": bad[-1]["dependencies"]=[pins[0]]
            else: bad[0]["content"]["modules"][0]["bindings"][0]["field"]="sourcea.user"
            with self.subTest(change=change), self.assertRaises(DomainError):
                check_catalog("taxonomy",bad)
        # A role/binding semantic swap that happens to have identical type
        # would still fail exact owner binding and pre-frozen lineage checks.
        d=self.create("taxonomy",args)
        altered=copy.deepcopy(rule);altered["modules"][1]["bindings"][1]["field"]="sourcea.user"
        def attempt(ctx):
            d.bind_proposal(ctx.task_id,ctx.step_id,0,altered)
            return Decision.tools(ToolCall("taxonomy.draft",{"slot":0}))
        result,_,_=self.run_script(d,[attempt,Decision.tools(ToolCall("taxonomy.test",{"slot":0})),
                                      Decision.tools(ToolCall("taxonomy.stage",{"slot":0})),Decision.finish(support.fixture_ref(self.scope,"candidate",99,{"bad":True}))])
        self.assertNotEqual(result.state,"SUCCEEDED")
        self.assertIsNone(d.registry_ref)
