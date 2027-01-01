"""Exact independently owned module releases, versioned Flow output and K06 closure.

Synthetic owner controls only. Unit fault injection never claims a gate/admission;
native acceptance uses actual Rust executable when supplied by integration CI.
"""
from copy import deepcopy
from dataclasses import asdict, replace
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4

from ares_core.bundle_registry import BundleError
from ares_core.compiler import compile_bundle
from ares_core.contracts import canonical_json, content_digest, load_json
from ares_core.domains import SOURCE, baseline_examples, baseline_record, baseline_rules, demo_examples, demo_record, demo_rules, demo_scope
from ares_core.domains.pipeline import evaluate, normalize, parse
from ares_core.domains.rules import RuleSet, ref
from ares_core.downstream_research import document_cases, document_catalog
from ares_core.f07_pilot import runtime_binary
from ares_core.knowledge_registry import KnowledgeError
from ares_core.research_reconcile import ReconcileError, _taxonomy_module_dependencies, admit_releases
from ares_core.rules_export import ExportPolicy, export_rules
from ares_core.runtime_flow import FlowError, _validate_result
from ares_core.runtime_stand import RuntimeStand, StandError, _verify_event_artifact
from ares_core.stand_research import StandResearch, _route, _route_digest
from ares_core.experiment_admission import ExperimentAdmission, OWNER_EVIDENCE, ProviderPlan
from ares_core.llm_provider import LEGACY_RULE_FORMATS, TAXONOMY_MULTI_FORMAT, ProviderConfig


def uid():return str(uuid4())
def approved(doc):
    body=canonical_json(doc)
    return body,hashlib.sha256(body).hexdigest()


class RouteDigestTests(unittest.TestCase):
    def setUp(self):
        cfg=ProviderConfig("http://127.0.0.1:1/chat/completions","local-peer","ARES_TEST_KEY",
                           "customer_local","customer","USD","1","1",10,True)
        self.doc={"config":asdict(cfg),"admission":asdict(ExperimentAdmission(
            ProviderPlan(1,120,138000,8192),8,100000,4096,90,10,0,OWNER_EVIDENCE)),
            "max_cost":{"currency":"USD","amount":"10"},"max_call_cost":{"currency":"USD","amount":"1"},
            "max_input_total":800000,"max_output_total":32768,"customer_authorized":True}
        self.old_cfg=cfg

    def test_archived_legacy_digest_and_explicit_default(self):
        archived=content_digest(self.doc)
        route=_route(*approved(self.doc))
        self.assertEqual(_route_digest(route),archived)
        self.assertEqual(_route_digest(replace(route,config=self.old_cfg)),archived)
        explicit=deepcopy(self.doc)
        explicit["config"]["supported_rule_formats"]=list(LEGACY_RULE_FORMATS)
        self.assertEqual(_route(*approved(explicit)).config.supported_rule_formats,LEGACY_RULE_FORMATS)
        self.assertEqual(_route_digest(_route(*approved(explicit))),archived)

    def test_nonlegacy_digest_pins_exact_capability_set(self):
        explicit=deepcopy(self.doc)
        explicit["config"]["supported_rule_formats"]=[*LEGACY_RULE_FORMATS,TAXONOMY_MULTI_FORMAT]
        route=_route(*approved(explicit))
        self.assertEqual(route.config.supported_rule_formats,tuple(explicit["config"]["supported_rule_formats"]))
        self.assertEqual(_route_digest(route),content_digest(explicit))
        self.assertNotEqual(_route_digest(route),content_digest(self.doc))
        # A different explicit set is not silently normalized to the default
        # nor to the preceding new-format set.
        explicit["config"]["supported_rule_formats"]=[LEGACY_RULE_FORMATS[0],TAXONOMY_MULTI_FORMAT]
        self.assertEqual(_route_digest(_route(*approved(explicit))),content_digest(explicit))
        self.assertNotEqual(_route_digest(_route(*approved(explicit))),_route_digest(route))

    def test_invalid_explicit_capabilities_fail_closed(self):
        for bad in (None, TAXONOMY_MULTI_FORMAT, [], ["ares.taxonomy/9.0.0"],
                    [LEGACY_RULE_FORMATS[0],LEGACY_RULE_FORMATS[0]], [1], [{}]):
            with self.subTest(bad=bad):
                explicit=deepcopy(self.doc)
                explicit["config"]["supported_rule_formats"]=bad
                with self.assertRaises(ValueError):
                    _route(*approved(explicit))


def definitions():
    def make(id,slot,typ,unit,names):
        return {"format":"ares.taxonomy.module/1.0.0","id":id,"version":"1.0.0",
                "description":"Independent local fixture module",
                "slots":[{"name":"gate","type":"string","unit":None},{"name":slot,"type":typ,"unit":unit}],
                "fields":[{"name":name,"slot":slot,"required":True,"description":"Observed value"} for name in sorted(names)],
                "applicability":{"all_of":[{"slot":"gate","op":"equals","value":"demo-7"}]}}
    return [make("fixture.a","size","integer","bytes",["b.c","value"]),
            make("fixture.a.b","subject","string",None,["c","value"])]


def multi_native(required=False):
    data=demo_rules().to_dict()
    d=definitions()
    t={k:v for k,v in data["taxonomies"][0].items() if k!="module"}
    t["format"]="ares.taxonomy/1.1.0"
    t["modules"]=[
       {"module_ref":ref(d[0]),"required":required,"bindings":[{"slot":"gate","field":"actor"},{"slot":"size","field":"size_bytes"}]},
       {"module_ref":ref(d[1]),"required":False,"bindings":[{"slot":"gate","field":"actor"},{"slot":"subject","field":"actor"}]}]
    data["taxonomies"]=[t]; data["module_definitions"]=d
    return data


def combined_native(required=False):
    data=multi_native(required);base=baseline_rules().to_dict()
    for group in ("parsers","normalizers","taxonomies"):
        data[group]=base[group]+data[group]
    return RuleSet.from_dict(data)


def complete(subject,size,*,time="2026-03-10T10:15:00Z",obj="doc-12"):
    # Independently declared module outputs and exact semantic lineage, never
    # computed from candidate execution.
    d=definitions()
    core={"class":"document.read","event_time":time,"action":"read","subject":subject,"object":obj}
    def origin(capture,op,definition=None):
        row={"capture":capture,"path":"/"+capture,"operation":op}
        if definition is not None:row["module_definition"]=ref(definition)
        return row
    lineage={"core.class":origin("op","enum"),"core.action":origin("op","enum"),
             "core.event_time":origin("timestamp","utc-timestamp"),
             "core.subject":origin("user","nonempty-string"),"core.object":origin("object","nonempty-string")}
    mods=[]
    if subject=="demo-7":
        mods=[{"id":d[0]["id"],"version":"1.0.0","definition_ref":ref(d[0]),"fields":{"b.c":size,"value":size}},
              {"id":d[1]["id"],"version":"1.0.0","definition_ref":ref(d[1]),"fields":{"c":subject,"value":subject}}]
        for m,definition,capture,op in zip(mods,d,("bytes","user"),("uint-bytes","nonempty-string")):
            for k in m["fields"]:lineage["module/"+m["id"]+"/"+k]=origin(capture,op,definition)
    return {"outcome":"complete","diagnostics":[],"core":core,"modules":mods,"lineage":lineage}


def suites(scope,required=False):
    old=[{**e,"scope":scope,"id":"kv."+e["id"]} for e in baseline_examples()]
    new=[]
    for e in demo_examples():
        expected=deepcopy(e["expected"])
        if expected["outcome"]=="complete":
            expected=complete(expected["core"]["subject"],expected["modules"][0]["fields"]["size"])
        # Mixed source includes a non-JSON grammar, so raw decode alone isn't
        # the complete result; no matching codec remains.
        if e["id"]=="trailing":expected={"outcome":"unknown_format","diagnostics":["parser.no_match"]}
        new.append({**e,"scope":scope,"id":"json."+e["id"],"expected":expected})
    extra={"outcome":"taxonomy_error","diagnostics":["taxonomy.module_required_not_applicable"]} if required else complete("different",13)
    new.append({"id":"json.optional-false","category":"negative" if required else "boundary",
                "raw":demo_record(user="different",bytes="13"),"source":SOURCE,"scope":scope,
                "observation_id":uid(),"expected":extra})
    return old,new


class FlowMultiTests(unittest.TestCase):
    def setUp(self):
        self.scope=demo_scope()
        self.rules=combined_native()
        self.pin={"bundle_id":"a"*64}
    def result(self,raw,rules=None):
        return evaluate(rules or self.rules,raw,self.scope,SOURCE,uid())
    def verify(self,result):
        return _validate_result(result,self.pin,self.scope,SOURCE,result["event"]["observation_id"],65536)

    def test_mixed_version_qualified_collision_and_zero_optional(self):
        legacy=self.result(baseline_record())
        self.assertEqual(legacy["event"]["schema_version"],"1.0.0")
        self.verify(legacy)
        new=self.result(demo_record())
        self.assertEqual(new["event"]["schema_version"],"1.1.0")
        self.verify(new)
        paths=new["event"]["lineage"]
        # These would collide under a dotted module-id + field convention.
        self.assertIn("module/fixture.a/b.c",paths)
        self.assertIn("module/fixture.a.b/c",paths)
        self.assertNotEqual(paths["module/fixture.a/value"]["module_definition"],paths["module/fixture.a.b/value"]["module_definition"])
        empty=self.result(demo_record(user="different"))
        self.assertEqual(empty["event"]["modules"],[])
        self.verify(empty)
        old,newcases=suites(self.scope)
        artifact=compile_bundle(self.rules,old+newcases)
        for r in (legacy,new,empty):_verify_event_artifact(r,artifact)

    def test_malformed_module_event_and_lineage_refused(self):
        original=self.result(demo_record())
        for fault in ("duplicate","unsorted","wrong-row-ref","wrong-lineage-ref","legacy-path",
                      "slash-field","bool","negative","overflow","empty-field","core-module-ref","version"):
            with self.subTest(fault=fault):
                r=deepcopy(original);e=r["event"];mods=e["modules"];line=e["lineage"]
                if fault=="duplicate":mods.append(deepcopy(mods[0]))
                if fault=="unsorted":mods.reverse()
                if fault=="wrong-row-ref":mods[0]["definition_ref"]["id"]="other.module"
                if fault=="wrong-lineage-ref":line["module/fixture.a/value"]["module_definition"]["digest"]="0"*64
                if fault=="legacy-path":line["module.value"]=line.pop("module/fixture.a/value")
                if fault=="slash-field":
                    mods[0]["fields"]["b/c"]=mods[0]["fields"].pop("b.c")
                    line["module/fixture.a/b/c"]=line.pop("module/fixture.a/b.c")
                if fault in ("bool","negative","overflow","empty-field"):
                    mods[0]["fields"]["value"]={"bool":True,"negative":-1,"overflow":9007199254740992,"empty-field":""}[fault]
                if fault=="core-module-ref":line["core.subject"]["module_definition"]=mods[0]["definition_ref"]
                if fault=="version":e["schema_version"]="9.0.0"
                with self.assertRaises(FlowError):self.verify(r)
        legacy=self.result(baseline_record());legacy["event"]["modules"]*=2
        with self.assertRaises(FlowError):self.verify(legacy)

    def test_artifact_ref_membership_required_and_binding_not_guessed(self):
        rules=combined_native(True);old,new=suites(self.scope,True)
        bundle=compile_bundle(rules,old+new)
        original=self.result(demo_record(),rules)
        _verify_event_artifact(original,bundle)
        for fault in ("unpinned","omit-required","wrong-binding","missing-required-field"):
            with self.subTest(fault=fault):
                r=deepcopy(original);e=r["event"];mods=e["modules"];line=e["lineage"]
                if fault=="unpinned":
                    p=mods[0]["definition_ref"];p["digest"]="0"*64
                    for key in list(line):
                        if key.startswith("module/fixture.a/"):line[key]["module_definition"]=deepcopy(p)
                elif fault=="omit-required":
                    mods.pop(0)
                    for key in list(line):
                        if key.startswith("module/fixture.a/"):del line[key]
                elif fault=="wrong-binding":
                    line["module/fixture.a/value"]["capture"]="user"
                else:
                    mods[0]["fields"].pop("value");line.pop("module/fixture.a/value")
                self.verify(r) # structurally consistent, but not admitted artifact binding
                with self.assertRaises(StandError):_verify_event_artifact(r,bundle)


def owner_header(stand):
    return {"scope":stand.scope,"source":stand.source,"operator_id":stand.operator_id}


def module_proof(stand,d):
    slot=d["slots"][1]["name"]
    values=(13,0) if slot=="size" else ("person-aa","x")
    def row(id,category,gate,value,status):
        return {"id":id,"category":category,"slots":{"gate":{"state":"present","value":gate},
                    slot:{"state":"present","value":value}},
                "expected":{"status":status,**({"fields":{f["name"]:value for f in d["fields"]}} if status=="applied" else {})}}
    return {"format":"ares.taxonomy.module-controls/1.0.0","scope":stand.scope,
            "target":{k:d[k] for k in ("id","version")},
            "cases":[row("positive","positive","demo-7",values[0],"applied"),
                     row("boundary","boundary","demo-7",values[1],"applied"),
                     row("false","negative","different",values[0],"not_applicable")]}


class View:
    def __init__(self,p,n=None):self.p=p;self.n=n
    def to_dict(self):return {"parsers":[self.p],"normalizers":[self.n] if self.n else [],"taxonomies":[]}


def publish_graph(stand,svc):
    data=multi_native();p,n,t=(data[group][0] for group in ("parsers","normalizers","taxonomies"))
    def release(owner,rule,controls,deps=()):
        writer,pub=svc._actor(owner,"researcher"),svc._actor(owner,"publisher")
        proof=writer.record_evidence(uid(),kind="controls",content=controls,operation_id=uid())
        svc._trust(proof,"owner_controls")
        r=writer.stage(kind="rule",id=rule["id"],version=rule["version"],title=rule["id"],description="Owner fixture",
                       tags=[],content=rule,dependencies=deps,evidence=[proof],operation_id=uid())
        return pub.publish(r,expected_head=None,operation_id=uid())
    def parse_expected(raw):
        row=json.loads(raw)
        return {k:{"state":"present","path":"/"+k,"value":row[k]} if k in row else
                   {"state":"missing","path":"/"+k} for k in ("timestamp","user","op","object","bytes")}
    positive=demo_record(user="check-actor",bytes="31")
    missing=json.loads(demo_record(bytes="0"));del missing["user"];boundary=json.dumps(missing)
    negative=demo_record(kind="other")
    pcontrols={"target":p["id"],"cases":[
        {"id":"positive","category":"positive","raw":positive,"expected":{"outcome":"unique_match","captures":parse_expected(positive),"residual":""}},
        {"id":"boundary","category":"boundary","raw":boundary,"expected":{"outcome":"unique_match","captures":parse_expected(boundary),"residual":""}},
        {"id":"negative","category":"negative","raw":negative,"expected":{"outcome":"unknown_format","captures":None,"residual":negative}}]}
    pr=release("parser",p,pcontrols)
    old_catalog={**owner_header(stand),"owner":"normalization","catalog":[{k:v for k,v in a.items() if k!="domain"}
                  for a in document_catalog() if a["domain"]=="normalization"]}
    ncat=svc.publish_catalog(*approved(old_catalog))["published"]
    def observe(obj):
        raw=dict(obj);raw.pop("family");raw["kind"]="document_access"
        return parse(View(p),canonical_json(raw).decode(),SOURCE)
    train,frozen=document_cases("normalization",svc.reader.read(pr),observe)
    nr=release("normalization",n,{"format":"ares.downstream.controls/1.0.0","scope":stand.scope,
       "owner":"normalization","target":{k:n[k] for k in ("id","version")},"upstream_ref":pr,
       "catalog_refs":ncat,"training":train,"frozen":frozen},[pr,*ncat])
    module_refs=[]
    for d in data["module_definitions"]:
        doc={**owner_header(stand),"definition":d,"controls":module_proof(stand,d)}
        result=svc.publish_module(*approved(doc))
        assert result["validation"]=="independent_module_controls"
        module_refs.append(result["published"])
        assert svc.publish_module(*approved(doc))["published"]==result["published"]
    cls={"format":"ares.research.dictionary/1.1.0","family":"class","id":t["class_id"],"version":t["class_version"],
         "contract_id":"fixture.class.json","contract_version":"1.0.0","condition":t["condition"],
         "roles":t["core"],"modules":t["modules"]}
    class_doc={**owner_header(stand),"owner":"taxonomy","class":cls,"module_refs":module_refs}
    cr=svc.publish_catalog(*approved(class_doc))["published"][0]
    refs=[cr,*module_refs]
    def envelope(raw):
        return {"scope":stand.scope,"upstream_ref":nr,"observation_id":uid(),
                "stage":normalize(View(p,n),parse(View(p,n),raw,SOURCE))}
    def classified(user,size):
        result=complete(user,size);result["outcome"]="classified";result["class_version"]="1.0.0"
        result["sources"]={k:v["capture"] for k,v in result["lineage"].items()}
        return result
    frozen=[
       {"id":"positive","category":"positive","upstream":envelope(demo_record()),"expected":classified("demo-7",2048)},
       {"id":"boundary","category":"boundary","upstream":envelope(demo_record(bytes="0")),"expected":classified("demo-7",0)},
       {"id":"optional-false","category":"boundary","upstream":envelope(demo_record(user="different",bytes="13")),"expected":classified("different",13)},
       {"id":"other-class","category":"negative","upstream":envelope(demo_record(op="list")),
        "expected":{"outcome":"taxonomy_error","diagnostics":["taxonomy.no_class"]}}]
    controls={"format":"ares.downstream.controls/1.1.0","scope":stand.scope,"owner":"taxonomy",
       "target":{k:t[k] for k in ("id","version")},"upstream_ref":nr,"catalog_refs":refs,
       "training":[envelope(demo_record(bytes="47",object="teaching-object"))],"frozen":frozen}
    tr=release("taxonomy",t,controls,[nr,*refs])
    return {"rules":[pr,nr,tr],"modules":module_refs,"class":cr,"class_doc":class_doc,"controls":controls,"native":data}


class GateNotRun(Exception):
    """Sentinel distinguishing closure selection from actual admission."""


class NoAdmission:
    """Fault-injection port only. A prohibited closure must never reach admit."""
    def __init__(self,prior=None,expected=None):self.prior=prior;self.calls=0;self.expected=expected
    def rules(self,pin):return self.prior
    def admit(self,scope,source,rules,suite_digest,previous_id):
        self.calls+=1
        if self.expected is not None:
            if rules.to_dict()!=self.expected:raise AssertionError("unexpected native closure")
            raise GateNotRun()
        raise AssertionError("unexpected gate")


@unittest.skipUnless(runtime_binary(),"actual installed Rust binary for stand setup")
class ModuleRegistryTests(unittest.TestCase):
    def test_real_release_ownership_and_closure_denials(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)/"stand"
            with RuntimeStand.create(root,SOURCE,demo_profile=True) as stand,StandResearch(stand) as svc:
                graph=publish_graph(stand,svc)
                pr,nr,tr=graph["rules"];mr=graph["modules"][0]
                self.assertNotEqual(mr["digest"],ref(svc.reader.read(mr)["content"])["digest"])
                # Module and class are genuine independently approved K01 releases.
                self.assertEqual(svc.reader.read(graph["class"])["dependencies"],sorted(graph["modules"],key=lambda x:canonical_json(x)))
                bad=deepcopy(graph["class_doc"]);bad["class"]["modules"][0]["module_ref"]["digest"]=mr["digest"]
                with self.assertRaises(Exception):svc.publish_catalog(*approved(bad))
                self.assertEqual(svc.reader.head("dictionary",graph["class"]["id"],domain="taxonomy"),graph["class"])
                # A stale head can arise after another owner operation. Simulate
                # only an adversarial current-head read; all release bodies are real K01.
                class Stale:
                    scope=stand.scope
                    def read(self,r):return svc.reader.read(r)
                    def head(self,kind,id,*,domain):
                        value=svc.reader.head(kind,id,domain=domain)
                        return {**value,"version":"2.0.0","digest":"0"*64} if value==mr else value
                sink=NoAdmission()
                with self.assertRaisesRegex(ReconcileError,"release.stale_dependency"):
                    admit_releases(Stale(),sink,stand.scope,SOURCE,graph["rules"],suite_digest="0"*64,previous_pin=None)
                self.assertEqual(sink.calls,0)
                # A corrupted native-vs-release body is independently rejected,
                # even though a real K01 integrity check rejects that earlier.
                t=svc.reader.read(tr)["content"]
                direct=[svc.reader.read(r) for r in svc.reader.read(tr)["dependencies"]]
                with self.assertRaisesRegex(ReconcileError,"release.module_class"):
                    broken=deepcopy(t);broken["modules"][0]["module_ref"]["digest"]=mr["digest"]
                    _taxonomy_module_dependencies(broken,direct,stand.scope)
                # Even a coherently altered class cannot substitute a registry
                # manifest digest for the exact native definition digest.
                bad_direct=deepcopy(direct)
                cls=next(x for x in bad_direct if x["ref"]==graph["class"])
                cls["content"]["modules"]=deepcopy(broken["modules"])
                with self.assertRaisesRegex(ReconcileError,"release.module_native_ref"):
                    _taxonomy_module_dependencies(broken,bad_direct,stand.scope)
                broken=deepcopy(t);bad_direct=deepcopy(direct)
                cls=next(x for x in bad_direct if x["ref"]==graph["class"])
                duplicate=deepcopy(next(x for x in bad_direct if x["ref"]==mr))
                duplicate["ref"].update(version="2.0.0",digest="1"*64)
                duplicate["content"]["version"]="2.0.0";bad_direct.append(duplicate)
                attachment=deepcopy(broken["modules"][0]);attachment["module_ref"]=ref(duplicate["content"])
                broken["modules"].append(attachment);cls["content"]["modules"]=deepcopy(broken["modules"])
                cls["dependencies"].append(duplicate["ref"])
                with self.assertRaisesRegex(ReconcileError,"release.module_multiple_versions"):
                    _taxonomy_module_dependencies(broken,bad_direct,stand.scope)
                # Retained v1.1 mapping must not be silently inherited from a
                # native previous bundle when only a parser is selected.
                prior={"scope":stand.scope,"source_id":SOURCE,"bundle_id":"f"*64}
                sink=NoAdmission(combined_native().to_dict())
                with self.assertRaisesRegex(ReconcileError,"release.module_mapping_not_selected"):
                    admit_releases(svc.reader,sink,stand.scope,SOURCE,[pr],suite_digest="0"*64,previous_pin=prior)
                self.assertEqual(sink.calls,0)
                # Explicit current mapping closes over real exact descendants;
                # the sentinel never manufactures admission or a bundle pin.
                sink=NoAdmission(combined_native().to_dict(),combined_native().to_dict())
                with self.assertRaises(GateNotRun):
                    admit_releases(svc.reader,sink,stand.scope,SOURCE,graph["rules"],suite_digest="0"*64,previous_pin=prior)
                self.assertEqual(sink.calls,1)
                self.assertIsNone(stand.active_pin())

    def test_real_rust_assembly_legacy_regression_activation_and_export(self):
        # Full integration CI supplies the source-bound *new* Rust runtime.
        # This test never substitutes a Python gate for actual admission.
        with TemporaryDirectory() as tmp:
            root=Path(tmp)/"stand"
            with RuntimeStand.create(root,SOURCE,demo_profile=True) as stand,StandResearch(stand) as svc:
                old,new=suites(stand.scope)
                old_pin=stand.admit_native(baseline_rules(),old)
                stand.activate_native(old_pin["bundle_id"],None,uid())
                pending=stand.ingest(uid(),0,demo_record());self.assertEqual(pending["outcome"],"unknown_format")
                stand.collect()
                graph=publish_graph(stand,svc)
                bad=stand.bundles.freeze_examples(stand.scope,SOURCE,new)
                with self.assertRaises(BundleError):
                    stand.reconciler.admit(svc.reader,stand.bundles,SOURCE,graph["rules"],suite_digest=bad,previous_pin=old_pin)
                self.assertEqual(stand.active_pin(),old_pin)
                assembly=stand.admit_knowledge(svc.reader,graph["rules"],old+new,previous_pin=old_pin)
                pin=assembly["pin"]
                self.assertTrue(all(r in assembly["closure"] for r in graph["modules"]+[graph["class"]]))
                self.assertEqual(stand.active_pin(),old_pin)
                self.assertEqual(stand.bundles.rules(pin)["module_definitions"],definitions())
                class Stale:
                    scope=stand.scope
                    def head(self,kind,id,*,domain):
                        value=svc.reader.head(kind,id,domain=domain)
                        return {**value,"digest":"0"*64} if value==graph["modules"][0] else value
                with self.assertRaisesRegex(ReconcileError,"release.stale_dependency"):
                    stand.activate_knowledge(Stale(),pin,expected_bundle_id=old_pin["bundle_id"],operation_id=uid())
                self.assertEqual(stand.active_pin(),old_pin)
                stand.activate_knowledge(svc.reader,pin,expected_bundle_id=old_pin["bundle_id"],operation_id=uid())
                # No business task/publication binding was manufactured. The
                # original pending observation is not falsely resolved.
                with self.assertRaises(ReconcileError):
                    stand.replay(pending["observation_id"],1,pin=pin,operation_id=uid())
                self.assertEqual(stand.feedback(pending["observation_id"],1)["status"],"awaiting_plan")
                events=[]
                for raw in (baseline_record(),demo_record(),demo_record(user="different",bytes="13")):
                    receipt=stand.ingest(uid(),0,raw);self.assertEqual(receipt["outcome"],"complete",receipt)
                    events.append(stand.flow.history(stand.scope,receipt["observation_id"])[0]["event"])
                self.assertEqual([e["schema_version"] for e in events],["1.0.0","1.1.0","1.1.0"])
                self.assertEqual(events[-1]["modules"],[])
                receipt=stand.export(uid())
                self.assertEqual(receipt["schema_versions"],["1.0.0","1.1.0"])
                self.assertEqual(stand.status()["model_calls_added_by_command"],0)
                manifest=stand.bundles.evidence(pin)["manifest"]
                exported=export_rules(stand.bundles,pin,ExportPolicy(stand.scope,SOURCE,manifest["rules_digest"],manifest["examples_digest"]),Path(tmp)/"rules")
                package=load_json(Path(exported["path"]).read_bytes())
                self.assertEqual(package["format_guide"]["id"],"ares.f05.rules-format-guide/1.1.0")
                self.assertEqual(package["manifest"]["releases"]["module_definitions"],[ref(x) for x in definitions()])
                tax=ref(graph["native"]["taxonomies"][0])
                for d in definitions():
                    self.assertIn({"rule":tax,"depends_on":ref(d)},package["manifest"]["dependencies"])
