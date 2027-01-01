"""One additional all-three-owner empty-subject learning profile.

Actual plain/unordered KV graph Parser, authored two-step normalization profile,
semantic class/module and source mapping, exact K18 owner receipts, K06/F07
Rust gate/activation/replay/known repeat. Fixed synthetic local peer only.
"""
from contextlib import ExitStack
from copy import deepcopy
from dataclasses import asdict
from pathlib import Path
from . import learning_acceptance as k
from . import learning_fixture as base
from . import diverse_chain_fixture as f
from .diverse_chain_peer import decide
from .contracts import content_digest,digest_bytes
from .domains import demo_scope
from .domains.parser_graph import GRAPH_FORMAT
from .parser_graph_controls import graph_publication_gate,evaluate_graph_family
from .parser_graph_research import GraphParserResearchDomain,publish_graph_terminal
from .normalization_chain import CHAIN_PROFILE_FORMAT,CHAIN_RULE_FORMAT,catalog_pin
from .normalization_knowledge import NormalizationCatalog,SEMANTIC,LOOKUP,TRANSFORM
from .normalization_profile_research import NormalizationProfileResearch
from .f07_pilot import runtime_binary

REPORT="ares.synthetic.diverse_chain.report/1"
FORMATS=(*k.FORMATS,GRAPH_FORMAT)

class Gate(k._Gate):
    def __init__(self):super().__init__();self.teaching=[]
    def __call__(self,context):
        if context["candidate"]["content"].get("format")==GRAPH_FORMAT:
            return graph_publication_gate(context,trusted_controls=self.trusted,trusted_teaching=self.teaching)
        return super().__call__(context)

class Host(k._Host):
    def __init__(self,root,binary,report,stack,manifest):
        self.manifest=manifest
        super().__init__(root,binary,report,stack,peer_decide=decide,formats=FORMATS,gate_factory=Gate,
                         extra_protected_markers=("actor-final-","object-final-","object;final-","actor-graph-blind",
                          "object;graph-blind","object;graph-boundary","object-graph-held","object-graph-blind"))
        self.typed_steps={}
    def research_parser(self,source,rules,sample,cid):
        owner=self.w["parser"];docs=source.graph_documents(self.scope)
        k.need(docs==self.manifest["graph"] and sample==docs["training"]["cases"][0]["raw"],"graph_preregister")
        d=self.domain(GraphParserResearchDomain(owner,rule_id=source.rule_id("parser"),rule_version=base.VERSION,
             source=source.source,purpose="Learn the actual top-level unordered KV producer grammar, exact named fields and producer selector.",
             limits=f.GRAPH_LIMITS,scan=f.SCAN,training=docs["training"],controls=docs["controls"],
             state_path=self.root/"plain-kv-graph.db",synthetic_authorized=True))
        self.gate.teaching.append(d.teaching_ref)
        t=self.stage(cid,"parser",d);pin,native=d._terminal_definition(t,t["result_refs"][0])
        proof=evaluate_graph_family(native,docs["blind"],records=[],scope=self.scope)
        k.need(proof["passed"],"graph_blind")
        out=publish_graph_terminal(self.state,d,owner,self.pub["parser"],t["task_id"],
              authorize=lambda task,release,evidence:task["task_id"]==t["task_id"] and release==pin and evidence in task["evidence_refs"],
              expected_head=d.expected_head)
        k.need(out["registry_ref"]==pin and not out["reused"] and self.reader.release_receipt(pin)["passed"],"graph_release")
        self.accept(cid,"parser",d,pin)
        self.report["graph"]={"status":"verified","native_format":GRAPH_FORMAT,"release_ref":pin,"task_id":t["task_id"],
              "blind_passed":True,"blind_rows":len(proof["rows"]),"blind_digest":content_digest(docs["blind"]),
              "component_count":0,"claim":"componentless-plain-kv-graph"}
        self.record();return pin,native
    def author_normalization_assets(self,feedback):
        k.need(not self.sems and not self.transforms and not self.typed_steps,"asset_already_authored")
        # Five semantic goals are owner-declared, but each reusable K01
        # definition is selected and staged by its actual F03 owner task.
        for field,typ,unit,meaning in zip(base.SEMANTICS,base.TYPES,base.UNITS,base.MEANINGS):
            self.sems.append(self.asset(SEMANTIC,"diverse.semantic."+field,{"field":field,"meaning":meaning,"choices":base.SEMANTIC_CHOICES},
                base.scalar_controls(typ),feedback,teaching=[base.present(base.SEMANTIC_TEACHING[typ])]))
        # Two independent source lexical vocabulary definitions and converters.
        for name,mapping in f.LOOKUP_PAIRS:
            controls=f.enum_controls(mapping)
            lookup=self.asset(LOOKUP,"diverse.lookup."+name,f.vocab_contract(name,mapping),controls,feedback)
            tr=self.asset(TRANSFORM,"diverse.transform."+name,
                {"meaning":"Approved action vocabulary conversion case "+name,"operations":["nonempty-string","enum"],
                 "dictionaries":[lookup],"offsets":[]},controls,feedback,grants=[lookup])
            self.transforms.append(tr)
            self.typed_steps.setdefault("action",[]).append({"transform":tr,"dictionary":lookup,"operation":"enum"})
        # All other semantic operations are real independent published assets.
        other={}
        for op in dict.fromkeys(o for o in base.OPERATIONS if o!="enum"):
            tr=self.asset(TRANSFORM,"diverse.transform."+op,
                {"meaning":base.TRANSFORM_MEANINGS[op],"operations":["nonempty-string","utc-timestamp","uint-bytes"],
                 "dictionaries":[],"offsets":[]},base.transform_controls(op),feedback,
                 teaching=[base.present(base.TRANSFORM_TEACHING[op])])
            self.transforms.append(tr);other[op]=tr
        for field,op in zip(base.SEMANTICS,base.OPERATIONS):
            if field!="action":self.typed_steps[field]=[{"transform":other[op],"dictionary":None,"operation":op}]
    def profile(self,source,pref,p,feedback):
        # Bind predeclared semantic lineage to exact already published asset
        # refs before creating a profile candidate. Never derive expectations
        # from its selected chain body.
        source.bind_chains(self.typed_steps)
        view=k._View(p);training,frozen=source.normalization_controls(self.scope,pref,view.observe)
        cat=NormalizationCatalog(self.w["normalization"]);grants={}
        for r in [pref,*self.sems,*self.transforms]:
            for record in cat.closure(r):grants[record["ref"]["digest"]]=record["ref"]
        contract={"meaning":"Learn a source-bound composed semantic profile, including ordered action conversion",
                  "parser":pref,"capture_schema":base.VERSION,"captures":[c["name"]for c in p["captures"]],
                  "semantics":[{"ref":r,"required":req}for r,req in zip(self.sems,base.REQUIRED)],
                  "transforms":self.transforms,"chain_policy":deepcopy(f.CHAIN_POLICY),"primitive_catalog":catalog_pin()}
        pin=self.asset(CHAIN_PROFILE_FORMAT,source.rule_id("normalization"),contract,{"training":training,"frozen":frozen},
                       feedback,grants=grants.values())
        _,native=cat.profile(pin);k.need(native["format"]==CHAIN_RULE_FORMAT,"chain_format")
        actual=next(x["steps"]for x in native["fields"]if x["name"]=="action")
        k.need([{key:x[key]for key in ("transform","dictionary","operation")}for x in actual]==self.typed_steps["action"],"chain_selection")
        self.report["chain"]={"profile_ref":pin,"native_format":CHAIN_RULE_FORMAT,"ordered_action_steps":2,
                "primitive_catalog":catalog_pin(),"expected_lineage_digest":content_digest(self.typed_steps),"release_gate_passed":True}
        self.record()
        d=self.domain(NormalizationProfileResearch(self.w["normalization"],profile_ref=pin,training=training,frozen=frozen,
           state_path=self.root/"plain-kv-normalization-native.db",synthetic_authorized=True,
           model_material_refs=[r["ref"]for r in cat.closure(pin)if r["ref"]["domain"]=="normalization"]))
        return d,pin

def run(binary,directory,*,synthetic_authorized=False):
    k.need(synthetic_authorized is True,"explicit_synthetic_activation")
    binary=runtime_binary(binary);k.need(binary is not None and binary.is_file(),"rust_required")
    root=Path(directory).resolve();root.mkdir(mode=0o700,parents=False,exist_ok=False)
    source=f.PlainKV();manifest=f.preregister(demo_scope())
    # Explicit maximum reservation envelope, not inferred from a successful
    # scripted run and not a live-model cost estimate.
    k.need(all(getattr(k.CASE_BUDGET,key)+15*getattr(k.AUX_ROUTE,key)<=getattr(k.GLOBAL,key)
               for key in ("max_calls","max_input_tokens","max_output_tokens")),"budget_preflight")
    admission={"shared":asdict(k.GLOBAL),"case":asdict(k.CASE_BUDGET),"per_stage":asdict(k.CASE_ROUTE),
               "per_aux_task":asdict(k.AUX_ROUTE),"max_aux_tasks":15,"formats":list(FORMATS),"case_deadline_seconds":k.CASE_SECONDS}
    binary_hash=digest_bytes(binary.read_bytes());manifest.update(admission=admission,runtime_sha256=binary_hash)
    md=content_digest(manifest);k._save(root/"owner-manifest.json",manifest)
    report={"format":REPORT,"profile":f.PROFILE,"status":"started","manifest_digest":md,"runtime_sha256":binary_hash,
            "initial_subject_registry_publications":None,"transport":"local-script-not-a-model","external_model_calls":0,
            "live_autonomous_proof":False,"admission":admission,"tasks":[],"authored_assets":[],"reused_assets":[],
            "owner_source_contracts":[],"cases":[{"source":source.source,"codec":"plain-kv-graph","status":"not_run","activated":False}],
            "graph":{"status":"not_run"},"chain":{"status":"not_run"},"script_peer_calls":0}
    k._save(root/"report.json",report)
    with ExitStack()as stack:
        host=None
        try:
            host=Host(root,binary,report,stack,manifest);host.case(source);host.disabled=True
            with host.state.atomic()as db:rows=db.execute("SELECT state FROM f04_call WHERE scope=?",(host.state.scope_key,)).fetchall()
            k.need(host.aux_total<=15 and len(rows)==len(host.peer_calls)==sum(x["ledger_rows"]for x in report["tasks"]) and
                   all(x[0]=="settled"for x in rows) and report["cases"][0]["status"]=="complete","final_accounting")
            report.update(status="complete",all_call_rows_settled=True);host.record();return deepcopy(report)
        except BaseException:
            report.update(status="stopped",reconciliation_required=True)
            case=report["cases"][0]
            if case["status"]not in ("not_run","complete"):
                case["last_verified_phase"]=case["status"];case["status"]="stopped"
            try:
                k.need(host is not None,"host_missing")
                with host.state.atomic()as db:rows=db.execute("SELECT state FROM f04_call WHERE scope=?",(host.state.scope_key,)).fetchall()
                report["ledger_rows_so_far"]=len(rows);report["settled_rows_so_far"]=sum(x[0]=="settled"for x in rows)
                report["open_or_unknown_rows_so_far"]=sum(x[0]not in ("settled","released")for x in rows)
            except Exception:report["ledger_rows_so_far"]=None
            if host is None:k._save(root/"report.json",report)
            else:host.record()
            raise

def main(argv=None):
    import argparse
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--runtime",required=True);p.add_argument("--directory",required=True)
    p.add_argument("--authorize-synthetic-learning-and-activation",action="store_true");a=p.parse_args(argv)
    run(a.runtime,a.directory,synthetic_authorized=a.authorize_synthetic_learning_and_activation)
    return 0
if __name__=="__main__":raise SystemExit(main())
