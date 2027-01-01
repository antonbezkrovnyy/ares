"""Independent Parser component research: bounded tools, exact K01 candidates.

This domain authors a reusable definition, not a source-specific mapping or
runtime interpretation. Only a trusted composition can freeze observations,
authorize reuse/egress and publish the independently verified terminal result.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import asdict

from .contracts import ContractError, canonical_json, content_digest, validate_contract
from .domains.rules import DomainError, ref, require, token, version
from .domains.parser_graph import COMPONENT_FORMAT
from .parser_component_controls import (CONTROLS_FORMAT, TEACHING_FORMAT, KINDS,
    freeze_component_doc, disjoint_component_docs, run_component, evaluate_component)
from .parser_graph_knowledge import (graph_limits, limits_dict, component_records,
    component_candidate_closure, component_children, direct_component_pins, unique_native)
from .downstream_research import _Vault, _clean, _fref, _schema
from .engine_types import (DomainDescriptor, EngineError, NoEffect, ToolDescriptor,
                           ToolResult, Validation, checked_ref)
from .knowledge_registry import KnowledgeError, to_version_ref
from .knowledge_search import KnowledgeSearch, SearchError
from .research_material import MAX_OBSERVATION_BYTES

TASK = "research_parser_component"
REV = "1.0.0"
_SLOT = {"type": "integer", "minimum": 0, "maximum": 7}
_CHILD = {"type":"integer","minimum":0,"maximum":31}
_SAMPLE = {"type": "integer", "minimum": 0, "maximum": 15}
_FLAG = {"type": "boolean"}
_COUNT = {"type": "integer", "minimum": 0, "maximum": 128}
_TARGET = {"type": "string", "enum": ["catalog", "draft"]}
_STATUS = {"type": "string", "enum": ["matched", "unknown_format", "parser_error"]}
_ERRORS = (DomainError, KnowledgeError, SearchError, ContractError, EngineError, KeyError, TypeError, ValueError)


def _shape(value, keys, code="parser.component.research_shape"):
    require(type(value) is dict and set(value) == set(keys.split()), code)


def _plain(text, limit):
    return (type(text) is str and 0 < len(text) <= limit and text == text.strip()
            and all(ch.isprintable() for ch in text))


def _descriptor(scope):
    tools = []
    selectors = {"target": _TARGET, "slot": _SLOT}
    rows = [
        ("inspect", "read", {}, {"observations": _COUNT, "children": _COUNT}),
        ("search", "read", {"mode": {"type": "string", "enum": ["approved", "keyword", "children"]}},
         {"slots": {"type": "array", "items": _CHILD, "maxItems": 32, "uniqueItems": True},
          "complete": _FLAG}),
        ("read", "read", {"slot": _CHILD, "target":{"type":"string","enum":["catalog","child"]}}, {"found": _FLAG, "disclosed": _FLAG}),
        ("draft", "draft_mutation", {"slot": _SLOT}, {"slot": _SLOT, "drafted": _FLAG}),
        ("repair", "draft_mutation", {"slot": _SLOT, "base": _SLOT}, {"slot": _SLOT, "drafted": _FLAG}),
        ("preview", "validate", {**selectors, "sample": _SAMPLE},
         {"status": _STATUS, "matches_teaching": _FLAG}),
        ("test", "validate", selectors, {"passed": _FLAG, "positive": _FLAG,
             "negative": _FLAG, "boundary": _FLAG, "teaching_fit": _FLAG,
             "checks": _COUNT, "reuse_available": _FLAG, "training_fit": _FLAG}),
        ("stage", "draft_mutation", {"slot": _SLOT}, {"slot": _SLOT, "staged": _FLAG}),
    ]
    for name, effect, args, out in rows:
        tid = "parser.component." + name
        inp, output = _schema(tid + ".input", args), _schema(tid + ".output", out)
        pin = _fref(scope, "tool", {"id": tid, "version": REV, "effect": effect,
                                   "input": asdict(inp), "output": asdict(output)})
        tools.append(ToolDescriptor(tid, REV, "parser", effect, ("owner", "domain", "worker"),
                                    (), "local", "readback", pin, inp, output))
    return DomainDescriptor("parser", REV, _fref(scope, "descriptor", [t.definition_ref for t in tools]),
        _fref(scope, "instruction", {"profile": TASK, "format": COMPONENT_FORMAT,
                                   "reuse": "exact_owner_approved_before_new", "publish": False}),
        _fref(scope, "validator", {"profile": TASK, "format": COMPONENT_FORMAT,
                                 "controls": CONTROLS_FORMAT}), (TASK,), tuple(tools))


class ComponentResearchDomain:
    """One purpose, owner allocated identity/kind, frozen observations and controls."""
    owner = "parser"
    task_type = TASK
    rule_format = COMPONENT_FORMAT
    asset_kind = "component"
    tool_prefix = "parser.component."
    validator_name = "parser.component.full.v1"
    publication_policy = "parser.component.frozen.v1"

    def __init__(self, session, *, component_id, component_version, component_kind, purpose,
                 limits, training, controls, state_path, child_refs=(), reuse_refs=(),
                 model_catalog_refs=(), synthetic_authorized=False, catalog_snapshot=None,
                 expected_head=None):
        require(session.domain == self.owner and token(component_id) and version(component_version)
                and component_kind in KINDS and _plain(purpose,512)
                and type(synthetic_authorized) is bool,"parser.component.research_owner")
        self._session,self.scope=session,session.scope
        self.rule_id,self.version=component_id,component_version
        self._target={"id":component_id,"version":component_version,"kind":component_kind}
        self._purpose=purpose
        self._limits=graph_limits(limits)
        self._controls_doc=freeze_component_doc(controls,scope=self.scope,target=self._target,limits=self._limits)
        self._teaching_doc=freeze_component_doc(training,scope=self.scope,target=self._target,limits=self._limits,teaching=True)
        disjoint_component_docs(self._teaching_doc,self._controls_doc)
        require(any(r["expected"]["outcome"]=="matched" for r in self._teaching_doc["cases"]),
                "parser.component.research_training")
        self._teaching,self._controls=self._teaching_doc["cases"],self._controls_doc["cases"]
        self._children,self._reuse,self._export=map(lambda rs:_clean(list(rs)),(child_refs,reuse_refs,model_catalog_refs))
        for rs in (self._children,self._reuse,self._export):
            require(len({content_digest(r) for r in rs})==len(rs),"parser.component.research_duplicate")
        require(len(self._children)<=29 and len(self._reuse)<=8 and
                all(p in self._children+self._reuse for p in self._export) and
                (synthetic_authorized or not self._export),"parser.component.research_reuse")
        for rs in (self._children,self._reuse):
            rs.sort(key=lambda r:(r["id"],r["version"],r["digest"]))
        self._allow=synthetic_authorized
        latest=session.snapshot();self._through=latest if catalog_snapshot is None else catalog_snapshot
        require(type(self._through) is int and 0<=self._through<=latest,"parser.component.research_snapshot")
        self._search=KnowledgeSearch(session);self._expected_head=_clean(expected_head)
        if self._expected_head is not None:
            old=self._read_release(self._expected_head,current=False)["content"]
            require(old["id"]==self.rule_id and old["kind"]==component_kind and
                    tuple(map(int,old["version"].split(".")))<tuple(map(int,self.version.split("."))),
                    "parser.component.research_base")
        self._records=self._read_records()
        if self._allow:
            require(len(canonical_json(self._inspect_material()))<=MAX_OBSERVATION_BYTES,
                    "parser.component.research_material_size")
        require(len(self._children)+len(self._reuse)+(self._expected_head is not None)+3<=32,
                "parser.component.research_inputs")
        self.descriptor=_descriptor(self.scope);self._tool={t.tool_id:t for t in self.descriptor.tools}
        _Vault.prepare(state_path)
        cd,td=content_digest(self._controls_doc),content_digest(self._teaching_doc)
        self._control_ref=session.record_evidence("component-controls."+cd,kind="controls",
            content=self._controls_doc,operation_id="freeze-component."+cd)
        self._teaching_ref=session.record_evidence("component-teaching."+td,kind="research",
            content=self._teaching_doc,operation_id="freeze-component-teaching."+td)
        self._boundary=_fref(self.scope,"component_research_policy",{"target":self._target,
            "purpose_digest":content_digest(purpose),"limits":limits_dict(self._limits),"children":self._children,
            "reuse":self._reuse,"disclosure":self._export,"synthetic":self._allow,"through":self._through,
            "expected_head":self._expected_head})
        self._vault=_Vault(state_path,content_digest({"controls":self._control_ref,
            "teaching":self._teaching_ref,"boundary":self._boundary}))

    def close(self):
        self._vault.close()

    @property
    def model_material_authorized(self):
        """Explicit synthetic owner authorization; not a route/provider grant."""
        return self._allow

    @property
    def catalog_snapshot(self):
        """Persist this exact watermark with the owner task plan for restart."""
        return self._through

    @property
    def expected_head(self):
        return deepcopy(self._expected_head)

    @property
    def controls_ref(self):
        return deepcopy(self._control_ref)

    @property
    def teaching_ref(self):
        return deepcopy(self._teaching_ref)

    @property
    def task_inputs(self):
        pins = list({content_digest(r):r for r in [*self._children,*self._reuse]}.values())
        if self._expected_head is not None and self._expected_head not in pins:
            pins.append(self._expected_head)
        return [to_version_ref(r, published=True) for r in pins] + [
            _fref(self.scope, "example_suite", self._control_ref),
            _fref(self.scope, "component_teaching", self._teaching_ref), deepcopy(self._boundary)]

    @property
    def goal_criteria(self):
        return {"criterion": self.task_type, "target": _fref(self.scope, "target", self._target),
                "controls_ref": self.task_inputs[-3], "teaching_ref": self.task_inputs[-2],
                "disclosure_ref": self.task_inputs[-1]}

    def _bound(self, task):
        return (task.get("scope") == self.scope and task.get("kind") == self.task_type and
                task.get("owner_domain") == self.owner and task.get("input_refs") == self.task_inputs and
                not task.get("baseline_refs") and task.get("goal_criteria") == self.goal_criteria)

    def _task(self, task_id):
        validate_contract("ID", task_id)
        require(self._vault.get(task_id, "bound") is True, "parser.component.research_task")

    def _read_release(self,pin,*,current=True):
        require(type(pin) is dict and pin.get("scope")==self.scope and pin.get("domain")==self.owner
                and pin.get("kind")=="component","parser.component.research_scope")
        record=self._session.read(pin);body=record["content"]
        require(record["ref"]==pin and type(record["ordinal"]) is int and 0<record["ordinal"]<=self._through
                and body["format"]==COMPONENT_FORMAT and (body["id"],body["version"])==(pin["id"],pin["version"])
                and (not current or self._session.head("component",pin["id"])==pin),
                "parser.component.research_stale")
        gate=self._session.release_receipt(pin)
        require(gate["passed"] is True and gate["validator"]=="parser.component.full.v1"
                and gate["policy"]=="parser.component.frozen.v1" and all(gate["checks"].values()),
                "parser.component.research_release_gate")
        return record

    def _read_records(self):
        refs=list({content_digest(r):r for r in self._children+self._reuse}.values())
        for p in refs:self._read_release(p)
        return component_records(self._session,refs,limits=self._limits)

    def _child_records(self):
        return [r for r in self._records if r["ref"] in self._children]

    def _inspect_material(self):
        return {"purpose":self._purpose,"target_kind":self._target["kind"],
                "training":self._teaching,"limits":limits_dict(self._limits),"format":COMPONENT_FORMAT}

    def _authorized(self):
        require(self._read_records()==self._records,"parser.component.research_changed")
        if self._expected_head is not None:self._read_release(self._expected_head,current=False)
        require(self._session.read_evidence(self._control_ref)["content"]==self._controls_doc and
                self._session.read_evidence(self._teaching_ref)["content"]==self._teaching_doc,
                "parser.component.research_changed")

    def proposal_context(self,task_id):
        if task_id is not None:self._task(task_id)
        self._authorized()
        return {"domain":self.owner,"rule_id":self.rule_id,"version":self.version,"upstream":None,
                "rule_format":self.rule_format,"component_kind":self._target["kind"],
                "graph_limits":limits_dict(self._limits),
                "component_refs":unique_native([ref(r["content"]) for r in self._child_records() if r["ref"] in self._export])}

    def _candidate(self,definition,*,reuse=False):
        require(type(definition) is dict and definition.get("kind")==self._target["kind"],
                "parser.component.research_kind")
        if not reuse:
            require((definition["id"],definition["version"])==(self.rule_id,self.version),
                    "parser.component.research_identity")
        records=self._records if reuse else self._child_records()
        component_candidate_closure(definition,records,limits=self._limits,scope=self.scope)
        return _clean(definition)

    def _report(self, definition, *, reuse=False):
        try:
            d=self._candidate(definition,reuse=reuse)
            records=self._records if reuse else self._child_records()
            flags=evaluate_component(d,self._controls_doc,records=records,limits=self._limits,scope=self.scope)["checks"]
            teach=evaluate_component(d,self._teaching_doc,records=records,limits=self._limits,scope=self.scope,teaching=True)["passed"]
        except _ERRORS:
            flags=dict.fromkeys(("positive","negative","boundary"),False);teach=False
        return {"passed":all(flags.values()) and teach,**flags,"teaching_fit":teach,"training_fit":teach,"checks":len(self._controls)}

    def _read_child_release(self,pin):
        return self._read_release(pin)

    def _dependencies(self,native):
        return direct_component_pins(component_children(native),self._child_records(),self.scope)

    def _preview(self,native,teaching,*,reuse):
        return run_component(native,teaching["raw"],records=self._records if reuse else self._child_records(),
                             limits=self._limits,scope=self.scope)["projection"],None

    def _approved_reuse(self):
        return [p for p in self._reuse if self._report(self._read_release(p)["content"], reuse=True)["passed"]]

    def find_existing(self, task):
        require(self._bound(task), "parser.component.research_task")
        self._authorized()
        tid = validate_contract("ID", task["task_id"])
        with self._vault.txn():
            self._vault.put(tid, "bound", True)
        try:
            meta = self._session.find(self.asset_kind, self.rule_id, domain="parser", version=self.version)
            if meta is None:
                return None
            pin = meta["ref"]
            record = self._read_release(pin)
            if not self._report(record["content"])["passed"]:
                return None
        except _ERRORS:
            return None
        with self._vault.txn():
            self._vault.put(tid, "existing", pin)
        return to_version_ref(pin, published=True)

    def bind_proposal(self, task_id, step_id, slot, native):
        """Trusted settled K05 handoff; model tools themselves only carry selectors."""
        self._task(task_id)
        validate_contract("ID", step_id)
        require(type(slot) is int and 0 <= slot <= 7, "parser.component.research_slot")
        self._authorized()
        proposal = self._candidate(native)
        with self._vault.txn():
            self._vault.put(task_id, "proposal."+str(slot), {"step":step_id,"content":proposal})

    def preconditions(self, task, tool_id, typed_args):
        require(self._bound(task) and tool_id in self._tool, "parser.component.research_task")
        self._authorized()
        return tuple(self.task_inputs)

    def _valid_call(self, call):
        self._task(call.task_id)
        d = self._tool.get(call.tool_id)
        require(d is not None and call.scope == self.scope and call.tool_ref == d.definition_ref
                and list(call.input_refs) == self.task_inputs and list(call.precondition_refs) == self.task_inputs
                and d.input.check(call.typed_args["data"],"schema.invalid") == call.typed_args,
                "parser.component.research_call")
        return d

    def _draft(self, task, slot):
        d = self._vault.get(task,"draft."+str(slot))
        if d is None:
            raise NoEffect(self.tool_prefix+"no_draft")
        return d["content"]

    def _catalog(self, task, slot):
        pin = self._vault.get(task,"catalog."+str(slot))
        if pin is None or pin not in self._reuse:
            raise NoEffect(self.tool_prefix+"no_catalog")
        return self._read_release(pin)

    def _selected(self, task, args):
        if args["target"] == "catalog":
            record = self._catalog(task,args["slot"])
            return record["content"], record["ref"]
        return self._draft(task,args["slot"]), None

    @staticmethod
    def _intent(call):
        return content_digest({"task":call.task_id,"invocation":call.invocation_id,"operation":call.operation_id,
            "step":call.step_id,"tool":call.tool_ref,"args":call.typed_args,
            "inputs":list(call.input_refs),"preconditions":list(call.precondition_refs)})

    def _receipt(self, call, d, data, *, material=None, refs=(), effect=None):
        if self._allow and material is not None and len(canonical_json(material)) > MAX_OBSERVATION_BYTES:
            material = {"omitted":"size_limit"}
            if "disclosed" in data:data={**data,"disclosed":False}
        typed = d.output.check(data,"schema.invalid")
        rr = {"entity":{"scope":self.scope,"kind":"tool_result","id":call.invocation_id},
              "revision":1,"content_digest":content_digest(typed)}
        result = ToolResult(deepcopy(data),rr,tuple(refs),effect)
        self._vault.put(call.task_id,"op."+call.operation_id,{"binding":self._intent(call),
            "result":{**asdict(result),"evidence_refs":list(result.evidence_refs)}})
        # Never put protected bodies in the F03 control plane.
        self._vault.put(call.task_id,"result."+call.invocation_id,
            {"ref":rr,"data":data,"material":material if self._allow else None})
        return result

    def _prior(self, call):
        old = self._vault.get(call.task_id,"op."+call.operation_id)
        if old is None:
            return None
        require(old["binding"]==self._intent(call),"parser.component.research_receipt")
        r=old["result"]
        return ToolResult(r["data"],r["result_ref"],tuple(r["evidence_refs"]),r["effect_ref"])

    def _read_result(self, task_id, result_ref):
        self._task(task_id)
        self._authorized()
        checked_ref(result_ref,self.scope)
        row=self._vault.get(task_id,"result."+result_ref["entity"]["id"])
        require(row is not None and row["ref"]==result_ref,"parser.component.research_result")
        return row

    def model_summary(self, task_id, result_ref):
        return self._read_result(task_id,result_ref)["data"]

    def model_material(self, task_id, result_ref):
        row = self._read_result(task_id,result_ref)
        return row["material"] if self._allow else None

    def _stage_receipt(self, call, d, slot, pin):
        self._vault.put(call.task_id,"stage."+str(slot),pin)
        wire=to_version_ref(pin)
        return self._receipt(call,d,{"slot":slot,"staged":True},refs=(wire,),effect=wire)

    def _check_staged(self, pin, native):
        rec = self._session.read_candidate(pin)
        require(rec["ref"]==pin and pin["scope"]==self.scope and pin["kind"]==self.asset_kind
                and pin["domain"]==self.owner and rec["content"]==native and rec["dependencies"]==self._dependencies(native)
                and set(map(content_digest,rec["evidence"]))==
                {content_digest(self._control_ref),content_digest(self._teaching_ref)},
                "parser.component.research_stage_binding")
        return rec

    def readback(self, call):
        d = self._valid_call(call)
        self._authorized()
        with self._vault.txn():
            call.reauthorize()
            prior = self._prior(call)
            if prior is not None:
                return prior
            if call.tool_id != self.tool_prefix+"stage":
                return None
            # K01 commit could succeed before the private receipt commit. Read
            # exact operation ID, never execute an unknown effect again.
            try:
                pin = self._session.operation(call.operation_id)
            except KnowledgeError as e:
                if e.code == "knowledge.not_found":
                    return None
                raise
            if pin is None:
                return None
            slot=call.typed_args["data"]["slot"]
            self._check_staged(pin,self._draft(call.task_id,slot))
            return self._stage_receipt(call,d,slot,pin)

    def execute(self, call):
        d = self._valid_call(call)
        self._authorized()
        task,args,tool=call.task_id,call.typed_args["data"],call.tool_id.removeprefix(self.tool_prefix)
        with self._vault.txn():
            call.reauthorize()
            prior=self._prior(call)
            if prior is not None:
                return prior
            if tool=="inspect":
                material=self._inspect_material()
                return self._receipt(call,d,{"observations":len(self._teaching),"children":len(self._children)},
                                     material=material,refs=(self.task_inputs[-2],))
            if tool=="search":
                mode=args["mode"]
                options=self._children if mode=="children" else self._reuse
                namespace="child" if mode=="children" else "catalog"
                if mode=="keyword":
                    try:
                        page=self._search.keyword(self._purpose,kind=self.asset_kind,domain=self.owner,
                                                  top_k=8,scan_limit=64,through=self._through)
                    except SearchError:
                        raise NoEffect(self.tool_prefix+"search_unavailable") from None
                    indices=[i for i,r in enumerate(options) if any(h.ref==r for h in page.hits)]
                    complete=page.all_visible_matches_returned
                else:
                    indices=list(range(len(options))); complete=True
                rows,refs=[],[]
                for i in indices:
                    pin=options[i];record=self._read_child_release(pin) if namespace=="child" else self._read_release(pin)
                    self._vault.put(task,namespace+"."+str(i),pin)
                    refs.append(to_version_ref(pin,published=True))
                    rows.append({"slot":i,"disclosed":True,"ref":pin,"title":record["title"]}
                        if pin in self._export else {"slot":i,"disclosed":False})
                return self._receipt(call,d,{"slots":indices,"complete":complete},
                    material={"scope":namespace,"complete_only_within_scope":True,"hits":rows,
                              "search_not_semantic_proof":True},refs=refs)
            if tool=="read":
                namespace=args["target"];pin=self._vault.get(task,namespace+"."+str(args["slot"]))
                if pin is None:return self._receipt(call,d,{"found":False,"disclosed":False})
                require(pin in (self._reuse if namespace=="catalog" else self._children),"parser.component.research_scope")
                rec=self._read_child_release(pin) if namespace=="child" else self._read_release(pin)
                visible=pin in self._export and self._allow
                return self._receipt(call,d,{"found":True,"disclosed":visible},
                    material={"ref":pin,"definition":rec["content"]} if visible else None,
                    refs=(to_version_ref(pin,published=True),))
            if tool in ("draft","repair"):
                slot=args["slot"]
                proposal=self._vault.get(task,"proposal."+str(slot))
                if proposal is None or proposal["step"]!=call.step_id:
                    raise NoEffect(self.tool_prefix+"proposal_unbound")
                if tool=="repair":
                    if args["base"]==slot:
                        raise NoEffect(self.tool_prefix+"same_slot")
                    self._draft(task,args["base"])
                if self._vault.get(task,"draft."+str(slot)) is not None:
                    raise NoEffect(self.tool_prefix+"slot_taken")
                body={"content":proposal["content"],"step":call.step_id,"slot":slot,"base":args.get("base")}
                call.reauthorize()
                self._vault.put(task,"draft."+str(slot),body)
                effect=_fref(self.scope,"draft",body)
                return self._receipt(call,d,{"slot":slot,"drafted":True},refs=(effect,),effect=effect)
            if tool in ("preview","test"):
                native,pin=self._selected(task,args)
                self._candidate(native,reuse=pin is not None)
                if tool=="preview":
                    i=args["sample"]
                    if i>=len(self._teaching):
                        raise NoEffect(self.tool_prefix+"sample_unavailable")
                    t=self._teaching[i]
                    actual,details=self._preview(native,t,reuse=pin is not None)
                    # Non-egress catalog bodies may be evaluated by the owner,
                    # but not indirectly reconstructed from model previews.
                    visible=pin is None or pin in self._export
                    return self._receipt(call,d,{"status":actual["outcome"],
                        "matches_teaching":canonical_json(actual)==canonical_json(t["expected"])},
                        material=({"sample":i,"actual":actual,"teaching_expected":t["expected"]} |
                                  ({"details":details} if details is not None else {})) if visible else None)
                report=self._report(native,reuse=pin is not None)
                data={**report,"reuse_available":bool(self._approved_reuse())}
                report_ref=_fref(self.scope,"validation_report",{"candidate":ref(native),"pin":pin,
                    "report":report,"controls":self._control_ref,"teaching":self._teaching_ref})
                self._vault.put(task,"tested."+args["target"]+"."+str(args["slot"]),
                               {"ref":report_ref,"report":report})
                return self._receipt(call,d,data,refs=(report_ref,))
            if tool=="stage":
                slot=args["slot"];native=self._draft(task,slot)
                report=self._report(native)
                tested=self._vault.get(task,"tested.draft."+str(slot))
                expected=_fref(self.scope,"validation_report",{"candidate":ref(native),"pin":None,
                    "report":report,"controls":self._control_ref,"teaching":self._teaching_ref})
                if not report["passed"] or tested is None or tested["ref"]!=expected:
                    raise NoEffect(self.tool_prefix+"validation_failed")
                if self._approved_reuse():
                    raise NoEffect(self.tool_prefix+"reuse_available")
                if self._session.head(self.asset_kind, self.rule_id) != self._expected_head:
                    raise NoEffect(self.tool_prefix+"target_head_changed")
                call.reauthorize()
                pin=self._session.stage(kind=self.asset_kind,id=self.rule_id,version=self.version,
                    title=self.rule_id,description=self._purpose,tags=[self.asset_kind,"parser"],
                    content=native,dependencies=self._dependencies(native),evidence=[self._control_ref,self._teaching_ref],operation_id=call.operation_id)
                return self._stage_receipt(call,d,slot,pin)
            raise NoEffect(self.tool_prefix+"unregistered")

    def candidate_for_slot(self, task_id, slot, *, target="draft"):
        self._task(task_id)
        self._authorized()
        require(target in ("draft","catalog") and type(slot) is int and 0<=slot<=7,"parser.component.research_slot")
        if target=="catalog":
            pin=self._vault.get(task_id,"catalog."+str(slot))
            return to_version_ref(self._catalog(task_id,slot)["ref"],published=True) if pin else None
        pin=self._vault.get(task_id,"stage."+str(slot))
        return to_version_ref(pin) if pin else None

    def _terminal_definition(self, task, candidate_ref):
        require(self._bound(task),"parser.component.research_task")
        tid=task["task_id"];self._task(tid);self._authorized()
        checked_ref(candidate_ref,self.scope)
        pin=self._session.resolve_version(candidate_ref)
        published=candidate_ref["entity"]["kind"]=="release"
        if published:
            record=self._read_release(pin)
            existing=self._vault.get(tid,"existing")==pin
            selected=pin in self._reuse and any(self._vault.get(tid,"catalog."+str(i))==pin
                                                for i in range(len(self._reuse)))
            require(existing or selected,"parser.component.research_unbound")
            native=self._candidate(record["content"],reuse=selected)
            require(self._report(native,reuse=selected)["passed"],"parser.component.validation_failed")
        else:
            require(candidate_ref["entity"]["kind"]=="candidate" and
                any(self._vault.get(tid,"stage."+str(i))==pin for i in range(8)),
                "parser.component.research_unbound")
            native=self._candidate(self._session.read_candidate(pin)["content"])
            self._check_staged(pin,native)
            require(self._report(native)["passed"] and not self._approved_reuse(),"parser.component.validation_failed")
        return pin,native

    def validate(self, task, candidate_ref):
        try:
            pin,native=self._terminal_definition(task,candidate_ref)
            proof={"candidate":candidate_ref,"registry_ref":pin,"native":ref(native),
                   "controls":self._control_ref,"teaching":self._teaching_ref,
                   "validator":self.descriptor.validator_ref,"inputs":self.task_inputs}
            pr=_fref(self.scope,"validation_report",proof)
            with self._vault.txn():
                self._vault.put(task["task_id"],"proof."+pr["content_digest"],proof)
            return Validation(True,deepcopy(candidate_ref),deepcopy(self.descriptor.validator_ref),(pr,))
        except _ERRORS:
            return Validation(False,deepcopy(candidate_ref),deepcopy(self.descriptor.validator_ref),
                              (self.task_inputs[-3],))

    def read_proof(self, task_id, proof_ref):
        self._task(task_id);self._authorized();checked_ref(proof_ref,self.scope)
        p=self._vault.get(task_id,"proof."+proof_ref["content_digest"])
        require(p is not None and _fref(self.scope,"validation_report",p)==proof_ref,"parser.component.research_proof")
        return deepcopy(p)


def publish_component_terminal(state, domain, writer, publisher, task_id, *, authorize, expected_head=None):
    require(type(domain) is ComponentResearchDomain,"parser.component.publish_scope")
    return _publish_parser_asset(state,domain,writer,publisher,task_id,authorize=authorize,expected_head=expected_head)


def _publish_parser_asset(state, domain, writer, publisher, task_id, *, authorize, expected_head=None):
    """Separate owner-only component publication or exact reuse readback.

    The configured K01 gate must independently call component_publication_gate
    using trusted frozen control refs; this function cannot supply a verdict.
    This is not a runtime-feedback binding, activation, or mapping release.
    """
    require(isinstance(domain,ComponentResearchDomain) and callable(authorize)
            and state.scope==domain.scope==writer.scope==publisher.scope
            and writer.domain==publisher.domain=="parser","parser.component.publish_scope")
    state.require_role("owner","operator")
    subject={"scope":state.scope,"kind":"task","id":validate_contract("ID",task_id)}
    state.authorize(domain.tool_prefix+"publish",subject=subject)
    task=state.get_task(task_id)
    require(task["state"]=="SUCCEEDED" and len(task["result_refs"])==1 and task.get("evidence_refs")
            and domain._bound(task),"parser.component.publish_task")
    terminal=task["result_refs"][0]
    proof=domain.validate(task,terminal)
    require(proof.passed and list(proof.evidence_refs)==task["evidence_refs"],"parser.component.publish_proof")
    pin,native=domain._terminal_definition(task,terminal)
    require(writer.resolve_version(terminal)==pin,"parser.component.publish_identity")
    reused=terminal["entity"]["kind"]=="release"
    rec=writer.read(pin) if reused else writer.read_candidate(pin)
    require(reused or expected_head == domain.expected_head, "parser.component.publish_base")
    require(rec["ref"]==pin and rec["content"]==native and pin["kind"]==domain.asset_kind,
            "parser.component.publish_identity")
    require(authorize(deepcopy(task),deepcopy(pin),deepcopy(proof.evidence_refs[0])) is True,
            "parser.component.publish_denied")
    state.authorize(domain.tool_prefix+"publish",subject=subject)
    if rec["ordinal"] is None:
        require(not reused,"parser.component.publish_identity")
        actual=publisher.publish(pin,expected_head=expected_head,operation_id=("component-release." if domain.asset_kind=="component" else "graph-release.")+pin["digest"])
        require(actual==pin,"parser.component.publish_identity")
    # Fresh exact readback, including lost successful publication response.
    record=writer.read(pin)
    gate=writer.release_receipt(pin)
    require(record["ref"]==pin and record["content"]==native
            and writer.head(domain.asset_kind,pin["id"])==pin and gate["passed"] is True
            and gate["validator"]==domain.validator_name
            and gate["policy"]==domain.publication_policy and all(gate["checks"].values()),
            "parser.component.publish_identity")
    return {"registry_ref":pin,"native":ref(native),"candidate_ref":terminal,
            "proof_ref":proof.evidence_refs[0],"reused":reused}
