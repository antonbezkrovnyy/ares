"""Independent Taxonomy class research: bounded tools, exact K01 candidates.

This domain authors a reusable semantic class, not a source-specific mapping or
runtime interpretation. Only a trusted composition can freeze observations,
authorize reuse/egress and publish the independently verified terminal result.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import asdict

from .contracts import ContractError, canonical_json, content_digest, validate_contract
from .domains.rules import (DomainError, TYPES, ref, require,
                            token, version)
from .downstream_checks import check_envelope
from .semantic_class import (CLASS_FORMAT, CONTROLS_FORMAT, class_definition_shape, class_id as registry_class_id, class_projection,
                             verify_class_dependencies, validate_class_controls, class_control_report)
from .downstream_module_catalog import MODULE_FORMAT
from .downstream_research import _Vault, _clean, _fref, _schema, _parser_for
from .engine_types import (DomainDescriptor, EngineError, NoEffect, ToolDescriptor,
                           ToolResult, Validation, checked_ref)
from .knowledge_registry import KnowledgeError, to_version_ref
from .knowledge_search import KnowledgeSearch, SearchError
from .research_material import MAX_OBSERVATION_BYTES
from .research_feedback import FEEDBACK_TOOLS
from .taxonomy_aux_feedback import TaxonomyAuxFeedback, descriptor_with_feedback

TASK = "research_class_definition"
REV = "1.0.0"
_SLOT = {"type": "integer", "minimum": 0, "maximum": 7}
_SAMPLE = {"type": "integer", "minimum": 0, "maximum": 15}
_FLAG = {"type": "boolean"}
_COUNT = {"type": "integer", "minimum": 0, "maximum": 128}
_TARGET = {"type": "string", "enum": ["catalog", "draft"]}
_STATUS = {"type": "string", "enum": ["matched", "not_match"]}
_ERRORS = (DomainError, KnowledgeError, SearchError, ContractError, EngineError, KeyError, TypeError, ValueError)


def _shape(value, keys, code="class.research_shape"):
    require(type(value) is dict and set(value) == set(keys.split()), code)


def _plain(text, limit):
    return (type(text) is str and 0 < len(text) <= limit and text == text.strip()
            and all(ch.isprintable() for ch in text))


def _descriptor(scope):
    tools = []
    selectors = {"target": _TARGET, "slot": _SLOT}
    rows = [
        ("inspect", "read", {}, {"observations": _COUNT, "modules": _COUNT}),
        ("search", "read", {"mode": {"type": "string", "enum": ["approved", "keyword"]}},
         {"slots": {"type": "array", "items": _SLOT, "maxItems": 8, "uniqueItems": True},
          "complete": _FLAG}),
        ("read", "read", {"slot": _SLOT}, {"found": _FLAG, "disclosed": _FLAG}),
        ("draft", "draft_mutation", {"slot": _SLOT}, {"slot": _SLOT, "drafted": _FLAG}),
        ("repair", "draft_mutation", {"slot": _SLOT, "base": _SLOT}, {"slot": _SLOT, "drafted": _FLAG}),
        ("preview", "validate", {**selectors, "sample": _SAMPLE},
         {"status": _STATUS, "matches_teaching": _FLAG}),
        ("test", "validate", selectors, {"passed": _FLAG, "positive": _FLAG,
             "negative": _FLAG, "boundary": _FLAG, "teaching_fit": _FLAG,
             "checks": _COUNT, "reuse_available": _FLAG}),
        ("stage", "draft_mutation", {"slot": _SLOT}, {"slot": _SLOT, "staged": _FLAG}),
    ]
    for name, effect, args, out in rows:
        tid = "taxonomy.class." + name
        inp, output = _schema(tid + ".input", args), _schema(tid + ".output", out)
        pin = _fref(scope, "tool", {"id": tid, "version": REV, "effect": effect,
                                   "input": asdict(inp), "output": asdict(output)})
        tools.append(ToolDescriptor(tid, REV, "taxonomy", effect, ("owner", "domain", "worker"),
                                    (), "local", "readback", pin, inp, output))
    descriptor = DomainDescriptor("taxonomy", REV, _fref(scope, "descriptor", [t.definition_ref for t in tools]),
        _fref(scope, "instruction", {"profile": TASK, "format": CLASS_FORMAT,
                                   "reuse": "exact_owner_approved_before_new", "publish": False}),
        _fref(scope, "validator", {"profile": TASK, "format": CLASS_FORMAT,
                                 "controls": CONTROLS_FORMAT}), (TASK,), tuple(tools))
    return descriptor_with_feedback(scope, descriptor, CLASS_FORMAT)


class ClassResearchDomain(TaxonomyAuxFeedback):
    """One frozen class goal with owner-approved semantic teaching and module pins.

    `training` contains authorized normalized envelopes, explicit action binding
    and separate teaching expected projections. `controls` is a predeclared
    independent semantic class oracle. No RAW or model-supplied evidence enters.
    `reuse_refs` are exact owner-approved alternatives for this semantic goal;
    `model_catalog_refs` is a separate, narrower body disclosure permission.
    """
    owner = "taxonomy"
    task_type = TASK
    rule_format = CLASS_FORMAT

    def __init__(self, session, *, class_id, class_version, purpose, module_release_refs,
                 training, controls, state_path, reuse_refs=(), model_catalog_refs=(),
                 synthetic_authorized=False, catalog_snapshot=None, expected_head=None):
        require(session.domain=="taxonomy" and token(class_id) and version(class_version)
                and _plain(purpose,512) and type(synthetic_authorized) is bool,"class.research_owner")
        self._session,self.scope=session,session.scope
        self.rule_id,self.version=class_id,class_version
        self._target={"id":class_id,"version":class_version};self._purpose=purpose
        latest=session.snapshot();self._through=latest if catalog_snapshot is None else catalog_snapshot
        require(type(self._through) is int and 0<=self._through<=latest,"class.research_snapshot")
        self._module_pins=_clean(list(module_release_refs));self._module_pins.sort(key=lambda r:r["id"])
        require(type(module_release_refs) in (list,tuple) and 0<len(self._module_pins)<=28
                and len({content_digest(r) for r in self._module_pins})==len(self._module_pins),"class.research_modules")
        definitions=[self._read_module(r)["content"] for r in self._module_pins]
        self._module_refs=[ref(d) for d in definitions]
        require([r["id"] for r in self._module_refs]==sorted({r["id"] for r in self._module_refs}),"class.research_modules")
        self._training_input,self._controls_doc=_clean(training),_clean(controls)
        self._controls=validate_class_controls(self._controls_doc,scope=self.scope,target=self._target)
        require(type(self._training_input) is list and 0<len(self._training_input)<=16 and len(canonical_json(self._training_input))<=128*1024,"class.research_training")
        self._reuse=_clean(list(reuse_refs));self._export=_clean(list(model_catalog_refs))
        require(type(reuse_refs) in (list,tuple) and type(model_catalog_refs) in (list,tuple)
                and len(self._reuse)<=8 and len(self._export)<=8 and len({content_digest(r) for r in self._reuse})==len(self._reuse)
                and len({content_digest(r) for r in self._export})==len(self._export) and all(r in self._reuse for r in self._export)
                and (synthetic_authorized or not self._export),"class.research_reuse")
        self._reuse.sort(key=lambda r:(r["id"],r["version"],r["digest"]));self._allow=synthetic_authorized
        self._search=KnowledgeSearch(session);self._expected_head=_clean(expected_head)
        if self._expected_head is not None:
            old=self._read_release(self._expected_head,current=False)["content"]
            require(old["id"]==self.rule_id and tuple(map(int,old["version"].split(".")))<tuple(map(int,self.version.split("."))),"class.research_base")
        for r in self._reuse:self._read_release(r)
        self._teaching,self._upstream=self._prepare_training()
        require(len(self._module_pins)+len(self._upstream)+len(self._reuse)+(self._expected_head is not None)+3<=32,"class.research_inputs")
        if self._allow:
            require(len(canonical_json(self._inspect_material()))<=MAX_OBSERVATION_BYTES,"class.research_material_size")
            for pin in self._export:
                require(len(canonical_json({"ref":pin,"definition":self._read_release(pin)["content"]}))<=MAX_OBSERVATION_BYTES,"class.research_material_size")
        self.descriptor=_descriptor(self.scope);self._tool={t.tool_id:t for t in self.descriptor.tools}
        _Vault.prepare(state_path)
        self._teaching_doc={"format":"ares.taxonomy.class-teaching/1.0.0","scope":self.scope,"target":self._target,
            "purpose":self._purpose,"module_refs":self._module_pins,"training":self._training_input}
        cd=content_digest(self._controls_doc);td=content_digest(self._teaching_doc)
        self._control_ref=session.record_evidence("class-controls."+cd,kind="controls",content=self._controls_doc,operation_id="freeze-class."+cd)
        self._teaching_ref=session.record_evidence("class-teaching."+td,kind="research",content=self._teaching_doc,operation_id="freeze-class-teaching."+td)
        self._boundary=_fref(self.scope,"class_research_policy",{"target":self._target,"purpose_digest":content_digest(purpose),
            "module_refs":self._module_pins,"reuse":self._reuse,"disclosure":self._export,"synthetic":self._allow,
            "through":self._through,"expected_head":self._expected_head})
        self._vault=_Vault(state_path,content_digest({"controls":self._control_ref,"teaching":self._teaching_ref,"boundary":self._boundary}))

        self._init_feedback()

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
    def task_inputs(self):
        pins = [*self._module_pins, *self._upstream, *self._reuse]
        if self._expected_head is not None and self._expected_head not in pins:
            pins.append(self._expected_head)
        return [to_version_ref(r, published=True) for r in pins] + [
            _fref(self.scope, "example_suite", self._control_ref),
            _fref(self.scope, "class_teaching", self._teaching_ref), deepcopy(self._boundary)]

    @property
    def goal_criteria(self):
        return {"criterion": TASK, "target": _fref(self.scope, "target", self._target),
                "controls_ref": self.task_inputs[-3], "teaching_ref": self.task_inputs[-2],
                "disclosure_ref": self.task_inputs[-1]}

    def _bound(self, task):
        return (task.get("scope") == self.scope and task.get("kind") == TASK and
                task.get("owner_domain") == self.owner and task.get("input_refs") == self.task_inputs and
                not task.get("baseline_refs") and task.get("goal_criteria") == self.goal_criteria)

    def _task(self, task_id):
        validate_contract("ID", task_id)
        require(self._vault.get(task_id, "bound") is True, "class.research_task")

    def _read_module(self,pin):
        require(type(pin) is dict and pin.get("scope")==self.scope and pin.get("domain")=="taxonomy" and pin.get("kind")=="dictionary","class.research_scope")
        rec=self._session.read(pin);body=rec["content"]
        from .domains.rules import module_definition_shape
        module_definition_shape(body)
        require(rec["ref"]==pin and body["format"]==MODULE_FORMAT and not rec["dependencies"] and
            (body["id"],body["version"])==(pin["id"],pin["version"]) and 0<rec["ordinal"]<=self._through and
            self._session.head("dictionary",pin["id"])==pin,"class.research_stale")
        g=self._session.release_receipt(pin)
        require(g["passed"] and g["validator"]=="taxonomy-module/1.0.0" and g["policy"]=="owner-module-controls/1.0.0" and all(g["checks"].values()),"class.research_module_gate")
        return rec

    def _read_release(self,pin,*,current=True):
        require(type(pin) is dict and pin.get("scope")==self.scope and pin.get("domain")=="taxonomy" and pin.get("kind")=="dictionary","class.research_scope")
        rec=self._session.read(pin);body=rec["content"];class_definition_shape(body)
        require(rec["ref"]==pin and pin["id"]==registry_class_id(body["id"]) and pin["version"]==body["version"]
            and 0<rec["ordinal"]<=self._through and (not current or self._session.head("dictionary",pin["id"])==pin),"class.research_stale")
        verify_class_dependencies(rec,[self._read_module(p) for p in rec["dependencies"]])
        g=self._session.release_receipt(pin)
        require(g["passed"] and g["validator"]=="taxonomy-class/1.0.0" and g["policy"]=="owner-class-controls/1.0.0" and all(g["checks"].values()),"class.research_release_gate")
        return rec

    def _prepare_training(self):
        observed=[];upstream={};ids=set();digests=set()
        for row in self._training_input:
            _shape(row,"upstream alias action_field expected","class.research_training")
            env=row["upstream"];pin=env["upstream_ref"];require(pin["scope"]==self.scope and pin["domain"]=="normalization" and pin["kind"]=="rule","class.research_scope")
            rec=self._session.read(pin);pr=_parser_for("taxonomy",rec,self._session.read);up=rec["content"];p=pr["content"]
            require(0<rec["ordinal"]<=self._through and 0<pr["ordinal"]<=self._through and self._session.head("rule",pin["id"],domain="normalization")==pin
                and self._session.head("rule",pr["ref"]["id"],domain="parser")==pr["ref"],"class.research_stale")
            check_envelope("taxonomy",env,pin,up,p);f=next((f for f in up["fields"] if f["name"]==row["action_field"]),None)
            require(f is not None and f["operation"]=="enum" and token(row["alias"]) and row["action_field"] in env["stage"]["values"],"class.research_action")
            action=env["stage"]["values"][row["action_field"]]["value"];require(token(action),"class.research_action")
            oid=env["observation_id"];dg=content_digest(env["stage"])
            require(oid not in ids and dg not in digests,"class.research_overlap");ids.add(oid);digests.add(dg)
            expected=row["expected"];require(type(expected) is dict and expected.get("status") in ("matched","not_match"),"class.research_training")
            _shape(expected,"status class_id module_relations" if expected["status"]=="matched" else "status","class.research_training")
            if expected["status"]=="matched":require(expected["class_id"]==self.rule_id and type(expected["module_relations"]) is list,"class.research_training")
            upstream[content_digest(pin)]=pin;observed.append({"observation_id":oid,"alias":row["alias"],"action":action,"expected":deepcopy(expected)})
        require(any(t["expected"]["status"]=="matched" for t in observed),"class.research_training")
        return observed,[upstream[k] for k in sorted(upstream)]

    def _inspect_material(self):
        return {"purpose":self._purpose,"module_definitions":[self._read_module(p)["content"] for p in self._module_pins],
                "training":self._teaching,"format":CLASS_FORMAT}

    def _authorized(self):
        require([ref(self._read_module(p)["content"]) for p in self._module_pins]==self._module_refs,"class.research_changed")
        training,upstream=self._prepare_training()
        require(training==self._teaching and upstream==self._upstream,"class.research_changed")
        for pin in self._reuse:self._read_release(pin)
        if self._expected_head is not None:self._read_release(self._expected_head,current=False)
        require(self._session.read_evidence(self._control_ref)["content"]==self._controls_doc and
            self._session.read_evidence(self._teaching_ref)["content"]==self._teaching_doc,"class.research_changed")

    def proposal_context(self,task_id):
        if task_id is not None:self._task(task_id)
        self._authorized()
        return {"domain":self.owner,"rule_id":self.rule_id,"version":self.version,"upstream":None,
                "rule_format":CLASS_FORMAT,"module_refs":deepcopy(self._module_refs)}

    def _candidate(self,definition,*,reuse=False):
        class_definition_shape(definition)
        require(definition["id"]==self.rule_id and (reuse or definition["version"]==self.version)
            and [r["module_ref"] for r in definition["module_relations"]]==self._module_refs,"class.research_identity")
        return _clean(definition)

    def _report(self,definition,*,reuse=False):
        try:
            d=self._candidate(definition,reuse=reuse);flags=class_control_report(d,self._controls_doc,scope=self.scope,target=self._target)
            teach=all(canonical_json(class_projection(d,t["alias"],t["action"]))==canonical_json(t["expected"]) for t in self._teaching)
        except _ERRORS:flags=dict.fromkeys(("positive","negative","boundary"),False);teach=False
        return {"passed":all(flags.values()) and teach,**flags,"teaching_fit":teach,"checks":len(self._controls)}

    def _approved_reuse(self):
        return [p for p in self._reuse if self._report(self._read_release(p)["content"], reuse=True)["passed"]]

    def find_existing(self, task):
        require(self._bound(task), "class.research_task")
        self._authorized()
        tid = validate_contract("ID", task["task_id"])
        with self._vault.txn():
            self._vault.put(tid, "bound", True)
        try:
            meta = self._session.find("dictionary", registry_class_id(self.rule_id), domain="taxonomy", version=self.version)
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
        require(type(slot) is int and 0 <= slot <= 7, "class.research_slot")
        self._authorized()
        proposal = self._candidate(native)
        with self._vault.txn():
            self._vault.put(task_id, "proposal."+str(slot), {"step":step_id,"content":proposal})

    def preconditions(self, task, tool_id, typed_args):
        require(self._bound(task) and tool_id in self._tool, "class.research_task")
        self._authorized()
        return self._feedback_preconditions(task, tool_id, typed_args)

    def _valid_call(self, call):
        self._task(call.task_id)
        d = self._tool.get(call.tool_id)
        require(d is not None and call.scope == self.scope and call.tool_ref == d.definition_ref
                and list(call.input_refs) == self.task_inputs and self._valid_feedback_preconditions(call)
                and d.input.check(call.typed_args["data"],"schema.invalid") == call.typed_args,
                "class.research_call")
        return d

    def _draft(self, task, slot):
        d = self._vault.get(task,"draft."+str(slot))
        if d is None:
            raise NoEffect("class.no_draft")
        return d["content"]

    def _catalog(self, task, slot):
        pin = self._vault.get(task,"catalog."+str(slot))
        if pin is None or pin not in self._reuse:
            raise NoEffect("class.no_catalog")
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
        typed = d.output.check(data,"schema.invalid")
        rr = {"entity":{"scope":self.scope,"kind":"tool_result","id":call.invocation_id},
              "revision":1,"content_digest":content_digest(typed)}
        result = ToolResult(deepcopy(data),rr,tuple(refs),effect)
        self._vault.put(call.task_id,"op."+call.operation_id,{"binding":self._intent(call),
            "result":{**asdict(result),"evidence_refs":list(result.evidence_refs)}})
        # Never put protected bodies in the F03 control plane.
        if self._allow and material is not None and len(canonical_json(material)) > MAX_OBSERVATION_BYTES:
            # Never expose a truncated protected value or pretend it was read.
            material = {"omitted":"size_limit"}
        self._vault.put(call.task_id,"result."+call.invocation_id,
            {"ref":rr,"data":data,"material":material if self._allow else None})
        self._record_feedback_basis(call, rr)
        return result

    def _prior(self, call):
        old = self._vault.get(call.task_id,"op."+call.operation_id)
        if old is None:
            return None
        require(old["binding"]==self._intent(call),"class.research_receipt")
        r=old["result"]
        suffix = call.tool_id.split(".",1)[1]
        if suffix in FEEDBACK_TOOLS:
            row = self._read_result(call.task_id, r["result_ref"])
            require(row["data"]==r["data"], "feedback.integrity")
            self._check_feedback_result(call.task_id, r["result_ref"], row, tool=suffix)
        return ToolResult(r["data"],r["result_ref"],tuple(r["evidence_refs"]),r["effect_ref"])

    def _read_result(self, task_id, result_ref):
        self._task(task_id)
        self._authorized()
        checked_ref(result_ref,self.scope)
        row=self._vault.get(task_id,"result."+result_ref["entity"]["id"])
        require(row is not None and row["ref"]==result_ref,"class.research_result")
        with self._vault.lock:
            self._check_feedback_result(task_id, result_ref, row)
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
        require(rec["ref"]==pin and pin["scope"]==self.scope and pin["kind"]=="dictionary"
                and pin["domain"]=="taxonomy" and rec["content"]==native and set(map(content_digest,rec["dependencies"]))==set(map(content_digest,self._module_pins))
                and set(map(content_digest,rec["evidence"]))==
                {content_digest(self._control_ref),content_digest(self._teaching_ref)},
                "class.research_stage_binding")
        return rec

    def readback(self, call):
        d = self._valid_call(call)
        self._authorized()
        with self._vault.txn():
            call.reauthorize()
            prior = self._prior(call)
            if prior is not None:
                if call.tool_id.split(".",1)[1] in FEEDBACK_TOOLS:call.reauthorize()
                return prior
            if call.tool_id != "taxonomy.class.stage":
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
        task,args,tool=call.task_id,call.typed_args["data"],call.tool_id.removeprefix("taxonomy.class.")
        with self._vault.txn():
            call.reauthorize()
            prior=self._prior(call)
            if prior is not None:
                if call.tool_id.split(".",1)[1] in FEEDBACK_TOOLS:call.reauthorize()
                return prior
            if call.tool_id in {"taxonomy."+name for name in FEEDBACK_TOOLS}:
                return self._execute_feedback(call,d)
            if tool=="inspect":
                material=self._inspect_material()
                return self._receipt(call,d,{"observations":len(self._teaching),"modules":len(self._module_pins)},
                                     material=material,refs=(self.task_inputs[-2],))
            if tool=="search":
                member="search."+args["mode"]
                found=self._vault.get(task,member)
                if found is None:
                    if args["mode"]=="approved":
                        indices=list(range(len(self._reuse))); complete=True
                    else:
                        try:
                            page=self._search.keyword(self._purpose,kind="dictionary",domain="taxonomy",
                                                      top_k=8,scan_limit=64,through=self._through)
                        except SearchError:
                            raise NoEffect("class.search_unavailable") from None
                        indices=[i for i,r in enumerate(self._reuse) if any(h.ref==r for h in page.hits)]
                        complete=page.all_visible_matches_returned
                    found={"slots":indices,"complete":complete}
                    self._vault.put(task,member,found)
                rows, refs = [], []
                for i in found["slots"]:
                    pin=self._reuse[i]; record=self._read_release(pin)
                    self._vault.put(task,"catalog."+str(i),pin)
                    refs.append(to_version_ref(pin,published=True))
                    rows.append({"slot":i,"disclosed":True,"ref":pin,"title":record["title"]}
                                if pin in self._export else {"slot":i,"disclosed":False})
                return self._receipt(call,d,found,material={"scope":"approved_reuse_refs",
                    "complete_only_within_scope":True,"hits":rows,"search_not_semantic_proof":True},refs=refs)
            if tool=="read":
                pin=self._vault.get(task,"catalog."+str(args["slot"]))
                if pin is None:
                    return self._receipt(call,d,{"found":False,"disclosed":False})
                rec=self._catalog(task,args["slot"])
                visible=pin in self._export and self._allow
                return self._receipt(call,d,{"found":True,"disclosed":visible},
                    material={"ref":pin,"definition":rec["content"]} if visible else None,
                    refs=(to_version_ref(pin,published=True),))
            if tool in ("draft","repair"):
                slot=args["slot"]
                proposal=self._vault.get(task,"proposal."+str(slot))
                if proposal is None or proposal["step"]!=call.step_id:
                    raise NoEffect("class.proposal_unbound")
                if tool=="repair":
                    if args["base"]==slot:
                        raise NoEffect("class.same_slot")
                    self._draft(task,args["base"])
                if self._vault.get(task,"draft."+str(slot)) is not None:
                    raise NoEffect("class.slot_taken")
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
                        raise NoEffect("class.sample_unavailable")
                    t=self._teaching[i]; actual=class_projection(native,t["alias"],t["action"])
                    # Non-egress catalog bodies may be evaluated by the owner,
                    # but not indirectly reconstructed from model previews.
                    visible=pin is None or pin in self._export
                    return self._receipt(call,d,{"status":actual["status"],
                        "matches_teaching":canonical_json(actual)==canonical_json(t["expected"])},
                        material={"sample":i,"actual":actual,"teaching_expected":t["expected"]} if visible else None)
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
                    raise NoEffect("class.validation_failed")
                if self._approved_reuse():
                    raise NoEffect("class.reuse_available")
                if self._session.head("dictionary", registry_class_id(self.rule_id)) != self._expected_head:
                    raise NoEffect("class.target_head_changed")
                call.reauthorize()
                pin=self._session.stage(kind="dictionary",id=registry_class_id(self.rule_id),version=self.version,
                    title=self.rule_id,description=self._purpose,tags=["class","taxonomy"],
                    content=native,dependencies=self._module_pins,evidence=[self._control_ref,self._teaching_ref],operation_id=call.operation_id)
                return self._stage_receipt(call,d,slot,pin)
            raise NoEffect("class.unregistered")

    def candidate_for_slot(self, task_id, slot, *, target="draft"):
        self._task(task_id)
        self._authorized()
        require(target in ("draft","catalog") and type(slot) is int and 0<=slot<=7,"class.research_slot")
        if target=="catalog":
            pin=self._vault.get(task_id,"catalog."+str(slot))
            return to_version_ref(self._catalog(task_id,slot)["ref"],published=True) if pin else None
        pin=self._vault.get(task_id,"stage."+str(slot))
        return to_version_ref(pin) if pin else None

    def _terminal_definition(self, task, candidate_ref):
        require(self._bound(task),"class.research_task")
        tid=task["task_id"];self._task(tid);self._authorized()
        checked_ref(candidate_ref,self.scope)
        pin=self._session.resolve_version(candidate_ref)
        published=candidate_ref["entity"]["kind"]=="release"
        if published:
            record=self._read_release(pin)
            existing=self._vault.get(tid,"existing")==pin
            selected=pin in self._reuse and any(self._vault.get(tid,"catalog."+str(i))==pin
                                                for i in range(len(self._reuse)))
            require(existing or selected,"class.research_unbound")
            native=self._candidate(record["content"],reuse=selected)
            require(self._report(native,reuse=selected)["passed"],"class.validation_failed")
        else:
            require(candidate_ref["entity"]["kind"]=="candidate" and
                any(self._vault.get(tid,"stage."+str(i))==pin for i in range(8)),
                "class.research_unbound")
            native=self._candidate(self._session.read_candidate(pin)["content"])
            self._check_staged(pin,native)
            require(self._report(native)["passed"] and not self._approved_reuse(),"class.validation_failed")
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
        require(p is not None and _fref(self.scope,"validation_report",p)==proof_ref,"class.research_proof")
        return deepcopy(p)


def publish_class_terminal(state, domain, writer, publisher, task_id, *, authorize, expected_head=None):
    """Separate owner-only class publication or exact reuse readback.

    The configured K01 gate must independently call verify_class_definition
    using trusted frozen control refs; this function cannot supply a verdict.
    This is not a runtime-feedback binding, activation, or mapping release.
    """
    require(isinstance(domain,ClassResearchDomain) and callable(authorize)
            and state.scope==domain.scope==writer.scope==publisher.scope
            and writer.domain==publisher.domain=="taxonomy","class.publish_scope")
    state.require_role("owner","operator")
    subject={"scope":state.scope,"kind":"task","id":validate_contract("ID",task_id)}
    state.authorize("class.publish",subject=subject)
    task=state.get_task(task_id)
    require(task["state"]=="SUCCEEDED" and len(task["result_refs"])==1 and task.get("evidence_refs")
            and domain._bound(task),"class.publish_task")
    terminal=task["result_refs"][0]
    proof=domain.validate(task,terminal)
    require(proof.passed and list(proof.evidence_refs)==task["evidence_refs"],"class.publish_proof")
    pin,native=domain._terminal_definition(task,terminal)
    require(writer.resolve_version(terminal)==pin,"class.publish_identity")
    reused=terminal["entity"]["kind"]=="release"
    rec=writer.read(pin) if reused else writer.read_candidate(pin)
    require(reused or expected_head == domain.expected_head, "class.publish_base")
    require(rec["ref"]==pin and rec["content"]==native and pin["kind"]=="dictionary",
            "class.publish_identity")
    require(authorize(deepcopy(task),deepcopy(pin),deepcopy(proof.evidence_refs[0])) is True,
            "class.publish_denied")
    state.authorize("class.publish",subject=subject)
    if rec["ordinal"] is None:
        require(not reused,"class.publish_identity")
        actual=publisher.publish(pin,expected_head=expected_head,operation_id="class-release."+pin["digest"])
        require(actual==pin,"class.publish_identity")
    # Fresh exact readback, including lost successful publication response.
    record=writer.read(pin)
    gate=writer.release_receipt(pin)
    require(record["ref"]==pin and record["content"]==native
            and writer.head("dictionary",pin["id"])==pin and gate["passed"] is True
            and gate["validator"]=="taxonomy-class/1.0.0"
            and gate["policy"]=="owner-class-controls/1.0.0" and all(gate["checks"].values()),
            "class.publish_identity")
    return {"registry_ref":pin,"native":ref(native),"candidate_ref":terminal,
            "proof_ref":proof.evidence_refs[0],"reused":reused}
