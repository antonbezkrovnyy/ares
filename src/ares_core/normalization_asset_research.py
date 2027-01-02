"""Reconstructed K15 protected scoped F03 owner for independent asset proposals."""
from copy import deepcopy
from dataclasses import replace
from .contracts import canonical_json, content_digest, validate_contract
from .domains.rules import DomainError, require
from .downstream_research import _Vault, _fref
from .downstream_checks import _Stage, projection, check_samples
from .engine_types import EngineError, NoEffect, Validation
from .knowledge_registry import KnowledgeError, to_version_ref
from .normalization_knowledge import (NormalizationCatalog, SEMANTIC,LOOKUP,TRANSFORM,PROFILE,
    asset_controls,source_controls,profile_report,lower_profile,evaluate_asset,_asset_report,_target,_entry,_pin)
from .normalization_asset_wire import (TASK_KIND,TOOL_EFFECTS,PROFILE_FORMATS,tool_effects,checked_context,approved_refs,asset_to_wire,materialize_asset)
from .normalization_chain import CHAIN_PROFILE_FORMAT
from .normalization_chain_preview import ChainPreview
from .normalization_primitives import OPERATIONS, primitive
from .research_feedback import FEEDBACK_TOOLS,FeedbackJournal,FeedbackError,descriptors as feedback_descriptors
from .normalization_profile_research import OwnerJournal, descriptor

_FLAG={"type":"boolean"};_COUNT={"type":"integer","minimum":0,"maximum":256}
_SLOT={"type":"integer","minimum":0,"maximum":7};_CAT={"type":"integer","minimum":0,"maximum":15}
_TARGET={"type":"string","enum":["catalog","draft"]}
_ERRORS=(DomainError,KnowledgeError,ValueError,KeyError,TypeError,AttributeError)
_AUTO=object()

_CHAIN_KIND={"type":"string","enum":["primitive","transform","dictionary","semantic"]}
_INDEX={"type":"integer","minimum":0,"maximum":31}
_REASON={"type":"string","enum":["ok","missing","null","empty","type","range","invalid","unknown_enum",
                               "timestamp_context_or_format","resource","type_mismatch","unsupported","incompatible"]}
def _descriptor(scope,fmt):
    rows=(
       ("inspect",{},{"choices":_COUNT,"dependencies":_COUNT,"teaching":_COUNT}),
       ("search",{"mode":{"type":"string","enum":["approved","keyword"]}},{"slots":{"type":"array","items":_CAT,"maxItems":8,"uniqueItems":True},"complete":_FLAG}),
       ("read",{"slot":_CAT},{"found":_FLAG,"approved":_FLAG,"disclosed":_FLAG}),
       ("draft",{"slot":_SLOT},{"slot":_SLOT,"drafted":_FLAG}),
       ("repair",{"slot":_SLOT,"base":_SLOT},{"slot":_SLOT,"drafted":_FLAG}),
       ("preview",{"target":_TARGET,"slot":_CAT,"sample":_CAT},{"accepted":_FLAG,"diagnostics":_COUNT}),
       ("test",{"target":_TARGET,"slot":_CAT},{"passed":_FLAG,"positive":_FLAG,"negative":_FLAG,"boundary":_FLAG,
             "training_fit":_FLAG,"checks":_COUNT,"reuse_available":_FLAG}),
       ("stage",{"slot":_SLOT},{"slot":_SLOT,"staged":_FLAG}))
    if fmt==CHAIN_PROFILE_FORMAT:
        rows+=(
          ("chain_find",{"kind":_CHAIN_KIND,"mode":{"type":"string","enum":["all","terminal"]},"semantic_slot":_CAT},
            {"slots":{"type":"array","items":_INDEX,"maxItems":32,"uniqueItems":True},"total":_COUNT}),
          ("chain_read",{"kind":_CHAIN_KIND,"slot":_INDEX},{"found":_FLAG,"disclosed":_FLAG}),
          ("chain_preview",{"sample":_CAT,"capture_slot":_INDEX,"semantic_slot":_CAT,
              "transform_slots":{"type":"array","items":_CAT,"minItems":1,"maxItems":32}},
            {"compatible":_FLAG,"accepted":_FLAG,"reason":_REASON,"steps":_COUNT}))
    out=descriptor(scope,TASK_KIND,tuple(("asset."+n,tool_effects(fmt)["normalization.asset."+n],a,o) for n,a,o in rows))
    tools=out.tools+tuple(feedback_descriptors("normalization",scope))
    if fmt==CHAIN_PROFILE_FORMAT:
        # Keep the existing chain-profile descriptor identity; it already had K09 feedback.
        return replace(out,tools=tools,definition_ref=_fref(scope,"descriptor",[t.definition_ref for t in tools]))
    # New tool surface, not a change to the versioned asset representation.
    return replace(out,tools=tools,
        definition_ref=_fref(scope,"descriptor",{"toolset_revision":"1.1.0","format":fmt,
                                                "tools":[t.definition_ref for t in tools]}),
        instruction_ref=_fref(scope,"instruction",{"profile":TASK_KIND,"publish":False,
                                                 "feedback":"ares.research-feedback/1"}))

class NormalizationAssetResearch(OwnerJournal):
    task_type=TASK_KIND
    def __init__(self,session,*,rule_format,asset_id,asset_version,contract,controls,state_path,teaching=(),
                 reuse_refs=(),model_catalog_refs=(),synthetic_authorized=False,expected_head=_AUTO):
        require(session.domain=="normalization" and type(synthetic_authorized) is bool,"normalization.owner")
        self.session,self.scope=session,session.scope;self.catalog=NormalizationCatalog(session)
        self.rule_format=rule_format;self.rule_id=asset_id;self.version=asset_version
        self._ctx=checked_context({"domain":"normalization","rule_id":asset_id,"version":asset_version,
                         "upstream":None,"rule_format":rule_format,"scope":self.scope,"asset_contract":contract})
        self._approved=approved_refs(self._ctx);self._reuse=deepcopy(list(reuse_refs))
        self._allow=synthetic_authorized;self._grants=deepcopy(list(model_catalog_refs))
        require(len(self._reuse)<=8 and len(self._grants)<=128 and len({canonical_json(p) for p in self._reuse})==len(self._reuse),
                "normalization.asset_scope")
        self._target=_target({"format":rule_format,"id":asset_id,"version":asset_version})
        observed=self.session.head(self._target["kind"],asset_id,domain=self.owner)
        self._head=deepcopy(observed if expected_head is _AUTO else expected_head)
        require(observed==self._head,"normalization.stale_head")
        for p in [*self._approved,*self._reuse,*self._grants]:
            require(p["scope"]==self.scope,"normalization.asset_scope");self.catalog.closure(p)
        if rule_format in PROFILE_FORMATS:
            if rule_format==CHAIN_PROFILE_FORMAT:
                for row in contract["semantics"]:_entry(self.catalog.current,row["ref"],self.scope,SEMANTIC)
                for pin in contract["transforms"]:
                    transform=_entry(self.catalog.current,pin,self.scope,TRANSFORM)["content"]
                    if transform["dictionary"] is not None:_entry(self.catalog.current,transform["dictionary"],self.scope,LOOKUP)
            parser=self.catalog.current(contract["parser"])["content"]
            require(parser["capture_schema"]==contract["capture_schema"] and
                    all(v in {f["name"] for f in parser["captures"]} for v in contract["captures"]),
                    "normalization.profile_goal")
            # Actual stage/held-out envelope checks occur against each candidate.
            require(type(controls) is dict and set(controls)=={"training","frozen"},"normalization.controls")
            check_samples("normalization",controls["training"],controls["frozen"],contract["parser"],parser,parser)
            self._teaching=deepcopy(controls["training"])
            require(not teaching or list(teaching)==self._teaching,"normalization.teaching_mismatch")
            self._proof={"format":"ares.normalization.profile-controls/1.0.0","scope":self.scope,
                "target":self._target,"parser_ref":contract["parser"],"profile_ref":None,
                "training":deepcopy(controls["training"]),"frozen":deepcopy(controls["frozen"])}
        else:
            require(type(controls) is list and 1<=len(controls)<=96,"normalization.controls")
            for row in controls:
                require(type(row) is dict and set(row)=={"id","category","input","expected"},"normalization.controls")
                obs=row["input"];ex=row["expected"]
                require(type(obs) is dict and (obs=={"state":"missing"} or
                    (set(obs)=={"state","value"} and obs["state"]=="present" and
                     (obs["value"] is None or type(obs["value"]) in (str,int,bool)))),"normalization.controls")
                require(type(ex) is dict and ((set(ex)=={"outcome","reason"} and ex["outcome"]=="rejected" and type(ex["reason"]) is str)
                    or (set(ex)=={"outcome","value"} and ex["outcome"]=="accepted" and
                        (ex["value"] is None or type(ex["value"]) in (str,int,bool)))),"normalization.controls")
            self._teaching=deepcopy(list(teaching))
            self._proof={"format":"ares.normalization.asset-controls/1.0.0","scope":self.scope,
                         "target":self._target,"cases":deepcopy(controls)}
        require(len(self._teaching)<=16 and len(canonical_json(self._teaching))<=32768,"normalization.teaching_limit")
        # Primitive teaching is explicitly separate from held-out cases; no raw stage strings.
        if rule_format not in PROFILE_FORMATS:
            for x in self._teaching:
                require(type(x) is dict and ((x=={"state":"missing"}) or
                    (set(x)=={"state","value"} and x["state"]=="present" and (x["value"] is None or type(x["value"]) in (str,int,bool)))),
                    "normalization.teaching")
            frozen={canonical_json(r["input"]) for r in controls}
            require(not any(canonical_json(t) in frozen for t in self._teaching),"normalization.teaching_overlap")
        _Vault.prepare(state_path)
        key=content_digest(self._proof)
        self._controls=session.record_evidence("controls."+key,kind="controls",content=self._proof,operation_id="freeze-asset."+key)
        teach={"scope":self.scope,"target":self._target,"teaching":self._teaching,
               "plan":self._ctx,"reuse":self._reuse,"approved":self._approved,"grants":self._grants,"expected_head":self._head}
        td=content_digest(teach)
        self._plan=session.record_evidence("teaching."+td,kind="controls",content=teach,operation_id="freeze-asset-plan."+td)
        self._plan_doc=teach
        self._inputs=[to_version_ref(p,published=True) for p in self._approved]+[_fref(self.scope,"controls",self._controls),
                                                                                 _fref(self.scope,"controls",self._plan)]
        self._goal={"criterion":TASK_KIND,"target":self._target,"contract_ref":self._inputs[-1],
                    "controls_ref":self._inputs[-2],"disclosure_ref":_fref(self.scope,"policy",{"synthetic":self._allow,"grants":self._grants})}
        self.descriptor=_descriptor(self.scope,self.rule_format);self._tools={t.tool_id:t for t in self.descriptor.tools}
        self._vault=_Vault(state_path,content_digest({"inputs":self._inputs,"goal":self._goal}))
        self._feedback=FeedbackJournal(self._vault.conn,self.scope,self.owner,self._vault.key,self.task_inputs,
                                      read_result=self.model_summary)

    def _feedback_corpora(self):
        if self.rule_format in PROFILE_FORMATS:
            return self._teaching,self._proof["frozen"]
        # Scalar assets use a different closed control envelope from source
        # profiles. Screen all original structured facts and also promote
        # scalar string values to top-level literals (four-character threshold)
        # rather than permitting copied short held-out vocabulary in prose.
        def values(rows):
            return [r["value"] for r in rows if type(r.get("value")) is str]
        frozen=self._proof["cases"]
        return ([*self._teaching,*values(self._teaching)],
                [*frozen,*values([row["input"] for row in frozen]),*values([row["expected"] for row in frozen])])

    def bind_feedback(self,task,step,slot,feedback):
        self._task(task);self._authorized()
        with self._vault.txn():
            return self._feedback.bind(task,step,slot,feedback,authorized=self._allow,corpora=self._feedback_corpora())

    def preconditions(self,task,tool_id,typed_args):
        basis=super().preconditions(task,tool_id,typed_args)
        if tool_id=="normalization.report_feedback":
            require(self._feedback is not None,"normalization.feedback_unavailable")
            with self._vault.lock:basis+=self._feedback.preconditions(task["task_id"],typed_args["data"])
        return basis
    def _valid(self,c):
        if c.tool_id!="normalization.report_feedback":return super()._valid(c)
        self._task(c.task_id);d=self._tools.get(c.tool_id);require(self._feedback is not None and d is not None,"normalization.feedback_unavailable")
        pre=list(c.precondition_refs);pins=self.task_inputs
        require(c.scope==self.scope and d.definition_ref==c.tool_ref and list(c.input_refs)==pins and
                pre[:len(pins)]==pins and len(pre) in (len(pins)+1,len(pins)+2)
                and d.input.check(c.typed_args["data"],"schema.invalid")==c.typed_args,"research.call")
        return d
    def _receipt(self,c,d,data,**kwargs):
        result=super()._receipt(c,d,data,**kwargs)
        if self._feedback:
            tool=c.tool_id.split(".",1)[1]
            self._feedback.observe(c,result.result_ref)
            if tool in FEEDBACK_TOOLS:self._vault.put(c.task_id,"feedback_tool."+c.invocation_id,tool)
        return result
    def _prior(self,c):
        r=super()._prior(c)
        if r and self._feedback:self._feedback.recheck(c.task_id,c.tool_id.split(".",1)[1],r.data)
        return r
    def _result(self,task,ref):
        r=super()._result(task,ref)
        if self._feedback:
            tool=self._vault.get(task,"feedback_tool."+ref["entity"]["id"])
            if tool:self._feedback.recheck(task,tool,r["data"])
        return r
    def read_feedback(self,task,slot,*,authorize,exact_ref=None):
        require(self._bound(task) and self._feedback is not None,"normalization.feedback_unavailable");self._authorized()
        with self._vault.lock:return self._feedback.read_owner(task["task_id"],slot,authorize,exact_ref=exact_ref)
    def review_feedback(self,task,slot,**authority):
        require(self._bound(task) and self._feedback is not None,"normalization.feedback_unavailable");self._authorized()
        with self._vault.txn():return self._feedback.review(task["task_id"],slot,**authority)

    def _chain_inventory(self,kind):
        require(self.rule_format==CHAIN_PROFILE_FORMAT,"normalization.chain_unavailable")
        contract=self._ctx["asset_contract"]
        transforms=contract["transforms"]
        if kind=="primitive":
            return [{"operation":op,"spec":primitive(op),"approved_transform_slots":[i for i,p in enumerate(transforms)
                     if self.catalog.current(p)["content"]["operation"]==op]} for op in OPERATIONS]
        if kind=="transform":pins=transforms
        elif kind=="semantic":pins=[row["ref"] for row in contract["semantics"]]
        else:
            refs={canonical_json(row["dictionary"]):row["dictionary"] for p in transforms
                  for row in [self.catalog.current(p)["content"]] if row.get("dictionary") is not None}
            pins=[refs[k] for k in sorted(refs)]
        return [{"ref":p,"content":self.catalog.current(p)["content"]} for p in pins]

    def _disclosed(self,row):
        return self._allow and ("ref" not in row or
            all(r["ref"] in self._grants for r in self.catalog.closure(row["ref"])))

    def _chain_find(self,c,d,a):
        rows=self._chain_inventory(a["kind"]);slots=list(range(len(rows)))
        if a["mode"]=="terminal":
            if a["kind"] not in ("primitive","transform"):raise NoEffect("normalization.chain_selector")
            sems=self._chain_inventory("semantic")
            if a["semantic_slot"]>=len(sems):raise NoEffect("normalization.chain_selector")
            sem=sems[a["semantic_slot"]]
            if not self._disclosed(sem):raise NoEffect("normalization.material_denied")
            expected=(sem["content"]["type"],sem["content"]["unit"])
            slots=[i for i,row in enumerate(rows) if (
                (row["spec"]["output_type"],row["spec"]["unit"]) if "spec" in row else
                (row["content"]["type"],row["content"]["unit"]))==expected]
        material={"kind":a["kind"],"entries":[{"slot":i,**(
            {"operation":rows[i]["operation"],"output_type":rows[i]["spec"]["output_type"],"unit":rows[i]["spec"]["unit"],
             "approved_transform_slots":rows[i]["approved_transform_slots"]} if "spec" in rows[i] else
            {"ref":rows[i]["ref"],"operation":rows[i]["content"].get("operation"),"type":rows[i]["content"].get("type"),
             "unit":rows[i]["content"].get("unit")})} for i in slots if self._disclosed(rows[i])]}
        return self._receipt(c,d,{"slots":slots,"total":len(rows)},material=material)

    def _chain_read(self,c,d,a):
        rows=self._chain_inventory(a["kind"]);row=rows[a["slot"]] if a["slot"]<len(rows) else None
        show=bool(row and self._disclosed(row))
        return self._receipt(c,d,{"found":row is not None,"disclosed":show},material=row if show else None)

    def _chain_preview(self,c,d,a):
        contract=self._ctx["asset_contract"];steps=a["transform_slots"]
        if (a["capture_slot"]>=len(contract["captures"]) or a["semantic_slot"]>=len(contract["semantics"]) or
                a["sample"]>=len(self._teaching) or any(i>=len(contract["transforms"]) for i in steps)):
            raise NoEffect("normalization.chain_selector")
        pins=[contract["transforms"][i] for i in steps];sem_pin=contract["semantics"][a["semantic_slot"]]["ref"]
        if not self._allow or any(r["ref"] not in self._grants for pin in [*pins,sem_pin,contract["parser"]]
                                  for r in self.catalog.closure(pin)):
            raise NoEffect("normalization.material_denied")
        sem=self.catalog.current(sem_pin)["content"];policy={k:contract["chain_policy"][k] for k in ("max_steps","max_intermediate_utf8_bytes")}
        obs=self._teaching[a["sample"]]["stage"]["captures"][contract["captures"][a["capture_slot"]]]
        sample={"state":obs["state"]}
        if obs["state"]=="present":sample["value"]=obs["value"]
        plan_compatible=False
        try:
            preview=ChainPreview(self.scope,pins,policy,self.catalog.current)
            if preview.descriptor["output"]!={"type":sem["type"],"unit":sem["unit"]}:
                return self._receipt(c,d,{"compatible":False,"accepted":False,"reason":"type_mismatch","steps":len(steps)},
                                     material={"expected":{"type":sem["type"],"unit":sem["unit"]},"chain":preview.descriptor})
            plan_compatible=True
            got=preview.preview(sample)
            return self._receipt(c,d,{"compatible":True,"accepted":got["outcome"]=="accepted","reason":got["reason"] or "ok","steps":len(steps)},
                                 material={"input":sample,"chain":preview.descriptor,"preview":got})
        except DomainError as exc:
            code={"normalization.chain_type_mismatch":"type_mismatch","normalization.chain_resource":"resource",
                  "normalization.chain_resource_policy":"resource","normalization.preview_input":"resource"}.get(str(exc),"incompatible")
            return self._receipt(c,d,{"compatible":plan_compatible,"accepted":False,"reason":code,"steps":len(steps)},
                                 material={"reason":code,"selected_transform_slots":steps})


    def _authorized(self):
        require(self.session.read_evidence(self._controls)["content"]==self._proof and
                self.session.read_evidence(self._plan)["content"]==self._plan_doc,"normalization.plan_changed")
        for p in [*self._approved,*self._reuse,*self._grants]:self.catalog.closure(p)
        # No new head can be used silently to mutate a frozen plan.
        head=self.session.head(self._target["kind"],self.rule_id,domain=self.owner)
        require(head==self._head,"normalization.stale_head")

    def proposal_context(self,task):
        self._task(task);self._authorized();require(self._allow,"normalization.material_denied")
        if self.rule_format==CHAIN_PROFILE_FORMAT:
            require(all(r["ref"] in self._grants for p in self._approved for r in self.catalog.closure(p)),
                    "normalization.material_denied")
        return deepcopy(self._ctx)

    def _shape_doc(self,doc,*,alternative=False):
        as_target={**doc,"id":self.rule_id,"version":self.version} if alternative else doc
        asset_to_wire(self._ctx,as_target)
    def _report(self,doc,*,alternative=False):
        self._shape_doc(doc,alternative=alternative)
        if self.rule_format in PROFILE_FORMATS:
            native=lower_profile(doc,self.scope,self.catalog.current)
            r=profile_report(native,doc,self.scope,self.catalog.current,training=self._proof["training"],frozen=self._proof["frozen"])
            return {k:r[k] for k in ("passed","positive","negative","boundary","training_fit","checks")}
        r=_asset_report(doc,self.scope,self.catalog.current,self._proof["cases"])
        return {"passed":all(r.values()),**r,"training_fit":True,"checks":len(self._proof["cases"])}

    def _reusable(self):
        choices=([self._head] if self._head is not None and self._head["version"]==self.version else [])+self._reuse
        passing=[]
        for pin in choices:
            try:
                row=self.catalog.current(pin);doc=row["content"]
                if self._report(doc,alternative=pin!=self._head)["passed"]:
                    if pin==self._head:return [pin]
                    if pin not in passing:passing.append(pin)
            except _ERRORS:continue
        return passing

    def find_existing(self,task):
        self._bind(task);passing=self._reusable()
        return to_version_ref(passing[0],published=True) if len(passing)==1 else None

    def bind_proposal(self,task,step,slot,native):
        self._task(task);self._authorized();validate_contract("ID",step)
        require(type(slot) is int and 0<=slot<=7 and self._allow,"normalization.asset_slot")
        self._shape_doc(native)
        with self._vault.txn():self._vault.put(task,f"proposal.{step}.{slot}",deepcopy(native))

    def _slot(self,task,target,index):
        if target=="draft":
            doc=self._vault.get(task,f"draft.{index}")
            if doc is None:raise NoEffect("normalization.asset_slot")
            return doc,None
        pin=self._vault.get(task,f"catalog.{index}")
        if pin is None:raise NoEffect("normalization.asset_slot")
        return self.catalog.current(pin)["content"],pin

    def _stage_receipt(self,c,d,pin):
        slot=c.typed_args["data"]["slot"];doc,_=self._slot(c.task_id,"draft",slot)
        r=self.session.read_candidate(pin)
        require(r["content"]==doc and self._controls in r["evidence"],"normalization.receipt_conflict")
        self._vault.put(c.task_id,f"stage.{slot}",pin);ref=to_version_ref(pin)
        return self._receipt(c,d,{"staged":True,"slot":slot},refs=(ref,),effect=ref)
    def execute(self,c):
        d=self._valid(c);self._authorized();task=c.task_id;a=c.typed_args["data"];tool=c.tool_id.rsplit(".",1)[-1]
        with self._vault.txn():
            c.reauthorize();old=self._prior(c)
            if old:return old
            if tool in FEEDBACK_TOOLS:
                require(self._feedback is not None,"normalization.feedback_unavailable")
                try:
                    effect=material=None
                    if tool=="report_feedback":data,refs,effect=self._feedback.report(c,authorized=self._allow,prefix=self.task_inputs)
                    elif tool=="list_open_feedback":data,refs=self._feedback.list_open(task,a)
                    else:data,material,refs=self._feedback.get(task,a["feedback_slot"])
                    # Re-fence the owner transaction before storing its receipt.
                    # Revocation rolls back both the feedback effect and tool receipt.
                    c.reauthorize()
                    return self._receipt(c,d,data,refs=refs,effect=effect,material=material)
                except FeedbackError:raise NoEffect("research.feedback_rejected") from None
            if tool=="chain_find":return self._chain_find(c,d,a)
            if tool=="chain_read":return self._chain_read(c,d,a)
            if tool=="chain_preview":return self._chain_preview(c,d,a)
            if tool=="inspect":
                contract=self._ctx["asset_contract"];refs=[]
                for p in self._approved:refs.extend(self.catalog.closure(p))
                unique={canonical_json(r["ref"]):r for r in refs}
                material=None
                if self._allow and all(r["ref"] in self._grants for r in unique.values()):
                    if self.rule_format==CHAIN_PROFILE_FORMAT:
                        material={"contract":contract,"teaching_count":len(self._teaching),"catalog_tools":["chain_find","chain_read","chain_preview"]}
                    else:material={"contract":contract,"teaching":self._teaching,"definitions":[{"ref":r["ref"],"content":r["content"]} for r in unique.values()]}
                return self._receipt(c,d,{"choices":len(contract),"dependencies":len(unique),"teaching":len(self._teaching)},material=material)
            if tool=="search":
                pins=([self._head] if self._head else [])+self._reuse
                if a["mode"]=="keyword":
                    # Metadata search uses the owner description, never arbitrary model query.
                    found=self.catalog.discover(self._ctx["asset_contract"].get("meaning",""),kind=self._target["kind"],top_k=8,scan_limit=64)
                    hits={canonical_json(h.ref) for h in found.hits};pins=[p for p in pins if canonical_json(p) in hits]
                    complete=found.all_visible_matches_returned
                else:complete=True
                # Stable catalog slots on all searches, even if filters differ.
                allpins=([self._head] if self._head else [])+self._reuse
                for i,p in enumerate(allpins):self._vault.put(task,f"catalog.{i}",p)
                slots=[i for i,p in enumerate(allpins) if p in pins][:8]
                return self._receipt(c,d,{"slots":slots,"complete":complete})
            if tool=="read":
                pin=self._vault.get(task,f"catalog.{a['slot']}")
                doc=self.catalog.current(pin)["content"] if pin else None
                shown=bool(pin and self._allow and pin in self._grants)
                return self._receipt(c,d,{"found":pin is not None,"approved":pin is not None,"disclosed":shown},
                                     material={"content":doc} if shown else None)
            if tool in ("draft","repair"):
                slot=a["slot"];native=self._vault.get(task,f"proposal.{c.step_id}.{slot}")
                if native is None or self._vault.get(task,f"draft.{slot}") is not None:raise NoEffect("normalization.asset_slot")
                if tool=="repair":self._slot(task,"draft",a["base"])
                self._shape_doc(native);self._vault.put(task,f"draft.{slot}",native)
                effect=_fref(self.scope,"draft",{"task":task,"slot":slot,"doc":native})
                return self._receipt(c,d,{"slot":slot,"drafted":True},effect=effect)
            if tool in ("preview","test"):
                doc,pin=self._slot(task,a["target"],a["slot"])
                if tool=="preview":
                    if a["sample"]>=len(self._teaching):raise NoEffect("normalization.teaching_unavailable")
                    x=self._teaching[a["sample"]]
                    if self.rule_format in PROFILE_FORMATS:
                        try:
                            parser=self.catalog.current(doc["parser"])["content"];n=lower_profile(doc,self.scope,self.catalog.current)
                            got=projection("normalization",_Stage(parser,n),n,parser,parser,x["stage"])
                            accepted=got["outcome"]=="normalized";notes=len(got["diagnostics"])
                        except DomainError as exc:
                            if self.rule_format!=CHAIN_PROFILE_FORMAT:raise
                            reason={"normalization.chain_type_mismatch":"type_mismatch","normalization.semantic_transform":"type_mismatch",
                                    "normalization.chain_resource":"resource"}.get(str(exc),"incompatible")
                            got={"reason":reason};accepted=False;notes=1
                    else:
                        got=evaluate_asset(doc,self.scope,self.catalog.current,x);accepted=got["outcome"]=="accepted";notes=int(not accepted)
                    return self._receipt(c,d,{"accepted":accepted,"diagnostics":notes},material=got)
                try:r=self._report(doc,alternative=pin is not None and pin!=self._head)
                except _ERRORS:r={"passed":False,"positive":False,"negative":False,"boundary":False,"training_fit":False,"checks":0}
                self._vault.put(task,f"test.{a['target']}.{a['slot']}",{"digest":content_digest(doc),"report":r})
                return self._receipt(c,d,{**r,"reuse_available":bool(self._reusable())})
            doc,_=self._slot(task,"draft",a["slot"])
            tested=self._vault.get(task,f"test.draft.{a['slot']}")
            if not tested or not tested["report"]["passed"]:raise NoEffect("normalization.asset_validation")
            try:r=self._report(doc)
            except _ERRORS:raise NoEffect("normalization.asset_validation") from None
            wanted={"digest":content_digest(doc),"report":r}
            if not r["passed"] or self._vault.get(task,f"test.draft.{a['slot']}")!=wanted or self._reusable():
                raise NoEffect("normalization.asset_validation")
            if self._vault.get(task,f"stage.{a['slot']}") is not None:raise NoEffect("normalization.already_staged")
            pin=self.catalog.stage_asset(doc,evidence_ref=self._controls,operation_id=c.operation_id,
                          title=self.rule_id,description="Scoped independently checked reusable normalization asset.")
            return self._stage_receipt(c,d,pin)
    def readback(self,c):
        d=self._valid(c);self._authorized()
        with self._vault.txn():
            c.reauthorize();prior=self._prior(c)
            if prior:return prior
            if c.tool_id!="normalization.asset.stage":return None
            try:pin=self.session.operation(c.operation_id)
            except KnowledgeError as exc:
                if exc.code=="knowledge.not_found":return None
                raise
            return self._stage_receipt(c,d,pin) if pin else None
    def candidate_for_slot(self,task,slot,*,target="draft"):
        self._task(task);self._authorized()
        if target=="catalog":
            pin=self._vault.get(task,f"catalog.{slot}")
            if pin and pin in self._reusable():return to_version_ref(pin,published=True)
        elif target=="draft":
            pin=self._vault.get(task,f"stage.{slot}")
            if pin:return to_version_ref(pin)
        return None
    def validate(self,task,candidate_ref):
        passed=False
        try:
            require(self._bound(task),"research.task_unbound");self._task(task["task_id"]);self._authorized()
            pin=self.session.resolve_version(candidate_ref);published=candidate_ref["entity"]["kind"]=="release"
            if published:passed=pin in self._reusable()
            else:
                row=self.session.read_candidate(pin)
                require(self._controls in row["evidence"] and any(self._vault.get(task["task_id"],f"stage.{i}")==pin for i in range(8)),
                        "normalization.asset_unbound")
                passed=self._report(row["content"])["passed"] and not self._reusable()
        except _ERRORS+(EngineError,):pass
        return Validation(passed,deepcopy(candidate_ref),self.descriptor.validator_ref,(self.task_inputs[-2],))
