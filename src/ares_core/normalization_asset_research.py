"""Reconstructed K15 protected scoped F03 owner for independent asset proposals."""
from copy import deepcopy
from .contracts import canonical_json, content_digest, validate_contract
from .domains.rules import DomainError, require
from .downstream_research import _Vault, _fref
from .downstream_checks import _Stage, projection, check_samples
from .engine_types import EngineError, NoEffect, Validation
from .knowledge_registry import KnowledgeError, to_version_ref
from .normalization_knowledge import (NormalizationCatalog, SEMANTIC,LOOKUP,TRANSFORM,PROFILE,
    asset_controls,source_controls,profile_report,lower_profile,evaluate_asset,_asset_report,_target,_entry,_pin)
from .normalization_asset_wire import (TASK_KIND,TOOL_EFFECTS,checked_context,approved_refs,asset_to_wire,materialize_asset)
from .normalization_profile_research import OwnerJournal, descriptor

_FLAG={"type":"boolean"};_COUNT={"type":"integer","minimum":0,"maximum":256}
_SLOT={"type":"integer","minimum":0,"maximum":7};_CAT={"type":"integer","minimum":0,"maximum":15}
_TARGET={"type":"string","enum":["catalog","draft"]}
_ERRORS=(DomainError,KnowledgeError,ValueError,KeyError,TypeError,AttributeError)
_AUTO=object()

def _descriptor(scope):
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
    return descriptor(scope,TASK_KIND,tuple(("asset."+n,TOOL_EFFECTS["normalization.asset."+n],a,o) for n,a,o in rows))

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
        if rule_format==PROFILE:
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
        if rule_format!=PROFILE:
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
        self.descriptor=_descriptor(self.scope);self._tools={t.tool_id:t for t in self.descriptor.tools}
        self._vault=_Vault(state_path,content_digest({"inputs":self._inputs,"goal":self._goal}))

    def _authorized(self):
        require(self.session.read_evidence(self._controls)["content"]==self._proof and
                self.session.read_evidence(self._plan)["content"]==self._plan_doc,"normalization.plan_changed")
        for p in [*self._approved,*self._reuse,*self._grants]:self.catalog.closure(p)
        # No new head can be used silently to mutate a frozen plan.
        head=self.session.head(self._target["kind"],self.rule_id,domain=self.owner)
        require(head==self._head,"normalization.stale_head")

    def proposal_context(self,task):
        self._task(task);self._authorized();require(self._allow,"normalization.material_denied")
        return deepcopy(self._ctx)

    def _shape_doc(self,doc,*,alternative=False):
        as_target={**doc,"id":self.rule_id,"version":self.version} if alternative else doc
        asset_to_wire(self._ctx,as_target)
    def _report(self,doc,*,alternative=False):
        self._shape_doc(doc,alternative=alternative)
        if self.rule_format==PROFILE:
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
            if tool=="inspect":
                contract=self._ctx["asset_contract"];refs=[]
                for p in self._approved:refs.extend(self.catalog.closure(p))
                unique={canonical_json(r["ref"]):r for r in refs}
                material=None
                if self._allow and all(r["ref"] in self._grants for r in unique.values()):
                    material={"contract":contract,"teaching":self._teaching,"definitions":[{"ref":r["ref"],"content":r["content"]} for r in unique.values()]}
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
                    if self.rule_format==PROFILE:
                        parser=self.catalog.current(doc["parser"])["content"];n=lower_profile(doc,self.scope,self.catalog.current)
                        got=projection("normalization",_Stage(parser,n),n,parser,parser,x["stage"])
                        accepted=got["outcome"]=="normalized";notes=len(got["diagnostics"])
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
