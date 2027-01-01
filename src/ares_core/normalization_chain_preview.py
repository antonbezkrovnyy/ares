"""Owner-only executable typed chain reference, NOT an admitted native rule.

Exact published transform/dictionary assets are resolved by a live scoped K01
session before every preview. The owner policy limits work; raw/model-supplied
opcodes, generated code, defaults, arbitrary coercion and remote lookup absent.
A future native IR must implement the same contract before profile publication.
"""
from copy import deepcopy

from .contracts import content_digest
from .domains.rules import MAX_FIELDS, DomainError, require
from .normalization_knowledge import TRANSFORM, _entry, _mapping, _pin
from .normalization_primitives import FORMAT, DIGEST, MAX_INPUT_UTF8, primitive, native_preview

PREVIEW_FORMAT = "ares.normalization.chain-preview/1.0.0"


class ChainPreview:
    def __init__(self, scope, steps, owner_policy, resolve):
        require(type(owner_policy) is dict and set(owner_policy)=={"max_steps","max_intermediate_utf8_bytes"}
                and type(owner_policy["max_steps"]) is int and 1<=owner_policy["max_steps"]<=MAX_FIELDS
                and type(owner_policy["max_intermediate_utf8_bytes"]) is int
                and 1<=owner_policy["max_intermediate_utf8_bytes"]<=MAX_INPUT_UTF8,
                "normalization.chain_resource_policy")
        require(type(steps) is list and 1<=len(steps)<=owner_policy["max_steps"],
                "normalization.chain_resource")
        self._scope=deepcopy(scope);self._policy=deepcopy(owner_policy)
        self._steps=[_pin(p,scope,kind="component") for p in steps]
        self._resolve=resolve
        self._descriptor,self._compiled=self._compile()

    def _compile(self):
        rows=[];compiled=[]
        previous={"type":"string","unit":None}
        for pin in self._steps:
            doc=_entry(self._resolve,pin,self._scope,TRANSFORM)["content"]
            op=doc["operation"];spec=primitive(op)
            # Even though native captured values are raw scalars, the only
            # accepted input of these seven operations is a nonempty string.
            # A semantic timestamp is not a string in the chain type system.
            accepted={k:spec["input"][k] for k in ("type","unit")}
            require(previous==accepted,"normalization.chain_type_mismatch")
            previous={"type":spec["output_type"],"unit":spec["unit"]}
            rows.append({"transform":deepcopy(pin),"dictionary":deepcopy(doc["dictionary"]),
                         "parameters":deepcopy(doc["parameters"]),"operation":op,
                         "input":accepted,"output":deepcopy(previous)})
            compiled.append((op,_mapping(doc,self._scope,self._resolve)))
        descriptor={"format":PREVIEW_FORMAT,"catalog_format":FORMAT,"catalog_digest":DIGEST,
                    "policy":deepcopy(self._policy),"steps":rows,"output":previous}
        return descriptor,compiled

    @property
    def descriptor(self):
        return deepcopy(self._descriptor)

    def preview(self, observed):
        # Resolve every exact dependency on every use so a denied or changed
        # owner asset cannot remain authorized via a stale closure.
        # Publication-currentness remains the separate K01/K06 owner gate.
        descriptor,compiled=self._compile()
        require(descriptor==self._descriptor and compiled==self._compiled,
                "normalization.chain_dependency_drift")
        state=deepcopy(observed);executed=[]
        for i,(op,mapping) in enumerate(compiled):
            # Owner limit also applies to teaching input and every intermediate
            # string; oversized material is rejected, never silently truncated.
            if type(state) is dict and type(state.get("value")) is str:
                try:size=len(state["value"].encode("utf-8"))
                except UnicodeError:raise DomainError("normalization.preview_input") from None
                require(size<=self._policy["max_intermediate_utf8_bytes"],"normalization.chain_resource")
            result=native_preview(op,mapping,state)
            executed.append({"step":i,"transform":deepcopy(descriptor["steps"][i]["transform"]),
                             "dictionary":deepcopy(descriptor["steps"][i]["dictionary"]),
                             "state":result["state"],"reason":result["reason"]})
            if result["state"]=="rejected":
                return {"descriptor_digest":content_digest(descriptor),"outcome":"rejected",
                        "value":None,"reason":result["reason"],"failed_step":i,"lineage":executed}
            value=result["value"]
            if type(value) is str:
                require(len(value.encode("utf-8"))<=self._policy["max_intermediate_utf8_bytes"],
                        "normalization.chain_resource")
            state={"state":"present","value":value}
        return {"descriptor_digest":content_digest(descriptor),"outcome":"accepted","value":state["value"],
                "reason":None,"failed_step":None,"lineage":executed}
