"""Closed, bounded native normalization composition; owner publication is separate."""
from copy import deepcopy
from .contracts import validate_contract
from .normalization_primitives import FORMAT,DIGEST,MAX_INPUT_UTF8,OUTPUT_TYPES,UNITS,primitive,parameter_kind

CHAIN_RULE_FORMAT="ares.normalization/1.1.0"
CHAIN_PROFILE_FORMAT="ares.normalization.profile/1.1.0"
CHAIN_EXTENSION="1.2.0"
CHAIN_OUTPUT_SCHEMA="1.2.0"
CHAIN_VALIDATOR_VERSION="1.3.0"

def catalog_pin():return {"format":FORMAT,"digest":DIGEST}
def policy_shape(policy):
    from .domains.rules import require,shape,MAX_FIELDS
    shape(policy,"max_steps max_total_steps max_intermediate_utf8_bytes")
    require(type(policy["max_steps"]) is int and type(policy["max_total_steps"]) is int and
            1<=policy["max_steps"]<=policy["max_total_steps"]<=MAX_FIELDS and
            type(policy["max_intermediate_utf8_bytes"]) is int and 1<=policy["max_intermediate_utf8_bytes"]<=MAX_INPUT_UTF8,
            "normalization.chain_resource_policy")
def pin_shape(pin,kind):
    from .domains.rules import require,shape,reference_shape
    shape(pin,"scope domain kind id version digest")
    require(pin["domain"]=="normalization" and pin["kind"]==kind,"normalization.chain_pin")
    validate_contract("Scope",pin["scope"])
    reference_shape({k:pin[k] for k in ("id","version","digest")})
def chain_rule_shape(n):
    from .domains.rules import require,shape,token,version,items,unique,reference_shape,normalization_field_shape
    shape(n,"format id version parser capture_schema fields chain_policy primitive_catalog")
    require(n["format"]==CHAIN_RULE_FORMAT and token(n["id"]) and version(n["version"])
            and version(n["capture_schema"]) and n["primitive_catalog"]==catalog_pin(),"normalization.chain_catalog")
    reference_shape(n["parser"]);policy=n["chain_policy"];policy_shape(policy)
    refs={};definitions={};dictionaries={};scope=None;count=0
    for f in items(n["fields"]):
        shape(f,"name capture operation required unit mapping steps")
        normalization_field_shape({k:v for k,v in f.items() if k!="steps"})
        steps=f["steps"]
        require(type(steps) is list and 1<=len(steps)<=policy["max_steps"],"normalization.chain_resource")
        count+=len(steps);previous=("string",None)
        for st in steps:
            shape(st,"transform dictionary operation mapping")
            pin_shape(st["transform"],"component");op=st["operation"]
            require(type(op) is str and op in OUTPUT_TYPES,"normalization.unsupported_transform")
            spec=primitive(op)
            require(previous==(spec["input"]["type"],spec["input"]["unit"]),"normalization.chain_type_mismatch")
            previous=(spec["output_type"],spec["unit"])
            normalization_field_shape({"name":"value","capture":"input","operation":op,
                     "required":True,"unit":UNITS[op],"mapping":st["mapping"]})
            if parameter_kind(op)=="exact-dictionary":pin_shape(st["dictionary"],"dictionary")
            else:require(st["dictionary"] is None,"normalization.chain_pin")
            tref=st["transform"]["digest"]
            definition=(st["operation"],st["mapping"],st["dictionary"])
            require(tref not in definitions or definitions[tref]==definition,"normalization.chain_conflict")
            definitions[tref]=definition
            if st["dictionary"] is not None:
                did=st["dictionary"]["digest"]
                require(did not in dictionaries or dictionaries[did]==st["mapping"],"normalization.chain_conflict")
                dictionaries[did]=st["mapping"]
            for pin in (st["transform"],st["dictionary"]):
                if pin is None:continue
                if scope is None:scope=pin["scope"]
                require(pin["scope"]==scope,"normalization.chain_scope")
                key=(pin["kind"],pin["id"])
                require(key not in refs or refs[key]==pin,"normalization.chain_conflict")
                refs[key]=pin
        require(f["operation"]==steps[-1]["operation"] and f["mapping"]==steps[-1]["mapping"] and f["unit"]==previous[1],
                "normalization.chain_terminal")
    require(count<=policy["max_total_steps"] and any(len(f["steps"])>1 for f in n["fields"]),"normalization.chain_resource")
    unique(n["fields"],"name")
def chain_scope(n):return n["fields"][0]["steps"][0]["transform"]["scope"]
def step_lineage(n,f):
    return {"catalog":deepcopy(n["primitive_catalog"]),"steps":[{k:deepcopy(st[k]) for k in ("transform","dictionary","operation")} for st in f["steps"]]}
def execute_chain(n,f,value):
    from .domains.pipeline import _transform
    limit=n["chain_policy"]["max_intermediate_utf8_bytes"]
    for st in f["steps"]:
        if type(value) is str and len(value.encode("utf-8"))>limit:return None,"resource"
        value,reason=_transform(value,st)
        if reason is not None:return None,reason
        if type(value) is str and len(value.encode("utf-8"))>limit:return None,"resource"
    return value,None
