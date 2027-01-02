"""Closed owner-authorized finite proposal wire for four reusable asset formats."""
from copy import deepcopy
from jsonschema import Draft202012Validator
from .contracts import canonical_json, validate_contract
from .domains.rules import TYPES, token, version, valid_utc_offset, require
from .normalization_primitives import UNITS, parameter_kind
from .normalization_chain import CHAIN_PROFILE_FORMAT,catalog_pin,policy_shape
from .normalization_knowledge import SEMANTIC,LOOKUP,TRANSFORM,PROFILE,dependencies,_pin,_type_unit

ASSET_FORMATS=(SEMANTIC,LOOKUP,TRANSFORM,PROFILE,CHAIN_PROFILE_FORMAT)
PROFILE_FORMATS=(PROFILE,CHAIN_PROFILE_FORMAT)
TASK_KIND="research_normalization_asset"
TOOL_EFFECTS={"normalization.asset."+name:effect for name,effect in (
    ("inspect","read"),("search","read"),("read","read"),("draft","draft_mutation"),("repair","draft_mutation"),
    ("preview","validate"),("test","validate"),("stage","draft_mutation"))}
FEEDBACK_EFFECTS={"normalization.report_feedback":"draft_mutation",
                  "normalization.list_open_feedback":"read","normalization.get_feedback":"read"}
CHAIN_EFFECTS={
    "normalization.asset.chain_find":"read","normalization.asset.chain_read":"read",
    "normalization.asset.chain_preview":"validate",
}
def tool_effects(selected):
    return {**TOOL_EFFECTS,**FEEDBACK_EFFECTS,**(CHAIN_EFFECTS if selected==CHAIN_PROFILE_FORMAT else {})}
TOOL_HELP={
    "normalization.asset.inspect":"Inspect approved meanings, vocabulary and exact slots; no frozen answers.",
    "normalization.asset.search":"Discover approved exact reusable definitions; a catalog slot is not proof.",
    "normalization.asset.read":"Read one exact authorized catalog slot.",
    "normalization.asset.draft":"Use action=propose and a fresh slot with only allowed owner choices.",
    "normalization.asset.repair":"Use action=propose with a fresh slot and existing base; submit full revised choices.",
    "normalization.asset.preview":"Try selected candidate against permitted synthetic teaching.",
    "normalization.asset.test":"Check independently frozen positive/negative/boundary controls; prefer exact approved reuse.",
    "normalization.asset.stage":"Stage a passing exact candidate; never publish or materialize native rule.",
    "normalization.asset.chain_find":"Find finite exact approved slots by catalog kind. Optional compatibility is based on requested typed terminal semantic and actual registered primitive metadata; no guessed capability.",
    "normalization.asset.chain_read":"Read one exact scoped primitive, transform, dictionary or semantic slot returned by chain_find.",
    "normalization.asset.chain_preview":"Choose actual teaching sample, capture and semantic slots, then an ordered list of approved transform slots. Execute actual bounded typed chain, inspect accepted/type/context/rejection and exact steps before drafting.",
    "normalization.report_feedback":"Use action=report_feedback with fresh slot, concise protected problem and requested remedy, and actual evidence basis. Unsupported capability is advisory; never add code or bypass controls.",
    "normalization.list_open_feedback":"List current task's scoped advisory feedback.",
    "normalization.get_feedback":"Read the selected owned advisory feedback."}
INSTRUCTIONS="""Author exactly one reusable semantic field, lookup dictionary, deterministic transform or Parser-bound profile.
Inspect owner-approved choices; choose only finite slots and registered operations. Identity, meaning, vocabulary,
capture schema, exact dependencies, requiredness and offsets are fixed owner facts. Never generate code,
guess references or use hidden held-out outputs. Reuse an approved exact passing asset before a new draft.
If an approved choice, vocabulary, tool, or evidence is insufficient, use report_feedback with the actual
same-task evidence and short protected problem/remedy, then defer when independent approval is unavailable.
Feedback is advisory; it neither changes the contract nor supplies validation evidence.
Stage only a passing candidate and finish with actual target=draft or catalog and exact slot. Never publish."""
CHAIN_INSTRUCTIONS="""For an exact ordered Normalization profile use chain_find/chain_read to inspect approved transform and dictionary slots, then chain_preview using one actual teaching observation, capture and semantic field. Choose ordered transform_slots in each binding, no missing mappings, no implicit cast. Limits, catalog digest, meaning, exact identities and requiredness are owner-fixed. If a required capability is unavailable, use advisory report_feedback with concise problem and requested remedy and actual catalog/observation evidence. A fresh repair slot may correct a failed hypothesis. Only independent frozen test plus actual current source applicability permit stage. Do not publish or materialize a native rule."""
def _shape(obj,keys):require(type(obj) is dict and set(obj)==set(keys.split()),"normalization.asset_wire_shape")
def _plain(v,n):return type(v) is str and 0<len(v)<=n and v==v.strip() and all(c.isprintable() for c in v)
def _rows(xs,n=32,*,empty=False):
    require(type(xs) is list and (bool(xs) or empty) and len(xs)<=n,"normalization.asset_wire_size");return xs
def _unique(xs,key=lambda x:x):require(len({canonical_json(key(x)) for x in xs})==len(xs),"normalization.asset_wire_duplicate")

def checked_context(ctx):
    _shape(ctx,"domain rule_id version upstream rule_format scope asset_contract")
    scope=validate_contract("Scope",ctx["scope"]);fmt=ctx["rule_format"];c=ctx["asset_contract"]
    require(ctx["domain"]=="normalization" and ctx["upstream"] is None and fmt in ASSET_FORMATS
            and token(ctx["rule_id"]) and version(ctx["version"]),"normalization.asset_wire_identity")
    if fmt==SEMANTIC:
        _shape(c,"field meaning choices");require(token(c["field"]) and _plain(c["meaning"],512),"normalization.semantic_goal")
        _unique(_rows(c["choices"],4))
        for r in c["choices"]:_shape(r,"type unit");_type_unit(r["type"],r["unit"])
    elif fmt==LOOKUP:
        _shape(c,"meaning keys values");require(_plain(c["meaning"],512),"normalization.lookup_goal")
        for n in ("keys","values"):
            _unique(_rows(c[n]),lambda x:x["value"])
            for r in c[n]:
                _shape(r,"value meaning");require(_plain(r["meaning"],256) and
                  (_plain(r["value"],128) if n=="keys" else token(r["value"])),"normalization.lookup_goal")
    elif fmt==TRANSFORM:
        _shape(c,"meaning operations dictionaries offsets");require(_plain(c["meaning"],512),"normalization.transform_goal")
        _unique(_rows(c["operations"],len(TYPES)))
        require(all(type(o) is str and o in TYPES for o in c["operations"]),"normalization.transform_goal")
        _unique(_rows(c["dictionaries"],16,empty=True))
        for p in c["dictionaries"]:_pin(p,scope,kind="dictionary")
        _unique(_rows(c["offsets"],16,empty=True))
        require(all(valid_utc_offset(v) for v in c["offsets"]) and bool(c["dictionaries"])==("enum" in c["operations"])
                and bool(c["offsets"])==("syslog-year-timestamp" in c["operations"]),"normalization.transform_goal")
    else:
        _shape(c,"meaning parser capture_schema captures semantics transforms"+(" chain_policy primitive_catalog" if fmt==CHAIN_PROFILE_FORMAT else ""))
        if fmt==CHAIN_PROFILE_FORMAT:
            policy_shape(c["chain_policy"]);require(c["primitive_catalog"]==catalog_pin(),"normalization.chain_catalog")
        require(_plain(c["meaning"],512) and version(c["capture_schema"]),"normalization.profile_goal")
        _pin(c["parser"],scope,owner="parser",kind="rule")
        _unique(_rows(c["captures"]));require(all(token(v) for v in c["captures"]),"normalization.profile_goal")
        _unique(_rows(c["semantics"],16),lambda x:x["ref"])
        for r in c["semantics"]:
            _shape(r,"ref required");_pin(r["ref"],scope,kind="capability");require(type(r["required"]) is bool)
        _unique(_rows(c["transforms"],16))
        for p in c["transforms"]:_pin(p,scope,kind="component")
        require(1+len(c["semantics"])+len(c["transforms"])<=(30 if fmt==CHAIN_PROFILE_FORMAT else 32),"normalization.profile_goal")
    require(len(canonical_json(ctx))<=65536,"normalization.asset_wire_size")
    return deepcopy(ctx)

def approved_refs(ctx):
    c=checked_context(ctx)["asset_contract"];fmt=ctx["rule_format"]
    if fmt==TRANSFORM:return deepcopy(c["dictionaries"])
    if fmt in PROFILE_FORMATS:return deepcopy([c["parser"],*[r["ref"] for r in c["semantics"]],*c["transforms"]])
    return []
def _obj(**fields):return {"type":"object","properties":fields,"required":list(fields),"additionalProperties":False}
def _enum(xs):return {"type":"string","enum":list(xs)}
def _idx(n):return {"type":"integer","minimum":0,"maximum":n-1}
def _arr(x,n):return {"type":"array","items":x,"minItems":n,"maxItems":n}
def asset_response_schema(ctx):
    c=checked_context(ctx)["asset_contract"];fmt=ctx["rule_format"]
    if fmt==SEMANTIC:return _obj(type_slot=_idx(len(c["choices"])))
    if fmt==LOOKUP:return _obj(entries=_arr(_obj(key_slot=_idx(len(c["keys"])),value_slot=_idx(len(c["values"]))),len(c["keys"])))
    if fmt==TRANSFORM:
        arms=[];ops=[x for x in c["operations"] if parameter_kind(x)=="none"]
        if ops:arms.append(_obj(operation=_enum(ops)))
        if "enum" in c["operations"]:arms.append(_obj(operation=_enum(("enum",)),dictionary_slot=_idx(len(c["dictionaries"]))))
        if "syslog-year-timestamp" in c["operations"]:arms.append(_obj(operation=_enum(("syslog-year-timestamp",)),offset_slot=_idx(len(c["offsets"]))))
        return arms[0] if len(arms)==1 else {"anyOf":arms}
    transform=({"transform_slots":{"type":"array","items":_idx(len(c["transforms"])),"minItems":1,"maxItems":c["chain_policy"]["max_steps"]}} if fmt==CHAIN_PROFILE_FORMAT else {"transform_slot":_idx(len(c["transforms"]))})
    return _obj(bindings=_arr(_obj(semantic_slot=_idx(len(c["semantics"])),capture_slot=_idx(len(c["captures"])),**transform),len(c["semantics"])))
def materialize_asset(ctx,wire):
    ctx=checked_context(ctx);c=ctx["asset_contract"];fmt=ctx["rule_format"]
    require(Draft202012Validator(asset_response_schema(ctx)).is_valid(wire),"normalization.asset_wire_invalid")
    doc={"format":fmt,"id":ctx["rule_id"],"version":ctx["version"]}
    def slot(v):require(type(v) is int,"normalization.asset_wire_slot");return v
    if fmt==SEMANTIC:doc.update(field=c["field"],meaning=c["meaning"],**c["choices"][slot(wire["type_slot"])])
    elif fmt==LOOKUP:
        rows=wire["entries"];require(sorted(slot(r["key_slot"]) for r in rows)==list(range(len(c["keys"]))),"normalization.lookup_coverage")
        doc.update(input="string",output="string",unknown="reject",
                   mapping={c["keys"][r["key_slot"]]["value"]:c["values"][slot(r["value_slot"])]["value"] for r in rows})
    elif fmt==TRANSFORM:
        op=wire["operation"];doc.update(input="scalar",operation=op,type=TYPES[op],unit=UNITS[op],
            parameters={"offset":c["offsets"][slot(wire["offset_slot"])]} if op=="syslog-year-timestamp" else {},
            dictionary=c["dictionaries"][slot(wire["dictionary_slot"])] if op=="enum" else None)
    else:
        rows=wire["bindings"];require(sorted(slot(r["semantic_slot"]) for r in rows)==list(range(len(c["semantics"]))),"normalization.profile_coverage")
        chain=fmt==CHAIN_PROFILE_FORMAT
        doc.update(parser=c["parser"],capture_schema=c["capture_schema"],bindings=[
            {"semantic":c["semantics"][r["semantic_slot"]]["ref"],"required":c["semantics"][r["semantic_slot"]]["required"],
             "capture":c["captures"][slot(r["capture_slot"])],**(
                 {"transforms":[c["transforms"][slot(i)] for i in r["transform_slots"]]} if chain else
                 {"transform":c["transforms"][slot(r["transform_slot"])]})}
            for r in sorted(rows,key=lambda x:x["semantic_slot"])])
        if chain:doc.update(chain_policy=c["chain_policy"],primitive_catalog=c["primitive_catalog"])
    dependencies(doc,ctx["scope"]);return deepcopy(doc)
def asset_to_wire(ctx,native):
    ctx=checked_context(ctx);c=ctx["asset_contract"];fmt=ctx["rule_format"]
    require(native.get("format")==fmt and native.get("id")==ctx["rule_id"] and native.get("version")==ctx["version"],"normalization.asset_wire_identity")
    if fmt==SEMANTIC:wire={"type_slot":c["choices"].index({k:native[k] for k in ("type","unit")})}
    elif fmt==LOOKUP:
        vals=[x["value"] for x in c["values"]];wire={"entries":[{"key_slot":i,"value_slot":vals.index(native["mapping"][k["value"]])} for i,k in enumerate(c["keys"])]}
    elif fmt==TRANSFORM:
        op=native["operation"];wire={"operation":op}
        if op=="enum":wire["dictionary_slot"]=c["dictionaries"].index(native["dictionary"])
        if op=="syslog-year-timestamp":wire["offset_slot"]=c["offsets"].index(native["parameters"]["offset"])
    else:
        sems=[x["ref"] for x in c["semantics"]]
        wire={"bindings":[{"semantic_slot":sems.index(b["semantic"]),"capture_slot":c["captures"].index(b["capture"]),
                           **({"transform_slots":[c["transforms"].index(p) for p in b["transforms"]]} if fmt==CHAIN_PROFILE_FORMAT else
                              {"transform_slot":c["transforms"].index(b["transform"])})} for b in native["bindings"]]}
    require(canonical_json(materialize_asset(ctx,wire))==canonical_json(native),"normalization.asset_wire_identity")
    return wire
