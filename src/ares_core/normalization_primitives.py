"""Versioned inventory of *implemented* F05 normalization primitives.

Data-only definitions generate authoring choices and compile typing. Native
executors remain implementation code; no manifest program, eval or plugins.
This catalog is packaged, not supplied by a caller/model or fetched at runtime.
"""
from copy import deepcopy
from importlib.resources import files
from types import MappingProxyType

from .contracts import content_digest, load_json

_MANIFEST = load_json(files("ares_core").joinpath("normalization_primitives.json").read_bytes())
FORMAT = "ares.normalization.primitives/1.0.0"

def _validate_manifest():
    # Fail early if an incompatible shipped catalog appears, rather than
    # silently learning extra parameter kinds or execution modes.
    m = _MANIFEST
    if (set(m) != {"format", "input", "input_reasons", "operations"} or m["format"] != FORMAT
            or m["input"] != {"type":"string","unit":None,"max_utf8_bytes":4096,
                 "missing":"reject","null":"reject","empty":"reject","wrong_type":"reject","implicit_cast":False}
            or m["input_reasons"] != ["missing","null","empty","type"]):
        raise RuntimeError("normalization.primitive_manifest")
    for row in m["operations"].values():
        want = {"output_type","unit","ir_extension","parameters","reasons","contract","targets"}
        if row["output_type"] == "integer": want.add("maximum")
        if row["parameters"] == "exact-dictionary": want |= {"max_entries","max_key_characters"}
        if (set(row)!=want or row["output_type"] not in ("string","integer","timestamp")
            or row["unit"] not in (None,"bytes") or row["ir_extension"] not in ("1.0.0","1.1.0")
            or row["parameters"] not in ("none","exact-dictionary","fixed-utc-offset")
            or row["targets"].get("ares_native")!={"status":"implemented","extension":row["ir_extension"]}
            or set(row["targets"])!={"ares_native","mp_siem_xp_28.0"}
            or set(row["targets"]["mp_siem_xp_28.0"])!={"status","requires"}
            or row["targets"]["mp_siem_xp_28.0"]["status"]!="blocked_unverified"
            or not row["targets"]["mp_siem_xp_28.0"]["requires"]
            or not isinstance(row["contract"],str) or not row["contract"]
            or not all(r in ("invalid","range","unknown_enum","timestamp_context_or_format") for r in row["reasons"])):
            raise RuntimeError("normalization.primitive_manifest")
_validate_manifest()
DIGEST = content_digest(_MANIFEST)
OPERATIONS = tuple(_MANIFEST["operations"])
OUTPUT_TYPES = MappingProxyType({op:r["output_type"] for op,r in _MANIFEST["operations"].items()})
UNITS = MappingProxyType({op:r["unit"] for op,r in _MANIFEST["operations"].items()})
EXTENDED_OPERATIONS = frozenset(op for op,r in _MANIFEST["operations"].items() if r["ir_extension"]!="1.0.0")
FAILURE_REASONS = frozenset(_MANIFEST["input_reasons"] + [r for row in _MANIFEST["operations"].values() for r in row["reasons"]])
MAX_INPUT_UTF8 = _MANIFEST["input"]["max_utf8_bytes"]

def manifest():
    return deepcopy(_MANIFEST)

def primitive(operation):
    """Safe, detached actual capability description, including catalog pin."""
    row = _MANIFEST["operations"].get(operation)
    if row is None:
        # Deliberately fixed code; unknown proposal text is not diagnostic data.
        raise ValueError("normalization.unsupported_transform")
    return {"catalog_format":FORMAT,"catalog_digest":DIGEST,"operation":operation,
            "input":deepcopy(_MANIFEST["input"]),"input_reasons":deepcopy(_MANIFEST["input_reasons"]),
            **deepcopy(row)}

def parameter_kind(operation):
    return _MANIFEST["operations"][operation]["parameters"]

def maximum(operation):
    return _MANIFEST["operations"][operation]["maximum"]

def dictionary_limits(operation):
    row = _MANIFEST["operations"][operation]
    return row["max_entries"],row["max_key_characters"]

def native_preview(operation, mapping, observed):
    """Call the real F05 reference transform, not a second approximation.

    A missing/present observation is explicit. The host verifies its provenance
    and authorized bounds; this helper never acquires observations itself.
    """
    from .domains.rules import DomainError, normalization_field_shape, require
    from .domains.pipeline import _transform
    if operation not in OPERATIONS:
        raise DomainError("normalization.unsupported_transform")
    field={"name":"value","capture":"input","operation":operation,"required":True,
           "unit":UNITS[operation],"mapping":mapping}
    normalization_field_shape(field)
    require(type(observed) is dict and (
        observed=={"state":"missing"} or (set(observed)=={"state","value"} and observed["state"]=="present")
    ),"normalization.preview_input")
    if observed["state"]=="missing":
        value,reason=None,"missing"
    else:
        if type(observed["value"]) is str:
            try:size=len(observed["value"].encode("utf-8"))
            except UnicodeError:raise DomainError("normalization.preview_input") from None
            require(size<=MAX_INPUT_UTF8,"normalization.preview_input")
        value,reason=_transform(observed["value"],field)
    require(reason is None or reason in (*_MANIFEST["input_reasons"],*_MANIFEST["operations"][operation]["reasons"]),
            "normalization.primitive_drift")
    return {"contract":primitive(operation),"state":"accepted" if reason is None else "rejected",
            "value":value,"reason":reason}
