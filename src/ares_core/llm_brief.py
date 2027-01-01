"""Trusted, versioned source/semantic contract for the synthetic LLM smoke.

This is owner knowledge about a teaching source, not a precomputed rule or
frozen F05 answer set. It contains no fixtures from the held-out suite.
"""
from __future__ import annotations

from copy import deepcopy

from .domains.examples import SOURCE

SMOKE_PROFILE = "synthetic.audit.source-contract.v1"

# Describe source semantics and inter-domain interfaces rather than serializing
# any permitted output. Operation selection/translation still belongs to LLM;
# the independently frozen F05 suite remains the final owner criterion.
_BRIEFS = {
    "parser": {
        "goal": "Capture the documented raw source fields without semantic conversion.",
        "source_contract": {
            "encoding": "UTF-8, one flat record per input, ASCII single space between tokens",
            "record_limit_bytes": 4096,
            "framing": "One bare timestamp token followed by single key=value tokens in the documented order. No quotes, nested values, extra or reordered keys, trailing tokens or duplicate keys.",
            "raw_value_type": "string; structural parser preserves values for downstream validation",
            "ordered_fields": [
                {"logical_name": "timestamp", "wire_key": None, "required": True, "meaning": "timestamp token; validate timestamp semantics downstream"},
                {"logical_name": "user", "wire_key": "user", "required": False, "meaning": "opaque actor identifier; token may be absent"},
                {"logical_name": "op", "wire_key": "op", "required": True, "meaning": "operation token"},
                {"logical_name": "object", "wire_key": "object", "required": True, "meaning": "opaque document identifier"},
                {"logical_name": "bytes", "wire_key": "bytes", "required": True, "meaning": "byte count token; validate numeric semantics downstream"},
            ],
            "logical_names": "Use the documented logical field names so Normalization can bind the interface. For the bare token, capture key is its logical name.",
        },
    },
    "normalization": {
        "goal": "Transform source captures into the documented typed semantic fields; no taxonomy classification here.",
        "normalized_interface": [
            {"field": "event_time", "source_meaning": "timestamp", "type": "timestamp", "required": True,
             "semantics": "Convert explicit timezone-offset ISO-8601 timestamps to UTC; no implicit timezone."},
            {"field": "actor", "source_meaning": "user", "type": "string", "required": False,
             "semantics": "Preserve nonempty opaque actor identifier; may be missing."},
            {"field": "action", "source_meaning": "op", "type": "string", "required": True,
             "semantics": "Case-sensitive documented operation vocabulary: read and list; preserve the canonical spelling of each; other values are not documented."},
            {"field": "document", "source_meaning": "object", "type": "string", "required": True,
             "semantics": "Preserve nonempty opaque document identifier."},
            {"field": "size_bytes", "source_meaning": "bytes", "type": "integer", "unit": "bytes", "required": True,
             "semantics": "Convert canonical nonnegative decimal string to safe integer; zero is valid, no sign or fraction, no inferred units."},
        ],
        "binding": "Use the actual upstream capture names. Preserve declared optionality; never invent an actor or coerce unknown values.",
    },
    "taxonomy": {
        "goal": "Classify the documented document-read activity; do not broaden coverage to undocumented classes.",
        "class_catalog": {
            "class_name": "document.read",
            "class_catalog_version": "1.0.0",
            "meaning": "Document read, distinct from document listing.",
            "class_condition": "Only a normalized action with canonical value read belongs to this class. list is a known normalized action but not a class in this limited taxonomy contract.",
        },
        "core_interface": [
            {"role": "event_time", "meaning": "normalized event timestamp in UTC", "type": "timestamp"},
            {"role": "action", "meaning": "normalized operation", "type": "string"},
            {"role": "subject", "meaning": "normalized actor identifier", "type": "string"},
            {"role": "object", "meaning": "normalized document identifier", "type": "string"},
        ],
        "module_catalog": {
            "module_name": "document",
            "module_catalog_version": "1.0.0",
            "fields": [{"name": "size", "meaning": "normalized byte count", "type": "integer", "unit": "bytes", "required": True}],
        },
        "binding": "Use the actual upstream normalized fields for each semantic role and module field. All four core roles must be present for classification; do not fabricate a missing actor.",
    },
}


def brief_for(profile, source, domain):
    """Select only an enumerated versioned owner contract, never custom text."""
    if profile != SMOKE_PROFILE or source != SOURCE or domain not in _BRIEFS:
        raise ValueError("proposal.profile_invalid")
    return deepcopy(_BRIEFS[domain])
