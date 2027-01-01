"""Stable, closed reason codes for a proven no-effect owner rejection.

No arbitrary exception text or model-supplied string may become a F03 receipt
reason. Effect accounting and dispatch/recovery remain exclusively F02/F03.
"""
from types import MappingProxyType

_GENERIC = "tool.rejected"
_PARSER = frozenset({
    "parser.sample_missing",
    "parser.slot_unbound",
    "parser.base_invalid",
    "parser.slot_invalid",
    "parser.stale_proposal",
    "parser.stale_base",
    "parser.stale_candidate",
    "parser.unsupported_signal",
})
_DOWNSTREAM = frozenset({
    "research.no_draft",
    "research.no_gap",
    "research.proposal_unbound",
    "research.same_slot",
    "research.slot_taken",
    "research.validation_failed",
})
_MODULE = frozenset({
    "module.no_draft",
    "module.no_catalog",
    "module.proposal_unbound",
    "module.same_slot",
    "module.slot_taken",
    "module.sample_unavailable",
    "module.validation_failed",
    "module.reuse_available",
    "module.target_head_changed",
    "module.search_unavailable",
})
_CLASS = frozenset(code.replace("module.", "class.", 1) for code in _MODULE)
PUBLIC_TOOL_REJECTIONS = MappingProxyType({
    "parser": _PARSER, "normalization": _DOWNSTREAM, "taxonomy": _DOWNSTREAM | _MODULE | _CLASS,
})


def rejection_reason(owner, reason):
    """Preserve only built-in actionable reasons for this exact owning domain."""
    if type(owner) is str and type(reason) is str and reason in PUBLIC_TOOL_REJECTIONS.get(owner, ()):
        return reason
    return _GENERIC


def is_public_tool_rejection(owner, reason):
    """Readback/model projection uses the same closed, domain-scoped catalogue."""
    return type(reason) is str and (reason == _GENERIC or rejection_reason(owner, reason) == reason)
