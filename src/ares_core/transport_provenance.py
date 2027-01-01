"""Closed observations from trusted local model transport boundaries.

These classify an unresolved F04 effect, not a provider receipt, non-application
proof, retry authority or accounting outcome. Never retain HTTP body/headers,
URLs, endpoint/model values, exception text, credentials or provider errors.
"""
from __future__ import annotations


_IO = frozenset({"socket_timeout","deadline_interrupt_observed","io_error","connection_closed","transport_error"})
_STAGE = {
    "preflight": ("not_started", frozenset({"local_preflight_failed","local_payload_failed"})),
    "pre_socket": ("not_started", frozenset({"transport_setup_failed","deadline_elapsed"})),
    "connect": ("not_started", _IO | {"dns_error","tls_error","connection_refused","deadline_elapsed"}),
    "before_post": ("not_started", _IO | {"deadline_elapsed","local_guard_refused"}),
    "post": ("possible", _IO | {"deadline_elapsed"}),
    "response_headers": ("possible", _IO | {"deadline_elapsed","http_status_non200"}),
    "response_body": ("possible", _IO | {"deadline_elapsed","response_too_large","response_truncated"}),
    "response_decode": ("possible", frozenset({"response_invalid"})),
    "accounting": ("possible", frozenset({"response_invalid","model_unusable","model_mismatch",
                                         "usage_missing","usage_unusable","usage_inconsistent","local_accounting_failed"})),
    "result_store": ("possible", frozenset({"local_result_failed"})),
    "gateway_settlement": ("unobserved", frozenset({"ledger_unconfirmed"})),
}
_STATUS_CLASSES = frozenset({"1xx","2xx","3xx","4xx","5xx","other"})


def checked_provenance(value):
    """Return a closed copy or None; no string coercion or unknown extra fields."""
    if type(value) is not dict or set(value) not in (
            {"stage","handoff","category"},{"stage","handoff","category","status_class"}):
        return None
    stage, handoff, category = (value[k] for k in ("stage","handoff","category"))
    if not all(type(v) is str for v in (stage,handoff,category)) or stage not in _STAGE:
        return None
    h, categories = _STAGE[stage]
    if handoff != h or category not in categories:
        return None
    if category == "http_status_non200":
        c = value.get("status_class")
        if type(c) is not str or c not in _STATUS_CLASSES:
            return None
    elif "status_class" in value:
        return None
    return dict(value)


def provenance(stage, category, *, status=None):
    value = {"stage":stage,"handoff":_STAGE[stage][0],"category":category}
    if category == "http_status_non200":
        if type(status) is not int or status == 200:
            raise ValueError("transport.invalid_provenance")
        value["status_class"]=f"{status//100}xx" if 100 <= status <= 599 else "other"
    elif status is not None:
        raise ValueError("transport.invalid_provenance")
    checked=checked_provenance(value)
    if checked is None:
        raise ValueError("transport.invalid_provenance")
    return checked


def checked_public_provenance(value):
    if type(value) is not dict or set(value) not in (
            {"handoff","category"},{"handoff","category","status_class"}):
        return None
    # Public cannot infer the exact local stage; accept only an existing closed projection.
    for stage in _STAGE:
        if checked_provenance({"stage":stage,**value}) is not None:
            return dict(value)
    return None


class TransportUnknown(Exception):
    """Trusted adapter's bounded observation; still an UNKNOWN accounting effect."""
    def __init__(self, observation):
        checked=checked_provenance(observation)
        if checked is None:
            raise ValueError("transport.invalid_provenance")
        self.observation=checked
        self.code="effect.unknown"
        super().__init__(self.code)


def checked_usage(reply, model, *, check_total):
    """Classify only what is explicitly observable from the decoded response."""
    def fail(code):
        raise TransportUnknown(provenance("accounting",code))
    if type(reply) is not dict:
        fail("response_invalid")
    actual = reply.get("model")
    if type(actual) is not str or not actual:
        fail("model_unusable")
    if actual != model:
        fail("model_mismatch")
    if "usage" not in reply:
        fail("usage_missing")
    usage=reply["usage"]
    if type(usage) is not dict:
        fail("usage_unusable")
    if not {"prompt_tokens","completion_tokens"} <= set(usage):
        fail("usage_missing")
    tin,tout=usage["prompt_tokens"],usage["completion_tokens"]
    if not all(type(v) is int and 0 <= v <= (1<<53)-1 for v in (tin,tout)):
        fail("usage_unusable")
    if check_total and "total_tokens" in usage:
        total=usage["total_tokens"]
        if type(total) is not int or total != tin+tout:
            fail("usage_inconsistent")
    return tin,tout
