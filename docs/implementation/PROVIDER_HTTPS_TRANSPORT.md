# Explicit synthetic parser HTTPS route

This module is an opt-in adapter, not registered by default and not the
corpus runner. It reuses existing K05 contexts and F04 accounting. A private
owner-approved exact-byte document binds the existing synthetic egress
policy, scope, source, operator, account, endpoint, model, payer, route,
classification, private secret version, parser domain, expiry, supported rule
formats and finite transport limits. Existing policy and task grants must
still be valid; exact request/context/key is checked after verified TLS
and again after the durable possible-handoff receipt. No key is accepted
from argv, environment fallback or model text. No automatic alternate route,
redirect or retry. A possible handoff is not an observed provider execution.

The TCP destination is a numeric address from one resolution of the exact
hostname; all returned addresses must be global and valid, no fallback.
Original hostname TLS certificate and SNI verification remain enabled.
OS DNS resolution can exceed the monotonic deadline; the post-resolution
check denies socket/POST after expiry. This is not a general egress sandbox.

Optional SSE is strictly data-only OpenAI-compatible framing with exact
model, single response ID/choice, bounded wire, known terminal finish, one
usage object, and [DONE]. Partial response, malformed framing, missing
usage or wrong model leave the F04 result unknown; trusted usage and
incomplete/refusal outcomes use existing closed K05 results. Reasoning
text is discarded. Existing response representation bound still applies.
No provider credentials or real network calls are used by tests.
No authority is provided here for actual raw Cisco or customer logs, nor
is synthetic corpus projection provenance inferred from file contents.
