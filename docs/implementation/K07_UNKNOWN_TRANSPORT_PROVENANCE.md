# K07/F04. Transport provenance for an unresolved model call

Study 53181826341: Parser completed six settled tool decisions. The seventh F04
row was UNKNOWN with provider elapsed time 136087 ms. Six documented HTTP
handoffs and an empty decision do not prove whether the seventh reached the
endpoint, which transport stage failed, whether a response was received, or
whether usage exists. Do not reconstruct a cause or replay that call.

F04 still commits DISPATCHED before invoking the trusted provider, and UNKNOWN
keeps the original reservation, accounting and one-send fence. A bounded
observation can accompany the existing F02 UNKNOWN effect evidence in the
same transaction; it has no authority to release, settle, send again, or create
a decision. No separate accounting source or database schema is introduced.

Observed checkpoints include local preflight/payload failure before socket,
connect/DNS/TLS, postconnect authorization before POST, POST invocation,
response headers, response body, strict outer response decoding, pinned
model/usage checks, local result storage, and gateway settlement failure.
Timeout categories require a caught timeout or actual local deadline
check/interrupt observation. An observed timer interrupt does not assert
the remote cause. Non-200 HTTP responses are classified by **status class**
only; no URL, exact response status, response body, headers, remote message,
model value, exception text, key or token is retained. Missing, unusable and
contradictory usage are distinct only when observed in the actual response.
No error category inferred from elapsed time, missing output or an HTTP
handoff count.

The closed handoff indicator is local observation: `not_started` means the
instrumented path failed before entering the POST operation, `possible` means
POST began or a response was received (not proof of receipt, processing or
billing), `unobserved` applies to a returned provider result whose F04
settlement failed without transport proof. Even `not_started` does not certify
a releasable F04 effect. Uninstrumented exceptions, a killed process or a
lease sweep carry the old UNKNOWN reason with no provenance. The original
UNKNOWN transition is never rewritten. Authoritative late reconciliation
still takes precedence; current settled/released traces do not project a
stale UNKNOWN diagnostic.

The scoped readback checks task, route, step, call, scope, F04 request digest,
corresponding current F02 UNKNOWN effect and single dispatch. Public trace
adds optional `transport_provenance` with closed handoff/category/status class
and `analysis.transport_failures` with sequence. No decision, tool receipt,
result digest or actual cost is invented. The authorized synthetic encrypted
owner artifact may add the exact observed stage; all fields are closed and
bounded. The normal trace projection is reused by study and archive; legacy
traces without the marker are unchanged.

Acceptance uses loopback HTTP 503 and 302, missing/unusable/contradictory usage,
wrong pinned model, malformed outer response, truncated body, observed timeout,
connection refusal, postconnect authorization failure, durable reopened
readback, cross-step/route denial and generic legacy UNKNOWN. It verifies no
second send or released reservation, and no private sentinel in public/owner
artifact or F02/K05 stores. No external provider requests or real key access.
