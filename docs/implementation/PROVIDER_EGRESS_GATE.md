# Synthetic provider egress admission (local test slice)

`ares_core.provider_egress_gate` is a deliberately unwired, opt-in admission and
possible-handoff journal. It does not open sockets, resolve DNS, read secrets,
invoke an LLM, integrate with a production worker, or activate a route. Existing
F04 reservations, dispatch leases, reconciliation and provider bucket remain
unchanged. The tested host is SQLite with independent sessions on one ledger.

## Authority and contract

An owner explicitly installs a SHA-256-approved, closed policy bound to one
scope, source, operator, logical account, exact HTTPS chat-completions endpoint,
model, customer payer, opaque secret-version identifier, expiry and finite
handoff/token/cost budgets. No key, secret path, context or raw event belongs in
that policy. The approved classification is only `synthetic_fixture`. Paid
estimates use exact rational arithmetic with explicit per-million-token prices;
zero estimates require separately asserted included-plan authority. The owner
chooses limits at or below the user-supplied plan (12 concurrent requests, 120
requests/minute, 138,000 context tokens and 16,384 completion tokens). These
are not observed provider capabilities or a throughput/SLA guarantee.

An explicitly bound task has exact scope, case, route revision, domain, fixture
origin manifest, plan/suite digests and expiry. Admission rechecks the current
route, attempt, active admission, K05 grant deadline, fixture origin, protected
context identity and planned budget. The tests use the actual K05 grant and F04
state machine, with independent local fixture-origin and context verifier
stubs. Those stubs are not production proof of synthetic origin or redaction.

## Possible handoff

1. `before_intent` is advisory; it checks current policy and account rate/slots
   without creating any F04 reservation, sleeping, or sending data.
2. The caller uses the existing F04 reservation and durable dispatch. These
   remain the authority for reserved/concurrent usage, dispatch lease and
   reconciliation.
3. Immediately before a trusted mock handoff, `record_handoff` verifies the
   exact actual dispatched request, actor, task, attempt, operation, provider,
   admission and lease, and rechecks the rate and budget in the same journal
   transaction that writes a content-addressed possible-handoff receipt and
   account highwater. Only after commit may the mock sink receive the receipt
   metadata. It receives no payload, raw event, secret or context bytes.

The account rolling 60-second handoff rate is shared across source policies and
cases within one installation/account ledger. A blocked rate is a deferral, not
an automatic retry. A post-dispatch denial leaves F04 dispatched for explicit
reconciliation; it never automatically releases an uncertain call. A successful
receipt means a **possible** handoff, not proof of actual POST, response, billing,
or provider success. A mock exception after commit retains the receipt and
prevents redispatch. Transaction failure before commit leaves no receipt and
never calls the mock sink. Unknown F04 calls retain their concurrency slot.
Receipt digests and highwater consistency are checked; the private ledger itself
remains a trusted store, not a cryptographic defense against arbitrary database
rollback/deletion by its administrator. Status truthfully reports zero actual
provider calls for this local test slice.

The SQLite shared-account serialization is tested using separate connections
and a simultaneous handoff race. There is no claim of a global provider-account
limit across different installations, databases, schemas, hosts or unrelated
clients, nor of verified PostgreSQL concurrency behavior here.

## Before real transport

A separate explicit host integration must verify genuine protected synthetic
origin/context and exact payload bytes, bind the owner-approved account and
secret version to a private credential reader, establish a constrained egress
route and verify actual resolved network addresses. Static endpoint validation
is not DNS or SSRF protection. No redirect, ambient proxy, external network
access or secret loading is authorized by this mock gate. Production wiring,
provider compatibility, restart/reconciliation across real transport, actual
account/provider rate measurements and external-call authority are separate
work. No model request is performed by tests.

Local proof: `PYTHONPATH=src:tests python3 -m unittest -v test_provider_egress_gate test_gateway`.
