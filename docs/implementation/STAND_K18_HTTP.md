# Explicit local HTTP transport for reconstructed K18 owner plans

The normal K18 finite script remains a separate transport, with its existing
case identity and receipts. This opt-in path uses an actual literal-loopback
HTTP peer via K05's bounded Chat Completions adapter and the same F02/F03/F04
and K18 ActivityBackend. It does not accept HTTPS/external providers, client
data, hidden model reasoning, an arbitrary provider implementation or a
credential callback. No route is provisioned or dispatched by approval alone.

## Trusted local operator composition

Use the protected owner plans in STAND_K18_PLANS.md and the same actual
RuntimeStand owner lock. The initial observation must originate from a verified
synthetic fixture ingress, and the existing Parser plan separately approves
model material. The owner supplies one exact private route JSON (the existing
StandResearch route shape: config, admission, max_cost, max_call_cost,
max_input_total, max_output_total, customer_authorized), its SHA-256, exact
approved Parser plan and F07 suite SHA-256, and a UTC absolute approval
deadline. The configuration is limited to an explicit
http://127.0.0.1:PORT/.../chat/completions or equivalent literal IPv6 loopback
endpoint, customer_local route/payer, and existing secure environment
credential lookup. The key itself is not stored in the plan or journal.

- approve_loopback_transport(svc, stand_case_id, route_body, route_sha256,
  plan_sha256=..., suite_sha256=..., approval_deadline=...,
  authorize_loopback=True) freezes the exact private route bytes and stores its
  owner binding and hashes in the private stand case. Unknown/changed input or
  a differently approved file fails closed, not an alternate provider.
- reopen_loopback_transport(svc, material, stand_case_id) reconstructs the same
  approved configuration and exact owner authorization after a clean reopen.
  This is not permission to create a new case, enlarge the route, or start a
  model request.
- The trusted host installs actual F04 route policies for all three owners,
  the same exact provider resource, payer and tenant buckets, and separate
  owner quotas. Pass the resulting ModelGateway/LocalWorkflow, provider and
  K01 reader to ResearchCoordinator; the existing case and stage callbacks
  remain mandatory. The case limit must fit the approved route's cumulative
  calls, tokens, cost, per-call bounds, task ceilings, corrections and absolute
  deadline. Route changes are rejected on admission and each reauthorization.
  The immutable K18 case records the transport name and approval digest; a
  script cannot reopen an HTTP case as a script, or vice versa.
- Before any HTTP dispatch the existing stand case must be reserved to the
  exact K18 coordination ID by StandK18Plans.bind_parser. Reconstruct later
  owner scope/inputs from their independently approved plans. K18 actual
  requester recheck and current upstream K01 release remain mandatory.
- Tick one existing activity, publish the exact terminal under the original
  independent owner/K01 gate, then separately accept the release. No transport
  authority grants automatic publication, activation or replay.

## Accounting, restart and rate boundaries

K05's bounded transport still validates and reauthorizes the context and
credential after the socket connection, before a POST. The K18 local provider
again confirms its exact case, stage, scoped task, current upstream requirement,
private route-file binding, deadline and F04 one-time durable dispatch marker.
In the same scoped F02 transaction it records one conservative possible-HTTP-
handoff marker immediately before the actual POST. An interruption after that
marker does not prove a POST occurred, and never authorizes another request.
A local 503, timeout, revoked policy or uncertain result retains real F04
unknown accounting and does not create an implicit retry. F04 settled usage
and cost are authoritative; the handoff count is not fake confirmed usage.

All three owners in the case share the durable sliding RPM window over those
exact markers. A rate wait occurs before F04 reserve, bounded by the case and
owner approval deadlines. A reopened host reads the same marker window
instead of starting it over. An apparent backward wall-time jump relative to
a prior marker refuses conservatively. This is case-local, not a cross-case,
cross-installation or provider-account-wide rate limiter. A production remote
route requires separate authorization, privacy/egress review and shared
accounting/rate policy; it is not enabled by changing the endpoint.

## Actual local acceptance

test_stand_k18_http uses a real bounded HTTP server and real K05/F04 plus the
native Rust stand, with a finite deterministic response script (not a real
LLM). The full test reconstructs the exact protected route and three-owner
plans between stages, independently publishes and accepts all actual owner
terminal refs, explicitly admits/activates and replays the original unknown,
and verifies a subsequent known input causes zero new model requests.
Additional cases verify real 503 unknown/no resend after reopen, changed route
binding and tampered private file refusal, durable rate-window recovery after
a real local POST, HTTPS denial and actual post-connect approval revocation
before any payload bytes. The local HTTP peer sees only authorized synthetic
training/tool projections; the independent frozen answer keys are never sent.
No external service, public network, real provider credentials or customer
data are used. The private K05 journals and F04 actual usage remain available
to the authorized operator; this local library is not yet the default daemon
or a new live GitHub study workflow.
