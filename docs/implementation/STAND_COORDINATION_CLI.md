# Operator CLI for an approved local three-owner coordination case

This is an opt-in bounded worker over existing private ARES stand data. It
does not start a provider, choose a model, invent an owner plan or automatically
publish, activate or replay anything. The default network-none Compose
collector still collects actual unknowns with zero model calls. Native known
events continue to execute deterministically. The coordinated worker in this
slice handles one explicitly approved synthetic case and stops at an owner
gate, an unresolved effect, or its explicit poll budget.

## Preconditions and separate approvals

- Use the actual private stand root, exact verified Rust executable and configured
  operator. Preserve the existing volume and source; do not initialize a new
  installation to run a case. An actual retained unknown must be ingested from
  an explicitly approved **synthetic fixture** manifest, collected, and have an
  existing hash-approved Parser owner plan (teaching, independent validation,
  blind controls) and F07 runtime suite. See the original StandResearch prepare
  command and STAND_K18_PLANS.md.
- Only a trusted literal-loopback HTTP peer in the same network namespace as
  the local host process is permitted, with explicit provider/payer/route
  budget and a key read from the secure environment name in the approved
  route config. This is not a public service. It does not permit an HTTPS
  endpoint, remote Qwen, customer records or an environment-discovered model.
- The existing network-none Compose worker has **no** model route and must not
  be made public or given a Docker socket to enable research. Run this
  coordinated host on the actual local stand in a trusted environment with a
  deliberately configured local peer. In the existing engineering Compose
  stand, approval/status can run without a model, but HTTP execution requires
  a separately provisioned trusted peer in the same namespace. Do not mistake
  an unconfigured loopback address for an available model.

Create private files (umask 077, mode 0600) for the route and the case admission.
The route shape is described in STAND_K18_HTTP.md and must contain no key.
The case admission document has exactly these fields (values represented
by placeholders are explicit owner choices, not defaults):

- format: ares.stand.coordination.admission/1.0.0
- scope, source, operator_id: exact existing stand values.
- stand_case_id: existing StandResearch case UUID; plan_sha256, suite_sha256:
  the exact original authorized owner documents; route_sha256: the exact
  independently approved local route file.
- approval_deadline, case_deadline: explicit bounded UTC timestamps
  YYYY-MM-DDTHH:MM:SS.ffffffZ, case no later than approval.
- case_limits: actual cumulative case F04 limit object
  {max_concurrent,max_calls,max_input_tokens,max_output_tokens,max_cost} with
  max_cost={currency,amount}.
- shared_limits: {provider,tenant,payer}, each an explicitly approved F04
  limit object. Existing shared limits must be exactly the supplied current
  values; the host never resets or overwrites them. K18 is sequential but
  installation-wide shared caps can be larger. The case must fit each cap.
- owners: {parser,normalization,taxonomy}, each
  {route_limits,stage_limits}. route_limits is the same F04 limit shape.
  stage_limits is the actual K18 object:
  {model_calls,tool_calls,max_input_per_call,max_output_per_call,context_results,finish_corrections}.
  All bounds must fit the exact route admission, shared limits and case budget.

Each file SHA-256 is computed independently by the operator after review.

    python -m ares_core.stand_coordination --root PRIVATE_ROOT --runtime VERIFIED_RUNTIME \
      approve-case --admission PRIVATE_ADMISSION.json --admission-sha256 ADMISSION_SHA256 \
      --route PRIVATE_ROUTE.json --route-sha256 ROUTE_SHA256 --approve-loopback-case

This commits a scoped immutable approval, creates or reads back deterministic
F04 route refs for each owner/policy and verifies the existing shared caps.
A partial route-configuration crash is recovered by exact readback at revision
1, not new route IDs or quota reset. The pre-existing Parser task is reserved
to the K18 mode. No HTTP dispatch happens on approve-case. The returned
case_id is the **coordination** UUID, and stand_case_id is the original
StandResearch case UUID.

## Bounded execution and owner checkpoints

Use the returned coordination UUID for the following commands. Stop the
default collector daemon before starting this optional coordinated process;
both share the exclusive stand worker lock. It releases the owner command lock
between polls and respects a SIGTERM/stop request before another tick.
Each approved run names one case and a finite poll budget; busy polls consume
that budget rather than spin. No automatic provider discovery or new owner plan.

    python -m ares_core.stand_coordination --root PRIVATE_ROOT --runtime VERIFIED_RUNTIME \
      status --case-id COORDINATION_UUID

    python -m ares_core.stand_coordination --root PRIVATE_ROOT --runtime VERIFIED_RUNTIME \
      run --case-id COORDINATION_UUID --max-ticks 16 --poll-seconds 5 --approve-loopback-run

The command tick --case-id ... --owner parser --approve-loopback-tick advances
one actual K18 activity explicitly. The host checks durable task/attempt/route
accounting on each invocation. A possible/unknown HTTP handoff remains
unresolved after a process restart; no repeat dispatch. Status provides the
real terminal candidate/evidence refs, owner phases, possible handoffs and F04
actual known usage. transport_admission_current verifies current exact scope,
route and approval pins; it is not a peer network-health probe. A changed F04
policy revision prevents further worker ticks and is never reset. Everything
remains owner-private.

At awaiting_owner_release, independently review the actual terminal result.
Prepare a private exact JSON document with case_id,owner,candidate_ref,evidence_refs
taken from scoped status, hash it, and explicitly publish:

    python -m ares_core.stand_coordination --root PRIVATE_ROOT --runtime VERIFIED_RUNTIME \
      publish --case-id COORDINATION_UUID --document PRIVATE_TERMINAL.json --sha256 APPROVED_SHA256 --approve

A separate explicit owner accept command takes private JSON
{case_id,owner,release_ref} with its own SHA-256 and --approve. Neither a
candidate nor a publication automatically accepts the release. The downstream
owner prepares the exact independent protected plan (format
ares.local.k18.owner-plan/1.0.0, see STAND_K18_PLANS.md), referencing only the
accepted exact upstream and approved catalog releases; call approve-stage
with the same --case-id --document --sha256 --approve shape. The host rechecks
the original retained input and exact required upstream capabilities. Continue
the bounded worker and separate owner publication/acceptance for Normalization
and Taxonomy. A missing/expired original or false requester expectation is a
real refusal.

After all three accepted releases, assemble takes private JSON
{case_id,releases:[...]} and a separate SHA-256/--approve. This invokes
actual F07 independent native validation but **does not activate**. Use the
existing explicit StandResearch activate and replay operations with the
original stand_case_id, expected prior/target bundle and operation UUIDs.
Subsequent known observations are processed by Rust without another model call.

## What is proven

The CLI test uses a real loopback HTTP server with finite scripted decisions
(not a real external LLM), the actual private native stand, F02/F03/F04,
K18/K06/K01/F07, immutable route and plan reconstruction between subprocess
invocations, and Rust gate/activation/replay. It verifies expected 20 actual
HTTP requests for the three-owner synthetic case, a repeat known event without
further calls, separate publication/release approval, exact admission conflict,
uncertain 503/no resend after worker restart, and idempotent recovery from
lost route provisioning receipt, and refusal after a shared F04 policy revision
changes. No external network or customer data. The
host is local and owner-scoped; it is not a distributed always-learning
service, an account-wide limiter, or an externally authorized provider.
