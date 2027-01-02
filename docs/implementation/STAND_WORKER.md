# Persistent local stand worker (first opt-in slice)

The existing local stand has a deterministic Rust event path, bounded retention,
durable K06 failure journal, F02 tasks, F03 owner research, F04 model accounting,
and explicit independent K01/F07 publication, assembly, activation and replay.
This worker is a persistent supervisor of those same ports, **not another
research engine or generic autonomous publisher**.

## Default: collect actual unknowns, no network dispatch

The default worker first resumes retained, durable first intake attempts that
were accepted but not processed before a restart. It runs only the exact persisted
first-attempt pin, in the same transaction as selection, and does not create or
resume an explicit owner replay. Expired or evicted RAW is not reconstructed.
The worker then polls RuntimeStand.collect on the exact configured source,
including that existing owner-local TTL retention sweep (not a read-only
operation),
in bounded pages (1–128 initial attempts and at most the same number of receipts per poll), commits the existing K06 cursor and
feedback identities, then releases the stand lock. Unknown events without owner
plans remain awaiting_plan; no fake runnable task, known format or model call.
Poll interval is at least one second; no busy-wait. Known Rust processing works
without a model. The worker neither performs ingress nor automatically publishes
broker outbox events.

On the host with the verified runtime:

```sh
python -m ares_core.stand_worker --root /absolute/private/stand-root --runtime /absolute/verified/ares-runtime run --poll-seconds 5 --collect-limit 32
```

Foreground persistent daemon, Ctrl-C/SIGTERM stops starting work and allows its
current bounded operation to finish; no unknown effect cancellation/retry.
Use --cycles N for a finite smoke test. A busy initial stand identity read
can be retried at the configured poll interval with an explicit
`--startup-attempts N` budget (default 1, e.g. 5 at a five-second interval).
No actual work or run identity is started until the stand is opened. One distinct owner-local exclusive
worker lock prevents competing daemons; each poll uses the existing stand lock
and state store. The durable run record contains exact scope/source, run and
heartbeat time, bounded poll/job counts, recorded recovered first attempts
and last recorded status. The recovery count is only what this run recorded
after completed polls, not global accepted or processed events. A held worker
lock or recorded running status is not a live health measurement. After a crash
the next exclusive daemon marks the previous recorded run interrupted.

```sh
python -m ares_core.stand_worker --root /absolute/private/stand-root status
```

The read-only dashboard adds actual worker lock/last-recorded tick, approved job
states, current owner release and K06 resolution metadata. Worker handoff is
historical and distinct from current case progress. No route secrets, private
teaching material or raw records are exposed. Busy stand locks may temporarily
prevent observation; no administrative read bypasses that fence.

## Existing Compose stand on a remote Linux server

After explicitly updating/rebuilding the existing operator image from the
approved source, keep the same original private installation and Compose
project/volume. Never reinitialize or delete a volume. Example for the existing
private installation /var/lib/ares-demo:

```sh
project="$(sed -n '1s/^ARES_STAND_PROJECT=//p' /var/lib/ares-demo/stand.env)"
printf '%s\n' "$project" | grep -Eq '^ares-stand-[0-9a-f]{16}$' || exit 1
export COMPOSE_PROJECT_NAME="$project"
docker compose --project-name "$project" --env-file /var/lib/ares-demo/stand.env -f compose.stand.yaml -f compose.stand-worker.yaml --profile worker up -d --no-deps --pull never --no-build worker
```

The optional overlay uses the existing Compose-built operator image, existing
private runtime-state volume (write access is necessary to commit actual K06/F02
state), non-root UID, read-only root filesystem, dropped capabilities, no ports,
network_mode none and no model/broker credentials. It is collector-only, not
always-learning automation. It does not alter the existing NATS service.
Explicit startup after reboot/restart is required; no automatic image pulls or
provider setup.

```sh
docker compose --project-name "$project" --env-file /var/lib/ares-demo/stand.env -f compose.stand.yaml -f compose.stand-worker.yaml --profile worker exec -T worker python -m ares_core.stand_worker --root /var/lib/ares status
docker compose --project-name "$project" --env-file /var/lib/ares-demo/stand.env -f compose.stand.yaml -f compose.stand-worker.yaml --profile worker stop worker
```

The existing authenticated dashboard can show the same worker metadata.
If busy, wait for the next poll. Do not expose ports or Docker socket to
worker/dashboard. The overlay selects the existing project operator image via
its verified COMPOSE_PROJECT_NAME rather than an unrelated ambient
ARES_STAND_PROJECT. This overlay does not provision a model peer.

## Separate owner approval for a bounded Parser research run

This first adapter reuses the actual trusted StandResearch prepare/run and
one-shot F02/F03/F04 workflow. It is not a generic live three-domain pipeline.

1. Unknown must originate in an explicitly approved synthetic fixture ingress
   manifest. The owner prepares the case with its approved protected teaching,
   adaptive/blind controls and full F07 suite, authorizing synthetic model
   material. Existing K06/F02 binds the actual Parser task. No customer or
   noncustomer-local-fixture RAW is relabelled synthetic.
2. Independently review a StandResearch route document (mode 0600, exact original
   SHA-256, contains bounded route config/admission, not the actual credential).
   Persistent worker accepts only explicitly approved HTTP literal loopback
   customer-local route, no HTTPS/arbitrary hosts. Original synthetic manifest
   digest is rechecked before handoff. A local peer is outside the application's
   control; use only a trusted owner-approved peer.
3. Explicitly enqueue the prepared case with exact operation ID and expiration.
   Immutable approval binds scope/source/operator, case/task, previous pin,
   plan/suite, route digest/original file hash, synthetic manifest and admitted
   timeout/call limits. Private route bytes are retained once. Enqueue does not
   run a model or publish a release.

```sh
python -m ares_core.stand_worker --root PRIVATE_STAND_ROOT enqueue --case-id PREPARED_CASE_UUID --route PRIVATE_APPROVED_ROUTE_JSON --route-sha256 APPROVED_SHA256 --expires-at-epoch APPROVED_UNIX_DEADLINE --operation-id NEW_UUID --approve-loopback-run
```

For this mode the owner supplies the configured environment-only credential and
explicitly starts a separate bounded process on the host with the approved
local peer:

```sh
python -m ares_core.stand_worker --root PRIVATE_STAND_ROOT run --enable-loopback-provider --max-approved-jobs 1 --poll-seconds 5
```

Claim at most one eligible approved job per poll and only the explicit process
maximum; original F04 per-job/provider budget remains authoritative. After
reaching the bound it still collects, but will not start another model run.
The daemon shares one in-memory sliding RPM window for all approved jobs at
each exact loopback provider origin (host/port); changed paths/models or a
later looser plan do not reset that window. The strictest seen approved RPM
is retained within the daemon. It is deliberately process-local, not a
restart-persistent or account-wide rate limit; every case still has its own
admitted deadline and F04 budget. Default network-none Docker service does
not use this flag. No provider
provisioning or external route. A supervisor of explicit loopback mode must
allow the admitted bounded case duration for graceful termination.

## Recovery and owner gates

The worker commits its scoped claim/lease and increments durable run job count
before invoking the actual StandResearch run. It refreshes wall time after
preflight and after claim; if the full approved case window no longer fits,
the job expires without a run or model intent. The original absolute owner
approval deadline also bounds K05's case clock and actual HTTP handoff, in
addition to the monotonic case duration. StandResearch records one-shot
durable intent before any possible provider request. Failed or uncertain calls
remain real F02/F04 states. An expired claim returns to queue only if no durable
run intent, exact F02 task never started an attempt, no ledger calls and no
pending effects. A separately initiated owner run, even on the same route, cannot satisfy the
queued worker approval without the exact recorded route digest, absolute approval
deadline and verified synthetic origin manifest. An older unresolved receipt
without those proofs fails closed. The actual case
progress remains visible, but the job needs reconciliation. Otherwise
observe and fence needs_reconcile; never automatically resubmit, reset budget, create another task, or fallback.
A terminal candidate awaits owner publication; known non-successful task needs
review; invalid/expired approval refuses. Idempotent approval readback neither
creates a second job nor extends its lease.

Even after valid candidate, the owner explicitly performs existing independent
publication, Normalization/Taxonomy descendants, full native assembly/gate,
CAS activation and same-observation replay. This worker has no authority to
publish, activate or replay. Active native knowledge can then process repeat
observations without a model. Existing K18 coordinated sessions require actual
bound owner-domain objects and stage approvals. Reconstructing a persistent
approved three-owner host is a separate next step, not an arbitrary domain
factory or implicit auto-publish policy.

## Verification

Actual local Rust-backed stand tests cover default collection, unknowns awaiting
plans, exact approval/lease and synthetic provenance, real local scripted HTTP
peer with actual F02/F03/F04 accounting and terminal candidate, separately
explicit independent three-owner release/assembly/native replay and known
repeat, actual ambiguous transport no retry after restart, expired proven no
intent recovery versus started intent, exclusive daemon lock and graceful
SIGTERM. No live LLM or external service was called. The Compose overlay is
a user-operated Linux Docker deployment design; no local Docker/VPS deployment
was performed for this slice.
