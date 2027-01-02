# Explicit prepared-runtime mode and durable protocol quarantine

Cold evaluation remains the default. The native stream and Python pool described
in [NATIVE_PREPARED_EVALUATOR_STREAM.md](NATIVE_PREPARED_EVALUATOR_STREAM.md)
and [NATIVE_PREPARED_EVALUATOR_ADAPTER.md](NATIVE_PREPARED_EVALUATOR_ADAPTER.md)
can now be selected by an explicit owner-approved private stand policy.
This is still an engineering pilot, not a production-throughput claim.

An approved stand policy is separate from the rule bundle activation policy.
It has exactly these fields:

```json
{
  "format": "ares.runtime.stream-policy/1",
  "scope": {"installation_id":"...","tenant_id":"...","environment_id":"..."},
  "source": "synthetic.audit",
  "operator_id": "...",
  "runtime_sha256": "...",
  "policy": {
    "max_cached_bundles": 2,
    "idle_ms": 30000,
    "request_ms": 3000,
    "shutdown_ms": 1000,
    "max_requests_per_child": 16
  }
}
```

The placeholders must be the exact existing stand scope/operator and verified
binary digest from the owner status. Values above only illustrate explicit
synthetic-test choices, not measured production settings. Time values and
caps are positive integers. The policy file must be owned and private (0600);
its exact SHA-256 is required. No model permission, rule publication, bundle
activation or external transport is implied.

Use a separately authorized private owner maintenance window, with the
existing ingress daemon not running. The CLI acquires the ingress lifetime
lock and exclusive owner lock; it refuses a live daemon rather than stopping
one. Never run this against a live deployment simply to try the feature.
Existing active native bundle and exact Rust executable are preconditions.

```sh
python3 -m ares_core.stand_runtime_stream --root "$D" --runtime "$R" enable \
  --policy "$PRIVATE_STREAM_POLICY" --policy-sha256 "$STREAM_POLICY_SHA" \
  --approve-prepared-stream
python3 -m ares_core.stand_runtime_stream --root "$D" --runtime "$R" status
```

Before enabling, an empty actual native stream round trip verifies the exact
already admitted active bundle and executable. No raw or attempt is used.
The owner then durably writes the closed config marker first (fsync,
atomic replace and directory fsync), before binding the same marker and
digest in F07 SQLite. Older supported launchers reject the extra config
field before opening F07. New normal opens reject missing or mismatched
DB binding, including a direct cold F07 attachment. If interrupted after
marker publication, repeat exactly the same owner command and file SHA to
repair the matching incomplete binding. A different policy is refused.
There is no implicit disable, downgrade, policy replacement or SQLite raw
reset. Host/Docker administrators and private filesystem remain trusted;
unsupported old code accessing DBs directly is not a supported migration.

After enable, the existing owner runtime, independent worker and private
ingress attach all verify the same durable marker and mode binding. The
synchronous ingress daemon owns one pool across batches; the owner worker
uses verified stream children for pending initial recovery. Neither can
implicitly call the cold evaluator on a stream-enabled attempt. Existing
native independent gate/admission remains the cold gate mechanism (not an
evaluation fallback). V1 and already explicitly configured V2 horizon/disk
delivery keep their existing acceptance, retention and transport semantics.

## Transport loss versus protocol/integrity fault

A child kill, timeout, incomplete transport or temporary artifact
unavailability leaves the already committed first intake attempt in
`received`, with its original exact pin. There is no in-call retry or cold
fallback. A later explicit delivery retry or independent stream-mode worker
can recover the same pin even if the owner has activated another bundle.
Per-poll recovery counts reflect previously committed rows before a later
transport failure; model dispatch is deferred for that poll.

A malformed/unsolicited/native-error response, pin/semantic mismatch or
other stream integrity failure conservatively pauses the scope/source. Under
the same F07 `BEGIN IMMEDIATE` transaction that selects and verifies the
pending attempt, the runtime inserts a digest-bound quarantine receipt
without completing the attempt or creating terminal failure feedback.
The transaction commits the pause before returning a closed busy/error
response. Any competing worker/replay sees it before evaluator invocation;
process, daemon or native child restart does not clear it. If quarantine
persistence itself fails, the transaction rolls back but existing durable
stream mode still prevents cold fallback.

The paused ingress returns HTTP 503 for new/current pending deliveries;
a previously terminal exact duplicate may still be acknowledged, and
existing V2 stale settlement retains its own terminal semantics. Unknown
failure collection and safe metadata observation can continue; approved
automatic model execution and supervised activation are deferred. Explicit
owner active-pointer changes do not clear quarantine, and a pending attempt
still references its original pin. Direct owner shadow evaluation checks
the same pause. Existing completed event results remain independently
verified and available under their retention policy.

Status/dashboard reports mode, quarantine receipt digest and closed reason,
not raw input or observation IDs. Only private F07 storage contains the
scope/pin/attempt identity required for diagnosis. The only supported clear
path is the explicit incident-bound recovery described below. Do not delete
records or edit the private mode marker as a workaround.

## Explicit operator recovery

Recovery must not automatically stop a running ingress or alter a service.
The owner first diagnoses and addresses the protocol/integrity failure locally,
and explicitly stops the ingress daemon before applying recovery. The command
requires both the ingress lifetime lease and the stand owner lock; it fails
closed if either is held. Restart ingress explicitly after success (a previous
poisoned pool is never reused). Vector/transport retry behavior is unchanged;
interruption during this maintenance window is subject to existing transport
limits, particularly UDP.

Read the current quarantine digest using the existing status command, then
retrieve an exact private approval binding:

```sh
python -m ares_core.stand_runtime_stream --root "$ROOT" status
umask 077
python -m ares_core.stand_runtime_stream --root "$ROOT" inspect-quarantine \
  --quarantine-digest "$QUARANTINE_DIGEST" > "$PRIVATE_APPROVAL"
```

This binding has no raw or fault observation ID. It binds scope/source/operator,
the current quarantine and mode digests, exact runtime binary/stream identity,
the original attempt pin and current active pin. Inspection is deliberately
not approval. Complete the private JSON object after investigation by adding:

- `operation_id`: a newly generated UUIDv4.
- `investigation_sha256`: SHA-256 of the owner's privately retained investigation
  evidence (an owner attestation, not automatic diagnosis or validation of the
  contents by this command).
- `decision`: exactly `resume_after_local_investigation`.

Keep the approval file owner-private and supply its exact bytes' SHA-256.
Do not place the investigation itself in the command, logs or repository.
Apply only after the owner has decided to resume:

```sh
python -m ares_core.stand_runtime_stream --root "$ROOT" recover \
  --approval "$PRIVATE_APPROVAL" --approval-sha256 "$APPROVAL_SHA256" \
  --approve-quarantine-recovery
```

Both admitted pins (if distinct) must pass a **fresh actual Rust independent
gate on their frozen control examples** and a fresh prepared-stream check
matching the complete cold control result. These are local admitted control
examples, never the pending traffic raw. The independently validated stream
result must bind its correct event/provenance and wire capacity. This is a
bounded preflight, not a proof that the original bad input will succeed or
that the root cause has been fixed. A failed gate, protocol mismatch, changed
pin/identity/quarantine, or pending-input integrity failure leaves quarantine
unchanged. No model calls, pin activation, traffic replay or new task is
introduced by the recovery command.

The final F07 transaction rechecks the exact quarantine/current pin and
original pending attempt, applies normal TTL expiry, writes a digest-bound
immutable history receipt and deletes only the exact active quarantine. A
failure rolls back both effects. The mode/policy marker is unchanged; old
cold launchers remain fenced, and cold traffic evaluation is never used.
Legacy quarantine records remain readable. New incident UUIDs distinguish
even a repeated same-attempt fault in the same second. Recovery history has
no automatic deletion; an exact approved repeat after a lost response returns
only a historical receipt (without rerunning controls), and a newer incident
requires new approval. No generic reset or stale-approval reuse is supported.

The safe result reports counts of verified controls/pins, receipt digest and
whether input was pending **at clear**. If the original intake was pending,
subsequent retry or independent recovery evaluates its original admitted pin;
an existing replay requires its owner to resume the same replay operation.
An already expired input stays lost with its original attempt/pin; clearing
infrastructure does not reconstruct it. A new protocol failure atomically
quarantines again, even if the same attempt triggered it.

## Acceptance

Actual locally compiled Rust tests cover cold default, denied owner
approval/mismatched SHA/identity/live ingress lock, marker-first crash and
exact repair, direct cold guard, actual warm V2 HTTP pool across requests,
hot pin switch plus killed child and independent old-pin stream recovery,
atomic quarantine preserving a received attempt across process restart,
no automatic dispatch/activation while paused, terminal exact duplicate
readback, pointer change not clearing quarantine, failure of quarantine
persistence and partial recovery counts. The exact predecessor launcher
was also executed locally and refused the marker-first incomplete mode.

These tests do not establish production EPS, parallel intake, cross-host
failover, LLM performance, or customer data authorization. The existing
exclusively serialized F07 writer/attempt contract still applies.
