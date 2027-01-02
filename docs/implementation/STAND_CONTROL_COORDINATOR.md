# Single stand control coordinator (standalone composition)

The `stand_control` module owns the existing `.worker.lock` once for its
lifetime. It periodically opens the short stand owner lock, recovers bounded
durable first-intake attempts, consumes K06 failure receipts, and records the
observed supervisor state. It does not open a separate runtime/knowledge store,
create an alternative research engine, or change the ingestion/tombstone
contracts. A concurrent read-only status command can briefly hold the owner
lock; startup and subsequent polls retry rather than fail or bypass that lock.

The normal mode has no provider authority and needs no Temporal SDK or client.
Even an already approved synthetic supervisor policy does not cause automatic
model calls when `authorized_binding` is absent. A trusted synthetic test host
may explicitly pass the exact scope/source/operator/policy digest and a real
local Temporal client with its approved `ControlLimits`. The coordinator then
starts or wakes the single deterministic supervisor workflow/queue and runs
its worker under the same daemon lease. It never grants approval, changes
budgets, or invents a local fallback. Worker and collector share the existing
short owner lock; long-running child operations may defer collection until it
is released. Worker restart reopens the same durable workflow and outer claim.
When the workflow is terminal, collection continues, including recovery of new
first-intake attempts and K06 failures. If notifying or reading Temporal fails,
record a closed unavailable/reconciliation status and continue local collection
without another automatic effect dispatch. A deliberate restart is separately
controlled by the immutable local control binding and Temporal receipt history.

Optional NATS publishing requires an explicit local broker URL, a complete
`DeliveryPolicy`, and a positive owner-selected `publish_limit`. It uses the
existing exact scoped F02 wire outbox and JetStream publisher; internal ledger
rows are not published, never raw event bytes or model material. NATS is not a
new wake consumer or source of admission. Broker unavailability is recorded
without stopping local collection. Publication remains the existing ordered
receipt/ACK/retry contract. No broker or provider route exists by default.

`PollLimits` and `ControlLimits` are explicit, not inferred production capacity.
The per-run record contains counts of successful polls, recovered intake,
collected failure receipts and published/failed wire messages, the latest closed
supervisor/workflow/broker status and a run ID. It lives alongside F02 with a
content digest. `status` reports the latest recorded invocation separately from
current supervisor state; it never infers process liveness or probes a provider.
A clean stop requests worker shutdown and preserves durable state, including any
ambiguous claim. It does not cancel the Temporal workflow on the server.

The existing disposable Compose acceptance automatically discovers tests with
native Rust, exact SDK, local Temporal and JetStream. Focused tests cover:

- no-policy first-attempt recovery and K06 collection without any SDK;
- an approved policy still causes no provider calls in default mode, and a
  competing daemon is denied;
- an unavailable Temporal start is not retried as a new effect; collection
  proceeds independently;
- a real Temporal worker/coordinator restart on the exact approved policy,
  terminal three-owner learning with 20 scripted HTTP calls and native replay,
  followed by new independent intake/K06 collection without more model calls;
- actual scoped NATS outbox delivery compared with persisted envelopes, ACK and
  durable published-state readback, with protected raw/route/credential markers
  absent from broker messages.

This is the standalone local coordinator only. A persistent Temporal service,
private deployment launcher, actual authorized provider composition, NATS wake
consumer, and production throughput/availability are separate work. There is
no new default external egress or authority to learn from customer traffic.
