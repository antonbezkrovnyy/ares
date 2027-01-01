# Owner-local read-only stand snapshot

`python -m ares_core.runtime_stand --root <private-root> observe [--format prometheus]`
reads the configured source/scope under the stand owner lock. No RuntimeStand
open, provisioning, TTL sweep, network, worker refresh or Rust probe.
Immutable SQLite is used ONLY for a checkpointed closed store: nonempty WAL
or hot journal fails `observe.uncheckpointed_state` without recovery or
stale data. No auxiliary WAL/shm creation on clean observation. DBs unchanged.

Runtime counts unique accepted observations and duplicates, latest outcome,
attempts/replay, first attempt elapsed time, recorded pending vs currently
processable by TTL, physically retained vs unswept expired and recoverable
bytes, current complete interpretations and confirmed local output coverage.
Refused intake not persisted so unknown, no fake zero. Feedback exact failure
journal cursor counts and occurrence state. Control scope-wide actual latest
tasks/domain/state, closed waiting/failure reasons, requirements/effects
(including unknown), operation/inbox receipt counts and wire/internal outbox.
F04 not-provisioned vs measured zero, known settled token/cost lower bounds,
outstanding reservations/unsettled states, actual total null while unsettled;
exact decimal by payer/currency. Active bundle metadata hashes and exact
admission gate categories, frozen suite row presence, executable digest.
Local metadata consistency is NOT live health, suite reexecution, external
broker delivery, product acceptance or distributed readiness. JSON includes
owner scope and exact active bundle metadata; Prometheus uses only finite
state/domain/reason/route labels, no IDs or source/private values, no amounts
mixed across currencies, unknown metrics omitted. This is text output, no
new public service; live scraper requires a future storage transaction port.

Recovered after executor reset from previously tested implementation.
Reconstructed actual Rust/F02/F04 tests verify immutable DB bytes, no RAW
payloads, foreign-scope isolation, known/unsettled ledger and late receipt,
real WAL refusal, active hash mismatch, CLI.
