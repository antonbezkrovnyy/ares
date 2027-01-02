# P2 — PostgreSQL control and read-only F07 bridge

**Статус:** реализован и проверен локальный P2 slice PostgreSQL + native Rust; не production deployment и не полный перенос живого worker. Исходная migration 005/P1 остаётся доступной как offline importer по manifest rowid; P2 использует собственную последовательность F07 failure journal и не смешивает оба cursor.

## Что реализовано

- Additive migration 006 colocates immutable installation/stream binding, F07 source cursor, explicit dispositions and claim→task binding in the existing F02 transaction domain. All control writes are PostgreSQL; old state.db stays unchanged.
- `postgres_control_binding.configure` requires explicit owner approval, an exclusive original stand lock and an empty local business/work journal. Old detached processes must be stopped before invocation. It writes a durable private `postgres-control.json` marker before committing the exact PG binding+queue. An interrupted or missing PG authority fails closed; old RuntimeStand and detached workers refuse the marker. It does not import historical jobs/candidates or overwrite/reinitialize any data. Existing previously learned/published/local work installations require the planned full importer.
- `postgres_f07_bridge.scan_once` reads only F07 runtime metadata through a WAL-aware SQLite `mode=ro` transaction (no immutable flag, no auxiliary file descriptors on open DB). PG commits K06 exact per-occurrence feedback, metadata-only queue and cursor/disposition atomically. Identical content under different delivery identity remains independent. Unknown retained attempt-one observations may enter queue; other/expired/retired inputs are recorded as dispositions (other-domain K06 feedback is retained but no task for it yet). Capacity prevents advancing beyond the blocked intact row. Gaps in the source journal are explicit `source_journal_gap` dispositions, not fabricated successful delivery.
- `postgres_occurrence_control.PostgreSQLOccurrenceControl` uses real K06 work, F02 task/ready, F04 Scheduler, immutable claim→task/plan binding and operation receipts. Admission retains exact executor, attempt and epoch. A historical receipt may be read back, but never substitutes for current claim/admission assertions at an effect boundary.
- `postgres_live_material.prepare_live_lexical` (trusted owner only) reconstructs the exact still-current PG claim and source manifest, verifies authorized F07 retained RAW digest/TTL, baseline native pin, current origin and absence of old local parser overlay; builds the actual `LiveLexicalResearchDomain` and true `TaskPlan`, persists only version refs/criteria to PG and can admit the actual lexical task. All domain material/journals remain in memory. `PreparedLexical.current()` rechecks material and pin, `.admit` uses F04. No provider route, authorization to transfer RAW, candidate publication or activation is created by this port.

## Explicit service profile, not yet rollout

`compose.stand-pg-control.yaml` adds a private PostgreSQL database, one-shot migration/app-role setup, fresh binding command and metadata-only scanner on the existing runtime-state **read-only mount**. No public ports, external egress, model credentials, admin access from scanner or automatic SQLite fallback. This does not start a full lexical worker. No intermediate deployment: owner must first accept the complete sequence including PG provider gate, candidate/result, publication, restart tests and full existing-stand migration. Current old services must not run together with this control profile. The F07 ingress still owns its runtime journal and bundles; it is not a production substitute for the target no-SQL-per-event Rust path. SQLite WAL sidecars must be available to a read-only mount while the F07 writer is active; a missing/unsafe journal fails closed, not immutable/stale data.

Role setup requires explicitly pinned PostgreSQL image and three independent 64-hex credentials in owner-only directory, bound as individual mode-0444 files (container uid provided by existing stand). Runtime app has no role/admin/DDL permissions. No credential strings in environment/argv or reports. The setup path itself must be acceptance-tested with restricted roles; the main functional acceptance below used a disposable test-server owner role.

## Verification

Run the new focused real integration profile, entirely synthetic/no network model:

```sh
# Disposable test password only. Do not target a working installation.
export ARES_PG_OCCURRENCE_TEST_PASSWORD=$(openssl rand -hex 24)
docker compose -f compose.pg-occurrence-ci.yaml up --build --abort-on-container-exit --exit-code-from test
# Stop/remove this explicitly disposable test project only.
docker compose -f compose.pg-occurrence-ci.yaml down
unset ARES_PG_OCCURRENCE_TEST_PASSWORD
```

Actual independent run: PostgreSQL 16.16, psycopg 3.3.11, real built Rust executable, isolated local SCRAM loopback, no provider egress. P1 + P2 test modules **6/6 PASS** (2.188 s): concurrent claims, CAS/expiry/readback, native F07 ingestion and duplicate-content identity, PG cursor/capacity, old owner guard, wrong PG binding refusal, actual lexical task preparation/admission and actual F04 known-effect readback via separate PG store (one offline fake callback). Local old business tables remained empty. This test is not a 10 EPS workload test, not migration of a populated VPS and not evidence that the full stack has been switched.

Remaining: real PG provider gate, task-worker execution and result/proof/trace ownership; durable candidate and independent publication/activation, recovery/journals for unknown effects; full historical import; hot Rust runtime/ingress refactoring; restricted role + Compose lifecycle, soak/throughput and failure acceptance.
