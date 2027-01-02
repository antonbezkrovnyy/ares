# P3 — PostgreSQL lexical result, provisional publication and F07 cache

**Status:** implementation slice; actual PostgreSQL/native Rust acceptance passed with fake approved HTTPS; not production cutover and not semantic release.

Migration 008 adds immutable per-occurrence lexical candidate and PG provisional overlay/publication receipts, monotonic generation and durable export outbox. The P1 queue gains terminal `staged`. F02 task, K06 feedback/work, F04 admission/model effects and actual provider ledger (migration 007) stay in the same PG transaction domain.

## Candidate/result

`PostgreSQLLexicalCandidates.stage` verifies actual F03 SUCCEEDED, exact rule/candidate/validation references, independent native lexical recomputation and the owner witness for every displayed tool receipt. It requires the exact PG provider task/material/route binding, one matching immutable handoff digest for every settled F04 call, no pending F02 effects, and complete known accounting. Only rule, proof, digest refs, counts, finite tool statuses and safe handoff refs are persisted. No RAW, model response bodies or full tool observation values. Atomically writes candidate + terminal queue state; exact operation receipt readback works without renewing the material. The result is **lexical candidate only**, capture semantics and independent controls remain unverified.

`finish_non_success` records a known failed/cancelled or WAIT_INPUT outcome as terminal blocked only when observed F02 state, F04 receipts, pending effects and provider possible-handoff ledger agree. Otherwise records needs_reconcile without releasing admission capacity. A lease timeout is not proof of no effect. Unknowns require owner reconciliation; no automatic replay.

## Publication

`PostgreSQLProvisionalPublisher.publish` separately requires owner authorization. It reads still-retained exact F07 material from the staged receipt, sees actual current PG parser peers, re-runs native/reference lexical proof, unrelated/trailing structural negatives and baseline regressions. Reuses an existing exact parser only on matching captures and compatible schema/proof; otherwise reports conflict. A new overlay is compiled and verified outside SQL transaction, then atomically admitted by current-head CAS. Publication receipt is not F07 export/application and never grants semantic/K01 release, full event normalization or external knowledge exchange.

The PG overlay registry is authoritative; a new generation waits for prior cache export. `export` uses the durable pending outbox, verifies exact head/digest/binding and writes a private complete `pg-parser-overlay.json` atomically (fsync). A lost PG acknowledgement after file replacement is handled by exact readback. A later generation cannot be overwritten by an older exporter. Export marks `runtime_applied=false`: actual consumer evidence is separate.

F07-only ingress attaches to that full artifact cache once per connection/batch, verifies marker, monotonic generation, baseline pin, artifact digest and native acceptance. It alone updates its existing local preview projection; no PG connection, no new control process SQLite writer. Already pinned historical attempts retain their immutable artifact. An unknown baseline event with exact unique provisional preview is not sent again to Parser queue; downstream normalization/taxonomy and independent review remain separate. This still uses the pilot's local SQLite F07 delivery projection and existing parser-preview subprocess path: it is **not** the final high-throughput Rust data plane.

## Verification

Actual local isolated UTF-8 PostgreSQL 16.16 + psycopg 3.3.11 + actual built Rust, private loopback SCRAM, fake TLS response and no external socket/DNS in model path: P1/P2/P3 focused suite **8/8 PASS** in 8.918 s. Real F07 delivery → read-only failure metadata → PG K06/queue → actual lexical domain/F02/F04 and owner-approved fake HTTPS (five turns) → verified PG candidate/proof/trace → separately authorized PG publication → atomic cache → later actual Rust preview unique_match while full event remains unknown. Same-family later input not enqueued for Parser; old state.db business counts remained zero; new independent PG store reads exact candidate/export result. Test covers clean cancellation terminal blocked versus unresolved claim retained.

Run `compose.pg-occurrence-ci.yaml` defined in P2 docs including migration 007 and PostgreSQL live HTTPS composition; it discovers `test_postgres_occurrence*.py` and refuses skipped tests. All tests are synthetic, no customer log or real provider transport. Full existing-stand migration, independent semantic review, downstream agents, production cache invalidation/rollback, service lifecycle/load/fault acceptance remain separate work. Do not equate this slice or its test time to 10 EPS throughput readiness.
