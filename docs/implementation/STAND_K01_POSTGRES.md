# Opt-in PostgreSQL K01 for a new stand

Existing stands retain local SQLite by default. This option changes **only**
the authority storing K01 candidates, evidence, immutable releases, exact
version/dependency graph and history. F02/F04/K06, Rust input/pin/output,
private plans and approvals remain in original runtime-state and are still
necessary. It is not complete PostgreSQL-backed ARES or auto-learning.
Existing local knowledge.db, sidecars, research case/approval/job state reject
switching; no import, migration from SQLite, reset, or fallback is implemented.
Use a fresh private installation and dedicated DB schema.

1. Install the same source with `[postgres]`. Separate migration and app
   roles. Provision the schema with explicit migration role through a private
   environment only, never a command-line DSN.

```sh
# Set ARES_K01_MIGRATION_DSN securely in this shell, without logging its value.
python -c 'import os; from ares_core.knowledge_registry import migrate_knowledge_postgres; migrate_knowledge_postgres(os.environ["ARES_K01_MIGRATION_DSN"],schema="ares_knowledge")'
unset ARES_K01_MIGRATION_DSN
```

Migration 001 remains unchanged; additive 002 creates isolated K01 stand
binding table. Verify the migration checksum registry. App role gets USAGE,
required prior K01 DML privileges, SELECT on k01_migrations and SELECT/INSERT
only on k01_stand_binding; no UPDATE/DELETE/DDL for binding. Configure PostgreSQL
privately, no exposed database port, trusted service credentials, TLS where
connecting beyond an isolated trusted local network. Connection timeout and
other resource policy are explicit to installation.

2. After actual RuntimeStand initialization but before any research command,
   set `ARES_STAND_K01_POSTGRES_DSN` to a private app DSN via protected
   environment (not a stand.env third line, never in the command line,
   repository, trace, model material). With exact verified Rust available:

```sh
python -m ares_core.stand_research --root "$D" configure-knowledge-postgres --schema ares_knowledge
```

The command records a pending local binding before remote database identity
commit, verifies an exact immutable scoped marker and then activates.
Interrupted pending can resume only through the same explicit configuration,
before any material. A missing/mispointed PG, mismatched schema or empty
replacement fails closed. Repeating active configuration is readback, not a
new identity. No training signal, release or activation is caused. Once active
each research command must use the same schema and verified app DSN. Worker
collector remains network-none; do not inject the DSN into it. Dedicated
research process only.

3. Existing research, assemble, activate and replay paths remain explicit
   operator actions. PostgreSQL K01 does not remove independent owner inputs or
   gates. For backups, cooperatively quiesce research, take a consistent PG
   snapshot including K01 binding plus exact local runtime/state.db/plans/bundles,
   restore together on an isolated private test installation and verify identities,
   release refs and pins before reopening. Do not copy DB files or reinitialize
   active installations. There is no automated backup/migration yet.

4. Actual local proof on a disposable PostgreSQL 17.12 server with Rust and
   the local scripted HTTP peer: 6/6 test_stand_knowledge_postgres tests,
   including complete explicit three-domain release, PG reads on reopen, exact
   replay and known follow-up without extra model calls; actual v1→v2 migration
   preserves prior evidence; wrong replacement/no DSN fail closed. No external
   model, customer data or product import. The existing Compose CI also runs
   these tests without skips when its disposable PostgreSQL service is present.
   Test role is a disposable database owner; the restricted deployment grants
   and persistent Compose are separate acceptance steps.

This first slice is a local CLI integration. PostgreSQL-backed Compose, a
long-lived Temporal research worker, policy-authorized automatic dispatch and
a durable runtime/knowledge backup plan still require separate implementation
and acceptance.
