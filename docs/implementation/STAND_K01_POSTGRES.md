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

## Persistent Compose K01 authority (opt-in)

Use a fresh private installation, before any research; existing installations
are not silently migrated. Native Linux rootful/unremapped Docker Engine 28+
and Compose v2 are required, as for the existing Vector pilot. The dedicated
K01 service never receives source traffic, and never modifies NATS, Vector,
the worker, or the native runtime pin. A separate local app role accesses K01;
the hot runtime, F02 and control state remain in their verified named volume.

```sh
D="$HOME/.ares-k01-pilot"
sh scripts/stand.sh init "$D"
sh scripts/stand.sh install "$D"
sh scripts/stand.sh operator "$D" init --demo-policy --source synthetic.audit
python3 scripts/stand-k01.py init "$D"
python3 scripts/stand-k01.py install "$D"
python3 scripts/stand-k01.py provision "$D" --approve-fresh-k01
python3 scripts/stand-k01.py status "$D"
```

The existing native sample preparation, admission and activation are separate
explicit operations. Use the existing Vector pilot unchanged if appropriate.
Starting the database does not trigger a model call, publication or learning.
Host `init` generates three different role credentials once; their 0444 bind
files are inside an owner-only 0700 directory and are readable by the intended
non-root container process. Keep the installation outside the repository and
build context, do not log/copy credentials, and trust only your Docker and
host administrators. The official PostgreSQL image uses its normal startup
process, a pinned digest plus exact local image ID, SCRAM auth, an internal
K01-only network, and no published port. Setup uses admin/migration credentials
only in a dedicated one-shot container; research mounts only app credentials.

`install` explicitly pulls/pins PostgreSQL and checks the existing operator
image. `provision` separately authorizes initial DB schema and role setup,
validates fresh/pending local state, and binds the exact remote identity.
Repeating an active provisioning request performs verified readback only.
An existing local SQLite registry, incompatible plans/cases, a missing
bound database volume, a different remote scope, published DB ports or
wrong image/mount/network fail closed. Setup checks effective table and column privileges (including grant options) before any ACL rewrite; unexpected rights on an interrupted installation are rejected. Research re-verifies exact grants, with UPDATE limited to the K01 head digest column. No reset or fallback.

```sh
python3 scripts/stand-k01.py research "$D" verify
python3 scripts/stand-k01.py start "$D"  # restart existing pinned DB only
python3 scripts/stand-k01.py status "$D"
```

The readback uses actual app credentials and verifies K01 schema, binding,
scope and publication high-water mark. Other approved `stand_research`
commands may be passed to `research "$D" ...`, using private documents
already inside `/var/lib/ares`. The process has no external route/Temporal
authorization or ambient provider credentials. Current collector remains
network-none; no persistent autonomous research worker is added here.
An explicit `python3 scripts/stand-k01.py stop "$D"` stops only K01,
preserving all volumes and all other services.

The `k01-postgres` job in existing stand-smoke.yml runs the actual pinned
PostgreSQL container, restricted app role, deliberately tampered column/grant-option refusal on a fresh synthetic DB, explicit three-domain publication
with independent Rust controls, replay and exact refs after DB restart.
Local verification used the same role SQL against an independent disposable
PostgreSQL 17.12 server, real Rust runtime and scripted local HTTP peer;
permission denials, publication and reopen passed. Launcher tests use a
scripted Docker CLI; the exact real Compose job must pass before claiming
deployment readiness.

The persistent backup/restore procedure is **not automated**. Owner must
explicitly quiesce all writes (including collector/research), take a coherent
PostgreSQL schema dump using the migration role and matching private
runtime-state snapshot, and validate both identities, exact release refs
and native pin after restore on an isolated fresh target before use.
No automatic stop, deletion, migration or restore is implemented.
A long-lived Temporal research worker and policy-authorized autonomous
dispatch require separate implementation and acceptance.
