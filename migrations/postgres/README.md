# PostgreSQL F02/F04 migrations

Canonical numbered SQL is packaged in
[`src/ares_core/postgres_migrations/`](../../src/ares_core/postgres_migrations/)
so the installed Python adapter and source checkout use the same migration bytes.
Run the migrations via `python -m ares_core.postgres migrate --schema ares_f02`.
The command reads `ARES_POSTGRES_DSN` and records the version/checksum in
`f02_migrations`, under the same component transaction lock as F02/F04 writes.
Do not modify a released migration; append a new version in the adapter manifest.
See [POSTGRES.md](../../docs/implementation/POSTGRES.md).
