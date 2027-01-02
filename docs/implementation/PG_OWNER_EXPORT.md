# Owner-local PostgreSQL knowledge export

The export reads an existing immutable PG installation binding and a read-only
MVCC snapshot. It does not open F07 raw DB, local SQLite business state, provider
material, model contexts, or K01 evidence bodies. Live F02 writers can commit
while the export snapshot is open. Intake/egress approval expiry does not remove
owner access to already persisted rule authority.

The manifest is written last, with content-addressed JSON objects and exact
byte SHA-256. Every file requires the owner's private directory and is mode
0600; no overwrite, remote upload, Exchange publication, import, full runtime
activation or normalization/taxonomy promotion is performed.

PG objects include the current parser-preview overlay rules and native artifact,
provisional parser references, optional staged candidate rules, exact candidate
and publication receipt digests, and closed lexical proof summaries. A stage
label identifies staged, provisional published, reused or blocked candidates,
not capture semantics or independent controls. Cache export state is recorded,
but runtime application is not probed.
Provisional normalization and taxonomy drafts are separate objects with exact
upstream rule refs, draft request/execution receipt digests and closed proof
fields. A shape-valid `taxonomy_proposed_unverified` object is not executable
or semantically accepted. The export includes every immutable P7 chain generation
reference (with exact draft/reviewer and artifact digests), and the latest full
provisional chain cache artifact. Earlier generation artifact bodies are omitted.
No observed capture map, normalized/classified values or original event is copied.
Draft dictionaries may contain deliberately authored mapping literals from
observations; these remain owner-local code, not anonymous/distributable data.

Optional `--include-k01` exports the exact bound K01 release snapshot: released
typed rule bodies across domains and metadata references for other assets.
Generic asset bodies and evidence bodies are intentionally omitted, so this is
not a complete K01 restore/dependency package. Authored rule literals are real
knowledge and may contain source-specific tokens: keep the files owner-local
and review before any distribution. The export does not assert XP compatibility.
The existing complete-chain XP exporter requires approved normalization/mapping,
independent controls and official SDK verification; a provisional parser alone
does not meet that contract.

Include the normal stand and `compose.stand-pg-control.yaml` files, then
`compose.stand-pg-export.yaml` with profile `pg-export`. For K01 add the normal
K01 profile plus `compose.stand-pg-export-k01.yaml`. Existing private output dir
must be UID 65532, mode 0700, mounted as `ARES_PG_EXPORT_DIR`. The one-shot
service has no published ports or provider network.

Example owner command (run with existing verified Compose project/environment):

```sh
docker compose --profile pg-export run --rm --no-deps -T pg-live-export \
  --output-dir /run/ares-export --approve-local-export \
  --max-candidates 1000 --max-k01-releases 1000 --max-total-bytes 67108864
```

Limits are explicit owner output budgets, not parser/runtime caps. If a budget
is too small the export fails before writing files; no silent truncation.
`--max-candidates` bounds candidate bodies, each derived draft lane, and immutable chain generation references separately. `--overlay-only` omits staged parser and derived draft bodies, retaining current parser/chain preview artifacts and chain generation refs; `--include-k01` enables K01.
A return receipt identifies the manifest filename/SHA and object count. Files
are stored for owner inspection, not printed or sent to external endpoints.
