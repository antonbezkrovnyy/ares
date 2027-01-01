# K18 — bounded, same-origin coordinated research

This increment coordinates actual F02 tasks, F03 owner engines, F04 admission
and accounting, K06 origin/membership and K01 independent release gates. It is
a **local synthetic reference** using the actual ActivityBackend and finite
ResearchScriptProvider, not a production provider, a multi-agent LLM
benchmark, a Temporal server test, or a Rust activation proof.

## Authority and lifecycle

1. A K06 controller with owner role opens one durable coordination case per
   exact persisted unknown-format feedback ref. Explicit case policy approves
   a synthetic observation, deadline, shared currency and budget, and the
   three exact preconfigured owner-domain route revisions. Independent caps
   sum to no more than case caps; all three routes must share provider, tenant
   and payer buckets, and use the same local synthetic script transport.
2. Parser, Normalization and Taxonomy each require a distinct K01 domain
   owner and explicit live policy approval of the exact F03 plan and worker
   binding. The coordinator creates/reuses a same-origin K06 task per
   domain. There is no generic multi-domain model credential.
3. An actual F02 ActivityBackend admits and ticks each stage using F03's
   native domain tools. Durable operation IDs bind task/attempt/checkpoint
   revision. A lost/claimed tick is uncertain, not permission to retry,
   even if F03 reached terminal success before the activity completion receipt.
   Existing valid catalog artifacts can be reused through the ordinary F03
   owner path; no shortcut from identity to applicability.
4. Every stage must succeed, produce evidence and have fully accounted
   effects. An independently authorized publisher then uses its ordinary K01
   path; the coordinator **cannot publish**. The stage's owner explicitly
   accepts a read-back exact published rule, gate and immutable terminal
   candidate. Full dependency heads must still match; stale closure blocks
   progress. Approval of a downstream stage pins its predecessor in its own
   owner inputs, checks typed capabilities from the actual native rule, then
   creates/closes an existing K06 directed requirement using a
   requester-owned readback recheck. An approved stage interrupted between
   READY and dependency creation/recheck cannot run: exact SATISFIED
   requirement and the requester's matched recheck receipt are mandatory.
   A new capability deficit stops with
   `coordination.typed_requirement_needed`; it requires the separate
   explicit typed-neighbor workflow, not implicit approval by this
   coordinator.
5. All three independent accepted releases produce
   `owner_releases_bound`; this is **not** assembly, activation or replay.
   Subsequent K06 assembly/Rust controls remain outside this authority.

The private SQLite coordination journal persists exact pins and approvals
rather than prompt, observation bytes, candidate contents, or answer keys.
F02/F04/K01 remain authoritative for their receipts. Reopening the journal
does not grant new authority; live approvals, route revisions and immutable
readbacks are rechecked. Unknown/open charges and unresolved claimed ticks
leave confirmed total cost null while retaining the known settled subtotal.
Accounting counts F04 ledger rows (not provider HTTP invocations), held
reservations and known settled tokens/cost; a release may represent
nondispatch. No automatic model retry, fallback route, publication or runtime
activation is provided.

## Local API

Use `CoordinationJournal` with an owner-only file, and `ResearchCoordinator`
with a K06 controller, LocalWorkflow, ResearchMaterial, K01 reader, local
script provider and three explicit case/stage/release authorization
callbacks. Call `create_case`, `prepare_stage` and bounded `step`; after
independent publication call `accept_release`. `status` performs exact
readback; it does not submit work. The synthetic integration fixture in
`tests/test_coordinated_research.py` is the executable reference.
