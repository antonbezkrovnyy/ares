# Cisco parser-only replay rounds

This owner-local experiment is separate from the production pilot launcher.
It measures **actual Rust parser preview** independently of normalization
or taxonomy, with the same pinned runtime executable in every round. A
unique parser match is not evidence that every capture is semantically
correct; nothing here claims a normalized event, SIEM export or production
coverage.

## Exact input and split

`corpus_parser_rounds.read_cisco(local_legacy_checkout, source=..., salt=...,
authorize=True)` reads only the existing local Git object specified by the already-pinned
corpus benchmark and verifies its exact commit/blob/file identity and SHA-256. No download, legacy rule import, local customer-file search
or real corpus transmission is performed. Strict UTF-8/LF, bounded lines
and whole-file digest are required. The manifest includes physical records,
exact unique records/duplicates, byte count and deterministic grouped split
with exact-duplicate and prior-exposure constraints from the earlier corpus
benchmark. A private salt determines the split; only its fingerprint is
reported. No reseeding when a split lacks enough rows.

All physical lines are passed to actual native parser preview on every
measured round, in order, and duplicates must yield equal results. Report
counters distinguish physical and unique exact outcomes, train/control/holdout
and unknown families. ASA numeric message-code grouping is a coarse source
hint, not a learned parser family or semantic oracle. Missing/ambiguous code
is reported unclassified and cannot silently become an eligible family.

## Isolated training and candidate gate

`run_rounds` is an explicit trusted owner-local API, not an unrestricted
production CLI. It accepts a dedicated isolated v1 RuntimeStand, pinned
Corpus and caller-chosen max rounds, batch and training sample limits.
Actual provider dispatch is **not configured by the harness**. Current
learning hooks are allowed only for synthetic fixtures; the pinned real
Cisco corpus can be measured locally without learner hooks after explicit
authorization. Production Vector/V2 ingestion, live source operation and
customer data are not altered.

Only distinct unknown training rows from the highest unresolved eligible
ASA-code family enter the existing owner **synthetic fixture ingress**, which
commits an exact local fixture approval manifest before ordinary F07 intake
and K06 collection. Temporary one-row synthetic inputs are removed immediately.
Stable delivery IDs bind the exact corpus and active parser-overlay pin so
repeating the same generation is an exact intake duplicate. A proposal receives only the
bounded training examples and their durable observation references. No
control/holdout raw, candidate-negative oracle, or actual holdout results are
passed to it. Independent heldout negatives are owner-supplied (non-overlap
with training required); there is no inferred capture oracle.

The trusted parser lifecycle adapter returns a `Proposal` of the exact
append-only rules document (one new parser plus additive components, no
normalizer or taxonomy changes) and an opaque independently validated
candidate token. Before invoking its activation callback, the harness runs
actual Rust preview of the candidate across the entire corpus and the
owner negative controls. Every previously unique match must preserve its
exact parser, captures, state, paths and diagnostics. Other-family unknown
rows cannot turn into new matches, and owner negatives cannot change. A
proposal must add actual new training matches. A failing check stops
instead of tuning against the holdout. The trusted callback is responsible
for the separate owner-validated parser release/publication/gate and exact
CAS activation of the **parser-only overlay**, not the ordinary F07 bundle.
Supply the explicit ParserRound port (`active_parser_pin`,
`active_parser_rules`); ordinary F07 activation is refused even when the
candidate passes the preview gate. The original admitted runtime baseline
pin must stay unchanged. Subsequent synthetic F07 queue samples still bind
the retained baseline pin and do not claim parser-only resolution in normal
ingress. Afterward the harness verifies exact parser-overlay pin/rules and
a fresh measured round must reproduce the pre-activation native results
without changing the binary hash.

No candidate, zero observed progress, no eligible training family, or the
explicit max round budget stops the experiment. Remaining unknown,
ambiguous and parser-error counts stay visible; the only positive end
condition is an observed native unique match on every row (not accuracy or
semantic-chain completion). A malformed/ambiguous candidate or mismatch
fails closed. No synthetic result is substituted for a real corpus run.

The synthetic unit acceptance exercises actual native preview and existing F07
intake/K06 queue: 42 physical rows/41 exact unique, duplicate accounting,
two training references with stable repeat, negative rejection before
activation, and explicit refusal to activate the ordinary F07 pointer when the
separate parser-only port is absent.

The combined acceptance on the separate reviewed parser-only lifecycle
actually processes 82 synthetic physical rows through three measured rounds,
with two owner-validated parser releases and atomic overlay activations,
eight scripted F03 callbacks, four bounded synthetic F07/K06 training inputs,
and all 82 physical rows observing unique parser matches in the final round.
The holdout never enters the callbacks. The original full F07 pin and exact
Rust binary remain unchanged, and the same overlay is verified after closing
and reopening the stand. This is not a real Cisco corpus coverage measurement
or real provider result.

## Dual raw/synthetic corpus driver

`corpus_parser_dual` separates raw measurement/regression from synthetic
teaching. The real Cisco split is the identical grouped split across **all
ten previously pinned corpus files**; the other files are read in memory only
to preserve cross-file duplicate groups, never evaluated or ingested. ASA and
PIX message-code grouping is a coarse measurement classification.

`read_projected` requires the exact private projection manifest SHA and
explicit local approval. It verifies source object/hash and the full split,
rebuilds the existing allowlisted train-only synthetic projection deterministically
and checks every generated file/row against the returned manifest, including
absence of exact original-row collisions. Merely labelling a changed file
synthetic or recomputing its digest cannot authorize its content. Control or
holdout data is never projected. This is a local synthetic material approval,
not an external provider/egress approval.

`read_controls` independently requires a private file's exact SHA and
explicit owner approval. Its document has format
`ares.local.cisco-owner-parser-controls/1`, exact
`projection_sha256`, and a `families` mapping from projected family
to `validation` and `blind` owner-reviewed parser controls (each with
positive, boundary and negative cases and exact expected captures/paths).
Controls must not overlap any original corpus row or generated training row,
and expected positive shapes must match the selected family. The driver
does not generate expected capture values from observed parser outputs.

`run_dual_rounds` receives both verified inputs and the separate parser-only
overlay. It evaluates every original physical row on actual Rust in every
measured round. Only unresolved **train** shapes determine which approved
synthetic family is available; neither raw holdout nor its per-row result,
values, or original row mappings can enter the trusted proposal callback.
The callback gets only a bounded set of still-unknown synthetic fixtures
and their existing F07/K06 references. Independent local owner controls stay
inside the trusted lifecycle; the underlying scripted/model tool view must
not receive blind material. Full raw corpus regression (existing matches
exactly equal, no newly ambiguous/error outcomes), independent owner
control checks and new observed training matches are required before
the separate parser-only CAS. The full F07 pin never changes. If no approved
projected unknown remains or a candidate fails controls/progress, stop and
report rather than fabricating a normalized result.

A combined synthetic test exclusively uses authored, benign ASA/PIX-shaped
logs and independently generated synthetic projection. It runs three actual
native rounds over all 81 physical original-like synthetic rows, two
validated overlay activations, eight local scripted callbacks and exactly
four synthetic teaching intakes. It verifies no original material appears in
the callbacks and final 81 native unique matches; normal F07 remains
unchanged. This is not a real LLM run or claim of real corpus accuracy.
