# Owner-local real-corpus benchmark (experimental)

The harness `ares_core.corpus_benchmark` inventories a **pinned raw corpus** in
an explicitly supplied, already-materialized local repository object store.
It does not read or reuse legacy rules, legacy expected results, or provider
API configuration. It is not a production ingress path, customer authorization,
model-quality benchmark, or SIEM-vendor acceptance. No raw lines, parsed field
values, per-row digests, group memberships, or salt are written to the report.
The output contains aggregate counts and public source identity hashes only.

## Reproduction

Use the historical owner repository `antonbezkrovnyy/react-open-agent`, commit
`7e52eaaeb3da444666aa340cc1ec1df47d0bbebd`. The ten exact `test_data/` Git blobs
and independently verified file SHA-256 values are pinned in the benchmark.
Supply an already-local authorized copy with these objects; the harness
explicitly disallows lazy fetching and Git network protocols. Do not copy raw
corpus files into ARES, CI artifacts, shared traces, or any external model.

The split salt is an owner-local, stable, 16–256 byte file. Keep the same salt
and corpus pin for the same study; the report records only its fingerprint.
Do not select a new salt after looking at results. A fresh study needs an
independently preregistered split or genuinely new data.

```sh
PYTHONPATH=src python -m ares_core.corpus_benchmark \
  --corpus-repo /owner-local/pinned-corpus-repository \
  --salt-file /owner-private/preregistered-split-salt.bin \
  --runtime-bin /owner-local/ares-runtime \
  --runtime-manifest /owner-local/verified-native-build-manifest.json \
  --runtime-source-repo /owner-local/native-build-source-repository \
  > /owner-private/real-corpus-aggregates.json
```

Without the three optional runtime arguments, native is explicitly `not_run`.
The runtime manifest must identify the ARES repository, exact build commit,
Rust 1.85.1, Linux target, and actual executable SHA-256. The harness verifies
matching Git objects for `runtime/`, the normalization primitive catalog and
F05/F07 fixtures in the executing ARES checkout. The build workflow and
artifact provenance must be verified independently by the operator before
executing a binary. Native execution uses the isolated subprocess adapter,
not Python fallback. Run the synthetic-only harness controls with:

```sh
PYTHONPATH=src:tests python -m unittest -v test_corpus_benchmark
```

## Split and acceptance semantics

The unit of inventory is a nonempty strict UTF-8 physical LF line (maximum
4096 bytes). The corpus is byte-exact. Audit lines with a recognized local
`audit(epoch:serial)` identifier stay in one source-local group. Other records
are grouped by contiguous blocks of 4 (≤50 observations) or 16; this reduces
adjacent record leakage without guessing sessions. Exact duplicate bytes are
unioned across **all** sources and groups, and a group never straddles partitions.
The connected group gets a stable HMAC-SHA256 bucket with 60/20/20 target
train/control/holdout ratios. All groups containing the eight previously
examined Cisco source lines are forced into train. Actual ratios can deviate;
small sources missing a partition are explicitly inadequate for three-way
claims. Temporal or causal independence beyond these conservative grouping
rules is not proven. Multi-line audit event assembly is not implemented here.

Only the existing owner-authored ASA 106100 native profile is evaluated.
Other files are inventoried only: no empty fake bundle, external dispatch or
claim of measured RuntimeFlow `source.not_bootstrapped` without actual intake.
Evaluate the existing fixture across all source rows for descriptive coverage.
The source offset is **not known**. The Python reference separately measures
unknown offset (fail closed) and strictly conditional `+00:00`. Native compile
and gate are possible only for the conditional profile with seven independent
synthetic positive/boundary/negative examples, not untruthful UTC controls.
Every native result must agree with the Python reference in every field after
checking the native-only exact bundle binding; the native result is repeated
with the same observation IDs and must match exactly. Any mismatch fails the
run, not silently drops a row. This is deterministic evaluator replay, not
persistent queue delivery/research activation or a stream throughput test.

## Real multi-vendor benchmark roadmap

1. Freeze the corpus and split; choose Cisco (106100/106023), Palo Alto,
   Juniper, EDR/AV and one independent source family with adequate groups.
   Source labels from filenames are hypotheses until owner checks framing and
   true provenance. Hold small or partition-inadequate sources for more data.
2. Inspect **train only** for new V2 rule authoring, no legacy rules. Provide
   owner-defined timestamp/source context, capture contracts, data types,
   units, meanings, and explicit normalized-to-taxonomy mappings. Preserve
   unsupported forms as unknown and require distinct negative/boundary controls.
3. Independent reviewer labels control/holdout without candidate outputs:
   exact expected capture paths and lexemes, normalized typed values, class,
   module applicability and lineage, or explicit abstain with reason. Seal
   manifest identities before gate/candidate changes. No model or author sees
   raw holdout during authoring. If prior exposure cannot be disproven, label
   it regression data, not blind learning evidence.
4. Bootstrap exact owner bundle per source with F05/F07 positive/negative/
   boundary controls, run Python and actual Rust, then activate locally through
   RuntimeStand and its fixture_ingress with exact scope/source UUID and digest.
   Capture ACK/readback counts and actual outcomes, K06 feedback for real
   unknown, durable replay/known repeat with zero new model calls, no implicit
   source fallback or automatic approval. No full-stream retention.
5. Report per-source and per-family denominators and macro/micro totals. At
   each stage report unique matches, normalization success, taxonomy complete,
   unknown/ambiguous/error, exact capture/typed field/class/module accuracy
   against the fixed independent oracle, false complete among negative rows,
   complete precision/recall, correct abstention, deterministic parity/replay,
   and unexplained/lost records separately. Field-level metrics alone are not
   evidence of correct event semantics. Report throughput, p50/p95/p99 and
   memory in actual Rust stream tests separately from batched subprocess
   measurements, with batch size, warm/cold state and host identity. No blind
   accuracy or production-performance claim without the corresponding run.

## Measured baseline on 6728ffb (2027-01-02)

All ten source blobs and whole-file digests verified. 12,352 physical UTF-8
records, 12,317 exact unique; 35 duplicates, zero split crossings. 1,395
connected groups, 48 records forced to train by prior Cisco exposure. Cisco
split: 1,040 train, 291 control, 432 holdout. Four small files lack at least one
partition; no reroll. The other nine source files have no evaluated profile in
this harness.

Cisco 1,763 real rows: 30 visible ASA 106100 identifiers, 963 visible 106023,
770 other/unidentified by this narrow expression. Unknown offset: 26 valid
parse/normalization failures due to absent timestamp context, 1,737 no match,
0 complete. Conditional +00:00: 26 complete (all ASA 106100), 1,737 unknown;
4/30 106100 are unsupported forms, 963/963 106023 unknown. All 26 conditional
completions are in the forced training partition: **no independent holdout
proof for this fixture**. No real ground-truth oracle was supplied; the counts
are descriptive coverage, not accuracy or a claim that source UTC is correct.

A genuine successful GitHub native build (run 53282858557, source `0948fee0`,
artifact 18459791123, executable SHA-256
`35e1808c8a35fc4afc9fc39735e82ee488a9f9293b51d62c9d3894d42ec8eb20`)
was verified byte-for-byte; runtime, primitive catalog, F05/F07 fixture Git
objects are identical to the exact 6728ffb source. Its conditional gate passed
7/7 independent synthetic controls, actual native replay and Python parity
were 1,763/1,763; exact native bundle binding 26/26. Reference both scenarios
also replayed 1,763/1,763. Conditional reference measured 1,291 rows/s, actual
Rust batched subprocess (128 rows) 6,859 rows/s on this host; neither is a
production stream throughput claim. All corpus data remained local; external
LLM calls = 0. Next highest-value family is the 963-row Cisco 106023 group;
author independently only from train and validate unseen examples with a
separate frozen control/holdout oracle.
