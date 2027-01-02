# ASA 106023: experimental V2 corpus candidate

This standalone candidate is an owner-local engineering experiment, independently
written from the training partition only. It is not production activation,
a claim of independent model authoring, an MP SIEM rule, an SDK acceptance
receipt, or a recommendation to change the source timezone. Nothing registers
it automatically. The unchanged historical corpus benchmark and its split are
specified in [REAL_CORPUS_BENCHMARK](REAL_CORPUS_BENCHMARK.md).

The candidate is deliberately narrow: observerless TCP/UDP ASA 106023 decision
records with bounded complete component-graph consumption and exact delimiters.
It does not invent an observer, a hit count, or ICMP port semantics. It adds
`event.reported.syslog` and `security.firewall.acl-decision`, and reuses the
existing exact `network.transport-flow` module. Existing 106100 rules and
module-definition pins are preserved. Other forms remain unknown; a local
reported timestamp without independently approved source offset cannot complete.

## Locked experiment results (2027-01-02)

- Source SHA-256: `823ec96c105a66fd68f56e6eb57f4bb97eeb24c9326f839877bf3cd34d6cfbb3`.
- Original split salt fingerprint: `d2fc6b1ded0eb25f9774e3a9dfa6b6b7065e98bc5d34ff365185bef2c72dcaaa`.
- Actual compatible Rust binary, as identified in the corpus benchmark, passed
  15/15 combined independent synthetic controls. Actual native and reference
  evaluation agreed on 1,763/1,763 real rows, and same-observation native repeat
  agreed on 1,763/1,763. All 26 prior complete 106100 results were preserved,
  modulo the intentionally new RuleSet digest.
- Conditional `+00:00`: 929/1,763 complete (52.70%) versus 26/1,763 baseline;
  834 unknown. For 106023: 903/963 complete, partitioned into train 523/559,
  control 135/144, previously uninspected holdout 245/260. The other 770
  unidentified/out-of-scope family rows remain unknown.
- Unknown source offset: 929 timestamp normalization errors, 834 unknown, zero
  complete. The actual offset was not independently established.
- The frozen split was not rerolled and the candidate was not adjusted after
  reading control/holdout outputs. These are descriptive coverage counts;
  independent semantic labels are not available, so this is not measured
  precision, recall or independent accuracy.
- Local Rust subprocess batched throughput was approximately 486 rows/s (128
  rows per call), down from approximately 6,859 rows/s for the existing narrow
  parser benchmark. An independent reproduction through the saved runner also
  returned exactly 929 complete, 1,763/1,763 parity and repeat, and measured
  approximately 433 rows/s. Aggregate reproduction report SHA-256:
  `fbfc48a5a93be029bad36adb509f91173134d808eadf2e830cfbe77be6f1c40c`.
  These are not apples-to-apples measures of parser performance: the candidate
  emits many more complete events, with much larger serialized output.
  Synthetic parse-preview measurements isolated the graph preparation overhead;
  it is a separate engineering concern, not a production stream benchmark.
  Future tuning requires a separately preregistered synthetic
  performance suite and semantic parity; do not tune against the held-out corpus.

## Verification

```sh
ARES_RUNTIME_BIN=/owner-local/ares-runtime PYTHONPATH=src:tests \
  python -m unittest -v test_asa106023_candidate
```

The operator-local candidate benchmark runner requires the exact source and salt
fingerprints, the already-local authorized corpus objects, and verified native
artifact provenance. It runs the synthetic native gate before reading corpus
rows and emits aggregate counts only. No raw lines, individual results or
credentials go in the repository or artifacts; no external model is called:

```sh
PYTHONPATH=src python scripts/benchmark-asa106023-candidate.py \
  --corpus-repo /owner-local/pinned-corpus-repository \
  --salt-file /owner-private/preregistered-split-salt.bin \
  --expected-salt-sha256 d2fc6b1ded0eb25f9774e3a9dfa6b6b7065e98bc5d34ff365185bef2c72dcaaa \
  --expected-candidate-sha256 823ec96c105a66fd68f56e6eb57f4bb97eeb24c9326f839877bf3cd34d6cfbb3 \
  --runtime-bin /owner-local/ares-runtime \
  --runtime-manifest /owner-local/verified-native-build-manifest.json \
  --runtime-source-repo /owner-local/native-build-source-repository \
  > /owner-private/asa106023-candidate-aggregates.json
```

## Prepared graph runtime experiment

Synthetic measurements on the unchanged preceding runtime showed that graph
preparation is repeated even for early misses: the graph parser's `Program::new`
validates the static closure on every row. The proposed Rust change borrows
validated immutable parser definitions once per loaded bundle/preview, with a
fresh per-observation Meter; the cold path remains the gate/reference. No
source-specific index, pruning, lowered resource limit or changed trace is
introduced. Compiler/runtime acceptance must establish this before promotion.

Compare distinct verified old/new native binaries using only authored synthetic
controls, exact byte-output parity and gate identity. Record each batch size,
mode, output size and median/p95 time; the self-check is harness evidence, not
optimization evidence. The prepared binary must actually compile and pass all
native tests before a speedup is claimed.

```sh
PYTHONPATH=src python scripts/benchmark-prepared-runtime.py \
  --cold /owner-local/previous-verified-runtime \
  --prepared /owner-local/new-verified-runtime \
  --candidate-repo . --runs 3 --sizes 0,1,32,128,256 \
  > /owner-private/prepared-runtime-comparison.json
```
