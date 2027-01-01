# A73 — Native candidate selection experiment (not deployed)

This is an explicitly test-only Rust implementation of the conservative
candidate proofs from the previous Python experiment. The ordinary runtime CLI
and bundle admission still execute every source parser; no IR extension or
activation policy grants index authority. The existing 32-rule F05/IR limit
is unchanged. Larger synthetic arrays in this benchmark are standalone,
individually shape-validated borrowed parser snapshots, not admitted bundles.

## Native implementation

- Compile a source partition and exact borrowed parser snapshot. Immutable
  Rust references prevent using the index against a substituted or mutated
  parser array or component closure.
- Anchored UTF-8 prefix trie; Aho–Corasick over one longest mandatory literal
  per proven legacy parser; decoded strict JSON discriminator pin. The
  optional hybrid chooses prefix when available. Graph and otherwise
  unprovable candidates always remain. Conditions denote possible matches,
  never precedence or a winner.
- Aho failure-output links retain all overlapping literals, without copying
  output lists into every failure descendant. Each terminal list is visited
  at most once per observation; repeated matches cannot multiply emitted
  candidate work. Candidate bitsets deduplicate and return positions in the
  original source order. Per-rule byte errors are added by ordered threshold
  lookup irrespective of missing mandatory literals.
- Source-level capacity exhaustion in explicit pattern/state/pin budgets
  atomically degrades to full scan. Oversize index scan uses full scan.
  Original input identity, global input bounds and original JSON-only source
  diagnostic are evaluated independently of pruning.
- Index and full scan use the same strict decoder and complete native evaluator.
  A match, ambiguity, failed capture, graph/resource error and full diagnostic
  result must equal authoritative exhaustive execution; no approximate path.

## Commands and verification

    cargo test --locked --manifest-path runtime/Cargo.toml
    cargo test --release --locked --manifest-path runtime/Cargo.toml candidate_index::benchmark_native_candidate_index -- --ignored --nocapture --test-threads=1

The first actual debug compile on Rust 1.85.1 passed 21/21 native tests:
7 candidate groups plus 14 existing native tests. Frozen KV/template/JSON/
multimodule/graph controls and larger synthetic arrays compared the entire
preview result object with the exhaustive evaluator. The final optimized Rust 1.85.1 / Cargo 1.85.1 locked release run
also passed 21/21 tests including a rehashed, shape-valid 33-rule IR preview
rejected by the deployed loader, atomic cross-source index-capacity fallback
and exact full result parity. The explicit ignored benchmark was then run
and passed separately (1/1).

The ignored benchmark deliberately requires a release build. It generates
256 deterministic synthetic observations per population and compares exact
reference output outside the timing loops. It reports three paired rounds of:
- complete native evaluator path (strict JSON decoding, candidate attempts,
  result object construction), using the same cached source partition in
  exhaustive and indexed modes;
- selection-only path with predecoded JSON (excludes decoder and evaluator);
- build time, evaluated candidate counts, index state/pattern/pin counts and
  outcome histogram.

Population sizes: varied 32/128/512/2048, dense overlap 32/512/2048, and mixed
graph 32. Above 32 is **benchmark-only**, under the explicit experiment
limits; there is no arbitrary expansion of deployed bundle capacity.
No customer log, external model, network data plane, or EPS extrapolation.

## Actual release-mode results

One local x86_64 shared execution host, Rust 1.85.1, Cargo 1.85.1, locked
release build, 256 records per scenario, three paired rounds per strategy.
Each of 8 populations × 3 modes exactly matched full reference output in
the untimed comparisons; all timed outcome histograms and evaluated counts
were checked. Sixteen oversize inputs per varied population stop at global
preflight, before candidate evaluation. Dense overlap has 224 ambiguous
and 32 unknown records; the index correctly does not prune the overlapping
matching candidates.

### Full parser evaluations

| Population | Full | Trie | Aho | Hybrid |
| --- | ---: | ---: | ---: | ---: |
| Varied 32 | 7,680 | 3,952 | 208 | 208 |
| Varied 128 (standalone) | 30,720 | 15,472 | 208 | 208 |
| Varied 512 (standalone) | 122,880 | 61,552 | 208 | 208 |
| Varied 2048 (standalone) | 491,520 | 245,872 | 208 | 208 |
| Mixed graph 32 | 8,192 | 4,445 | 448 | 448 |
| Dense overlap 32 | 8,192 | 7,168 | 7,168 | 7,168 |
| Dense overlap 512 (standalone) | 131,072 | 114,688 | 114,688 | 114,688 |
| Dense overlap 2048 (standalone) | 524,288 | 458,752 | 458,752 | 458,752 |

Aho/hybrid reduce attempts by 97.29% in the current 32-rule varied set and
94.53% in the mixed graph set. The 99.96% reduction in the independent
2048-rule varied experiment is not evidence that the existing IR permits
that population. Dense overlap reduces attempts only on its 32 unknown
records (12.5% reduction).

### Paired median wall milliseconds, complete evaluator per 256 inputs

Full cached-source scan → indexed, within each strategy's paired rounds:

| Population | Trie | Aho | Hybrid |
| --- | ---: | ---: | ---: |
| Varied 32 | 1.874 → 1.545 | 1.625 → 1.001 | 1.774 → 0.912 |
| Varied 128 | 5.306 → 4.317 | 4.678 → 1.125 | 3.721 → 0.868 |
| Varied 512 | 27.969 → 36.065 | 16.060 → 1.168 | 15.383 → 1.912 |
| Varied 2048 | 75.344 → 45.543 | 61.383 → 1.210 | 83.899 → 1.322 |
| Mixed graph 32 | 53.660 → 54.246 | 26.530 → 29.194 | 27.196 → 27.486 |
| Dense overlap 32 | 12.799 → 11.743 | 9.476 → 14.162 | 10.847 → 16.571 |
| Dense overlap 512 | 176.527 → 165.948 | 169.001 → 166.919 | 201.496 → 257.020 |
| Dense overlap 2048 | 1069.374 → 1304.026 | 972.029 → 959.994 | 1057.395 → 1108.227 |

The shared host is not a controlled performance lab. Different baseline
medians reflect distinct paired runs, not different evaluators. The graph
path and dense overlap show why candidate-count reduction alone is not a
throughput claim.

### Selection-only cost (median wall milliseconds per 256 inputs)

Predecoded strict JSON. Includes source lookup, automata, retained resource
candidates and materializing ordered candidate positions, excludes full
decoder and parser execution. Exhaustive baseline borrows the cached source
position slice (0.001–0.004 ms in these rounds).

| Population | Trie index | Aho index | Hybrid index |
| --- | ---: | ---: | ---: |
| Varied 32 | 0.055 | 0.043 | 0.041 |
| Varied 128 | 0.154 | 0.064 | 0.055 |
| Varied 512 | 0.450 | 0.078 | 0.082 |
| Varied 2048 | 1.038 | 0.102 | 0.084 |
| Mixed graph 32 | 0.147 | 0.069 | 0.060 |
| Dense overlap 32 | 0.085 | 0.089 | 0.100 |
| Dense overlap 512 | 0.507 | 0.488 | 0.580 |
| Dense overlap 2048 | 2.361 | 2.197 | 2.123 |

Varied 32 has 72 Aho states / 232 pattern bytes / 8 decoded JSON pins;
varied 2048 has 3263 states / 14848 bytes / 512 pins. Dense overlap 2048
shares 7 trie/AC states but has 2048 terminal outputs; output work remains
necessary. These are structure counts, not measured resident memory.
The raw-free [full measured rounds and build statistics](A73_NATIVE_CANDIDATE_MEASUREMENTS.json)
are preserved as actual observations, not target EPS.

## Recommendation for further work

Promising for selective legacy formats; no universal strategy winner
established. A production implementation must cache validated graph programs
with the exact admitted artifact instead of allocating/validating them for
each observation, preserve safe full-scan fallback and pin index lifecycle to
bundle activation/replay, and prove parity on actual V2 owner-held controls.
Then measure release workloads at controlled concurrency, per-source rule
size (with an explicit reviewed IR capacity change if needed), mixed format
and overlap distributions, tail latency, allocation/RSS, and sustained
end-to-end flow. There is no production activation or 1M EPS claim here.
