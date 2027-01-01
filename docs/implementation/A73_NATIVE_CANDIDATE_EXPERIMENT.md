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
preview result object with the exhaustive evaluator. Revised tests include
exact operational 33-rule preview rejection and atomic cross-source capacity
degradation; optimized verification and the actual benchmark are pending
at this checkpoint.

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
