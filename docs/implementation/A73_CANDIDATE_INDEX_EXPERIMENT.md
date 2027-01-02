# A73 — Conservative source candidate selection experiment

**Status:** opt-in Python reference prototype. A73 remains open; the Rust
runtime, IR, release admission policy and default exhaustive Parser have not
been switched to an index. The experiment does not claim production throughput.

## Necessary conditions, not a winner

The index is built once from a detached, already shape-checked RuleSet with its
exact content digest. It partitions by the observed source, uses original array
positions and returns every remaining candidate in that order. The same
complete parser evaluator executes the candidate set. No "first match wins",
specificity score, inferred regex or fuzzy lookup makes a decision.

| Rule kind | Safe necessary condition |
| --- | --- |
| Literal template | Its nonempty initial literal must be a UTF-8 byte prefix. Every other literal and suffix occurs exactly; the longest mandatory one may be used for Aho–Corasick substring search. |
| Ordered KV | A later required capture entails the exact ASCII substring space + key + equals. Optional-only/bare-first captures cannot justify pruning. |
| JSON object | One required discriminator is compared to the same strict decoded F01 object. Raw substring matching is unsound because of escaped keys/values and field ordering. |
| Component graph | Retain all. A graph may produce a resource or ambiguity error before it reaches a condition necessary for successful matching. Absence of a success-only literal cannot justify exclusion. |

For these legacy codecs, a failed necessary condition proves ordinary
no-match **only after** the original input and resource checks. A parser with a
smaller per-rule byte ceiling must still be evaluated if the input exceeds it,
regardless of its mandatory literal. A sorted threshold table supplies these
candidate bits independently, avoiding an O(number of rules) per-input scan.
The original complete source group determines the legacy JSON-only decode
diagnostic even when the selected set is empty. Encoding, global input bound,
all matched refs, per-candidate errors, ambiguity and capture provenance
retain their exact meanings. No observation is retained by the index.

Three experimental modes:
- trie: anchored prefix plus decoded JSON pins;
- Aho: one provable mandatory substring plus decoded JSON pins;
- hybrid: prefer anchored prefix when present, otherwise mandatory substring,
  plus decoded JSON pins.

The explicit experiment limits are total trie/automaton states, total pattern
bytes, bytes scanned per observation, and JSON pin count. When construction
capacity is exhausted, the entire affected source group falls back to the full
scan; when a scan bound is exceeded, that observation uses the full source
group. Existing F05 structural bounds still apply. No arbitrary candidate-count
cap, skipped resource error, or silent approximate match is introduced.

## Verification

Seven independent differential test groups cover 774 core comparisons
(two 32-rule sets × 129 inputs × three modes), plus overlap in both rule
orders, no provable literal, optional-only captures, both global and per-rule
resource/encoding bounds, strict decoded JSON escaped key/value and duplicate
handling, failed selectors, graph resource errors, source isolation, automaton
failure links and index-capacity fallback. Each compares the complete output
object (including refs, diagnostics and captures), not merely success counts.

Run:

    PYTHONPATH=src:tests python -m unittest -v test_candidate_index
    PYTHONPATH=src:tests python scripts/benchmark-candidate-index.py

## Synthetic measurement

Each scenario has 256 deterministic inputs, 32 rules in one source, and
three paired timed rounds after an unmeasured warmup. Both modes use the
same detached snapshot, cached source partition, strict JSON decoder and
full evaluator. Measured full-parser evaluations exclude global input
preflight refusals. Exact result equality is asserted for every timed round.
Counts from the measured experiment:

| Workload | Full evaluations | Trie | Aho | Hybrid |
| --- | ---: | ---: | ---: | ---: |
| Varied legacy | 8,128 | 3,150 | 173 | 173 |
| One graph + varied legacy | 8,128 | 3,402 | 419 | 419 |
| Dense overlap | 8,192 | 8,192 | 7,936 | 7,936 |

The Aho/hybrid reductions are 97.87%, 94.84% and 3.12%, respectively.
All dense overlapping variants are still evaluated (31 matching parsers per
observation; the baseline rule is the only safely excluded one in Aho/hybrid).
This demonstrates both pruning potential and a case with essentially no
benefit. The synthetic populations are not representative production estimates.

### Actual paired timings (local Python, three rounds)

Median per 256-row batch in milliseconds; full → indexed. Shared host
contention and graph compilation cost affect these numbers. The full timings
vary across mode runs, so they are paired within each row rather than pooled.

| Workload | Trie | Aho | Hybrid |
| --- | ---: | ---: | ---: |
| Varied legacy | 380.870 → 332.903 | 314.110 → 242.784 | 328.916 → 193.450 |
| One graph + varied legacy | 7297.570 → 6819.847 | 1917.494 → 1784.904 | 3012.150 → 4229.900 |
| Dense overlap | 5038.853 → 6343.318 | 999.086 → 1027.996 | 800.513 → 875.349 |

All 9 mode/scenario comparisons retained exact output equality across the
warmup and 3 measurement rounds. Aho/hybrid built 65/66 states in varied
legacy, 63/64 in mixed graph, and 15/16 in overlap. The timing evidence does
not establish one universally faster strategy: despite high pruning count,
mixed hybrid was slower in this run, and dense overlap gave no timing gain.
The full recorded rounds, CPU timings, build cost and outcome counts are in
[A73_CANDIDATE_INDEX_MEASUREMENTS.json](A73_CANDIDATE_INDEX_MEASUREMENTS.json).
Combined candidate and frozen graph/primitive/legacy tests: 51 passed,
zero skips using the exact prior verified graph+manifest native executable.
The candidate index itself remains Python-only in this experiment.

The benchmark script reports build time, state/pattern counts, paired wall
and CPU milliseconds, outcome histogram and equality flag, without input
text. Python reference measurements on a shared workstation are not proof of
Rust runtime EPS; the current F05/IR rules-per-domain representation ceiling
is 32, and the graph reference still reconstructs component programs during
evaluation. Do not extrapolate these numbers to 1M EPS.

## Next engineering gate

Before native adoption, implement exactly equivalent source-scoped compiled
index construction in Rust with current bundle pin/digest isolation. Keep
unknown components and any error-producing candidate unless the owner
contract separately establishes a proof that its prefilter is evaluated
before any relevant error. Measure native release builds under multiple rule
populations and overlapping/adversarial literals, input bytes, full decoder
cost, tail latency, allocations/memory and sustained concurrency. Compare
every result against exhaustive execution, including frozen agent controls.
A native deployment policy remains explicit; disabling the index restores
exhaustive semantics.
