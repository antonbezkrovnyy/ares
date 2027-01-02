# Parallel full Compose acceptance

The default local `sh scripts/compose-smoke.sh` remains the single complete
regression (all discovered tests, pilot, F07, K06). CI uses ten independent
full-suite shards plus a separate extras lane. Each lane provisions a fresh
private PostgreSQL, NATS and Temporal Compose project and builds the exact
native executable; no service, volume, provider key, or real input is shared.

Manual shard execution (zero-based):

```sh
sh scripts/compose-smoke.sh --shard-index 0 --shard-count 10
sh scripts/compose-smoke.sh --extras-only
```

In the installed app container, the no-execution partition plan is available
with `python -m ares_core.acceptance --shard-count 10 --plan-only`. Discovery
is unchanged: whole canonical unittest modules are assigned in descending
historical measured duration to the least estimated-work shard, with stable
case-count/module/index ties. The checked-in `tests/acceptance-timing.json`
records module completion-interval estimates from full hosted run
53332987294/job 165167641771 (`406dc0a`), not a runtime limit. New cases
use a conservative observed 90th-percentile fallback (or the module mean
if higher); without the historical fixture the planner uses case counts.
Original case order is retained within each shard. Exact duplicate imported-class
instances (same standard unittest class/method and identical initial state) are
removed only from the CI partition; ambiguous duplicate IDs fail closed.
The planner verifies exact unique-ID union and no cross-shard ID intersection. Import errors, empty/overlapping partitions, failed tests and
skips fail closed. No test is selected by a manual allowlist.

The `complete_coverage` CI job requires all ten matching successful plan and
selection-digest receipts, all cases run without skips, the extras lane
(including the standalone F07 copied-output verification), and the long diverse/coordinated acceptance jobs (the two diverse cases now run independently). The matrix does not fail-fast or
cancel an already-running full acceptance. This reduces elapsed time by
parallel execution, not by dropping coverage; actual elapsed time depends
on host runner concurrency and per-module workload and must be measured.
