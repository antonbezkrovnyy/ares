# Long-lived native prepared evaluator (first isolated port)

ARES native bundles are data artifacts, not Rust source or a new executable.
Rules and dependencies are admitted independently and compiled into the existing
verified F07 bundle. A Rust executable can load and prepare another valid
bundle without recompilation. This first native port keeps one immutable
prepared bundle in process memory and executes repeated input batches without
spawning a new evaluator for each call.

The existing cold `evaluate` and `gate` commands, artifact validation,
all-candidate matching, normalization/taxonomy semantics and Rust gates
are unchanged. This port does not yet change the default Python runtime
dispatcher, bundle registry, native activation workflow, or production
deployment. A supervisor must select the exact approved registry pin, launch
or retire the correct child, bound concurrency/resources and reconcile
transport failures. This process cannot publish or activate anything.

## Private local protocol

Launch with an exact owner-selected, previously admitted bundle file and
expected manifest IDs (64 lowercase hexadecimal characters each):

```sh
ares-runtime evaluate-stream /private/verified-bundle.json EXPECTED_BUNDLE_ID EXPECTED_ARTIFACT_DIGEST
```

The executable validates the existing bundle and compares both expected
digests before preparing. It loads the bundle only once. There is no
network listener, startup stdout, path lookup, reload, rule submission,
activation or request multiplexing. If the file is replaced after startup,
the current process still uses its original in-memory bundle. To switch
rules, the future caller must start a new process with the new verified
registry pin and explicitly reconcile in-flight work.

The transport is binary, over private stdin/stdout pipes only:

1. Request: four unsigned big-endian bytes of body length, then exactly
   that many UTF-8 bytes containing the same existing strict JSON array
   accepted by cold `evaluate`. Limit: 8 MiB (existing MAX_FILE) and up to
   256 input rows.
2. Response: four unsigned big-endian bytes of body length, then JSON.
   Successful response is the exact compact JSON array emitted by the cold
   evaluator without the terminal LF (no extra envelope or heartbeat).
   Response size is bounded by the same 8 MiB; the process serializes
   results into a bounded buffer and emits a complete frame only.
3. A bounded, complete frame with invalid UTF-8, strict JSON, schema, batch
   or evaluation error returns a small framed `{"error":"closed.code"}`.
   No raw input/material or parse exception is logged. Frame boundaries
   remain synchronized, but future owners may choose fail-closed child
   retirement rather than retrying an uncertain request.
4. An oversized header, truncated header/body, broken response pipe or
   startup pin mismatch fails closed with exit code 2 and a closed stderr
   code. There is no attempt to discard an oversized body or find another
   frame. EOF between complete requests exits normally with code 0. A
   client must verify exact prefix/body reads and enforce its own deadline.

Send one request and read its response before sending another. An empty
array is a valid no-event readiness round trip. There is no acknowledgement
of DB persistence: this evaluator returns interpretations only. ARES's
durable intake/replay/pin ownership remains exclusively in its existing
runtime plane.

## Measured synthetic native process comparison

Built release mode offline with the pinned Rust 1.85.1 toolchain. Same
executable, same frozen baseline/graph fixture rows and exact output bytes
in both modes. One sequential local client repeated each batch 100 times.
Cold starts one process per request; persistent starts one process for all
100 requests, including startup and shutdown in total elapsed time.

| Fixture | Batch rows | Cold median/batch | Warm stream median/batch | Total elapsed cold → stream | Ratio |
|---|---:|---:|---:|---:|---:|
| baseline | 1 | 2.693 ms | 0.124 ms | 0.307 s → 0.022 s | 13.85× |
| baseline | 32 | 4.170 ms | 1.092 ms | 0.632 s → 0.118 s | 5.37× |
| graph | 1 | 4.165 ms | 0.110 ms | 0.460 s → 0.016 s | 28.73× |
| graph | 32 | 4.750 ms | 1.347 ms | 0.537 s → 0.159 s | 3.37× |

These are single-run process/pipe measurements on the development machine,
not production EPS, end-to-end latency, concurrent ingest scalability,
large-rule-population performance or an SLA. They exclude Python runtime
storage, network, broker, disk queues, event output and model calls.
Measure the actual event path and realistic artifact populations before
making throughput claims.

Reproduce with:

```sh
cargo build --locked --release --manifest-path runtime/Cargo.toml
python3 scripts/benchmark-native-evaluate-stream.py runtime/target/release/ares-runtime --iterations 100
```

Actual tests compare exact bytes across baseline, JSON, literal-template,
multimodule and graph bundle families; repeated mixed requests, strict
malformed frames, 256-row/MAX_FILE boundaries, truncated/oversized frames,
bounded output writing, and immutable pin verification after bundle-file
replacement. Existing independent Rust tests remain green; the
pre-existing explicit candidate-index benchmark remains ignored by default.
