# Experimental owner-local prepared evaluator pool

The private native `evaluate-stream` protocol is documented in
[NATIVE_PREPARED_EVALUATOR_STREAM.md](NATIVE_PREPARED_EVALUATOR_STREAM.md).
This independent Python adapter provides a bounded single-owner Linux process
cache for that transport, without changing any existing runtime, worker,
ingress, Vector, Compose or activation entry point. **The experimental cache
is not enabled by default and is not yet a production ingestion option.**

Construct a `StreamPool` with the exact native executable, its expected
SHA-256 and explicit `StreamPolicy`: maximum cached bundles, idle duration,
request timeout, shutdown grace and maximum requests per child. No policy
values are supplied as unmeasured production defaults. The owner calls
`evaluate(pin, artifact, records)` with the exact registry pin (scope,
source, bundle/artifact digest, runtime version), verified bundle and scoped
input array. A caller must still independently validate full event semantics
and provenance against the admitted artifact before committing an
interpretation. This experimental adapter only checks transport, result
structure, scope and per-record identity.

- Cache entries are keyed by exact canonical pin and exact artifact bytes.
  The native process independently validates the manifest and expected
  bundle/artifact digests. A different artifact under the same cached pin is
  a protocol error. Switching to another pin creates or selects its own
  immutable child; old cached children are not reloaded.
- Each new Linux child executes the checked binary file descriptor
  (`/proc/self/fd`), eliminating pathname replacement between hash and exec;
  the installation and host administrator remain the trust boundary.
  Existing already verified children remain bound to their loaded binary and
  bundle. The child gets only a minimal PATH/locale environment, no model
  keys, proxy credentials or caller environment.
- Only the IR artifact is written to a 0600 file in a 0700 owned temporary
  directory for child startup; raw records travel exclusively through private
  pipes and are never written to temp files by this adapter. Child stderr is
  discarded and errors/counters are closed codes, not native input text.
- The process cache retains no raw event payload. LRU eviction and idle/max
  request sweeping use owner policy; `sweep()` can be called at idle
  maintenance points (there is no background reaper thread). Owner must call
  `close()` or use a context manager. One owner thread is enforced; no
  concurrent request multiplexing. Request I/O uses a monotonic deadline,
  and child cleanup uses bounded graceful shutdown then bounded kill/reap
  grace. Those cleanup intervals can add to elapsed request time.
- Invalid complete response (including a native error frame, bad framing,
  schema, unsolicited data or identity mismatch) poisons the entire pool and
  destroys its cached children. The process cannot silently restart on that
  pool. A killed child or incomplete/timeout transport is uncertain: it is
  retired, the current request fails and is **never retried inside the call**.
  Only a later explicit owner request can start a fresh verified child.
  Native exit code 2 is a protocol failure. If shutdown cannot be confirmed,
  the pool fails closed. No cold/Python evaluator fallback is implemented.

The existing `RuntimeFlow.process_pending_initial` and independent stand
worker still have their original cold evaluator. Therefore a future
integration must establish a durable, shared fail-closed/quarantine policy
across those processes before enabling this adapter for live ingestion;
the standalone class cannot prevent an independently running old worker
from acting. No claim is made about end-to-end throughput, durable
interpretation, automatic rule delivery across running processes,
or VPS/customer traffic.

Tests (`tests/test_runtime_stream.py`) use the actual pinned Rust stream
binary and finite local fake processes: exact result parity across all
fixture families under scoped pins; warm reuse and bounded LRU/idle/request
lifetime; immutable old/new bundle pin after activation; actual killed child
between frame header and payload; explicit retry only on a later call;
artifact and executable path tamper refusal; strict protocol poisoning;
isolated environment, private IR-only startup files and owner thread
exclusion. No external model, network service or customer records.
