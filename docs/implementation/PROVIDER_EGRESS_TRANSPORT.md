# Synthetic local fixture transport (not network-enabled)

The opt-in `LocalFixtureProvider` uses the real K05 protected research context,
existing research prompt/schema and response parser, F04 gateway state machine,
and provider egress policy/account journal. It replaces the entire HTTPS send
method with a required, trusted, injected local mock; there is no real socket,
DNS, environment credential, redirect, retry, registration or CLI path in this
slice. It is not a production provider or a deployment option.

Composition requires an explicitly approved local fixture flag, exact existing
policy digest, exact logical secret version and private owner directory, same
scope K05 material store, explicit timeout and a trusted synchronous mock
exchange. The approved HTTPS endpoint/model/account/rates are taken only from
the validated policy; the caller cannot supply a payload or URL. The mock
gets those pinned values, exact canonical bytes generated from the current K05
protected context, the fake key and timeout. It is responsible for being local
and deterministic; it is not sandboxed. The adapter does not guarantee a
wall-clock interrupt of an arbitrary mock callback.

## Credential boundary

Only the explicit version UUID filename `<version>.key` inside the supplied
private owner directory can be opened. The directory must be owner-0700; the
file must be owner-0600, regular, single-link, bounded (256 bytes), non-symlink.
It is opened relative to the verified directory descriptor without following
the final symlink and nonblocking to reject a FIFO; metadata is checked before
and after reading. Only the intentionally fake `fixture-only-...` syntax is
accepted, with optional terminal LF. No real API key belongs here. The owner
chooses and protects the parent ancestry and uniquely assigns versions; a
filename alone is not cryptographic proof against an administrator replacing
contents between separate invocations. Exact key bytes are compared across the
preflight and final checks of each handoff; no key hash or key is persisted in
the journal, receipts or logs.

## Exact payload and effects

`before_intent(request)` uses the actual K05 context grant, live guard,
content-reference size/digest checks and existing conservative payload byte
input estimate, followed by advisory account rate/slot admission. The owner
still invokes the actual F04 gateway separately. Actual dispatch requires the
existing reservation, live lease and current request; the transport revalidates
K05, policy and the exact generated payload, then commits the possible-handoff
receipt. It rechecks K05, the key and exact bytes after the receipt, calls the
gate's read-only `confirm_handoff` for current policy, grant, F04 lease and
exact receipt, and only then invokes the mock once. No account-rate slot is
consumed again by confirmation. Revocation/change before final validation
prevents the mock, retains the conservative receipt, and leaves F04 unknown.
Revocation after final authorization cannot undo an in-flight handoff. No
transaction is held across the mock.

The mock return is a bounded status/body pair. Only status 200 is parsed; no
redirects or retries. Existing research provider checks model and usage and
converts the response to a closed protected K05 decision; actual F04 settlement
occurs via the normal gateway. Redirect, mock loss, malformed usage or bad
model remain unknown, with no retry. Raw responses, keys, payload and exception
text are not emitted in the receipt/transport diagnostic. External execution
and real billing are never inferred from this entirely synthetic mock run.

Local verification:

```sh
PYTHONPATH=src:tests python3 -m unittest -v test_provider_egress_transport test_provider_egress_gate test_gateway
```

Actual tests include synthetic K05 context creation, guarded reads and content
tampering/revocation/expiry, exact payload digest, F04 settlement and unknown,
fixture secret file mode/version/symlink/hardlink/FIFO and changed bytes,
receipt-before-mock, policy revocation, mocked redirect/loss/unusable usage,
and denial of duplicate effects. No external provider has been tested. Real
network/DNS/TLS pinning, credential service, global account limits, production
origin/egress policy, K18/worker/Temporal composition and actual provider
compatibility are separate work.
