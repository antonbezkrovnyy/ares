# Explicit owner-local NeuralDeep Parser round CLI

This opt-in CLI composes the existing reviewed Parser round and HTTPS egress
adapter. The configured user-approved endpoint/model are exact:
`https://api.neuraldeep.ru/v1/chat/completions`, `qwen4-unlim-xl`. New explicit
HTTPS approval pins `completion_token_field: max_tokens` and `temperature: 0`;
other existing providers retain their approved payload form. Streaming still
requires the strict existing model/usage/JSON/SSE checks. Missing or uncertain
usage is not success and cannot be automatically retried on another provider.
There is no background job, default external route, original-corpus egress or
key fallback. The implementation test replaces the HTTPS connection with a
fake POST/SSE object and denies DNS/real sockets.

## Owner-only one-case setup

Use an existing private stand, genuine native runtime binary, generated
projected or independently authored synthetic fixture directory, and exact
reviewed owner plan. The independently authored manifest has a separate
classification, exact training/validation/blind/contract hashes, and requires
`transport: approved_https_independent` in the round plan. Projected corpus
teaching uses `approved_https_projection`. Neither initial generator manifest
is itself egress authority; `draft-material` only writes an unapproved exact
material document for owner review. Source originals/control/holdout remain
local; no source relabel or automatic selection of a different family.

Provider policy uses the existing confirmed plan `12 / 120 / 138000 / 16384`.
Approve the actual finite campaign total handoffs/input/output/cost; the user
configured included plan uses zero cost only with explicit
`included_plan_authorized: true`. Per-round task budget may use configured 120
model / 240 tool calls, 3600s deadline, explicit total steps, and 16384 output
with at most 121616 input tokens. HTTPS execution chunks approved total steps
into the existing at-most-64 engine ticks without expanding durable task
limits; F04 lease is the approved provider timeout plus its existing safety
margin and request deadline is fenced by retained evidence/approval. Use the
configured 900s provider timeout where the approved case/retention lease allows
it. There is no blind eight-retry loop after an unresolved handoff.

For exact private JSON documents and their byte SHA-256 values:

```sh
C='ares_core.stand_parser_round_cli'
python -m "$C" --root "$STAND" --material-root "$FIXTURES" --runtime "$RUST_RUNTIME" \
  install-route --egress-policy "$EGRESS" --egress-sha256 "$E_SHA" \
  --https-approval "$HTTPS" --https-sha256 "$H_SHA" --approve-owner-route
python -m "$C" --root "$STAND" --material-root "$FIXTURES" --runtime "$RUST_RUNTIME" \
  approve-round --plan "$PLAN" --sha256 "$P_SHA" --approve-reviewed-parser-plan
python -m "$C" --root "$STAND" --material-root "$FIXTURES" --runtime "$RUST_RUNTIME" \
  prepare --round-id "$RID" --approve-local-task
python -m "$C" --root "$STAND" --material-root "$FIXTURES" --runtime "$RUST_RUNTIME" \
  draft-material --round-id "$RID" --family "$FAMILY" --output "$PRIVATE_MATERIAL"
# Review exact material and its SHA. This is separate from route approval.
python -m "$C" --root "$STAND" --material-root "$FIXTURES" --runtime "$RUST_RUNTIME" \
  approve-material --round-id "$RID" --material "$PRIVATE_MATERIAL" \
  --sha256 "$M_SHA" --approve-projected-or-independent-teaching
python -m "$C" --root "$STAND" --material-root "$FIXTURES" --runtime "$RUST_RUNTIME" \
  run --round-id "$RID" --secret-directory "$EXISTING_PRIVATE_VERSIONED_KEYS" \
  --approve-neuraldeep-dispatch
```

The existing key directory is mode0700, exact approved UUID `.key` file is
mode0600. The CLI has no plaintext-key argument or ambient environment lookup;
create the versioned file only through an intentional owner secret mechanism.
A separate `publish` or `activate --round-id "$RID" --approve-local-parser-overlay`
uses the existing independent Parser gate and local overlay CAS, not full F07
admission. For whole-corpus acceptance use the trusted replay harness before
activation, not a local frame-only success claim. CLI returns a safe closed
status/receipt (digests, tool/feedback summary, state, possible accounting);
actual remote calls are intentionally not inferred from possible handoffs.

## Owner trace

Optional `run --owner-trace-key "$OWNER_PUBLIC_KEY" --owner-trace-fingerprint "$FP" --encrypted-trace-output "$OWNER_ENVELOPE"`
captures the existing K07 trace after each approved engine step before the
protected grant is revoked. The private key never enters the provider or
runner. Actual adapter latency is recorded. Private feedback remains in K03
and exact K05/F04 material/accounting remains in owner-local stand databases.
Only a second RSA-3072/AES-GCM encrypted envelope is exported, containing the
verified minimized public trace and inner owner envelope. This does not include
raw examples, candidate source, model prompts, keys, or hidden reasoning.
The static outer AAD is `{"version":"ares.synthetic.research.trace/3","profile":"ares.cisco.owner-only/1"}`.
Use existing owner `decrypt_owner` first with static AAD and then with the
inner `trace_public`. The CLI only reports `encrypted_owner_trace` true if the
complete package was locally sealed; no partial/public trace fallback and no
additional dispatch if trace capture fails. Never publish raw stand databases.

## Existing scripted tenant accounting

A stand with prior scripted research has an existing shared tenant F04 limit.
The ordinary HTTPS composition refuses a mixed or mismatched account setup; it
will not silently enlarge or reset that prior cap. After installing the exact
new owner egress policy, an explicit zero-cost included-plan transition may
be drafted and separately approved:

```sh
python -m "$C" --root "$STAND" --material-root "$FIXTURES" --runtime "$RUST_RUNTIME" \
  draft-tenant-quota-transition --output "$PRIVATE_TRANSITION"
python -m "$C" --root "$STAND" --material-root "$FIXTURES" --runtime "$RUST_RUNTIME" \
  approve-tenant-quota-transition --policy "$PRIVATE_TRANSITION" \
  --sha256 "$TRANSITION_SHA" --approve-cumulative-tenant-limit-transition
```

The exact draft binds existing tenant revision/limit digest, actual prior F04
ledger digest, settled/unknown/reserved usage, approved new provider capacity,
and the new cumulative tenant cap (sum of previous approved allocation and
explicit new provider allocation). No calls, tokens, reservations, or unknown
states are removed, released, or reset. The owner-approved transaction changes
only that tenant cap by revision CAS, and initializes separate new provider
and customer payer buckets at exact owner-approved provider capacity. Already
existing provider/payer caps are accepted only when exact and unchanged. The
old scripted provider/payer remain untouched. Repeated exact approval is
readback of the same durable receipt. A subsequent HTTPS round's
`shared_quota` equals the new provider/customer-payer quota, **not** the sum of
old and new tenant caps. The provider-installed account and rate/context
limits remain unchanged. Other kinds of mixed-account migration fail closed.
