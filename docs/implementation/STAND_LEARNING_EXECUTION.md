# Opt-in serialized synthetic learning execution

This next local slice consumes the durable prepared work from
[learning admission](STAND_LEARNING_ADMISSION.md). Existing K18 is the
execution engine; no replacement model framework is introduced.

An explicit private execution-policy approval binds the exact learning
policy/profile, source, scope, operator, local HTTP route digest, expiry,
case-wide/shared/provider budgets, downstream independent controls, and
authority for local K01 publication. Exactly one identified prepared
synthetic case may be claimed. The approved input contains original
independently authored sample labels and expected values. Downstream
inputs are materialized from actual accepted upstream outputs; expected
values are never generated from the candidate. Existing K18 owner,
catalog, release and F07 independent gates still apply.

```sh
python3 -m ares_core.stand_learning_execution --root "$D" --runtime "$R" status
python3 -m ares_core.stand_learning_execution --root "$D" --runtime "$R" approve \
  --policy "$PRIVATE_EXECUTION_POLICY" --sha256 "$EXECUTION_POLICY_SHA" \
  --approve-synthetic-loopback-and-local-publication
python3 -m ares_core.stand_learning_execution --root "$D" --runtime "$R" run \
  --max-ticks "$POLICY_APPROVED_TICKS"
python3 -m ares_core.stand_learning_execution --root "$D" --runtime "$R" revoke --approve
```

Actual synthetic local HTTP tests use real Rust and the existing domain
contracts: three owner releases and independent F07 assembly, exact
20 POSTs, reopen no further POST, unknown 503 receipt never redispatched,
revocation zero POST. This is a local scripted peer, not an external LLM
quality or throughput result. Credential values are not in the persisted
execution policy; only existing approved route reference/credentials
handling is used.

The current K18 adapter holds an exclusive owner stand lock per tick, including
network waiting. The separate runtime ingress service now attaches to existing
F07/registry storage without acquiring that owner lock or opening K01. It uses
bounded database contention and defers optional retirement during an owner tick.
Local native acceptance includes V2 HTTP acknowledgement while a deliberately
held local model response blocks the owner lock. This does not yet establish
continuous multi-case supervision, provider throughput, or deployed concurrency.

The assembled bundle is not activated by execution. An explicit independent
synthetic activation policy is described in
[activation and replay](STAND_LEARNING_ACTIVATION.md). Both remain disabled by
default; no live raw traffic or external model dispatch is authorized by these
local synthetic policies.
