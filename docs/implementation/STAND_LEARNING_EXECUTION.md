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

The current K18 adapter holds an exclusive stand lock per tick, including
the remote call, and the execution CLI uses the worker daemon lock. This
slice is therefore serialized, intentionally incompatible with concurrent
continuous collector service. The production integration must separate
trusted intent/effect persistence from network waiting and verify
concurrent ingest, restart and provider-account limits before claiming
continuous auto-learning.

The assembled bundle is not activated and the original unknown is not
replayed. Both require a separately approved bounded activation policy
and exact independent acceptance, current-pin CAS, deterministic receipts,
and recovery/rollback. This slice is disabled by default; no live raw
traffic, customer data or external model dispatch is authorized.
