# Opt-in supervised synthetic activation and replay

`stand_learning_activation` is the next explicit local state machine after
learning admission and execution. Policy approval binds the exact execution
policy, original evidence profile, previous bundle pin, input digest, expected
complete event core/modules/diagnostics and expiry. The expected values must be
independently authored; they are not derived from candidate output. A failed
shadow check cannot move the active pointer. Assembly requires three owner-bound
releases, exact closure and the verified F07 gate.

The operator-owned journal persists deterministic activation, replay and rollback
operation IDs before effects. Each tick advances a bounded phase; reopening
checks existing receipts before retry. Activation is an exact previous-pin CAS.
Replay validates the original retained observation under the new pin and checks
independent semantics before resolving its exact K06 feedback. If approved and
replay material is unavailable or validation fails, rollback is an exact CAS from
that target to the former pin; unresolved ambiguity or revoked authority requires
operator reconciliation. A pointer rollback does not erase historical attempts.

```sh
python3 -m ares_core.stand_learning_activation --root "$D" --runtime "$R" status
python3 -m ares_core.stand_learning_activation --root "$D" --runtime "$R" approve \
  --policy "$PRIVATE_ACTIVATION_POLICY" --sha256 "$ACTIVATION_POLICY_SHA" \
  --approve-synthetic-activation-and-replay
python3 -m ares_core.stand_learning_activation --root "$D" --runtime "$R" tick
python3 -m ares_core.stand_learning_activation --root "$D" --runtime "$R" revoke --approve
```

The local native Rust/scripted synthetic HTTP acceptance covers restart across
activation receipt, independently checked shadow failure, and actual expired
replay material causing exact rollback. It is not a real-provider accuracy or
production throughput measurement. This is one explicitly approved synthetic
case, not an unrestricted autonomous learner. No model request is made by this
activation module. Continuous supervisor, generalized independent evidence and
real deployment acceptance remain separate work.
