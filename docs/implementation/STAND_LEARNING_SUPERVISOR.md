# Opt-in serialized learning supervisor

The local supervisor binds the three existing synthetic learning authorities
([admission](STAND_LEARNING_ADMISSION.md),
[execution](STAND_LEARNING_EXECUTION.md), and activation/replay) into
one explicit, private, immutable, SHA-256-approved envelope. It is an
orchestration port, not a second learner, model client, parser publisher or
runtime. Default is disabled.

The envelope format is `ares.local.stand.learning.supervisor.policy/1.0.0`.
It has exactly these fields:

- `format`, `scope`, `source`, `operator_id`: exact existing stand identity.
- `collect_limit`: explicit bounded learning-admission collection size.
- `learning`: existing approved learning document with exactly one profile.
- `execution`: existing local synthetic execution policy, referencing the
  exact learning-policy and profile digests, independently supplied controls,
  route digest and budgets.
- `activation`: separate existing synthetic activation/replay policy, bound
  to that execution-policy and profile digest and exact previous native pin,
  independently authored expected interpretation, expiry and rollback decision.

Author the child policies independently; never create the expected
interpretation from the candidate. The existing per-child document
validators still enforce all controls and deadlines. Approval commits all
three child policy rows and the supervisor binding atomically in F02; no
task, model call, publication or runtime pointer change occurs at approval.
Changing the envelope is not an implicit re-approval or reset.

```sh
python3 -m ares_core.stand_learning_supervisor --root "$D" --runtime "$R" status
python3 -m ares_core.stand_learning_supervisor --root "$D" --runtime "$R" approve \
    --policy "$PRIVATE_SUPERVISOR_POLICY" --sha256 "$SUPERVISOR_POLICY_SHA" \
    --approve-synthetic-supervision
python3 -m ares_core.stand_learning_supervisor --root "$D" --runtime "$R" run \
    --max-polls "$OWNER_SELECTED_POLLS" --poll-seconds "$OWNER_SELECTED_INTERVAL"
python3 -m ares_core.stand_learning_supervisor --root "$D" --runtime "$R" revoke --approve
```

One poll executes at most one existing child operation. Reopen derives
current phase from durable child receipts, not an in-memory cursor. It
awaits evidence, prepares an exact profile, drives existing K18 owner
execution and independent F07 assembly, then invokes separately approved
shadow/CAS/replay. Terminal, uncertain, revoked, expired and capacity
conditions are explicit; no ambiguous operation is redispatched. Revocation
disables descendant authority without deleting historical receipts or
changing the active pointer. An operator must reconcile uncertain effects.
Status reports the actual active pin separately from historical completion;
liveness is not inferred.

The supervisor holds the same daemon lock as the existing stand worker
and releases the stand lock between polls, but existing K18 operations
still hold the exclusive stand lock while a local HTTP operation is in
flight. Do not start it alongside another approval worker or claim
parallel/uninterrupted production learning. This single-profile,
synthetic-only, loopback-only engineering slice is not an approval to use
customer traffic, external providers, private credentials, automatic
arbitrary-family learning, or live VPS deployment. Broader orchestration,
provider isolation and continuous runtime concurrency need separate
acceptance.
