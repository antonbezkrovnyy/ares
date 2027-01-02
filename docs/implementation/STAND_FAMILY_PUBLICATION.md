# Stand: explicit source synthetic family publication, CAS and replay

This finite opt-in slice takes the exact private artifact emitted by the
semantic scratch proof's authorized local sink. It does not import scratch
K01 identities, task receipts, publication authority or a model claim.
The owner explicitly approves a private SHA-256-pinned policy for one
stand/scope/source/operator and family, containing the exact native
candidate artifact, expiration and maximum number of eligible replays.
It supports the independently proved legacy flat JSON family/semantic
schema only; no default enable, external provider route, live unapproved
traffic or automatic publication/activation/replay is supplied.

After approval (no real K01 publication yet), each explicit publication
step re-materializes the authorized, retained independent semantic evidence,
verifies the exact source parser F03 candidate and current prior pin, and
re-runs the complete **merged** native F07 gate, comparing the bundle,
example and report digests to the candidate artifact. Old active rules and
their exact frozen examples are retained. The independently expected
normalization/taxonomy outcomes are not recomputed from proposed rule
outputs. Existing combined K03/K04/F07 control bounds are checked before
any source publication.

The actual source K01 registry publishes:
- Parser from the actual source F03 terminal candidate and independently
  frozen validation/blind parser controls, with actual existing K01 parser
  publication gate and K06 task/publication binding.
- Independently owner-approved semantic catalog releases via existing
  source K01 catalog gate.
- Exact normalization and taxonomy native contents obtained from the
  scratch candidate artifact as explicit **owner imports** (not claims
  that downstream F03 tasks ran in the source installation). Their real
  newly reconstructed upstream refs/envelopes and actual independent
  validation/blind expected controls are checked by the existing K01
  K04 gate. Actual parser captures and normalization inputs must match
  the independent oracle before a downstream handoff.

The fourth publication step admits the exact real K01 rule closure through
the actual K06 and Rust F07 gate. The source active pin remains unchanged.
A real prior K06 assembly's exact current closure is retained; a native
legacy baseline is accepted only with its actual recorded native admission.
No historical production references are substituted or silently superseded.

Activation requires a **separate explicit owner command**, exact prior
and admitted bundle binding, and the actual F07 CAS. Before changing the
pointer, it freezes the bounded replay selection from retained, independently
classified same-family observations collected before the parser freeze.
Only expected complete interpretations of the authorized synthetic family
are eligible, and each new attempt is rechecked against its exact original
scope, input digest, feedback, fixture provenance, retention and approved
semantics. Selected raw is not copied into the publication journal.

Replay requires another separate approval and a bounded limit per call.
Each operation is pinned to the same observation, original revision,
approved policy and exact new bundle. The actual representative parser-task
occurrence can resolve its K06 feedback only after a complete runtime
attempt, exact publication lineage and independently expected semantic
projection check. Other selected observations without a bound task run
the actual existing F07 replay path only: a successful attempt is recorded
as `complete_without_K06_binding`, with K06 feedback still awaiting plan.
No synthetic task or false feedback resolution is manufactured.
Expired/unavailable originals cannot be replayed.

Actual K01 operations have deterministic idempotency keys; the activation
CAS and replay journal use deterministic operation UUIDs and intent/state
readback. A lost committed receipt is recovered through the existing
authorities, never by creating a new interpretation attempt on a retry.
An uncertain or inconsistent effect fails closed and records
`needs_reconcile`; there is deliberately no automatic rollback of an
already changed pointer. Status exposes pin/receipts/digests only. Revocation
stops new authorized steps and does not undo the existing pointer or
immutable publications.

Example commands (private approved file and exact digest, no defaults):

```sh
python -m ares_core.stand_family_publication --root "$STAND" --runtime "$RUNTIME" approve \
  --policy "$PRIVATE_POLICY" --sha256 "$POLICY_SHA256" --approve-synthetic-publication
python -m ares_core.stand_family_publication --root "$STAND" --runtime "$RUNTIME" publish \
  --family "$FAMILY_DIGEST" --approve-publication-step
# Repeat the exact approved publication step until assembled.
python -m ares_core.stand_family_publication --root "$STAND" --runtime "$RUNTIME" activate \
  --family "$FAMILY_DIGEST" --approve-activation
python -m ares_core.stand_family_publication --root "$STAND" --runtime "$RUNTIME" replay \
  --family "$FAMILY_DIGEST" --limit "$EXPLICIT_BATCH_LIMIT" --approve-family-replay
```

The acceptance fixture is a fresh synthetic local source stand with native
legacy baseline, actual F03 parser, isolated scratch downstream research,
real source K01 publication and actual native merged admission. It simulates
lost receipts after committed parser release, CAS and runtime replay, and
verifies the same exact historical operations on reopening. It verifies
one genuine K06 resolution and two actual unbound F07 replays without
false K06 claims. Altered candidate content is rejected before source K01.
This does not certify multi-family learned-to-learned production operation,
live arbitrary source inference, or delivery/replay of customer traffic.
