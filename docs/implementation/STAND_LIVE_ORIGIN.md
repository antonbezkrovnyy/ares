# Owner-attested local V2 collector origin

This is an opt-in provenance port, separate from file-fixture manifests,
synthetic family evidence and external-model authorization. Default ingress is
unchanged. No sender envelope fields or self-asserted source labels are added.
The configured single-operator installation is the trust boundary; an owner
attestation is neither a cryptographic device identity nor proof that a frame
is genuinely synthetic.

Before supplying input, create a **fresh** existing Native RuntimeStand and
authorize its V2 expiring delivery horizon. No hot, retired or historical V2
accepted observations may exist for the source. Never migrate an old disk spool
or classify historic traffic as synthetic. Supply an owner-private exact JSON
policy with fields:

- `format`: `ares.runtime.live-origin.policy/1.0.0`
- exact `scope`, `source`, `operator_id`, `runtime_stream_id`
- fresh `generation_id` UUID, `collector_config_sha256` for the owner-verified
  exact collector configuration
- `classification`: `customer_live_local`, `noncustomer_live_local`, or
  `synthetic_live_test`. None is `synthetic_fixture`.
- finite `expires_at_epoch`, positive `max_raw_ttl_seconds` no greater than the
  configured F07 retention, and `local_capture_authorized: true`.

Example owner CLI (no automatic deployment or traffic):

```sh
python3 -m ares_core.stand_live_origin --root "$ROOT" approve \
  --policy "$PRIVATE_POLICY" --sha256 "$EXACT_FILE_SHA" --approve-local-live-origin
```

Approval is exclusive with an active ingress daemon; it does not stop existing
services. Start the existing private V2 receiver using its normal parameters
plus explicit `--live-origin-policy-digest "$POLICY_DIGEST"` and
`--collector-config-sha256 "$COLLECTOR_CONFIG_SHA"`. The operator must verify
that the latter matches the actual running collector file. This first port
does not verify a Vector process or authenticate an upstream network peer;
the flags are trusted process configuration, not sender assertions. An actual
Vector Compose/launcher profile and collector-file validation are separate
work; never expose this ingress publicly.

The original F07 new-observation transaction commits one immutable origin
receipt, original observation/attempt and V2 delivery epoch together. It
binds scope, source, operator, stream, generation, collector and policy digest,
exact original UUID/delivery stamp, input digest, arrival/RAW expiry and
initial native artifact pin. RAW remains only in the existing F07 policy
store; effective expiry is at most the ordinary retention, approved local
source TTL and source policy deadline. A deferred foreign key plus insertion
trigger fences even an older adapter that attempts to add an unattested row.
Any write failure rolls all new rows back. Retirement cascades removal of
the corresponding hot origin receipt; this is not a permanent event archive.

Readback of an existing duplicate (and V2 stale/retired semantics) remains
unchanged. Only NEW admissions require the exact active provenance context.
Expired or revoked provenance refuses new rows, never silently downgrades
them or changes historic labels. Explicit owner revoke leaves data and
historical receipts intact and stops new admissions without stopping the
daemon; existing exact duplicates may still be acknowledged. No automatic
policy replacement, fresh generation, or downgrade is provided.

```sh
python3 -m ares_core.stand_live_origin --root "$ROOT" status
python3 -m ares_core.stand_live_origin --root "$ROOT" revoke --approve
```

The status contains only aggregate authority and hot counts. No external
model calls, normalization rule publication, fixture manifest creation, or
family policy approval follows from this authorization. Tests exercise actual
Rust and actual local V2 HTTP receiver with synthetic test frames, plus atomic
receipt rollback, duplicate/revocation, missing/wrong binding, old-adapter
trigger fence and refusal to classify previously accepted data.

```sh
PYTHONPATH=src:tests ARES_RUNTIME_BIN=/path/to/ares-runtime \
  python3 -m unittest -v test_stand_live_origin test_stand_ingress test_stand_delivery_horizon
```
