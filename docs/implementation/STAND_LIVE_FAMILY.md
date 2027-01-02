# Owner-local live family observation

This independent journal consumes only local F07 failure metadata and exact
retained original unknown-format input whose V2 live-source origin is already
attested. It does **not** make a parser task, expected output, synthetic fixture,
model call, family evidence manifest, rule, publication, activation, or
external transmission. Existing synthetic learning remains distinct. The tests
use only the `synthetic_live_test` origin class.

The owner separately approves a private exact JSON document (format
`ares.local.stand.live-family.policy/1.0.0`) with exact scope/source/operator,
runtime stream and active source-origin policy digest, finite expiry (not later
than the source policy), and `local_classification_authorized: true`. Set
explicit finite `max_decisions` and `max_families`. The classifier is either:

- `strict-json-v1`: a named string discriminator key, closed required/optional
  scalar field names and types, duplicate keys/extra fields/float values
  refused; or
- `literal-marker-token-v1`: owner-specified literal marker and terminator
  within an explicit bounded byte prefix; ambiguous repeated markers refused.

Both use a bounded exact decimal or ASCII token, not inferred schema,
semantics, anonymization or truth. For each admitted family, the journal uses
a random private 32-byte HMAC key rooted in the existing owner stand and
a SHA-256 HMAC of identity, policy, source class, exact initial runtime artifact
pin and transient lexical token. The journal stores opaque family identifiers,
pin digests and occurrence counts, not the lexical discriminator or raw text.
This is private pseudonymization, not proof of anonymity.

Sample references are **off** unless separately authorized with
`protected_refs_authorized: true`, positive per-family and total reference
caps and an explicit `sample_max_age_seconds` no greater than the source TTL.
Otherwise all three reference limits must be zero. References include only
existing observation/attempt, origin and feedback digests and a deadline.
They contain no RAW copies; they do not extend F07 retention and are not
material-read authority. Identical content is reference-deduplicated within
one family; duplicate original transport delivery does not create a new
occurrence. Credential-like tokens are refused; credential-like whole input
is blocked from reference storage by a conservative pattern screen. That
screen is not comprehensive DLP, anonymization or external-egress permission.
An expired reference may remain metadata until a bounded explicit tick
prunes it, even after revocation. No RAW is read to prune it.

Example owner CLI (no automatic scheduling):

```sh
python3 -m ares_core.stand_live_family --root "$ROOT" approve \
  --policy "$PRIVATE_POLICY" --sha256 "$EXACT_FILE_SHA" \
  --approve-local-family-observation
python3 -m ares_core.stand_live_family --root "$ROOT" tick --limit 32
python3 -m ares_core.stand_live_family --root "$ROOT" status
python3 -m ares_core.stand_live_family --root "$ROOT" revoke --approve
```

The journal verifies actual K06 consumption highwater and original F07
attestation, failure identity, retained availability, attempt and pin before
reading exact failed input locally. Decisions/counters/cursor and group/ref
metadata commit atomically in the owner-state transaction. No model/tool task
is created. Source-policy or family-policy expiration/revocation prevents new
classification; bounded explicit cleanup of expired sample references remains
possible. Status discloses only aggregate counts, including deadline-valid
references (not guaranteed available RAW), and no family labels, sample IDs,
discriminators, HMAC key, or input data.

Actual native tests run local V2 HTTP and Rust. A separate explicit fixture
test uses the actual pinned Vector 0.64 binary with the real rendered memory
collector template adapted only to local temporary ports/data directory and
the exact generated file digest. One synthetic TCP frame and one UDP frame
produce two original receipts, which classify to one family without creating
sample refs. No customer data, no real provider, no Docker/VPS launch.

```sh
PYTHONPATH=src:tests ARES_RUNTIME_BIN=/path/to/ares-runtime \
  python3 -m unittest -v test_stand_live_family test_stand_live_origin
PYTHONPATH=src:tests ARES_RUNTIME_BIN=/path/to/ares-runtime \
  ARES_TEST_VECTOR_BIN=/path/to/vector \
  python3 -m unittest -v stand_live_origin_native_vector_check
```
