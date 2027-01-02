# Fresh memory-only Vector V2 live-source pilot

This is a distinct, owner-approved use of the existing V2 memory collector.
There is no default classification, no disk-spool migration or silent
fallback, no new published port, no fixture relabel, no model authority, and
no automatic family execution. Existing V1, V2, disk and control profiles
remain separate. The collector uses the same pinned Vector image and literal
rendered V2 config. The owner trusts the configured private sender link; this
is local source configuration attestation, not per-device authentication.

Create a **fresh** installation with V2 memory configuration, install the
images, initialize the RuntimeStand, admit and explicitly activate its native
baseline and approve the V2 expiring horizon using the existing pilot runbook.
Do not start Vector/ingress, admit any events, or reuse a previous memory/disk
queue. Prior V1 or disk profile files, existing collector containers (even
stopped) or any accepted history prevent approval. The persistent disk and
control profiles are intentionally excluded: existing spool contents cannot
be assigned a new provenance generation safely.

1. Obtain actual owner identity and SHA-256 of the checked rendered Vector
   config:

       python3 scripts/stand-pilot.py live-origin-info "$D" --delivery-v2

2. Author the private owner JSON document specified in
   [STAND_LIVE_ORIGIN.md](STAND_LIVE_ORIGIN.md), using the exact returned
   scope/source/operator/stream and collector SHA, a new generation UUID,
   explicitly chosen local class, TTL and expiration. Apply chmod 600 to
   the policy file, independently validate it and compute SHA-256 over its
   exact bytes. Then:

       python3 scripts/stand-pilot.py approve-live-origin "$D" --delivery-v2 \
         --policy "$PRIVATE_ORIGIN_POLICY" --policy-sha256 "$EXACT_SHA256" \
         --approve-local-live-origin

   The launcher sends the bounded original policy bytes solely over stdin
   to the one-shot private owner container. The actual owner CLI verifies
   source/scope/stream/generation and freshness. A private host receipt binds
   the exact policy digest, generated collector file SHA, generation and
   project/source. The receipt is written only after verified owner approval;
   exact repeat before any receiver creation can recover the post-DB/pre-file
   interruption. If no host receipt exists, an already configured F07 source
   still refuses unbound new intake. Neither old launchers nor a default
   receiver can silently classify those events.

3. Start explicitly:

       python3 scripts/stand-pilot.py start "$D" --delivery-v2

   The live overlay provides only the pinned digests to the existing internal
   V2 HTTP receiver. The launcher checks actual existing ingress/vector
   container identity, image, expected command, volumes, Vector memory tmpfs,
   exact config bind and published TCP/UDP mapping. It verifies again after
   start, does not recreate the running collector, and rejects profile/digest
   mismatch rather than switching data source. CI diagnostic logging may
   not be selected for an attested live collector.

4. Optional local families are entirely separate. Prepare and independently
   approve the private family policy from
   [STAND_LIVE_FAMILY.md](STAND_LIVE_FAMILY.md), including exact origin policy
   digest. Keep sample references disabled unless explicitly needed and
   separately approved with bounded retention.

       python3 scripts/stand-pilot.py approve-live-family "$D" --delivery-v2 \
         --policy "$PRIVATE_FAMILY_POLICY" --policy-sha256 "$EXACT_FAMILY_SHA256" \
         --approve-local-family-observation
       python3 scripts/stand-pilot.py live-family-tick "$D" --delivery-v2 --limit 32
       python3 scripts/stand-pilot.py live-family-status "$D" --delivery-v2

   A local owner lock conflict returns a closed failure: retry the manual
   operation after the current owner action completes. No other service is
   stopped or started. The signed-in private dashboard displays only local
   source authority, hot attested observation counts, opaque family counts,
   recognized/unsupported/protected counters and reference counts within
   deadline (availability unverified). It does not expose family identifiers,
   lexical tokens, input digests, sample identities, HMAC key, or RAW; the key
   and provider are not probed, and counts are not lifetime traffic or semantic
   truth.

5. Revocation is independent:

       python3 scripts/stand-pilot.py revoke-live-family "$D" --delivery-v2 --approve
       python3 scripts/stand-pilot.py revoke-live-origin "$D" --delivery-v2 --approve

   Family revocation blocks new local grouping but not origin intake. Origin
   revocation blocks new attested admissions; exact existing duplicates still
   read back. The receiver is **not** automatically stopped. Quiesce your
   source and use the explicit existing stop action if desired. All receipts,
   configuration and named runtime state remain; no secret/RAW extraction,
   migration, cleanup or implicit profile downgrade occurs. Restart refuses
   an inactive/mismatched source policy without substituting a generic one.

## Verification

The native Vector 0.64 test validates the exact rendered temporary memory
config, uses its actual SHA, sends synthetic TCP and UDP and verifies native
F07 origin plus local HMAC family grouping. The host launcher scripted Docker
tests exercise exact argv, stdin policy transport, immutable receipts,
existing-container rejection and memory-only restart/revocation. The readonly
projection test uses actual native records and verifies no database mutation
or raw/key exposure.

A separate vector-pilot-live-family CI job runs
python3 scripts/stand-live-family-ci.py on a fresh isolated Docker project,
using only synthetic fixture-generated frames, zero external model requests
and no real credentials. It validates actual Docker/Vector/launcher
configuration, protected dashboard counts, restart and independent
revocations. This exact container proof is pending until that job runs; the
local native and scripted tests alone do not prove Docker behavior.
