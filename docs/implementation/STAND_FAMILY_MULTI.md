# Synthetic multi-family research on one stand

The existing family evidence, parser, and semantic journals retain exact
per-family digests. Multiple *observed* families can be prepared sequentially
against the same active pin; the standalone local scripted provider is a test
double, not a real LLM. No external traffic or implicit source publication.

## Shared parser-account limits

`FamilyParserBridge.configure_scripted_quota(Limits(...), authorize=True)` is
an explicit trusted-local owner operation. It provisions the stable synthetic
provider resource, installation tenant and payer buckets once, atomically,
with the existing gateway. The total calls/tokens/cost are cumulative over
all family tasks; each family still receives its individual route/task limits.
A repeat of the exact approved caps is idempotent. A changed cap, missing
bucket, changed revision or mismatching approval marker fails closed, not a
reset or an overwrite. Historical single-case `run` may initialize an empty
account with that case's cap; a previously provisioned account lacking the new
marker requires explicit matching-cap approval before reuse. No automatic
budget enlargement or counter reset is implemented. An operator must plan
aggregate capacity before running additional cases; existing F04 accounting
continues to enforce actual and unresolved reservations.

## Authoritative semantic template

`FamilySemanticEvidence.prepare_from_template(family, parser_manifest_digest,
body, sha256, authorize=True)` takes an independently owner-approved exact
private document with format `ares.local.stand.family-semantic.template/1.0.0`.
It binds the stand scope/source/operator, exact installed family-evidence policy
digest, explicit list of eligible observed family digests, expiry, capability
and taxonomy catalog, unused captures and positive/boundary/negative quotas.
It verifies the exact staged parser for the requested family, derives the
existing closed semantic policy with that family, manifest and candidate
digests, and freezes independently decoded expectations via the existing
semantic evidence gate. The provenance journal retains the template file SHA,
template digest and derived policy digest, not raw records. Unlisted families,
unauthorized requests, mismatched templates and incomplete mappings cannot be
silently inferred. The same template can be applied to multiple explicitly
listed families only under the same approved capture schema and policy.

## Verified scope

The actual native Rust integration test observes three distinct synthetic
families, stages two distinct F03 candidates under a single eight-call account
(four settled scripted calls each), freezes independent semantic evidence for
both from an exact template, and verifies a third case cannot dispatch after
quota exhaustion. Source K01 and active F07 pin remain unchanged. A separate successive-bundle test performs the complete first source K01
publication, activation, bounded replay and restart/readback lifecycle, then
collects genuinely new observed families under that newly activated pin. The
second family receives a different pin-bound identity, fresh same-pin sister
negatives and independent old-peer 20-row regression. It independently stages
all three owner rules and rechecks the full 28-row native suite, retains the
first exact K01 release refs/closure and all old controls, activates only by
separate explicit CAS and completes a second independently bounded replay.
Fresh later events of both learned formats evaluate through F07 with exact
independent expected core/modules and no further scripted calls (eight total
source F03 calls over both families). This proves two successive learned
bundles, not unbounded learning, external-model behavior or unattended
production activation.
