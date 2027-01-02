# Owner-local Cisco teaching projection (experimental, no model egress)

This is a deterministic generator of new synthetic teaching **candidates** from
allowlisted lexical shapes in the owner-local training partition. It does not
redact a real event and reclassify it as a synthetic fixture. Original corpus
bytes, IPs, device/network names, source times, individual row digests and
membership mappings are never emitted. The generated examples remain local
until independently reviewed and approved under the existing synthetic
fixture and egress gates. Do not use this as a general de-identification or
customer-data export mechanism.

## Corpus and authority

The projection consumes an explicitly owner-authorized, locally materialized
corpus from the existing pinned benchmark source. It does not publish corpus
identifiers, source-derived statistics, raw records, original values or
owner-local outputs. Do not equate public visibility with a license or with
verified anonymization. Local inventory is not egress authorization.

The supported allowlisted grammar distinguishes ASA/PIX message-code,
protocol, host shape, optional hash and interval variants. An unsupported
format receives no projection until an independently reviewed classifier
exists. No catch-all or partial redaction is allowed.

## Exact split and generation

Use the existing independently pinned [corpus benchmark](REAL_CORPUS_BENCHMARK.md)
local object reader and exact group-HMAC split. All ten pinned corpus blobs
must already be materialized in the authorized local repository; lazy fetch
and network protocols are disabled. The original owner-private split salt
must be reused if available. A new salt must be preregistered before
evaluation; do not reseed because a rare family is missing. Prior exposed
Cisco lines stay in train via the existing split. Aggregate shape inventory
has already been inspected for this corpus, so no claim of a fully blind
statistical learning benchmark is justified.

The generator **only** classifies/creates fixture records for the exact
train partition. Control and holdout are not projected, not supplied to the
model, and no held-out labels or samples are emitted. Keep the whole original
corpus replay and independent local control/blind tests separate. No negative
or expected semantic output is manufactured from the withheld records.
If independently authored rare-family training/negative/boundary fixtures
are needed, author them separately and record their provenance; do not move
the already-withheld originals into train.

Each supported original train record is full-matched by an explicit
allowlisted ASA/PIX grammar. Only closed protocol/framing literals, message
ID, fixed severity grammar, punctuation skeleton, host category, numeric
lexeme width/padding and optional tail type survive as structural facts.
Every dynamic address is newly generated in RFC documentation IPv4 ranges
192.0.2.0/24, 198.51.100.0/24 or 203.0.113.0/24. Every host/interface/ACL
identifier is generated independently with a fixture alphabet; timestamps,
ports, counts, numeric protocol, ICMP fields and hash hex values are generated
independently. No original value hash is used as the synthesis seed. One
domain-separated deterministic generator uses the private split seed and a
teaching-only ordinal. Output is revalidated against the same closed lexical
shape; unrecognized input fails closed rather than emitting partial contents.
Original source wall-clock/timezone semantics are not invented.

## Owner-local invocation

Choose a fresh output directory under an existing private owner directory
(mode 0700); keep the split salt owner-private mode 0600. The output contains
one synthetic LF file per observed train branch and a final manifest of
aggregate coverage, exact original source identity, split fingerprint and
generated synthetic file digests. It contains no original row digests/IDs
or row-to-fixture mapping. A missing manifest marks an incomplete generation;
there is no automatic overwrite or cleanup. Generated files are 0600 and are
not committed to Git. This command never contacts a provider.

    PYTHONPATH=src python -m ares_core.cisco_teaching_projection \
      --corpus-repo /owner-local/pinned-legacy-repo \
      --salt-file /owner-private/preregistered-split-salt.bin \
      --output-dir /owner-private/fresh-cisco-teaching-candidates \
      --approve-local-synthetic-projection

The CLI emits counts and a manifest digest only. The output classification is
generated_synthetic_fixture_candidates, not an automatic synthetic_fixture
ingress manifest or external-model permission. A separate exact owner review
must select bounded teaching samples and approve their synthetic fixture
manifests. Independent controls and blind controls belong in the local
Parser round, not in external teaching material.

## Local verification

Synthetic-only tests and existing corpus benchmark regression:

    PYTHONPATH=src:tests python -m unittest -v test_cisco_teaching_projection test_corpus_benchmark

Actual owner-local acceptance results are intentionally retained in the
private study report. The output files are not tracked in the repository,
sent externally, or used to make a provider request.
