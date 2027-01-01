# Candidate-free owner drafts for the existing built-in demonstration

This optional helper is for the exact three-row synthetic stand sample already
prepared by stand_sample and ingested with its explicit local processing
approval. It cannot turn arbitrary data into a synthetic sample, and does not
learn, publish or automatically authorize any owner plan. The known KV row
stays known. The document_access JSON row is the one supported synthetic
research exercise. The genuinely unstructured row deliberately remains unknown.

The helper validates the actual scoped observation delivery against the exact
built-in sample manifest, original FixtureIngress approval (upload, position,
digest and classification), retained original and active prior native bundle.
The prior bundle and frozen controls must be the exact built-in KV fixture.
If a different installation, custom source/suite, edited sample, changed pin
or expired input is supplied, it refuses. The old manually prepared expanded
rule file is never read by this helper or delivered to a researcher.

## Prepare candidate-free drafts

After the existing sample ingest and collect, obtain the actual JSON unknown
observation UUID from the owner's pending/status projection. Then:

    python -m ares_core.stand_sample_research --root PRIVATE_ROOT --runtime VERIFIED_RUNTIME \
      prepare-parser --observation-id ACTUAL_DOCUMENT_UNKNOWN_UUID

The response is prepared_not_approved and contains only private file paths,
hashes and identity metadata. Under the existing synthetic-sample directory
it writes immutable owner-draft files (0600) for:

- Parser teaching (actual retained sample), independently specified adaptive
  controls, separately independent blind controls, declared capture interface.
- Full F07 runtime validation: exact previous KV controls plus preregistered
  independent document semantic examples and the original unsupported third row
  as a known-negative control. No candidate rule body is included.
- Separate Normalization and Taxonomy semantic catalog drafts (field/semantic
  contracts, enum/class/module vocabulary), not native mapping proposals.

Repeat exact preparation reads back the same files; a conflicting file refuses.
The proposed Parser plan contains its required local_research_authorized
field but creates no F02 task or authority just by being written. The owner
must independently review the private drafts and approve their exact SHA-256
in the existing StandResearch prepare command. Model-material permission is
also separate and explicit:

    python -m ares_core.stand_research --root PRIVATE_ROOT --runtime VERIFIED_RUNTIME \
      prepare --plan PARSER_DRAFT --plan-sha256 REVIEWED_PLAN_SHA256 \
      --suite RUNTIME_DRAFT --suite-sha256 REVIEWED_SUITE_SHA256 \
      --allow-synthetic-model-material

This binds the existing unknown to a REQUESTED task; it does not start it.
Use STAND_COORDINATION_CLI.md for the separate explicit local loopback route,
case/shared/owner admission configuration, bounded worker and owner checkpoints.
This helper does not choose a provider, key, budget or external destination.

## Downstream drafts after actual accepted upstream

The owner may separately review and publish the synthetic Normalization and
Taxonomy catalogs using StandResearch publish-catalog with the exact draft
file and SHA. Save only the actual published ref list from that response to
a new private JSON file (mode 0600), independently hash it, and use the exact
refs as input. No implicit lookup by equivalent ID/version or auto-publication.

After actual independent Parser publication and separate K18 acceptance:

    python -m ares_core.stand_sample_research --root PRIVATE_ROOT --runtime VERIFIED_RUNTIME \
      prepare-downstream --case-id COORDINATION_UUID --owner normalization \
      --catalog-refs PRIVATE_ACTUAL_NORMALIZATION_REFS.json --sha256 REVIEWED_REFS_SHA256

This requires the exact current accepted Parser release, verifies its declared
capture interface by executing the already accepted upstream on predeclared
synthetic examples, and writes actual typed observed upstream inputs paired
with independently declared expected downstream results. Candidate outputs
do not define the expected results. No RAW is sent to a downstream model by
this helper, no owner task is created, and no release or requirement is
automatically accepted. Review the generated owner-plan draft and explicitly
approve its exact hash via the existing stand_coordination approve-stage.

Only after actual independent Normalization publication and K18 acceptance
repeat for --owner taxonomy with the exact approved Taxonomy catalog refs.
The helper validates both exact Parser and Normalization upstream behavior
against independent declared fixture facts; a missing/incorrect capture,
type, unit, action, role or original input is a real refusal. Each downstream
plan has its own training, independent positive/negative/boundary expectations
and exact requester recheck for the actual retained original. The final full
F07 controls remain separate and are not supplied to any model. Review and
approve each plan separately.

Finish each already approved task with the bounded actual worker and existing
separate publish/accept operations. Only explicit assembly against the frozen
full F07 suite, CAS activation and same-observation replay can make the
previously unknown event complete. No generated draft performs any of them.

## Evidence and boundary

The tests use the actual built-in sample and Rust native baseline, exact
FixtureIngress manifest/retained original, and a finite scripted loopback HTTP
peer. They verify preparation alone creates no task or model/provider, edited
sample and the unstructured fixture refuse, and the actual owner-reviewed
three-stage drafts can execute through existing K18/F02/F04/K01/F07 with
explicit publication/acceptance and Rust replay. No real external LLM, user
records or credentials are sent. This is a synthetic demo convenience, not a
generic customer-data plan factory or automatic learning permission.
