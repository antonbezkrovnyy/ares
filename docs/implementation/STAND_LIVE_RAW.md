# Live parser learning: independent observations

Design decision: pre-grouping by format, classifier, template or input digest
is not required. Independent observations can initiate independent parser
research even when their bytes are identical. A repeated delivery ID remains
idempotent at intake. A shared account limits actual model concurrency and
request rate, not the format of observations.

The raw teaching foundation keeps an owner-approved, source-specific journal
of immutable observation/attempt manifests. The journal binds the source
generation, collector configuration, origin receipt, feedback, exact input
and baseline pin, owner policy, provider policy, and earliest material expiry.
It stores no raw sample; exact retained material is read from F07 only with
local authorization. A provider grant is separate. The distinct
`live_raw_teaching` category is accepted only through the source-bound
NeuralDeep HTTPS route, with in-memory K03/K05 storage. No synthetic relabeling.

Implementation status: the manifest, per-occurrence K06 binding, bounded metadata queue and raw-transport contracts are tested
locally using native intake, synthetic test events and fake HTTPS. They do
not yet constitute a running live-learning service. In particular the
actual detached provider execution, live candidate proof, and live publication wiring are
separate outstanding integration steps. Reviewed parser rounds now support
local latest-pin reuse, revalidation and conflict rejection in native tests.
Twelve metadata claims do not prove twelve provider calls. Existing content-coalesced legacy workflows are not silently migrated.

Publication must converge on verified knowledge, not deduplication guesses:
a completed candidate is checked against the *current* parser set and
independent controls. Reuse an existing uniquely correct rule when it covers
the same evidence. Publish a new non-conflicting validated rule only against
the checked current revision, with CAS and recoverable receipts. Ambiguity
or uncertain effects block publication; they do not imply successful parsing
or a reason to launch a second model call.
