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

## Hot parser-only preview

A verified reviewed parser overlay can be explicitly exported under the owner
lock with compare-and-swap into the F07 SQLite runtime store. New V2 intake
pins that immutable parser preview together with the existing F07 full bundle.
A restarted or duplicated observation retains its original pin. Actual native
Rust executes the preview without recompilation, but the result is separate
from complete F07 normalization. Dashboard shows separate counts only; no
capture values or raw log are stored by the preview. An already uniquely
recognized event is not admitted for another raw parser job. The next
normalization stage and automatic live publication/export remain to be wired.

This is a pilot per-event native preview process, not a throughput benchmark.

## Autonomous provisional candidate path

An independently claimed raw observation can execute the actual F03 parser
tool loop and F04 source-bound HTTPS gateway. The candidate-only validator
uses native Rust plus the reference parser, checks complete consumption,
capture provenance, lack of full-record copying, preservation of baseline
behavior, and structural negative challenges. This is not independently
labelled semantic evidence. A failed or uncertain provider effect retains
its reconciliation claim and is never automatically redispatched.

A structurally eligible candidate can be published **provisionally** under
the short owner lock with exact latest-pin revalidation, including prior
reviewed parser controls. The provisional rule and evidence digest are stored
in the local durable candidate/overlay journal, not represented as an
independently reviewed K01 release. Current equivalent lexical behavior
can reuse an existing parser for the same evidence; conflict is blocked.
The F07 parser-preview export retains a separate provisional label. A
subsequent event uses the learned parser without a Rust rebuild; it is not
a normalized output. The tested first runner is serial, so 12 queue claims
must not be interpreted as 12 simultaneous HTTPS calls.

The V2 disk launcher permits explicit live-origin per-occurrence approval
before the first delivery; old opt-in family-specific collection remains a
separate legacy memory-only path. Public binding remains explicitly approved.
Combined actual Docker public-policy/live-origin tests are configured in CI.

## Detached live worker and launch

Owner-side prepare writes an exact durable task intent before releasing the
owner lock. Each worker uses a separate existing-only SQLite/source port,
a frozen previous parser pin, task-local memory and the installation's shared
F04 account. Twelve actual concurrent mock HTTPS calls have been observed
with intake and owner access still available; real provider reachability is
not asserted by that test. Each handoff rechecks the owner source authority,
retained material and exact provider grant.

The opt-in live service is a separate outbound-only Compose container with
no public port. The installer prompts for NeuralDeep's key once without echo,
stores it in the local private runtime directory, and never submits sample
traffic. It sets the explicitly approved Qwen provider's 12 concurrent/120 RPM,
138000 context/16384 output envelope, 120 model/240 tool calls and 3600 second
task deadline with 900 second provider timeout; user can set a lower budget.
The active queue is bounded independently of historical candidate metadata.
Do not interpret the parser-only provisional overlay as complete normalized
or taxonomy-mapped output.
