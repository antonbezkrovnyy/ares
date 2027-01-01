# Exact Parser component graph release → K06 → Runtime

The native sealed Graph Parser rule format ares.parser/1.1.0 names native
component content refs (id/version/digest). K01 published releases use
distinct scoped manifest refs. Matching an ID/version, substituting a manifest
digest for a native digest or reusing an opaque previously compiled component is
not proof of the dependency.

The trusted closure reader resolves only the exact direct/transitive K01
component edges of a published Parser rule. Every component record is scoped
and its immutable manifest is authenticated against its content, metadata,
dependencies and evidence. Each declared native edge is compared with the
corresponding exact release edge; unused/missing/foreign definitions, cycles,
conflicting component revisions and limits fail closed. K06 verifies current
heads before and after native gate admission and again before a new activation.
A lost acknowledgment of a successful activation remains readback only.
Cross-store publication and activation are not an invented distributed
transaction.

The admitted RuleSet includes sorted native parser_components whenever any
graph rule is present, even the explicitly empty list for a componentless
JSON/CSV/KV/CEF graph. A retained graph Parser from a native previous bundle
must be selected again as an exact current K01 rule release and its components
resolved; prior frozen F07 baseline controls remain mandatory. No change to
legacy bundle format. Downstream owners receive verified structured upstream
stage projections, not RAW. Their independent taxonomy structural/gate
validation uses the same exact component closure internally when building
RuleSet; the closure is not appended to their model-visible catalog.

The stand owner can separately import an already authored Parser component or
graph with a private scoped document whose exact file hash is approved:

- python -m ares_core.stand_research --root PRIVATE_STAND publish-parser-component --asset PRIVATE_JSON --asset-sha256 REVIEWED_FILE_SHA256
- python -m ares_core.stand_research --root PRIVATE_STAND publish-parser-graph --asset PRIVATE_JSON --asset-sha256 REVIEWED_FILE_SHA256

Document keys: scope, source, operator_id, asset (native component or graph
rule), dependencies (exact direct component release refs), teaching and
controls (existing distinct owner-frozen formats from Parser component/graph
research). The shared typed owner gate independently runs every control,
teaching material and required regression; first release or exact idempotent
readback only. File import does not run a model, activate a bundle or resolve
feedback. Upgrades with consumers need their own explicit revalidation path.
A graph F03 research owner instead uses the dedicated publish_graph_task port
with the actual bound task, independently approved teaching/control content
digests and explicit owner authorization callback. It delegates to the existing
graph terminal proof publisher and binds the **exact** selected K01 candidate,
not merely equal native content, to K06. Adjacent owner tasks and publication
remain distinct.

## Acceptance evidence

The synthetic stand integration freezes independent native baseline controls
and later graph-positive/boundary/negative full-chain controls. An exact RAW
sample is initially unknown in actual Rust and creates pending K06 work. Three
independent component definitions are owner-published before an actual scripted
F03 graph task; graph teaching and controls differ from the final native gate.
Normalization and Taxonomy then execute actual separate F03 owner tasks using
structured upstream stage evidence, independently authored frozen controls and
exact released graph/normalizer dependencies. The K06 assembly stores the
entire selected scoped closure, F07 runs the actual Rust gate, activation is an
explicit CAS, and replay resolves the original observation only after a
complete second attempt with the exact Parser/Normalization/Taxonomy native
refs. A second known observation completes using Rust without another
research/model action. No actual provider or external service is used.

The same test refuses intentionally corrupted readback (missing root, foreign
scope, native-vs-manifest digest, damaged child edge and stale head) before
admission, and refuses implicit retention of a graph rule without exact
selection. Separate tested componentless owner import proves exact empty
closure selection before the gate; no descendant admission claim for that
case. This is a local owner-approved synthetic reference integration, not
automatic component discovery, production ingress or live model acceptance.
