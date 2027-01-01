# K06: versioned taxonomy module closure

The v1.1 mapping release is not a replacement for an independently published
module definition. This is an additive local operator/owner path; it does not
grant automatic publication, runtime activation, research completion or replay.

## Explicit owner publications

Use `python -m ares_core.stand_research --root <stand> ...` (see its CLI help
for the required scope/authority arguments). Approve the exact document hash
for every command.

* `publish-module --module <file> --module-sha256 <sha256>`: file has exactly
  `scope,source,operator_id,definition,controls`. The native definition format
  is `ares.taxonomy.module/1.0.0`; controls are
  `ares.taxonomy.module-controls/1.0.0` with exact scope, target ID/version,
  independently authored positive, negative and boundary slot-state cases
  and expected applied fields or non-applied reasons. K01 publication uses the
  independently verified module gate. A new head replacing an existing
  definition is not admitted through this simple path.
* `publish-catalog --catalog <file> --catalog-sha256 <sha256>`: v1.1 taxonomy
  class file has exactly `scope,source,operator_id,owner,class,module_refs`.
  Owner is taxonomy. Class content is `ares.research.dictionary/1.1.0`, family
  class; semantic `id/version` identify the event class, while
  `contract_id/contract_version` identify the exact K01 class/source binding.
  `module_refs` are exact K01 dictionary release references, not native hashes.
  The class has these exact direct dependencies and independently approved
  structural evidence; it is not treated as proof of runtime behavior.
* Publish a taxonomy descendant with independent v1.1 mapping controls. Its
  exact K01 dependencies are the normalization release, approved class
  contract and all modules referenced by the mapping. Publication remains
  separate from F07 compilation, gate and installation.

## Exact closure and runtime

K06 reads each selected release and every exact dependency in the same scope,
requires the current heads, checks native parser/normalization references,
checks class attachment equality, and resolves native module reference
hashes from the published module bodies. It never infers a K01 release from a
native hash. Multiple versions of one module ID or mismatched dependency
references fail closed. Every retained v1.1 mapping in the final source
snapshot must be explicitly selected as an exact current K01 release.
Legacy native v1 mapping retention works as before. The final RuleSet contains
only the exact deduplicated selected module bodies; old frozen controls are
still required. After native gate and before explicit activation CAS, the
recorded K01 closure is rechecked. These are independent-store read preflights,
not a distributed transaction. Historical pins remain readable.

A mixed bundle emits the version of its selected mapping: legacy v1.0 events
retain their single legacy module row and legacy lineage paths. A v1.1 event
uses sorted unique module IDs, exact definition references and
`module/<id>/<field>` lineage paths carrying that definition identity.
RuntimeFlow checks this closed union; RuntimeStand checks emitted definitions,
required attachments/fields and lineage against the admitted artifact. The
Rust evaluator decides applicability; a false optional predicate may yield
no module rows, whereas missing/unknown applicability is not invented by the
Python boundary. Native rule export includes exact native module definitions
and mapping dependencies and selects the 1.1 guide only for v1.1 sources.
Neither export nor a module publication alone asserts an event was resolved.

## Verification boundaries

`tests/test_multimodule_reconcile.py` exercises versioned/collision-free
output shape and admitted-artifact validation, genuine owner K01 publication
and exact closure failures locally. Its separate native acceptance test
requires the current source-bound Rust executable (`ARES_RUNTIME_BIN`),
actual F07 gate, previous-control retention, explicit activation, mixed event
output and export. The test uses synthetic owner fixtures only. A rejection
port used to inspect pre-admission closure cannot issue a bundle or gate
receipt.
