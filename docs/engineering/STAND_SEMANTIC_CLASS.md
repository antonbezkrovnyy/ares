# Stand owner semantic class and source binding 1.2

Local single-operator native stand, explicit owner imports, no model call,
automatic mapping publication, bundle activation or feedback resolution.

First separately approve exact reusable Taxonomy modules using the existing
`publish-module` command. Class definition is independent, source-neutral and
uses native `ares.taxonomy.class/1.0.0` with exact module definition refs and
required relation policy. Owner document (private regular mode-0600 file):
`{scope,source,operator_id,definition,module_refs,controls}`. Here
`module_refs` are exact published K01 release refs, not native body refs;
`controls` are independent `ares.taxonomy.class-controls/1.0.0` with scope,
target id/version and explicit positive/negative/boundary cases. See
`SEMANTIC_CLASS.md` for the class definition and independent controls.
Every alias/action/relationship must be tested.

```sh
python -m ares_core.stand_research --root /private/stand \
  publish-semantic-class --semantic-class ./class.json \
  --semantic-class-sha256 <exact-file-sha256>
```

The importer validates exact current module bodies and independent module gate
receipts before recording approval; class gate separately rechecks them and
owner controls, class aliases and regression under K01 CAS. Class K01 identity
is `class:<native-id>`. Idempotent exact re-import/readback only; upgrading an
existing different class head requires reconciliation. No active pin change.

## Exact source binding

The existing `publish-catalog` CLI accepts the separate 1.2 source contract
owner document (legacy catalog routes remain unchanged):

`{scope,source,operator_id,owner:"taxonomy",class,class_release_ref,module_refs,
normalization_release_ref}`.

`class` here is the owner-authored **source contract**
`ares.research.dictionary/1.2.0`, not the independent class definition.
It declares `id`, `version` (semantic class), separate
`contract_id`, `contract_version`, `family:"class"`, `source_id`,
`normalization_ref` (native content ref), `class_ref` (native semantic class
content ref), condition, roles and all source-specific module bindings.
`class_release_ref`, `module_refs` and `normalization_release_ref`
are explicit exact K01 release references. Native content digests never
substitute for K01 manifest digests. The source catalog directly pins semantic
class and all associated module releases; the later executable taxonomy rule
directly pins the exact Normalizer, source catalog, semantic class and modules.

```sh
python -m ares_core.stand_research --root /private/stand \
  publish-catalog --catalog ./semantic-source.json \
  --catalog-sha256 <exact-file-sha256>
```

The 1.2 file must be private regular, exact body digest. Owner importer
verifies current exact class/module release gate receipts, actual Normalizer,
its Parser and transitive current closure, source identity, typed interface
and canonical class action semantics. Declared interface gaps reject, no
invented role or missing field. A runtime observation with missing optional
value remains distinct from the static interface. Graph parser components and
chain transforms/dictionaries remain exact release closure; terminal
normalized field types are used only for interface metadata, not to execute a
shortcut. Separate owner evidence/structural publication gate binds exact
source contract and class/module/Normalizer/Parser refs. This is not a new
executable rule or a native gate waiver. Recheck currentness after publication;
a later upstream change cannot silently rebind the historical source contract.
K04 independent mapping controls and K06 full Rust admission remain necessary.

## MP XP class metadata

Manual MP XP projection is still explicit owner target semantics. It never
guesses target object/status/importance/vendor from a class name or alias.
The optional read-only `verify-xp-class` command verifies that a proposed
action provenance claim belongs to exact approved current K01 taxonomy rule,
1.2 owner source contract, class definition, all modules, Normalizer/Parser and
exact admitted F07 source snapshot. No formula change; no SDK/tenant action.

Owner private metadata document:
`{scope,source,operator_id,pin,candidate,approval}`.
`pin` exact admitted F07, `candidate` exact XP candidate JSON,
`approval` format `ares.mp-siem-xp-class-approval/1.0.0` with scope,
source_id, bundle_id, xp_candidate_id, mapping_digest, taxonomy_release_ref,
source_catalog_ref, class_release_ref, module_release_refs (ordered exact
K01 refs), normalization_release_ref and explicit boolean
`source_wide_action`.

```sh
python -m ares_core.stand_research --root /private/stand \
  verify-xp-class --metadata ./approved-metadata.json \
  --metadata-sha256 <exact-file-sha256>
```

Re-check actual admitted Rust gate, exact native rule/definition bodies and
current K01 release/dependency closure, independently regenerate existing
deterministic formula, and compare every native stage/explicit target case and
stage/target control digest/order. A rehashed forged target answer does not
prove any class semantics. Action must map directly from exact normalized class
role and class canonical actions must be supported MP action enum values.
Other target fields remain owner mappings. Default `source_wide_action=false`
only verifies condition-scoped class action provenance, not source-wide class
membership. Explicit true claims require proven exhaustive enum condition
and zero frozen target events outside that class; otherwise fail closed.
Neither mode establishes full native taxonomy applicability equivalence,
official SDK verification, vendor product import, nor delivery.

Actual acceptance: synthetic ASA literal native class/source/rule closure
through K01/K06/Rust, four XP target events including one native no-class
permitted event. Scope verifier reports that difference and rejects a source-wide
class claim. Old manual XP formula unchanged. Additional graph-component
owner K01/K06/Rust test preserves old active pin and new exact class/module
and graph component refs; graph XP lowering still explicitly blocked.
Separate actual chain K01 profile/materialization metadata test checks current
closure and denies stale profile, with no terminal-step XP shortcut.
