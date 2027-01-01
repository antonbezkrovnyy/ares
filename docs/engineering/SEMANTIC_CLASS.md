# Independent taxonomy classes and source bindings

Semantic class and module definitions are reusable, source-neutral K01
dictionary releases. A class uses format `ares.taxonomy.class/1.0.0` with
`id`, `version`, description, sorted unique canonical token aliases/actions,
and ordered `module_relations:[{module_ref:{id,version,digest},required}]`.
K01 reserves `class:<native-id>` dictionary family. Native ref digest is
content, not K01 manifest digest. Class release directly pins every exact
independent module release. A distinct owner gate validates independent
positive, negative and successful boundary controls, all authored aliases and
actions, exact relation identities/required flags, previous regression and
alias collision against the complete current class peer set. CAS freezes that
set before and after validation. No latest/similarity alias resolution.

The owner-authored source binding catalog `ares.research.dictionary/1.2.0`
retains 1.1 source contract `family:"class", id/version, contract_id/version,
condition, roles, modules` and adds `class_ref` exact native class,
`source_id`, and `normalization_ref` exact native Normalization. Contract
identity is not semantic identity. It directly pins semantic class and all
module releases. Every relation appears with the same required flag and
exact slot bindings; optional false only via existing native proven-false
applicability. The rule remains executable `ares.taxonomy/1.1.0`, with
unchanged Rust schema, output and old frozen controls, and directly pins exact
Normalizer + source contract + semantic class + all module definitions.
K04 checks the actual source and Normalization before dispatch. The normalized
action role must be an enum whose exact condition matches an approved class
action, or whose entire output enum domain is a subset of class actions.
K06 independently resolves all exact current dependencies and validates source,
native definitions and full native Rust suite; no activation implied.

Old dictionary 1.0 and 1.1 source catalogs continue unchanged. No automatic
migration of old admitted controls/rules or synthetic digest substitution.

## Class authoring

`ClassResearchDomain` is a separate F03 task
`research_class_definition`, with only `taxonomy.class.inspect/search/read/
draft/repair/preview/test/stage`. Trusted owner supplies exact module release
refs (validated independently accepted module receipts and current heads),
normalized upstream observations and explicit semantic label/action bindings,
independent class control suite, exact reuse and separately approved model
catalog refs. Only abstract teaching facts are disclosed, not source field
names, raw records or frozen answers. A private immutable task-local vault
binds proposals, stage receipts, and proof; unknown stage is read back, not
repeated. Stage binds an exact dictionary candidate, never publishes.

K05 has separate explicit opt-in format `ares.taxonomy.class/1.0.0` route
and closed authorable wire description/aliases/actions/relations; owner injects
native identity and exact eligible module references, no source/upstream
mapping. Missing class format or synthetic authorization blocks before dispatch.
Legacy one-shot routes remain legacy-only. The owner may separately call
`publish_class_terminal` on an exact SUCCEEDED result with independently frozen
trusted controls and explicit authorization, then exact readback. No direct
model publication or runtime activation. Existing exact class can be reused
without a model only after current control/teaching proof and exact readback;
otherwise approved search/read/test on catalog refs. Cross-canonical-ID
alias reassignment is not inferred automatically.

Tests cover scoped actual K01 gate and alias collisions, same exact class and
module releases reused against difference source bindings, rejects omitted/wrong
semantic pins and wrong source/action mapping, real K06/Rust gate full-chain
diagnostics including optional normalization omissions. Local HTTP fixture
exercises actual F03/F04 bridge with too-broad first class proposal, independent
validation repair, staged-only and separate owner publication, zero-model
exact reuse, no dispatch without owner material/format, no changed reference.
No live model or product deployment claim.
