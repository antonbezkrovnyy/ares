# K16 — Reusable Parser graph (recovery checkpoint)

The independent graph source is reconstructed after the development workspace
was lost. It is a new implementation of the reviewed closed contract, not
a byte-for-byte restoration of the unpublished prototype.

- Versioned immutable Literal, Atom and Composite definitions; exact content
  refs, canonical ordering, transitive dependency closure, no runtime lookup.
- Finite deterministic literal/atom/composite execution; safe closed regular
  expression AST rather than arbitrary regex or code. Ambiguous alternatives
  fail closed rather than choosing the first.
- One raw layer and topologically ordered component/JSON/CSV/KV/CEF layers;
  strict typed selectors, RFC6901 paths, explicit missing/null metadata.
- Owner-stamped execution limits are explicit and independently validated.
  Bounded work, items, values, component visits, layers and protected traces.
- A component or graph may be examined offline with structural diagnostics.
  No source data is sent to an external model or service.

This checkpoint contains a Python reference kernel with four independent control
groups. Native F05/IR/Rust integration, gate parity and current CI are distinct
work, not claimed at this checkpoint. Existing v1 runtime remains unchanged.

## Reconstructed F05/IR and native candidate

The new source rule version is ares.parser/1.1.0 with component-graph codec,
owner-stamped execution_limits and a closed graph. Exact sorted independent
component definitions are included only when graph parsers are present. The
compiler derives parser_graph_dispatch for each source; native readback
recomputes it and checks source/definition/artifact digests. Parser extension
and validator 1.2.0 signal this contract. Legacy output schema remains tied
to taxonomy version and old canonical fixtures remain unchanged.

Independent mixed controls require exact parser captures on unique graph
parses (including later-stage failures) and full semantic output/lineage on
complete events. The Rust candidate adds graph execution and separate local,
bounded inspect-graph preview. Native verification requires the newly
compiled executable; do not use the earlier binary as evidence for graph
support. No change to main or deployment authorization is implied.

## Local verification of the reconstructed implementation

Rust 1.85.1 / Cargo 1.85.1, locked dependency build:
13 native tests passed, including frozen mixed graph/legacy controls and
rehashed component/dispatch mutation rejection. Newly compiled executable:
41 targeted Python/reference/native integration tests passed, zero skips.
The direct native inspect tests compare exact five-layer
component→CEF→KV→JSON→CSV outputs, protected traces and resource counters;
regular-repeat/optional/ambiguous-choice controls likewise compare native and
reference results. A bounded inspection response uses the existing F01 wire
byte limit. Twelve pre-existing F05/F07 fixture files remained byte-identical.
These are local verification results on the recovery candidate, not performance
or production deployment claims; normal repository CI remains independent.
