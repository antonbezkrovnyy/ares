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
