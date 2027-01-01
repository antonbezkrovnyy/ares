# K15.4 — Native, bounded, typed Normalization composition

The versioned source-binding profile `ares.normalization.profile/1.1.0` pins
an exact published Parser, semantic fields and a linear ordered list of
published transform component references per field. A transform's dictionary
is its exact independently published dependency, not a mutable head or
caller-supplied mapping. The owner approves an explicit `chain_policy`:
max_steps per field, max_total_steps per record (both within existing F05
32-field work envelope), max_intermediate_utf8_bytes (within 4096 input bytes).
At least one field has more than one step; a legacy source binding with no
composition keeps the original format.

Independent K01 controls are source/Parser-bound. Each independent primitive
asset/dictionary has its own frozen evidence; every chain field must be
covered by a successful source-bound frozen observation, with negative and
boundary controls, training applicability, and exact step lineage. The
existing owner profile workbench reads the exact source profile, checks,
and deterministically stages a native candidate, never publishes. A separate
trusted publisher reruns the independent gate and exact dependency lowering.
A trusted owner can create an exact chain profile directly. The protected
bounded model-selected chain profile workbench is specified in
[K15_CHAIN_AUTHORING.md](K15_CHAIN_AUTHORING.md); it is not arbitrary graph
or unapproved chain execution.

The closed native rule `ares.normalization/1.1.0` embeds exact component and
dictionary release identities, fully materialized parameters/mapping, owner
resource bounds, and canonical primitive catalog format/digest. Legacy
terminal operation/unit/mapping fields are verified derived projections for
Taxonomy binding, not independently executable suggestions. Every step's
input/output type and unit are checked against the shared manifest.
Current seven primitives accept nonempty raw strings. The tested composition
uses two independently published dictionaries: read/list → view/enumerate →
read/list, demonstrating actual intermediate transformation. An integer or
timestamp result cannot be implicitly cast back to string; a type-compatible
string chain still needs actual successful owner controls. Neither runtime nor preview accesses K01,
a clock, a model, shell, arbitrary expression, remote lookup or locale.

Runtime IR normalization extension 1.2.0, validator 1.3.0, chain event
schema 1.2.0. Every successful projected field has exact catalog and per-step
transform/dictionary/operation lineage; old event schemas and legacy IR
digests remain unchanged. Missing/null/empty/type/invalid/range/unknown enum
and fixed timestamp context errors stop that field at first failure. Resource
limit is a fixed diagnostic; no truncation. Required failures prevent complete
event, optional failure has no fabricated value. Scoped input mismatch denies
the chain. Native Rust validates source digest reversibility, scope/reference
shape, consistency of repeated exact refs and mappings, actual type chain,
catalog pin and resource limits even if an adversary recomputes bundle hashes.
Durable runtime flow validates chain lineage shape/scope; the stand binds emitted
chain lineage to its actual admitted native artifact. There is no fallback to
legacy terminal-only execution. Native target-neutral chain export/handoff is
explicitly denied until target-specific exact equivalence is supported; XP28
and Logicore YAML/VRL remain distinct.

## Evidence

Standalone local exact Rust1.85.1 build, offline locked dependencies:
12/12 preexisting Rust tests including new shared catalog metadata test,
2/2 new owner→F03→K01→compiler→actual Rust chain tests (positive, boundary,
invalid input, resource, foreign scope, type/reference/terminal tamper), 14
existing durable runtime flow tests. 13 legacy Python owner/compiler tests
unchanged. New F05/F07 structural schemas generated with legacy fixture bytes
unchanged. Graph-integrated final rebase requires the exact combined test run.
No external model, customer data, secrets or remote publication.

## K06 exact assembly and replay

K06 now explicitly permits the new native Normalization rule format only with
exactly one direct published, current chain profile component and exact Parser
rule. It recursively visits every scoped current dependency, independently
re-lowers the profile via the verified closure and compares exact native bytes.
A chain retained from the previous F07 bundle must be explicitly reselected;
it cannot be inherited without its K01 closure. This does not substitute for
publisher evidence or Rust gate. Native Parser graph K06 component assembly is
a separate coordinated owner integration.

Actual local synthetic acceptance: two independently published source-bound
chain profiles reuse the exact ordered transform/dictionary definitions. Their
taxonomy rules are independently checked and published through F03. K06 admits
with the real Rust gate, stale selected profile rejects admission and activation,
revoked content access prevents assembly, retained chain omission rejects
successor admission. After exact CAS activation of the first bundle an
unknown-family observation is retained; second K06 assembly/activation keeps
all previous frozen examples and adds the new family. Explicit F07 same-identity
replay emits a complete event on the exact new chain Normalization release.
This is real activation and manual F07 replay, not a claim that an F02 feedback
occurrence was automatically resolved. 1/1 actual K06 acceptance passed.
