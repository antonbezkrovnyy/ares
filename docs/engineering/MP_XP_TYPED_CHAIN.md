# MP SIEM 28.0: exact typed chains and explicit native class selection

This is source-only **candidate-unverified** ARES→XP normalization code. It
extends the existing [literal XP backend](MP_XP_EXPORT.md), not the KUMA,
Logicore, Exchange, correlation, enrichment, UEBA or product-install paths.
No official SDK or MP tenant is claimed. The old mapping/1.0 literal formula
and default legacy capability matrix remain byte/digest compatible.

## Exact owner authorization, including K01 dependencies

The native executable rule `ares.normalization/1.1.0` carries ordered, typed
steps and terminal metadata. For an XP candidate the owner additionally
approves an exact K01 chain proof, not merely a native terminal projection or
a self-hashed embedded dictionary. `chain_authority` reads only the selected
published Normalization rule, profile, Parser and transitive semantic field,
transform/dictionary releases in the same scope; every dependency is the exact
current head and has a successful publication receipt. Normalization receipts
must be the existing independent owner normalization-controls gate. The
profile's actual dependencies and all transform/dictionary identities are
verified and the existing `lower_profile` is rerun from those exact bodies. Its
native result must be byte-identical to the admitted rules. No semantic field
name, terminal operation, dictionary entry or upstream reference is inferred.
Currentness is checked again before returning candidate bytes. Read-denied,
stale, wrong scope, missing profile, wrong receipt, or changed digest fails
closed. The candidate manifest contains approval, exact closure refs, canonical
receipt digests and primitive-catalog identity, all covered by its candidate ID.
It does not serialize raw K01 evidence, unrelated releases or confidential
teaching material.

The separate generic S11 handoff remains blocked for unapproved chains and
other target vendors. In this explicitly approved MP handoff, all independently
frozen stage controls include full chain lineage (`catalog`, ordered transform
and dictionary refs, operations). Existing F07 admission/actual native Rust
validation of full frozen positive/negative/boundary examples is required.
Stage and target control digests must agree with the owner request and each
case's ID/raw SHA. The XP algorithm is not used as its own expected oracle.

Owner request `ares.mp-siem-xp-request/1.1.0`: the same v1 request fields
`format`, `pin`, `rules_digest`, `examples_digest`, `stage_controls`, `mapping`,
`target_controls` plus `chain_approval`. The exact chain approval is:

```json
{
  "format": "ares.mp-siem-xp-chain-approval/1.0.0",
  "scope": {"installation_id":"<UUID>","tenant_id":"<UUID>","environment_id":"<UUID>"},
  "source_id":"<configured-source>",
  "bundle_id":"<exact admitted bundle digest>",
  "rules_digest":"<exact admitted rules digest>",
  "normalization_release_ref":"<full K01 rule ReleaseRef object>",
  "profile_release_ref":"<full K01 component ReleaseRef object>",
  "mapping_digest":"<canonical mapping digest>",
  "stage_controls_digest":"<canonical stage controls digest>",
  "target_controls_digest":"<canonical target controls digest>"
}
```

The two ReleaseRef values are objects (`scope`, `domain`, `kind`, `id`,
`version`, `digest`), not strings or native three-member rule refs. Assemble
the actual owner-approved request from the private stand; no placeholder is
accepted. Use the original private 0600 request file's SHA-256:

```sh
umask 077
python -m ares_core.mp_xp_export --stand-root /private/stand \
  --request /private/chain-request.json --request-sha256 <exact-file-sha256> \
  --approve-synthetic-export --output-dir /private/xp-candidate
```

The existing private stand lock and owner-scoped K01 auditor are required; an
existing research registry is required, never created to manufacture a proof.
The bundle is read using the existing read-export adapter. No rule activation,
replay, publication, SDK invocation, network, model call or tenant delivery.
The legacy `--registry ... --request ...` v1 route remains supported for
non-chain snapshots; it cannot authorize chains without the K01 reader.

## Scope of deterministic lowering

Only the one exact printable-ASCII literal-template Parser subset enters this
chain path. Every capture is a string. XP `length()` counts characters, so the
proven ASCII source plus canonical ASCII enum outputs are necessary to match
native UTF-8 **byte** limits. For every ordered step, guard non-null/nonempty,
input string byte bound, exact transform and (for string result) output bound
before advancing. Native canonical timestamp outputs also have a fixed
20-byte UTF-8 post-step resource bound (even though XP holds DateTime); a
19-byte syslog capture cannot bypass it. A failed intermediate step never falls through into a later
step. Required field failure drops the event; optional failure omits the
field. All required target checks occur before assignments to the vendor event.

| Existing native primitive | XP lowering (all unverified until official replay) |
| --- | --- |
| `nonempty-string` | exact identity, before/after byte guard |
| `enum` | exact finite key/value equality, unknown rejects, no fallback/table approximation |
| `uint-port`, `uint-bytes`, `uint-count` | guarded ASCII canonical whole unsigned decimal, exact range and unit before `number()`; no prefix parsing |
| `utc-timestamp`, `syslog-year-timestamp` | existing guarded calendar and explicit offset logic, normalized UTC; no inferred year/timezone |

Intermediate steps can only output string if another step consumes it;
type-incompatible chains reject at native shape validation. The terminal enum
mapping can contain values unreachable from earlier steps: the exporter
computes reachable finite terminal string values through each exact dictionary
and identity, and requires complete explicit coverage of that domain (never
just the terminal dictionary's full values). Numeric/temporal/identity steps
remain native typed operations, not arbitrary interpolation. IP output requires
unmodified string chain and Parser's exact canonical IPv4 capture proof.
No generic JSON/KV/graph chain or Unicode-byte approximation, external/dynamic
lookup, arbitrary transforms, XP correlation regex/match, or new native
operation is supported by this chain backend. Separate Parser subset work can
broaden it only with exact ASCII/missing/typing proofs.

## Explicit MP mapping 1.1.0 and optional class-filter

The owner may choose `ares.mp-siem-xp-mapping/1.1.0` (same shape as 1.0 plus
optional `class_filter`). This version uses exact documented MP 28.0 tokens:
80 actions, 65 objects, 3 statuses, 7 subjects, 94 source categories and the
5 mandatory importance choices. It also admits selected documented source,
subject, object string fields and `datafield1`–`datafield20`, `count.bytes`,
`count.bytes_in`, `count.bytes_out`, `count.packets`. These are owner-selected
semantic fields: bytes require native `uint-bytes` and bytes unit, packets
native dimensionless `uint-count`; the owner separately approves semantic
meaning and direction, not guessed from a field name. A numeric value is not
coerced to a string or vice versa. Existing V1 accepts only its original
conservative field/type/Enum vocabulary. Extended category.generic/high/low
must be an explicit **required constant triple** from the clearly complete
three-column rows in the documented table (15 supported). The mirrored table's
merged continuation cells are not reconstructed; unsupported hierarchy choices
fail closed until exact structured rows are obtained.

Optional `class_filter` is `{ "taxonomy": <exact native rule ref>, "class_id":
<exact native semantic ID>, "class_version": <exact version> }`. It means
**emit only observations classified by that native rule**, not all successful
Parser+Normalization observations. The emitted action and time must bind the
selected rule's exact normalized core roles, not constants or reinterpreted
values. Other MP mandatory fields (`object`, `status`, `event_src.category`,
`importance` etc.) and optional category tuples remain explicit independent
owner mappings; no guessed status, category, object or subject type from class
name/alias. A native object value (e.g. a file name) is not the MP object Enum.

The literal-source class filter checks the exact selected condition, all other
competing class conditions (ambiguous classification drops), required core
roles and legacy required module fields. For module 1.1, it checks all typed
bindings with native conjunction semantics: known false dominates unknown;
optional proven false skips; unknown or required false drops; an applied module
must have every required field and at least one output. A literal capture is
always present; an omitted optional normalized field therefore represents a
failed transform, not proof of missing raw input. Timestamp equality in module
applicability is explicitly blocked here; other codecs with distinct missing
semantics are blocked for this class-filter mode. Target controls compare the
independently Rust-admitted full native class results in addition to normalized
stage expectations. No native module is asserted to have a vendor module
counterpart. For independently published semantic class 1.2 source metadata,
existing `verify-xp-class` additionally rechecks exact current class/source/
module and chain proofs and direct action provenance. It remains separate
from candidate generation and never establishes MP ontology equivalence.

Sources: official MP 28.0 [enum values](https://help.ptsecurity.com/ru-RU/projects/siem/28.0/help/1084849419),
[source category](https://help.ptsecurity.com/ru-RU/projects/siem/28.0/help/1084831115),
[mandatory fields](https://help.ptsecurity.com/ru-RU/projects/siem/28.0/help/737430539),
[event schema](https://help.ptsecurity.com/ru-RU/projects/siem/28.0/help/2203906443),
[category hierarchy](https://help.ptsecurity.com/ru-RU/projects/siem/28.0/help/1084763531),
[string length](https://help.ptsecurity.com/ru-RU/projects/siem/28.0/help/343488267),
[number](https://help.ptsecurity.com/ru-RU/projects/siem/28.0/help/344993547),
[if](https://help.ptsecurity.com/ru-RU/projects/siem/28.0/help/346622603),
[drop](https://help.ptsecurity.com/ru-RU/projects/siem/28.0/help/3607594123).
The exact pages were examined in the existing MVP++ mirrored documentation;
only factual structured values/contracts were used, not old rule converter
code or vendor manuals reimplemented. `capability_matrix(chain=True,extended=True)`
explicitly records the new candidate-only subset; default matrix preserves V1.

## Evidence

`tests/test_mp_xp_chain.py` constructs independently declared synthetic literal
Parser/Normalization/Taxonomy controls, publishes actual K01 semantic,
transform, dictionary, profile and rule gates, admits actual Rust full frozen
controls, and checks the generated private AST against owner target controls.
Tests cover first and later enum miss, unreachable terminal mapping value,
intermediate size overflow, optional omission, canonical integer/timestamp,
no-class and required/optional module decisions, owner-request hash binding and
wrong unit/category/role/ref denial. Existing legacy XP and class tests remain. A separately tested production-shaped
private stand path publishes the actual reusable semantic class, module and
source contract, independently passes K06/Rust admission, verifies the exact
chain class metadata (zero outside-class emitted controls), and reopens the
stand to run the exact file-hash-approved request with the same candidate ID,
without activation.
The AST interpreter is strictly a local model of documented XP operations;
official SDK compile and one-case-per-input replay (with exact target schema,
macros and product version) still required. Candidate status stays
`candidate_unverified`, no SDK verified, product imported or Community delivery.
