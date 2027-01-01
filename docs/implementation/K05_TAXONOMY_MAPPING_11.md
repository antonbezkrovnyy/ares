# K05 version-aware Taxonomy 1.1 mapping

This is an authoring wire for the already owner-authorized, independently defined reusable modules. It is not a module-definition authoring task, a source-independent class author, a publisher, or an activation mechanism. Existing 1.0 domains retain their original wire shape, native identities and digests.

## Exact owner and route pins

The trusted K04 owner supplies `proposal_context(task_id)`. Legacy context is unchanged. Multi-module mapping requires exactly the following new owner context metadata, alongside the existing domain/rule identity/upstream:

```json
{
  "rule_format": "ares.taxonomy/1.1.0",
  "module_refs": [{"id":"measurement.bytes","version":"1.0.0","digest":"<actual native definition SHA-256>"}]
}
```

The native refs list is nonempty, exact, unique and canonical by module ID; it is bounded by the existing native F05 field/attachment limit. Actual K04 obtains this list from independently approved currently authorized source class attachments. The K05 bridge checks the domain's declared format and actual context; a constructor-supplied override cannot downgrade or substitute the multi-module context. The private context is pinned on every model call and rechecked immediately before physical send. It also checks the current owner context before presenting a previously confirmed hypothesis or binding a settled multi-module result.

An operator-configured ResearchProviderConfig must explicitly include `ares.taxonomy/1.1.0` in immutable `supported_rule_formats`. Its default permits only the three legacy 1.0 formats. Ordinary existing ProviderConfig and legacy one-shot F07 proposal remain legacy-only. Unknown/downgraded/incompatible route format is rejected `schema.unsupported` **before** F04 intent, reservation, credentials or HTTP dispatch. No fallback schema/model/provider. This format capability does not authorize material transfer, payer, source, task, budget or model dispatch by itself; existing F04/K05 guards still apply. Any serialization of the immutable format tuple for owner route metadata must encode it as a list; legacy default route digest should retain its previous canonical config representation.

## Versioned wire and scoped selection

The provider schema for a 1.1 hypothesis is closed and separate from 1.0; controller injects native mapping format, rule ID/version and exact normalization ref. The provider response supplies only authorized mapping fields. The module list contains native `module_ref` with exact `id/version/digest`, owner attachment `required` flag, and `bindings` of exact module slots to existing normalized fields.

- The model **does not** get the private allowlist or module definitions appended to its initial prompt or schema. The initial view exposes only the exact mapping format. Use actual authorized class and reusable module catalog discovery/read tools; independently confirmed attachments and definitions appear as protected owner observations, not generated identities.
- Module refs in a proposed native mapping must equal the full ordered owner allowlist exactly: no invented digest/module ID/version, omitted attachment, extra attachment, duplicated attachment, or reordered substitution. Optional is runtime applicability, not a choice to omit an owner attachment. No legacy inline-module object or new module definition in this wire.
- Every source binding and condition/core field must refer to an actual upstream normalized field. Native shape validation checks closed structures, canonical binding slots and module order. K04 independently checks exact owner class, required flags, module definitions, slot types/units and semantic bindings at its draft/preview/test/stage/final gates. K05's validation is not a publication or proof.
- On confirmed F04 accounting, protection binds the rule to its exact step and fresh slot. The ordinary actual F03 owner tools execute preview/test/stage; terminal finish only returns an owner-validated candidate. Subsequent independently authorized K01 publication and F07 admission/activation/replay are separate actions.

If no module definition is approved or a needed module does not exist, the current mapping task cannot make one up. It should report the actual gap or defer; owner-scoped independent definition research is a different task/profile/response schema.

## Actual checks

```sh
PYTHONPATH=src python -m unittest discover -s tests -p 'test_multimodule_gateway.py' -v
```

6/6 tests passed using the actual native multi-module code, real K04/K01 owner, F03, F04 and localhost K05 HTTP peer, not an LLM. The positive peer accessed the exact class and both existing module attachments through real catalog tools, composed the mapping from those observed attachments, and passed independent preview/test/stage/finish. Actual candidate matched the separate owner-approved native mapping; no K01 release was published. First provider request did not disclose module IDs/digests or held-out observations. The default legacy-only route and caller downgrade were denied before any F04/HTTP dispatch. A fabricated module reference/digest was a known rejected response with settled usage, no stage or release. Unit negatives reject missing/duplicate/reordered refs, invented digest, unknown upstream field, inline module definition, legacy module field and wrong format. The exact previous canonical provider-schema digests for Parser, Normalization and Taxonomy 1.0 were verified unchanged. No external provider or real model was called.

These tests verify the gateway contract, not actual model authoring quality or autonomous module-definition creation. The latter requires a separate task, exact semantic slot contract, independent controls/gate, explicitly authorized versioned provider route and owner publication.
