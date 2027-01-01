# K05 independent module-definition authoring route

Separate from Taxonomy 1.1 source mapping. An existing definition is reusable; a newly authored definition is a **different owner research task**, a private K01 dictionary candidate, and only an independently authorized owner can publish it. No class/mapping edit, source field binding or runtime activation is available in this route.

## Before any model dispatch

The actual owner must be a bound scoped `ModuleResearchDomain`, with exact F02 kind `research_module_definition`, owner taxonomy and exact descriptor of registered `taxonomy.module.*` tools. It reads genuine independently frozen module controls and authorized teaching material and pins the source-independent semantic slot contract to the task. The domain's explicit `model_material_authorized` property must be true; a ResearchMaterial grant by itself cannot activate model transfer for a local-only owner task. The existing F04 task/lease/route/payer/data-category/synthetic material ACL and resource bounds also apply, including final pre-send reauthorization.

The actual `proposal_context(task_id)` must pin exactly `ares.taxonomy.module/1.0.0`, the owner allocated module ID/version, `upstream:null` (no source mapping), and nonempty canonical `semantic_slots` (name, type, unit, existing native limits). Context is protected, cross-checked with owner format and task type/descriptor, and rechecked immediately before the POST and again before binding a settled proposal; a constructor override cannot change it. The initial model view contains only the version label. The authorized inspect tool supplies abstract semantic slots and synthetic teaching evidence; search/read expose only separately approved catalog material. No independently frozen controls, upstream normalized source-field bindings or RAW are sent in the initial view or automatically embedded in the response schema.

The chosen K05 operator route configuration must explicitly include `ares.taxonomy.module/1.0.0` in `supported_rule_formats`. Default 1.0 and even an otherwise permitted Taxonomy 1.1 mapping route are incompatible; fail `schema.unsupported` before any F04 intent/reservation/HTTP. A missing owner's synthetic-material grant fails `policy.denied` before dispatch. No silent alternative provider, module creation, or fallback grammar.

## Separate protected decision schema

Only the actual module task's allowlisted tools are offered: inspect, search, read, draft, repair, preview, test, stage. Generic Taxonomy mapping tools/fields cannot be used here. The provider wire names this distinct schema `ares_research_taxonomy_module_v10`. Draft and repair are exclusively inline `action=propose` with registered `taxonomy.module.draft` or `taxonomy.module.repair`, a fresh slot (and repair base where required), and the complete definition's authorable fields. The native `format/id/version` are supplied locally, never invented by the model. The response can supply only:

- `description`, bounded text;
- `slots`, the exact owner-approved ordered semantic slot list; integer supports bytes/null, string/timestamp unit null;
- `fields`, sorted unique semantic output field descriptions referring only to approved abstract slots;
- `applicability.all_of`, bounded canonical unique slot predicates: present, or equals with exact string/nonnegative safe integer (timestamp string validated by native semantics). Empty means unconditional.

No normalized source field names/bindings, class condition, inline source rule, dependency references or arbitrary executable operations belong in this wire. K05 checks exact slots and native `module_definition_shape`; K04 independently judges semantics, owner controls, teaching fit and exact registry evidence. Independent definition creation may be withheld if an approved equivalent is reusable. Model finish specifies an exact slot and explicit `target:"catalog"` (verified reuse) or `target:"draft"` (verified staged dictionary candidate), not an unstaged hypothesis. Finish creates no release; publication/reuse confirmation is a separate owner K01 action. No generic feedback action is offered by this module-definition slice; explicit defer remains available. Future module-specific protected feedback/requirements and model-quality study need their own owner-evidence contracts.

## Local proof

```sh
PYTHONPATH=src python -m unittest discover -s tests -p 'test_module_authoring_gateway.py' -v
```

7/7 targeted tests passed (six actual localhost owner-route integration cases and one separate schema test). The test uses actual F03/F04/K05 localhost wire, genuine K01 scoped owner, real upstream normalization evidence and independent frozen module controls. The scripted peer discovers the semantic goal, an authorized catalog and abstract teaching samples; it intentionally proposes a too-broad applicability predicate, observes a real failed preview/test, makes an evidence-backed repair, then stages and finishes a validated definition. The model-facing payload contains no held-out answers or raw source field names, and no module definitions are published by this loop. A separate catalog reuse case finishes the exact already owner-approved reusable module without creating a duplicate native definition.

Negative cases verify unsupported mapping/legacy route and independently local-only module material (even with synthetic route grant) cause zero F04/HTTP, source slot contract override is rejected before dispatch, invented slot in proposal is charged/settled rejected rather than a bound definition, old mapping/legacy schemas stay exact, and module schema cannot be used as a mapping schema. No actual external model was invoked. This proves the authority and wire path, not model quality; a future real study must use an explicitly enabled module route, independently approved corpus, budget and a distinct module research trace/profile, not relabel a Taxonomy mapping study. 
