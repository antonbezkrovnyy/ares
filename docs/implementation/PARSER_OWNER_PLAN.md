# Owner-authored Parser plan: from awaiting_plan to an actual bounded task

This is a private local operator contract for the working stand, not a new model tool, provider, external exchange format, or generated target Parser. The actual module is `ares_core.parser_owner_plan`. It validates the owner's evidence and intent, not the truth of a candidate grammar. K06 owns the durable bind, admitted worker/model, terminal handoff, independent K01 publication, Rust gate, bundle activation/replay and complete-only event export.

## Inputs and separate permissions

1. Load an explicitly approved small **synthetic or noncustomer** fixture through local F07. Existing admitted source produces a real Parser failure; K06 `collect` creates a scoped receipt in `awaiting_plan`. An entirely new source with no active bundle is a different bootstrap problem. Do not manually invent an observation, failure, runtime pin or task ID.
2. Read the exact feedback receipt and historical attempt pin. The trusted local stand must authorize retained RAW access separately using K06's material read. Missing, evicted, expired, changed, foreign or already resolved material cannot be silently replaced by an example from an unrelated corpus.
3. The owner authors a protected JSON file. Bind identifiers to actual receipt, exact historical (not current active) pin, source, scope and operator; identify the intended native rule family/version/capture schema, describe the objective and expected interface, supply a training observation and independent controls. Do **not** derive labels from the candidate, model output or an existing Parser run. Provide a different withheld blind set before the research begins. The actual expectation comes from the owner's source specification/independently understood fixture, not the adapter.
4. Approve the exact file SHA-256 (including bytes/formatting), local research purpose and noncustomer classification. Keep the complete file private, in the owner-controlled stand; do not copy it into public telemetry, Git, prompts, or knowledge exchange. A new digest is a new proposed plan, not an update to the already-bound task.
5. The trusted host validates with `load_owner_plan(body, expected_sha256=..., scope=..., source=..., operator_id=..., feedback=..., runtime_pin=..., retained_raw=...)`. Reference arguments must come independently from the configured stand, actual K06 receipt, historical F07 attempt and authorized RAW port, **not** be copied out of the untrusted JSON to “verify” itself. The module has no filesystem/network, F02, registry writes, rule generation, or external effects. Reopening an already open bound task requires the original exact approved bytes and stored identity; it does not authorize a replacement.
6. `plan.domain_kwargs()` supplies the real K03 constructor with the exact training and adaptive owner controls. Blind data never enters those constructor inputs or any worker tool. The returned projections are detached from the immutable validated plan. Default `synthetic_authorized=False`. An explicit, separate trusted decision `model_material_authorized=True` may permit a synthetic material projection **before** binding the F03 task inputs. Noncustomer local data cannot use that path in this first stand. Even when enabled it is not permission to invoke any external or local model: F04/K05 route, recipient, budget and actual data-transfer approval remain separately governed. The plan JSON has no such field and rejects one.

## Exact JSON shape (version 1)

All keys below are required; no unknown top-level keys. Identity/schema values shown here illustrate the shape: use real `RuntimeStand` receipt fields and actual approved SHA-256 instead of placeholders. The source and target identity are owner choices, not heuristics. The scope includes UUID4 `installation_id`, `tenant_id`, `environment_id`.

| Field | Owner requirement |
|---|---|
| `version` | exactly `ares.parser.owner-plan/1` |
| `scope`, `source`, `operator_id` | exact configured stand scope, F05 source token and operator UUID4 |
| `observation_id`, `attempt`, `feedback_ref` | actual K06 receipt, exact UUID4, revision, F01 runtime_feedback VersionRef |
| `runtime_pin` | actual historical F07 pin: scope, source_id, bundle_id (SHA-256), artifact_digest (SHA-256), runtime_version |
| `input_sha256` | SHA-256 of actual retained UTF-8 RAW bytes (no LF framing) |
| `classification` | `synthetic_fixture` or `noncustomer_local_fixture` |
| `local_research_authorized` | literal boolean `true` |
| `target` | exact object of native F05 `rule_id`, `version`, `capture_schema`; no candidate rule fields |
| `objective` | exactly K03 criterion `exact_parser_captures_and_full_consumption` |
| `owner_contract` | nonempty string `goal`, `interface`; optional `source_notes`, `success` strings; no arbitrary rule/code or hidden controls |
| `training` | 1–16 K03 samples (existing domain bound); objects `id`, `raw`, `provenance`. Exactly one `provenance=retained_observation` row must equal authorized RAW; others `owner_training.<local-origin-token>` |
| `controls` | native K03 held-out `id`, `category`, `raw`, `expected`, plus local provenance `owner_validation.<local-origin-token>` |
| `blind_controls` | separately withheld native K03 rows, provenance `owner_blind.<local-origin-token>` |

For example, an owner-declared JSON source expects a label capture named message_label. These three illustrative control rows show the exact native expected shape (use different distinct row bytes in training, adaptive set, and blind set):

```json
[
  {
    "id": "validation-positive",
    "category": "positive",
    "provenance": "owner_validation.source-spec",
    "raw": "{\"family\":\"notice\",\"label\":\"checked-by-owner\"}",
    "expected": {
      "outcome": "unique_match",
      "captures": {"message_label": {"state": "present", "path": "/label", "value": "checked-by-owner"}},
      "residual": ""
    }
  },
  {
    "id": "validation-boundary",
    "category": "boundary",
    "provenance": "owner_validation.empty-label",
    "raw": "{\"family\":\"notice\",\"label\":\"\"}",
    "expected": {
      "outcome": "unique_match",
      "captures": {"message_label": {"state": "present", "path": "/label", "value": ""}},
      "residual": ""
    }
  },
  {
    "id": "validation-negative",
    "category": "negative",
    "provenance": "owner_validation.unrecognized-family",
    "raw": "{\"family\":\"different\",\"label\":\"other\"}",
    "expected": {"outcome": "unknown_format", "captures": null,
                 "residual": "{\"family\":\"different\",\"label\":\"other\"}"}
  }
]
```

`candidate_rejected` is the explicit K03 cross-family negative: a legitimate peer may match the record, the candidate must not. `unknown_format` requires no match; ambiguity or parser errors never count as success. Every accepted capture declares exact state and provenance path (`present` also declares exact typed value; `missing` does not invent a value). Success must consume the whole record (`residual:""`); a rejected candidate leaves full raw residual, not a partially accepted event.

The adaptive and blind sets each contain positive, negative and boundary controls and use the existing K03 limit `MAX_CONTROLS`. No ID or exact record digest may be reused across training/adaptive/blind. The existing K03 wire/record/control size and F01 strict JSON limits are used, not a new product throughput or grammar limit. The plan rejects exact literal copies of withheld rows into visible owner prose. This proves disjoint record identities and lane declarations, **not** semantic independence or provenance authenticity. The single trusted operator must independently choose evidence, keep hidden answers out of model-visible prose, and verify that the declaration of synthetic data is true. No algorithm can establish this from text alone.

## Binding and acceptance

```python
# bytes and expected_sha256 obtained from the explicitly owner-approved private file.
# feedback, pin, raw obtained from the trusted K06/F07 ports.
plan = load_owner_plan(
    approved_bytes, expected_sha256=approved_sha256, scope=stand.scope,
    source=stand.source, operator_id=stand.operator_id,
    feedback=feedback, runtime_pin=historical_pin, retained_raw=raw,
)
domain = ParserResearchDomain(
    plan.scope, **plan.domain_kwargs(), competing_rules=actual_scoped_peers,
    catalog=authorized_registry_session, store_path=private_store,
)
# The host persists plan.digest, plan.content_digest, plan.controls_digest,
# plan.blind_digest plus identity, then separately binds TaskPlan.for_domain(domain).
# No model is invoked by this example.
```

`plan.summary()` offers safe owner-side identity/count/hash metadata only. It does not contain the raw, contract prose, expected captures, or blind rows. The exact approved file digest and canonical content/controls/blind digests are different identities; persist each where needed. No digest or flag proves route permission or publishing.

After an actual F03 terminal candidate, the trusted owner calls `plan.evaluate_blind(rule, competing_rules=...)` with the exact candidate native rule and actual scoped competing rules. It checks target source, family/version/capture schema and runs the existing K03 evaluator over previously frozen, separately held-out controls. The result includes check statuses and proof digests, never raw captures. A candidate passing adaptive controls can still fail blind; block publication in that case. Blind checks supplement K01 previous/dependency/peer controls and F07 full Runtime gate; this adapter does not replace either, create a new native rule, auto-normalize, or activate a bundle.

## Actual verification

```sh
ARES_RUNTIME_BIN=/trusted/path/ares-runtime PYTHONPATH=src \
  python -m unittest discover -s tests -p test_parser_owner_plan.py -v
```

7 local tests passed including: exact file digest, malformed/duplicate JSON, foreign scope/source/operator/feedback/pin/retained input, consent and model-field rejection, control coverage and no cross-set ID/raw overlap, provenance and residual invariants, immutable projections, separate synthetic model material opt-in, and an actual candidate with a short max_bytes passing adaptive but failing independent blind length check. A real local stand with an admitted Rust bundle produced an actual unknown observation, K06 `awaiting_plan`, authorized retained input read, exact owner plan validation and real K03/F02 binding in `REQUESTED` with the actual domain input/goal refs. No provider request, embedding, external dispatch, generated target rule, publication or customer corpus was involved.
