# F05 literal-template: deterministic structured text capture

The first real operator-selected Cisco ASA access-list record was not expressible by the previous strict JSON-object or ordered-key-value codecs. The new codec is a generic **bounded literal template**, not a Cisco-special-cased parser, global syslog implementation, copied MVP++ rule, regex engine, arbitrary executable code, or rule inferred from one observation. A device/family rule must explicitly declare stable text and capture boundaries, be independently validated, and be admitted through the existing K01/F07 gate. All peers still run; two matches remain ambiguity.

Native `ares.parser/1.0.0` adds `codec: "literal-template"` with exactly one additional field:

```json
{
  "template": {
    "parts": [
      {"literal":"begin(","key":"id","mode":"uint","words":1},
      {"literal":")@","key":"host","mode":"token","words":1},
      {"literal":":","key":"body","mode":"words","words":3}
    ],
    "suffix":""
  }
}
```

This generic example accepts `begin(23)@device-x:alpha  beta gamma`, preserving the double internal space. The existing rule `captures` list must contain every part key in the same order, with distinct names and keys and each `required:true`. Discriminators are empty: exact literals are the structural/family constraints. Other codecs keep exactly their previous native rule shapes and digests, without a template field.

- Input/literals are printable ASCII in this codec. Native record, input bytes, rule count and field bounds are the existing F05/IR limits; no new production rate claim. The total literal bytes must fit the selected rule byte cap. The first prefix and final suffix may be empty; subsequent prefixes are nonempty. A last empty suffix consumes the rest of the record.
- Each nonwords capture consumes nonempty, non-space text to the **first exact next literal**, or end of input if final suffix empty. No backtracking or regex. Modes: `token` printable non-space text; `uint` ASCII digits (preserved string, no unit/range interpretation); `ipv4` four decimal octets 0–255, no leading zero except zero; `hex` literal lowercase prefix `0x` followed by at least one ASCII hex digit; all have `words:1`.
- Mode `words` has a fixed count 2–32 within existing field limits. Internal one-or-more ASCII spaces are preserved; no leading/trailing spaces inside captured span. The next literal must start with space, or be the empty final suffix. The full suffix must match exactly with no trailing garbage. Every captured value is a raw string with lineage `template:<key>`. No inferred date zone, port/count semantics, or action semantics.
- A different message layout, optional field, IPv6, quoting/nesting, non-ASCII or multi-line framing needs a separately supported grammar or explicit capability work, not partial-match success. Choosing one sample's literals is not proof of intended framing.

## K03/K05

`parser.probe` conservatively recognizes a printable numeric PRI-prefixed record (generic syslog-like structure) as a **literal-template candidate hint**; this is not proof of a valid syslog record or actual parser applicability. Its field count is a bounded whitespace-lexeme count, not an inferred capture schema. JSON/KV probe semantics unchanged.

`parser.capabilities`, `parser.inspect_format(literal-template)` and `parser.inspect_component(literal,index)` describe the registered contract and exact authorized template part. Generic syslog-envelope remains unimplemented as a universal standard codec. Inspecting a declared template does not enable reusable executable components, arbitrary regex/code, or cross-scope reading. Actual source text is visible to a model only if the existing separate synthetic data/material/route authorization allows it; this real corpus is **local only**.

K05's provider response schema has two closed native authoring arms: previous JSON/KV fields unchanged, or literal-template including the closed parts/suffix structure. Local materialization supplies the trusted identity, validates the native shape, rejects arbitrary fields. No F03 input argument can contain arbitrary template/code; only the existing protected proposal path can draft. Trace allowlists include the actual codec enum, not source content.

## Evidence

Synthetic unit and local scripted F03 tests independently declare exact captures and residuals for changing source/destination/interface/action/protocol/host/severity/ports/count/hex, padded timestamp and blind examples, malformed IP/port/hex/arrow, other message family and trailing bytes. A separate unrelated non-syslog template proves engine generality. A second matching rule is ambiguity, not preferred parser.

Operator-approved local corpus verification used exact lines from `react-open-agent` main commit `7e52eaaeb3da444666aa340cc1ec1df47d0bbebd`, public test-data blob `eca9b68d4880ca8a9155abd5cbc112141ad1410e`; no real RAW records were copied into this repository or transferred to models. Actual Python reference execution:
- line 1: SHA-256 `e3132570244fd149d01f3d72dd7dee4385cc367a75cb124aea033da46fe0a998`, 192 bytes; literal-template probe, unique_match, 17 exact independently transcribed string captures and paths, residual 0.
- line 17: SHA-256 `ce0a898788bbf6f2629588674ad262e2902dcda30b5ba00354c9ac4c813987e2`, 187 bytes; different values, same exact 17 captures, residual 0.
- line 25: SHA-256 `c3c79ff9a457a3d3ee7a690e171ceca1ac10544d011522b0de2319fe9ce99b18`, different family 106023; correct unknown_format, full residual retained.

These observations are **not** claims that every ASA family, syslog format, capture contract, correct source timezone, or real-model authoring is supported. The real corpus timestamp has an explicit year/date/time but lacks a timezone; neither the parser nor a model may invent the missing timezone. Normalization requires an explicit owner-approved source time context, then independent full F05 and Rust gate checks. No external LLM or embedding calls were made.

```sh
PYTHONPATH=src python -m unittest discover -s tests -p test_literal_template.py -v
```

Actual 5/5 focused tests passed, including a real scripted F03 probe→inspect→protected draft→component inspection→execute→evaluate→finish. Existing F05 suite 14/14 and Parser inspection 3/3 passed; Rust/IR parity and downstream time-context capability are separate verification work.
