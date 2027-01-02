# Observed action enum proposal (draft only)

The neutral provisional normalization catalog uses the F05 core field names and
implemented primitives. Its standalone default permits `action` as a nonempty
string. A trusted owner installation can explicitly enable a **draft-only**
model-proposed action enum across the approved live source without preparing a
new policy for each occurrence:

```sh
python -m ares_core.provisional_catalog --allow-observed-action-enum-draft
```

This produces canonical catalog JSON with
`allow_observed_action_enum_proposal: true`. Embed that catalog in the existing
exact, SHA-authorized `ares.pg.provisional-normalization-route/1` policy. It is
mutually exclusive with `--action-dictionary <owner-json>`; an independently
approved dictionary remains a separate explicit choice. Existing policies
without the new flag keep their previous exact-mapping behavior.

The exception permits only the normalized field `action`, operation `enum`,
unit `null`, and a singleton mapping whose key equals the exact present string
from the selected **observed** capture. Its value is one proposed canonical
token. No other normalized field, absent/non-string capture, additional mapping
key, or unobserved action value is permitted. For example, an observed lexical
`READ` may produce the provisional dictionary `{"READ":"read"}`. The token
`read` is only a model hypothesis; it does not establish source semantics.

An executable normalization draft and an executable, still-unapproved taxonomy
draft may be evaluated through the separate provisional native preview path.
Required core roles and actual operation types still have to be available; an
unknown action value does not silently match this singleton rule. No source
wall-clock timezone is inferred. Missing typed fields or incompatible class
bindings remain explicit provisional gaps or non-executable proposals.

Neither this owner option, reviewer model agreement, native structural parity,
nor a provisional preview grants independent semantic control, K01 publication,
full F07 bundle admission/activation, or final event authority. Those separate
independent gates remain mandatory. No raw record is stored by this option.
