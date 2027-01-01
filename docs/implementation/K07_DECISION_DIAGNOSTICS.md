# K07/K05. Closed diagnostics for a settled rejected decision

A public trace from Qwen study 53173314056 shows Parser's sixth settled
model call rejected as `proposal.invalid_output`, with no F03 receipt
and eventual `tool.invalid_arguments`. It does **not** prove which provider
field or constraint failed. Earlier code discarded both the rejected payload
(correct) and every structured failure category (diagnostic gap). No
retrospective reconstruction or private trace key is justified.

The K05 research HTTP route verifies the pinned model and authoritative usage
before classifying the response. A rejected decision can retain a small
`diagnostic` object in the existing protected, digest-bound result:

- `response`: malformed choices/message/content/envelope, strict JSON decode
  failure or unsupported provider function-call response;
- `decision_schema`: missing/invalid action, unavailable tool, invalid
  authorable rule structure or another response-schema constraint;
- `tool_arguments`: schema failure inside arguments of an exact registered
  action/tool arm (not an F03 tool receipt);
- `proposal_materialize`: a well-shaped proposal or protected requirement
  cannot satisfy native materialization constraints;
- `feedback_text`: a well-shaped explicit feedback note fails its lexical gate.

Each category and property-path token is a fixed enum. Array indexes become
`$item`; tokens outside the fixed vocabulary become `$field`. Ambiguous
unions report their containing field, not a guessed branch. Paths have at most
12 tokens. No rejected provider JSON, tool ID, values, dynamic keys, raw response
body, answers, exceptions, credentials, sample, or hidden reasoning are
retained. Refusal, incomplete generation and budget overrun retain previous stop
reasons. Missing/contradictory usage, wrong model, unknown transport or unresolved
handoff remain UNKNOWN: no inferred decision diagnosis, settlement or new send.
Standalone F05 proposals are unchanged; this contract is for K05 research.

The optional public `decision_diagnostic` contains stage/category only, from a
scoped digest-verified F04 settled invalid action with no F03 outcome; receipt
is `not_applicable`, not rejected tool execution. Public analysis repeats only
those codes and sequence under `decision_failures`. The existing owner-encrypted
diagnostic envelope may add the closed path under the same explicit synthetic
grant and bounded detail budget (never plaintext owner file). A later decision
may receive this bounded diagnostic in the same authorized task-local K05
history. Historical traces without the optional marker remain unchanged;
missing diagnostic is not proof of successful output or a particular failure.

Diagnostics do not grant another attempt or make a proposal authoritative.
Independent F03/K07 recovery policy controls correction from settled no-effect
evidence and existing budget. UNKNOWN never retries. Runtime publication,
owner evidence, tool admission, materialization, schema and accounting do not
change.

Acceptance uses the actual local HTTP peer, F02/F03/F04/K05 ledger and ephemeral
test-only encryption: malformed content, wrong registered-tool args, invalid
native rule structure, materialization constraint, unavailable tool and extra
field; unknown usage non-replay; strict public projection and absence of
rejected sentinel from durable stores, public/decrypted owner artifacts and
later prompt. These are not evidence of real model quality.
