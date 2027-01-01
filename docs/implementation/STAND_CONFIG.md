# S06 owner-local desired/observed configuration ledger

This first slice implements immutable validated configuration revisions, explicit
desired selection and actual stand observation. It intentionally does **not**
implement a config executor, live infrastructure reconfiguration, distributed
inventory/health, model policy modification, secret management, or knowledge
activation. Scope is the existing one-owner, one-installation local stand.

## Exact authority and persistence

Use the existing private stand root with its exact scope, source and operator
ID from the owner-only stand manifest. The OS owner controls the root, and
all methods acquire the same exclusive stand lock as normal operations.
The config ledger is a separate owner-only SQLite file control-config.db.
Every operation rechecks the exact scoped stand identity. No event payload,
retained RAW, provider credentials, prompt, or model material is read or written.
This is local file authority, not a new distributed identity service.

Only the existing closed native stand config format is accepted: scope,
source, operator ID, actual Rust executable SHA-256 and explicit existing
FlowPolicy limits/overflow. Scope, source and operator identity cannot be changed
by this component. Unknown keys, unsafe/invalid config, secret fields and
malformed policy are rejected. There is no arbitrary string or extension for
new deployment settings. Revisions bind the content digest, parent, actor,
operation ID and time; a file-based proposal also binds its explicitly
approved original file SHA-256. The revision, receipt and observation digests
are independently checked on readback. These checks detect inconsistent
recorded content, not adversarial tampering by a privileged OS owner who can
rewrite both content and digest.

All writes have an explicit UUID operation ID, durable receipt and exact
request digest. Every desired select and observation additionally names the
expected generation. Duplicate already-committed requests read back the
original receipt before evaluating the now-current generation; different
requests with the same operation ID conflict. For a file proposal whose local
file is no longer available, use the operation readback command instead of
resubmitting changed input. The shared owner lock and SQL transaction prevent
concurrent successful writes for the same generation; a caller can receive
stand_busy and reconcile, not silently apply an alternative.

## Explicit commands

An owner runs the commands with the common prefix:

```sh
python -m ares_core.stand_config --root PRIVATE_STAND_PATH --scope-json 'EXACT_SCOPE_JSON' --source EXACT_SOURCE --operator-id EXACT_OPERATOR_UUID --runtime EXACT_LOCAL_BINARY COMMAND ...
```

Use a fresh UUIDv4 as OP for each new logical operation, the same one for
readback/replay. Review the outputs before approving the next command; these
are separate operations, not an auto-applied configuration pipeline.

| Command after prefix | Actual effect |
|---|---|
| init --operation-id OP | Provision the independent ledger (no desired revision or apply). |
| status | Read persisted metadata and actual closed stand config digest under lock, without mutation. |
| stage-current --expected-generation 0 --operation-id OP | Stage exact current config as a candidate, not selected. |
| stage-file --config PRIVATE_FILE --sha256 APPROVED_FILE_SHA256 --expected-generation N --operation-id OP | Stage reviewed private closed owner config (mode 0600, exact original bytes). |
| revision --revision DIGEST | Read exact immutable candidate and parent under local owner authority. |
| select --revision DIGEST --expected-generation N --operation-id OP | CAS desired selection of candidate staged against current desired parent. |
| observe --expected-generation N --operation-id OP | Independently read actual stand config and hash actual executable; commit the observation against that desired generation. |
| rollback --revision PREVIOUS_CONFIRMED_DIGEST --expected-generation N --operation-id OP | Explicitly select a previously observed matching revision as new desired; does not apply it. |
| operation --operation-id OP | Exact scoped committed receipt readback after lost acknowledgment. |

An initial desired selection changes generation 0 to 1. An observation only
records a fact; it never modifies stand.json or activates a bundle. A desired
change invalidates freshness of the previous observation without deleting that
historical fact. Unobserved or stale desired state, actual config drift, actual
binary mismatch or unavailable executable are distinguishable. A known
historical matching config may be reported as observed_revision when it is
actually present and its binary matches, but it is not claimed as the current
desired match. last_matching_revision preserves the last independently matched
desired state, and rollback requires an actual stored matching observation.

The status named matching means exact desired/observed config and binary
content equality **at the recorded observation**, not service readiness. The
read-only status checks the current actual config digest but does not rehash
the executable or make a live service probe; those fields explicitly say
not_probed/not_run/unavailable. An observation hashes file content, not a
running process. Neither selection nor rollback dispatches an executor or
claims applied=true. Keep the installation immutable and owner-lock cooperative;
this is not a filesystem sandbox against other privileged writers. No active
bundle, retention data, history, task or service setting changes are made.

## Validation and remaining work

The regression suite uses an actual local Rust-backed RuntimeStand and checks
independent desired/observed transitions, exact receipt recovery after restart
and newer generations, concurrent desired CAS, stale parent and observation,
actual drift, explicit rollback without application, mismatched/unavailable
executable, private file and relevant scope/actor authorization, detected
receipt/proof corruption, honest readiness, and real CLI output. Read-only
status and readback preserve existing file contents and reject a nonempty
uncheckpointed sidecar rather than silently reporting stale state.

Future work: a separately approved local executor with exact admissible
changes and input/event retention considerations; write-ahead external effect
intent, ambiguous-effect reconciliation and post-apply observed evidence;
component versions and health/availability probes per actual deployment
profile; identity and rights, multi-node state; separate model routes and
secret references. A desired revision is not authority to perform those
effects, and infrastructure rollback must remain separate from knowledge
bundle rollback.
