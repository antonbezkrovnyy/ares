# Manual independent synthetic Cisco-shaped parser CI

This opt-in workflow is a separate, owner-only fallback for one bounded
independently authored synthetic parser experiment. It does not import the
original corpus, any projected original rows, any local withheld controls,
or private workspace files. The reviewed entrypoint creates a new ephemeral
synthetic case from its own seed. It exposes only approved teaching to the
exact pinned provider and keeps separate owner controls local. It does not
publish or activate a parser, normalize a real event, deploy a stand, or
replay an uncertain existing call.

## Owner dispatch and exact source

GitHub requires the workflow file on the default branch before workflow
dispatch is available, even when dispatching another ref. See
[GitHub workflow dispatch documentation](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow)
and
[workflow event reference](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows).
Register the reviewed workflow on the default branch without altering any
existing main-only workflow. This new job is intentionally restricted to
the exact integration/next-acceptance branch. It cannot be relied upon merely
because the new file exists on the integration branch. If a registration
run on the default branch is required, the job is skipped; do not broaden
the guard to force a provider call.

Only the repository owner actor and triggering actor on the exact public
repository, exact named ref, first manual run attempt, and exact separately
reviewed full event source SHA are accepted. Pull requests, pushes, forks,
generic branches, reruns and unapproved source revisions do not call the
provider. The wrapper independently checks actual checkout identity.
The only selected family is an independently authored synthetic fixture
branch. Confirm the exact approved endpoint/model included usage/zero
marginal plan and explicit finite one-case budget: 120 model decisions,
240 tool calls, 3600 seconds, a maximum 121616 input plus 16384 output tokens
within the supplied provider context. The separate provider gate enforces its
approved account/route limits. The existing repository research concurrency
group serializes this workflow with that group, not with every possible
consumer of a provider account. There is no automatic paid route/fallback.

After the workflow is registered and the owner separately reviews the
selected exact integration source, a manual dispatch can be prepared with
the following inputs (not an automatic invocation):

    gh workflow run cisco-independent-live.yml --ref integration/next-acceptance \
      -f approved_source_commit=REVIEWED_FULL_40_HEX_SHA \
      -f family=asa-106100-interval-host \
      -f confirm_external_independent_teaching=true \
      -f confirm_included_chat_plan=true \
      -f confirm_case_budget=true

Do not place a secret, original record, owner-private seed, private control
value, or arbitrary route configuration in workflow inputs.

## Secret isolation and artifacts

Source checkout, dependency installation, exact Rust 1.85.1 locked build,
local native parser and fake-SSE tests, and preparation of owner-public-key
file all happen with no provider key. The only provider step obtains the
existing repository API key, base URL and model secrets, checks the exact
approved route, removes base/model from its environment, and invokes the
reviewed one-case wrapper. The wrapper removes the API key from its
environment before any child process. No secret is passed as a command
argument or written to a log. The temporary owner-private workspace is
fresh; no original corpus repository is fetched.

The pinned recipient is the existing repository owner-public RSA key with
independently checked fingerprint. Before an actual run, the owner should
verify the corresponding private key is still available in authorized
owner-local storage; it is never supplied to GitHub. All provider stdout and
stderr are redirected to temporary private runner files and never printed.
The artifact-only step validates the exact closed aggregate schema (states,
booleans and bounded aggregate counts, no free text or identity values), and
structurally validates the encrypted owner envelope against the exact
recipient and static AAD. It cannot decrypt or prove authenticity without
the owner's private key. Only the closed aggregate and optional validated
encrypted owner envelope are uploaded with short retention. The original
private case directory is not an artifact and is removed after the isolated
runner workflow, without affecting any existing service.

If the process loses a response, fails or yields no complete aggregate,
accounting may be uncertain. The artifact verifier emits only a closed
unverified status rather than inventing zero handoffs or success; an
independently valid encrypted envelope can still be retained for owner
reconciliation. Never use rerun to re-dispatch the same uncertain effect.

## Local verification

The artifact validator has static workflow guard tests, strict aggregate
type/field tests, real local test-key envelope seal/decrypt validation,
tampered-recipient denial and safe missing-report handling. The integration
test passes the actual reviewed native fake-SSE wrapper result and encrypted
envelope through the same artifact validator; sockets and DNS are mocked to
deny external calls. These prove the local wrapper and artifact boundary,
not external provider reachability, actual GitHub runner behavior or a
successful live model result.

    PYTHONPATH=src python -m unittest discover -s scripts/tests -p test_cisco_independent_live_workflow.py
    ARES_RUNTIME_BIN=/path/to/ares-runtime PYTHONPATH=src:tests \
      python -m unittest -v test_cisco_independent_teaching test_cisco_independent_live test_cisco_ci_artifact_integration

No actual provider call or workflow dispatch is needed to validate this
implementation.
