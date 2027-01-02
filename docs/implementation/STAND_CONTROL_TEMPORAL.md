# Stand supervisor control via Temporal (opt-in standalone slice)

Temporal controls the existing owner-approved synthetic learning supervisor; it
is not an additional learner, provider router, runtime writer, or knowledge
authority. The exact local F02/K01/F07 journals remain the business source of
truth. No NATS wake path or permanent deployment launcher is introduced here.
The existing local worker mode remains unchanged for stands without a Temporal
control binding.

The trusted host supplies the exact approved supervisor identity (`scope`,
`source`, `operator_id`, `policy_digest`) and explicit `ControlLimits`
(`poll_seconds`, `max_ticks`, `activity_timeout_seconds`). Workflow ID and task
queue are deterministic digests of that identity. The timeout must cover the
approved child-case timeout plus the existing bounded cleanup allowance.
The first local control observation binds these exact limits durably; it is not
permission to approve a different policy or enlarge its budget. The host must
hold the existing shared `_daemon_lock` around `run_supervisor_worker` so a local
learning daemon cannot run simultaneously. The worker opens the exclusive owner
lock only for one existing operation and releases it between activities.

The SDK-independent `ControlBackend` durably records a gap-free sequence and a
deterministic operation ID, then claims a single tick before the child executes.
It holds no outer DB transaction across domain HTTP or Rust work. Completion is
recorded with exact receipt and digest. An ambiguous/lost tick response is
read back without redispatch: a confirmed receipt permits the next sequence; an
unresolved claim requires explicit operator reconciliation. Even a new operation
ID may not skip the unresolved tick. A durable Temporal binding also fences
ordinary local `LearningSupervisor.tick()` so stopping/restarting the daemon or
switching to direct local mode cannot silently bypass a claim. Deliberate mode
migration or resolution of ambiguous claims is not implemented in this slice.

Temporal history contains only the closed control identity, limits, sequence,
operation IDs and safe phase/result codes. No raw log, protected controls,
provider route, credentials, or model output is sent to Temporal. Tick activities
are not retried automatically; observation activities are safe readback.
A wake signal only shortens a timer; it grants no authority. The workflow ends on
terminal child state, revoked/expired policy, durable control-budget exhaustion,
or unresolved/missing confirmation. A stable workflow ID rejects duplicate
closed-workflow starts and returns the existing result only if its memo matches the exact control-limits digest. Periodic continue-as-new
bounds history without resetting the local tick budget.

Actual service acceptance uses the disposable local Temporal 1.33.0 server,
SDK 1.38.0, native Rust, and the existing synthetic scripted loopback HTTP peer.
The existing Compose acceptance discovers this test and fails on skips. The test stops/restarts the worker after the first committed preparation receipt and a deliberately lost Activity response,
reuses the same workflow ID, completes the three-owner chain and independently
validated activation/replay, checks exactly 20 peer calls, and replays Temporal
history. Separate offline crash tests prove the durable lost-receipt fence,
mode-switch denial, bound limits, scope/operation rejection and no dispatch
under owner-lock contention/revocation. This is not a production persistent
Temporal deployment, general provider configuration or authorization for real
customer traffic.
