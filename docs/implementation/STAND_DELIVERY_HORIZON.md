# Opt-in private Vector V2 delivery horizon

V1 remains the default. V2 is a separate, irreversible configuration migration, for a trusted Vector collector and ARES on the same host with synchronized wall clocks. It is not a public ingestion API. Only the private Vector service connects to `/v2/events`; TCP/UDP source fields are overwritten by the collector. No raw data leaves the local stand. Never expose the ARES HTTP port or let senders supply the envelope.

The V2 envelope is newline-delimited JSON with exact fields `id`, `received_at_ms` and `raw_b64`. The ID uses the existing F07 v4-shaped UUID, with high 48 bits set to the epoch milliseconds and 74 remaining random bits. This is an ARES delivery identity convention rather than ordinary uniformly random UUID v4. The server verifies the immutable timestamp binding before accepting any rows; the same ID cannot be paired with a fresh timestamp after receipt GC. It assumes adequate random entropy per millisecond and a trusted private Vector transform. The provided separate `deploy/vector-pilot-v2.toml` is selected only by the explicit V2 pilot launcher and validated against the pinned Vector image. The V2 Compose overlay adds the ingress `--delivery-v2` flag in the same private network; it publishes no additional ports. Do not mix v1/v2 Vector configs.

Retirement and horizon policies are immutable explicit owner decisions. Drain the V1 collector and stop it before migration. Existing V1 tombstones lack trusted timestamp metadata and are never GC'd. Migration writes `ares.local.stand/3.0.0` durably before storing V2 policy; old V1/V2 launchers reject it, and current intake refuses until policy configuration is complete. A failed migration can be retried with the identical policy; never rewrite the marker backwards.

Policy contains a nested exact finite retirement policy from `STAND_COMPLETE_RETIREMENT.md`:

```json
{
  "format": "ares.runtime.delivery-horizon/2",
  "retirement": {
    "format": "ares.runtime.retirement/1",
    "scope": {"installation_id": "<UUID>", "tenant_id": "<UUID>", "environment_id": "<UUID>"},
    "source": "<initialized source>",
    "operator_id": "<operator UUID>",
    "min_completed_age_seconds": 3600,
    "max_tombstones": 10000,
    "output_disposition": "discard_unexported_complete"
  },
  "delivery_horizon_seconds": 86400,
  "clock_skew_seconds": 5
}
```

The owner-operated Docker pilot persists separate `pilot-v2.json` / `pilot-vector-v2.toml` files. Use `scripts/stand-pilot.py configure <installation> --delivery-v2` plus the same explicit capacity and local-processing options as V1; then `install <installation> --delivery-v2`. Stop/drain V1 first. To migrate the initialized, stopped collector, use `activate-horizon <installation> --delivery-v2 --delivery-horizon-seconds ... --clock-skew-seconds ... --min-completed-age-seconds ... --max-tombstones ... --approve-v2-expiring-delivery-horizon --approve-discard-unexported-complete`. This initializes the exact policy from the actual stand identity without model credentials. `start`, `status`, `url`, `logs` and `stop` select the V2 overlay only with `--delivery-v2`. A V1 start rejects a V3 stand and vice versa.

All example values are illustrative, not production capacity recommendations. Choose retry horizon, clock tolerance, hot metadata and tombstone capacity from observed retry delay, throughput, replay deadline and retention. The policy must be a private owner-owned file (`0600`) and the exact SHA-256 verified. Activation requires both explicit approvals:

```sh
sha=$(sha256sum /private/horizon.json | cut -d' ' -f1)
python -m ares_core.stand_delivery_horizon --root /private/stand \
  --policy /private/horizon.json --policy-sha256 "$sha" \
  --approve-v2-expiring-delivery-horizon --approve-discard-unexported-complete
```

Each ingress batch advances a persisted nondecreasing wall-clock highwater, performs bounded maintenance, then processes deliveries. Backward clock regression beyond the policy tolerance yields 503 and no maintenance/intake. While the daemon is running, a wall clock jump relative to monotonic elapsed time (forward or backward) also pauses. Across process restart the stored highwater detects backward regression. On the same Linux boot a durable wall/boot-time anchor also detects a forward or backward step beyond tolerance during daemon downtime. After host reboot (or on a platform without a boot clock), an arbitrary forward jump during downtime cannot be distinguished from elapsed downtime; a correctly synchronized trusted host clock is a deployment prerequisite. A timestamp far in the future returns transient 503; no silent identity renewal. A V2 receipt is removed only after its trusted time has left the configured horizon, in the same transaction as its epoch row. Stale unknown IDs return a terminal counted disposition, never a new observation, even after restart. Exact existing receipts can still ACK until GC. An absent stale delivery is not an accepted observation. The stale counter counts attempts, not distinct IDs (retries can increment it again).

V2 all-settled HTTP 200 means every row has a durable accepted/duplicate intake or a durable terminal stale disposition. `durable_accepted`, `new`, `duplicates`, `stale_rejected` and `all_settled` are separate; mixed batches continue past stale rows. A 503/429 can follow a partial commit; retries must reuse the exact envelope. Invalid whole-envelope input and identity conflicts remain closed errors. The transport does not promise model or export success.

Only COMPLETE, unexported, one-attempt histories outside replay eligibility are retired. Unknown/failed/replay/output history remains protected. Activation refuses separate projection journals, and the projection service refuses new V2-backed operations. If a separate journal appears unexpectedly, ingress pauses rather than risking deletion of referenced history. Limits on hot observations and installation tombstones still apply; retirement and GC are bounded batches and no claim is made for insufficiently sized capacity or unknown-event streams. Lifetime accepted counters remain observable after receipt GC; live counts cover hot state.

The pilot template uses a bounded **memory** Vector buffer and finite configured retries, so a Vector process/host crash can drop buffered events. UDP has no end-to-end admission acknowledgement and drops are possible under pressure; TCP can backpressure but socket acceptance is not ARES durability. A separate verified durable disk-buffer/volume profile and upstream acknowledgement protocol are necessary before claiming crash-surviving end-to-end delivery. Actual pinned Vector configuration and real TCP/UDP+HTTP transport validation remain required; native HTTP tests only establish the ARES contract.
