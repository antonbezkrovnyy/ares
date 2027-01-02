# Finite stand COMPLETE retirement

The existing v1 stand is unchanged by default. It stops accepting new metadata at its configured observation limit. The bounded raw buffer is a separate limit; expiring raw input does not erase the observation history.

This explicit owner operation can discard **unexported, initial-attempt COMPLETE** typed event history after both the original replay retention deadline and a chosen minimum completed age. It does not discard unmatched input, lost or failed attempts, pending intake, replay history, feedback, or any F07 output reference (pending, failed or confirmed). A `projections.db` journal or any of its sidecars blocks retirement entirely until reference tracking spans the projection journal. Never remove such a journal to circumvent this protection.

The operation cannot be reversed. Before applying, review the dry-run count and the output disposition. If the event values are needed for export, analysis, auditing, or later reinterpretation, do not approve discarding them. No worker calls retirement automatically. The local owner/private root lock, exact installation/tenant/environment scope, source and operator ID are mandatory.

Policy document (`0600`, owner-owned, exact stand identity from `runtime_stand status`):

```json
{
  "format": "ares.runtime.retirement/1",
  "scope": {
    "installation_id": "<installation UUID>",
    "tenant_id": "<tenant UUID>",
    "environment_id": "<environment UUID>"
  },
  "source": "<initialized source>",
  "operator_id": "<operator UUID>",
  "min_completed_age_seconds": 3600,
  "max_tombstones": 10000,
  "output_disposition": "discard_unexported_complete"
}
```

The example counts/ages are illustrative, not recommended production limits. Choose them based on measured traffic and retention requirements. The policy is pinned when first applied; the tombstone count cap is shared by all scopes/sources of the installation. Conflicting policy or installation cap values are rejected. There is no approval to change these values, or delete tombstones, in this operation.

```sh
sha=$(sha256sum /private/retirement.json | cut -d' ' -f1)
python -m ares_core.stand_retention --root /private/stand \
  --policy /private/retirement.json --policy-sha256 "$sha" --limit 32
# Only after owner approves permanent loss of eligible event values:
python -m ares_core.stand_retirement --root /private/stand \
  --policy /private/retirement.json --policy-sha256 "$sha" --limit 32 \
  --apply --approve-discard-unexported-complete
```

The batch limit cannot exceed the configured F07 max batch. Before first apply, the stand config is atomically and durably upgraded to `ares.local.stand/2.0.0` under the owner lock. An old v1 launcher rejects the new format before opening runtime state. A crash after this upgrade but before retirement safely leaves a v2 stand with historical rows intact. Do not edit the config marker backwards; restore a coherent whole-stand backup instead if rollback is required. A durable DB trigger also prevents an old generic F07 adapter from accepting a previously retired transport identity as new.

Retirement transaction stores the exact closed delivery receipt and content digest, updates lifetime counters, and deletes the eligible typed event and initial observation/attempt history. Duplicate delivery of matching bytes and original transport UUID remains a duplicate with original observation ID; changed bytes remain a conflict. The actual event and its replay/export are unavailable after retirement. Snapshot/Prometheus reports existing hot observation counts plus separate `retirement` lifetime and capacity fields. Existing output receipt reconciliation and failure journals are unchanged. SQLite frees pages for reuse but no immediate shrink of the file is promised.

**Finite stage only.** Exact tombstones are never expired or evicted. Once the installation tombstone cap and hot metadata cap are exhausted, the original 429 backpressure remains. Unlimited churn cannot be safely implemented until a versioned ingress contract supplies a trusted, immutable delivery-clock boundary with a defined retry horizon. There is no claim of sustained traffic, complete lifecycle GC, or production-ready unlimited retention from this change.
