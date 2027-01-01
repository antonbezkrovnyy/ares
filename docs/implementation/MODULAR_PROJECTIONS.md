# Bounded versioned modular projection

Explicit owner local fixture sink only. Not an ARES RAW store/data lake,
generic query server, actual Iceberg/ClickHouse import, new ACK, or auto
external egress. Existing F07 event output/RAW retention is unchanged.

```sh
python -m ares_core.projection --root <stand> --sink <separate-private-directory> --authorize-local-projection init-sink
# Explicit policy JSON (example only, not default or production capacity):
# {"ttl_seconds":3600,"max_events":16,"max_bytes":1048576,"max_operations":32}
python -m ares_core.projection --root <stand> --sink <sink> \
 --authorize-local-projection --policy <file> --policy-sha256 <approved-sha> \
 prepare --operation-id <uuid> [--observation-id <uuid> ...]
# Same prefix: publish/status/manifest/read/expire --operation-id <same-uuid>
# or expire-due --limit <bounded-count>
```

One latest complete interpretation per observation on prepare. Retry uses
exact frozen observation/revision pins, never a current lookup. Separate
core part and versioned module partitions by exact native module definition
ref/digest; legacy inline module explicit tied to taxonomy native ref (no
fabricated separate definition). Every row links to event identity/digest,
exact F07 bundle pin retained in the manifest. Applied optional modules may
be zero; preserve qualified lineage and exact full original typed-event
readback. Different observations with identical content remain distinct.
Manifest last only after all exact parts read back; missing/corrupt parts
refuse complete payload. Historical confirmed operation is not automatically
rewritten from source on loss. Metadata-only intent and receipt journal,
part payloads only in separate explicit sink. Hash-approved local sink marker
includes scope/source/location; moving copied marker refuses. No RAW copied.

Sink adapter contract: stable scope/source/destination, immutable put-once
no overwrite, read None only on proven absence, exact digest deletion with
late-write fencing; ambiguous response readback before any new physical
send. Local fixture uses private files, fsync + hard-link. Crash after
manifest write readback need not reread source. No distributed transaction.
Limits explicit, per-document 8 MiB and total 32 MiB reference safety
ceilings, not throughput. Independent projection TTL fixed at prepare,
read/publish refused after deadline. Explicit expire removes manifest first,
then exact digest-owned parts; unconfirmed deletion remains expiry_pending,
does not delete mismatched objects. Bounded expire-due sweeps exact policy
and destination; no hidden background process. Tombstones count toward
explicit max_operations (no indefinite index). No change to source history,
RAW or existing exports.

Reconstructed after executor reset from prior verified code. Actual Rust
mixed schema tests, lost ACK/real replay historical selection, manifest
commit crash, incomplete/tamper denial, explicit scope/bounds and retention.
Real vendor adapter remains future work and needs approved environment.
