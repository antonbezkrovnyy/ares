# Explicit persistent private Temporal control deployment

This opt-in Docker Compose profile creates a dedicated PostgreSQL-backed
Temporal service and one local stand coordinator. It does not replace the
runtime, ingress, Vector memory/disk profiles, K01 store, or default collector
implicitly. It never grants provider authority or external egress.

## Services and authority

- `temporal-db`: pinned PostgreSQL 16.16, named `temporal-db-state` volume,
  private admin password file. Explicit fresh bootstrap creates exactly the
  `temporal` and `temporal_visibility` databases and non-superuser runtime owner
  with no CREATE ROLE/DB, replication or bypass-RLS authority. The schema tool
  is pinned to the same Temporal 1.33.0 release and runs only during explicitly
  approved fresh provisioning, not on server startup.
- `temporal`: pinned actual Temporal Server 1.33.0, runtime password file only,
  private PG/control networks. No host port, UI, model route or raw telemetry.
- `temporal-namespace`: SDK control service verifies actual gRPC health and exact
  namespace name/id/retention. Explicit first registration never changes an
  existing namespace. It needs no broker credential or K01 admin credential.
- `stand-control`: existing operator image, same runtime-state volume and
  restricted K01 app-role file only, private K01/Temporal control networks. The
  default run **has no authorized provider binding** even if a prior synthetic
  policy exists. Explicit broker policy additionally joins the existing private
  NATS network and mounts only its local credential; publishes only exact F02
  outbox envelopes, never raw event data.

The host launcher pins actual image digests, private exact config and a fresh
provisioning receipt including namespace ID/TTL. It verifies project volume
labels, expected container images, mounts and networks before reuse, and
actual current process state plus a fresh recorded poll on start. Partial
failed provisioning leaves the existing volume untouched and refuses a second
fresh setup; investigate/recover the original cluster rather than delete/reset
it. There is no implicit migration or data deletion command.

## Owner workflow

The existing stand and K01 must already be explicitly installed and provisioned.
Configure values from actual operator requirements, not these illustrative
capacity/duration examples. The stop timeout must exceed the explicit activity
timeout plus the bounded scheduling/cleanup margin; namespace retention is
immutable after registration.

```sh
python3 scripts/stand-control.py init "$INSTALLATION" \\
  --collect-poll-seconds 1 --collect-limit 32 \\
  --temporal-poll-seconds 3 --max-ticks 64 \\
  --activity-timeout-seconds 780 --docker-stop-seconds 900 \\
  --retention-seconds 86400
python3 scripts/stand-control.py install "$INSTALLATION"
python3 scripts/stand-control.py provision "$INSTALLATION" --approve-fresh-temporal
```

To additionally authorize local NATS publication, supply `--broker-policy` with
an exact private DeliveryPolicy JSON document, `--broker-policy-sha256` and
an explicit positive `--publish-limit` at init. Otherwise the profile has no
NATS credential, network attachment or publication. Existing NATS is not started
or recreated by this launcher.

The existing `worker` or `k01-supervisor` must be explicitly stopped by the owner
before switching collector mode. The launcher **refuses** to stop any other
service on the owner's behalf. Do not start the existing pilot collector again
while this control service holds the shared daemon lease. Vector ingress and
its private HTTP adapter are independent; leave their existing service and
storage unchanged. No automatic pilot start/stop hooks are added here.

```sh
python3 scripts/stand-control.py start "$INSTALLATION"
python3 scripts/stand-control.py status "$INSTALLATION"
python3 scripts/stand-control.py stop "$INSTALLATION"
python3 scripts/stand-control.py stop-services "$INSTALLATION"
```

`stop` stops only the coordinator, allowing its existing activity shutdown;
Temporal, K01, NATS and Vector remain as they were. `stop-services` requires
coordinator stopped and stops only the Temporal server and its dedicated DB.
Restart uses the exact existing receipt, named DB volume and namespace ID.
If Temporal becomes unavailable after normal control startup, independent
collection remains local; startup on an unverified namespace is refused.
Recorded status is not a liveness guarantee when owner lock is busy.

## Disposable synthetic acceptance

The separate `compose.stand-control-ci.yaml` is **not selected by the owner
launcher**. The public no-secret CI creates a fresh isolated project, actual
PostgreSQL/Temporal schema and namespace, boots standard no-provider control,
then explicitly stops it. A finite scripted HTTP peer is started only inside a
CI synthetic coordinator's loopback namespace, with a test-only key and exact
approved profile. CI exercises the first durable preparation, stops/restarts
actual Temporal server and its DB with the same named volume, verifies the same
namespace ID/TTL, resumes the same CI container and workflow, independently
checks three owners/activation/replay and 20 settled calls, then verifies new
local K06 collection after terminal learning. No real LLM, provider credential
or customer traffic is used. Direct local tests validate fresh PG roles and
actual namespace registration/retention; real Compose server/schema acceptance
is required separately. This is a private single-node profile, not HA or
production capacity/retention sizing, arbitrary-family autonomous learning,
or an authorization to expose ports or process real customer traffic.

## Single selected Vector V2 disk pilot

After preparing the existing private stand, K01 and Temporal control configuration
and explicit fresh provisions above, the owner can select the persistent control
plane rather than the old standalone collector worker. The existing disk and
V2 horizon approvals (`STAND_VECTOR_DISK.md`) remain required; no new policy is
inferred from this flag. Installation uses the separate K01 and control image
install commands, not automatic provisioning. On an existing installation do not
repeat a fresh provision.

```sh
python3 scripts/stand-pilot.py install "$INSTALLATION" --delivery-v2 --disk-buffer --control-profile
# Explicit K01/Temporal provisions as documented, if this is a fresh installation.
python3 scripts/stand-pilot.py start "$INSTALLATION" --delivery-v2 --disk-buffer --control-profile
python3 scripts/stand-pilot.py status "$INSTALLATION" --delivery-v2 --disk-buffer --control-profile
python3 scripts/stand-pilot.py url "$INSTALLATION" --delivery-v2 --disk-buffer --control-profile
python3 scripts/stand-pilot.py stop "$INSTALLATION" --delivery-v2 --disk-buffer --control-profile
```

The selected start checks for a conflicting active control owner before any
Docker service mutation, verifies the existing V2 horizon and policies, starts
and verifies existing K01, NATS, Dashboard and ingress, starts the persistent
Temporal coordinator and then starts Vector without the default worker. It
refuses a live conflicting owner; it never stops one automatically. If a later
step fails, already running services are left unchanged and status can be
inspected. Explicit stop stops the selected Vector, ingress/dashboard and
coordinator only; NATS, K01, Temporal and all volumes remain. To return to the
standalone collector, first explicitly stop the control profile, then select
ordinary V2 disk mode. This is still a local provider-unconfigured profile;
no external model or autonomous learning authority is implied by service startup.
