# Private operations metrics and planned monitoring profile

The installed source now has a host-only command:

```sh
cd /opt/ares-v2/source
sudo python3 scripts/ares-ops.py metrics /opt/ares-v2/stand
```

This returns Prometheus text and the actual Docker state/restart count, without
an external monitoring service or changes to running containers. The host command
is the only place that reads Docker state. If the read-only dashboard exporter
is unavailable, it reports `ares_ops_exporter_reachable 0`; it does not invent
zero application counters. Metrics are gauges because retained records can
retire. `runtime_retirement_accepted_lifetime` is separate from hot accepted
observations. The per-occurrence queue and provisional publication are separate
from F07 outcomes. The observer never reports parser-only success as complete
normalization.

## Stable authenticated scrape server

The new Python module `ares_core.stand_metrics_server` is a private HTTP
Prometheus exporter. It defaults to loopback 127.0.0.1:9464; an exact private
container address wildcard requires `--approve-private-network`. That flag is
not permission to publish a host port. Use the existing read-only runtime-state
volume, a pinned owner/installation identity and a 64-lowercase-hex token plus LF
in a private 0600 file owned by the process user, generated independently of the
dashboard bearer, provider or database secrets. The token must not appear in
argv, URLs, environment, logs or metrics. GET /metrics requires exactly one valid
Bearer header. All application metrics use fixed names and finite labels; partial
data has explicit availability gauges. Per-database read transactions are not
a globally atomic view, and no writer lock is held during scrapes.

Actual verification: local loopback HTTP, real SQLite WAL and actual flow DB
with deterministic synthetic evaluator; token reuse across exporter restarts,
authentication rejection and no RAW or token leakage. Rust, Docker,
Prometheus and Grafana container deployment are separate acceptance tests.

## Monitoring deployment design (not provisioned by this patch)

Use three independent services on a dedicated internal monitoring network:
the exporter above (no Docker socket, no host port), Prometheus (no Docker
socket or published port), Grafana (loopback only by default). Grafana also
uses a dedicated UI bridge because Docker port publishing does not work on
an internal-only bridge; neither exporter nor Prometheus joins the UI bridge.
Grafana routing is not an absolute egress firewall. Keep exporter
volume read-only; configure a separate token file copy for Prometheus with
that service's exact UID/0600. A trusted host installer generates the random
token once, does not output it, and stores both private copies under a
dedicated private directory; do not broaden runtime-state permissions. Use
an existing exact persistent source root and snapshot anchor; never create a
second copy of source data.

Prometheus config uses the private exporter DNS name and port 9464, exact
`metrics_path: /metrics`, a bounded scrape interval/timeout and
`authorization.credentials_file` pointing to its own token file. No
remote_write, alerting network, discovery or public endpoint. Persist its
TSDB on a dedicated volume with explicit owner disk and time retention
settings (not an estimate of production capacity). Grafana uses only the
private Prometheus datasource, own admin credentials via a private file
and own persistent volume. Disable anonymous access and external telemetry;
never use defaults or publish public plaintext. For direct remote access,
verify a separate owner-approved HTTPS proxy/authentication boundary before
exposing it.

Host Docker state is deliberately **not** acquired by the exporter. If
persistent monitoring of container state is needed, an owner-local host
collector can atomically write only the finite host metrics into a private
textfile path and a dedicated read-only collector can scrape it; confirm
ownership, freshness and retention before enabling. Do not mount Docker socket
in exporter, Prometheus or Grafana.

Dashboards: ingestion rate and accepted lifetime; hot buffer bytes/expiry;
processable backlog; unknown vs complete F07 outcomes; parser-only preview
states; queue claimed/queued/staged/needs_reconcile; lexical candidates vs
provisional/reused/blocked; provider calls and known settled tokens; available
metadata and host service restarts. No task/observation IDs, log lines or
raw values in time-series labels. Keep detailed local results in the
operator CLI. This projection can migrate to PostgreSQL by replacing the
trusted read backend while preserving the exposition vocabulary.

Before enabling a real monitoring profile, pin approved official image
references, validate Prometheus config with actual promtool, verify internal
network reachability and negative unauthenticated scrape, Grafana
authenticated datasource and actual query, persistence/restart, explicit
retention and absence of published exporter/Prometheus ports. No claim that
Grafana is installed until these actual tests pass.
