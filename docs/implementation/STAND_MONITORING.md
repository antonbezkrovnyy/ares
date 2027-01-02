# Private Prometheus + Grafana for an existing ARES pilot

This is an opt-in monitoring stack, independent of the pilot project. It reuses
the exact runtime-state volume **read-only**, never starts or stops pilot
services, and retains its own Prometheus and Grafana volumes. It adds no
external provider, remote write or log archive. The pilot's snapshot-anchor
must be running to support active WAL reads.

## Commands on the existing VPS

Choose the retention limits after allocating disk headroom (they are not a
hard filesystem quota; Prometheus WAL and Grafana need additional space).
Example loopback-only plan:

```sh
cd /opt/ares-v2/source
sudo python3 scripts/stand-monitoring.py init /opt/ares-v2/stand \
  --port 3000 --retention-days 7 --retention-bytes 1073741824
sudo python3 scripts/stand-monitoring.py install /opt/ares-v2/stand
sudo python3 scripts/stand-monitoring.py start /opt/ares-v2/stand
sudo python3 scripts/stand-monitoring.py status /opt/ares-v2/stand
```

The first command privately prompts for a Grafana password (16+ printable ASCII
characters); username is `ares`. The output contains no passwords or tokens.
Monitoring setup requires rootful local Docker Engine 28+ and the original
root-owned stand directory. Image installation deliberately pulls official
versioned images and stores their resolved digest and image ID; start never
pulls, builds, recreates or removes pilot containers. Explicitly stop only
monitoring with `stand-monitoring.py stop /opt/ares-v2/stand`; data retained.
A changed operator image or mismatched immutable plan is not auto-upgraded. The
launcher records the exact validated monitoring configuration digest. Do not
change Grafana's admin password in the UI during this pilot; an explicit
credential rotation procedure is a separate migration.

Grafana loopback URL is `http://127.0.0.1:3000/d/ares-operations`. The only
published monitoring port is Grafana. Its dedicated UI bridge enables the
explicit host-port mapping (Docker does not implement port publishing on an
internal-only bridge). Grafana also joins the private scrape network; no
other monitoring service joins the UI bridge. The UI bridge permits routing
for Grafana, so this is not an absolute container egress firewall; telemetry
and update checks remain disabled. Prometheus and metric exporter stay
internal, have no Docker socket, and exporter uses a separate randomly generated
stable token in two private, UID-specific files. Grafana reads its own admin
password through a protected file, anonymous login is disabled, analytics/update
checks disabled, no optional plugins installed, and data source is provisioned
to the internal Prometheus service.

### Direct HTTPS, if explicitly desired

Instead of the loopback example above, on fresh monitoring init pass:
```sh
--listen ASSIGNED_VPS_IPV4 --access-ip CERTIFICATE_IP --port 8444 \
--approve-direct-https --tls-cert /private/cert.pem --tls-key /private/key.pem
```
Both input files must be real root-owned private files (0600); the unencrypted
key must match the certificate and the certificate must be valid for
`CERTIFICATE_IP` (which can differ from assigned address for owner NAT).
The launcher copies them into Grafana's private files and configures Grafana
itself to speak HTTPS. API verification uses the local bound address and the
chosen certificate IP as TLS server name, with the supplied cert and system
trust; TLS verification is never disabled. For self-signed owner certs,
verify and explicitly trust the certificate on the client. Configure cloud
firewall to permit only intended clients; this script never edits firewall.
No public plaintext option exists.

## What the actual verification checks

Prometheus official version v3.13.7 and Grafana OSS 13.4.1-ubuntu (official
release references:
[Prometheus](https://prometheus.io/download/) and
[Grafana Docker](https://grafana.com/grafana/download/13.4.1?edition=oss&platform=docker)).
Promtool validates the actual scrape configuration. Start/status verifies
container IDs, image IDs, nonroot UIDs, exact network membership (including
only Grafana on the UI bridge), requested and actual published host bindings,
runtime-state read-only
mount, Grafana database health, anonymous API refusal, actual authenticated
provisioned dashboard and datasource, and real Prometheus query
`up{job="ares"} == 1` through Grafana. Partial metadata is represented by
availability gauges; scrape liveness alone is not application health.

The curated ARES Operations dashboard includes actual F07 outcomes, buffer,
feedback, live queue/candidate/publication, parser-only preview, provider call
accounting and known settled tokens. It does not expose RAW or per-event IDs.
Host-only `ares-ops.py metrics` separately reports Docker state and restarts;
the application exporter does not receive Docker privileges.

The hosted workflow tests actual local Docker images, HTTPS/HTTP loopback,
Vector/Rust known + unknown, K06 feedback, actual offline scripted F04 accounting,
explicit synthetic queue metadata (not a learned parser), Grafana authenticated
query/dashboards, unauthorized scrape denial and monitoring restart preserving
a pre-restart time-series sample. Readiness failures report only a fixed
reason code, never response bodies or credentials. No external model request. The workflow must
pass before claiming actual deployment readiness.
