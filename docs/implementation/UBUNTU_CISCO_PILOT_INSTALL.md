# Fresh Ubuntu 24.04 amd64 pilot installation

This release installer starts the persistent pilot using the same tested control-profile
runbook: Vector V2 disk buffer, native parser baseline, private NATS/JetStream,
K01 PostgreSQL, Temporal control and the authenticated dashboard. It never loads
Cisco corpus files, sends sample traffic or launches a study. The optional
`--approve-live-neuraldeep` mode starts independent live Parser Agents over the
standing owner-authorized input, with provisional lexical rules hot-loaded into
Rust. This pilot does not claim independently validated capture semantics or
complete normalization and taxonomy for newly learned formats.

From a **fresh** Ubuntu 24.04 x86_64 VPS, get the installer from a specific reviewed
GitHub release (replace both placeholders with the release's actual tag and full
source SHA). Save and inspect it before running as root:

```bash
curl -fsSLo /tmp/install-ares-ubuntu.sh \
  'https://github.com/antonbezkrovnyy/ares/releases/download/<RELEASE>/install-ares-ubuntu.sh'
sudo bash /tmp/install-ares-ubuntu.sh \
  --release '<RELEASE>' --source-commit '<FULL-40-HEX-SHA>' \
  --approve-fresh-install --approve-persistent-raw-buffer
```

The approvals are explicit: Ubuntu package update/upgrade, official Docker Engine
installation and persistent raw-bearing (unencrypted) Vector queue on this dedicated
host. Use `--dry-run` with the same arguments to validate inputs without changes.
Package updates are performed once; no reboot or unrelated container stop/delete.
Existing conflicting Docker packages or unrelated containers cause refusal.
The script verifies the exact release tag commit, uses a dedicated root-private
`/opt/ares-v2` directory and pins the stand's images through its existing launchers.
An exact repeated invocation resumes completed installation phases without upgrading
packages or rebuilding started services. If a non-repeatable phase was interrupted
before its receipt, the existing owner command refuses overwrite; inspect that
phase before continuing. Never delete existing data merely to bypass this safeguard.
This is not a migration or in-place release upgrade tool.

The initial source is the bounded synthetic audit pilot profile. The native baseline
is admitted and activated from reviewed synthetic controls, not user traffic.
Pilot capacities (512 MiB disk buffer, 1 GiB headroom, batch 8, 4096-byte frames,
600-second delivery horizon) are explicit demonstration choices from the control
runbook, **not measured production recommendations**. The disk spool may contain
raw input, is not encrypted, and is not guaranteed lossless. The explicit delivery
horizon approval allows completed unexported events to retire. Read
[STAND_VECTOR_DISK.md](STAND_VECTOR_DISK.md) and
[STAND_CONTROL_PILOT_RUNBOOK.md](STAND_CONTROL_PILOT_RUNBOOK.md) before sending
authorized test data. Never put secrets into sample records; for real logs, use only a source you are authorized to process.

## Direct access

Default Vector TCP/UDP binds to `127.0.0.1:5514`; to receive authorized traffic
from an actual **trusted private link** add, for example,
`--vector-listen 10.1.2.3 --trusted-private-link` with the VPS's assigned private IP
and optionally `--vector-port PORT`. To receive deliberately open internet
TCP/UDP use `--vector-listen VPS_ASSIGNED_IPV4 --approve-public-vector-ingress`.
This binds only the selected host address and port, not database, broker or
backend. The chosen IPv4 must be assigned to the host before startup; for a
NATed VPS use its actual private interface address and configure forwarding
in the owner-controlled network. This public listener accepts every source
and is unauthenticated plaintext (UDP senders can be spoofed). Existing frame,
batch, disk, delivery horizon and backpressure bounds apply; it is not proof
of sender identity or authority to submit data to any external provider.
Cloud firewall must permit the chosen TCP/UDP port if the owner chooses
open internet intake. This installer does not change firewall rules.
Existing immutable installs must not be silently reconfigured; use a fresh
installation or a separate owner-approved migration.
The dashboard default remains loopback. For direct HTTPS without an SSH tunnel,
add e.g.:

```bash
--web-public-ip PUBLIC_IPV4 --web-bind-ip VPS_ASSIGNED_IPV4 --approve-direct-https
```

The existing temporary HTTPS reverse proxy validates its backend and TLS endpoint
and exposes only the dashboard on port 8443. The default certificate is
self-signed and valid for two days; verify its SHA-256 fingerprint from the
VPS console journal and explicitly trust it, never disable TLS verification.
For an existing owner-provided certificate/key use `--web-cert-dir /private/path`.
The installer does not change firewall or cloud security-group rules; if required,
explicitly allow only appropriate trusted clients to TCP 8443. It prints a private
dashboard URL containing the bearer fragment: treat that URL as a password, and
copy its fragment to the reported HTTPS URL; do not share or paste it into logs.
NATS, database, Temporal and ingestion backend ports stay private.

## Enable live parser learning

Add `--approve-live-neuraldeep` to the fresh-host command. The installer will
prompt for the NeuralDeep API key without echo and save it under the private
local installation. Never paste the API key into the command line. It starts
the separate live-parser service, not an automatic corpus sender.

Default owner-approved task budget: Qwen model `qwen4-unlim-xl`, 12 concurrent
workers, shared 120 requests/minute, 138k context and 16,384 completion tokens,
120 model/240 tool calls per task, 3,600s task deadline, 900s request timeout.
The local queue defaults to the pilot's 100 retained-source observation capacity,
not a provider limit; set `--live-max-jobs` to the intended corpus size (e.g.
1763 for that many distinct deliveries). Unless overridden with
`--live-buffer-count`, raw retention capacity follows this queue setting.
Bytes are derived from the runtime's 4096-byte maximum frame. The raw retention
deadline and disk spool give backpressure, not infinite throughput. Metadata
storage is separate: `--live-metadata-limit` is an explicit owner capacity,
defaulting to the wire representation ceiling (no practical arbitrary lifetime
cap). Keep disk space under observation; this pilot does not compact all
historical failed-observation metadata.
Other explicit controls are `--live-parallel`, `--live-task-deadline`,
`--live-model-timeout`, `--live-model-calls`, `--live-tool-calls` and
`--live-until-epoch`. The standing approval lasts until revoked or the chosen
expiry; the default represents no practical time cap within the wire schema.
Raw retention is bounded by the chosen task deadline and runtime pressure.

A public TCP/UDP listener accepts unauthenticated traffic from anyone. When
combined with live learning, incoming messages are eligible for the approved
NeuralDeep route, so the owner accepts that risk; do not expose this service
unintentionally. The dashboard distinguishes queue claims, actual provider
accounting, candidates, provisional publication and parser-only matches.

See [STAND_LIVE_RAW.md](STAND_LIVE_RAW.md) for what has actually been verified.
Without the explicit live flag the control profile remains provider-unconfigured.
