# Owner-local ARES stand observer

This is a small read-only browser console for the existing persistent ARES
engineering stand. It displays the real current durable observation, runtime
outcome, K06 feedback, F02 task/checkpoint/effect/outbox, confirmed or uncertain
F04 accounting and active native bundle/rule records. It does not expose input
RAW, event payloads, rule instructions, model prompts, credentials, private
tool or narrative trace material. It does not perform control operations,
dispatch agents, activate a rule, probe network services, or pretend to be a
distributed operational health system. There is no public listener.

The dashboard reads the same private stand lock and immutable SQLite
read-only snapshots as the local observe command. It pins the exact configured
scope/source/operator when started and compares it on every read. Bounded
recent tables show at most 25 metadata rows per category, with more recorded
property where applicable; this is a UI detail limit, not a throughput cap.
The control section counts the exact installation/tenant/environment scope;
runtime/feedback/active versions additionally bind the configured source.
The runtime-unknown list is every current noncomplete terminal observation
in that source, not an arbitrary private RAW corpus.

The latest recorded task checkpoint measures logical model/tool calls of that
checkpoint, not total provider cost. F03 tool effects and F02 steps are separate
durable counters; F04 shows actual settled ledger rows and outstanding maxima,
with uncertain totals displayed as unavailable. Published outbox receipts are
historical facts, not live NATS connectivity. The observed executable hash
matches or mismatches the stand's configured Rust binary; recorded admitted
bundle metadata is distinct from live runtime process or service readiness.
The view explicitly labels NATS, Temporal, runtime process and model provider
as not probed. Private owner tool feedback is deliberately not read.

If an operator holds the stand lock or an uncheckpointed SQLite sidecar exists,
the view says unavailable and labels any already displayed snapshot stale.
No TTL sweep, WAL checkpoint, write, reconfiguration or automatic retry of a
business effect occurs. A currently busy stand may only become observable
between operator commands; this is the existing stand's deliberate isolation
boundary, not an always-available production metrics pipeline.

## Run on the host where the private stand lives

With the existing verified Python environment and exact Rust executable,
run in an attached terminal (the selected private stand root must already
exist and have been initialized):

```sh
python -m ares_core.stand_dashboard --root /absolute/private/stand-root --runtime /absolute/verified/ares-runtime --port 8765
```

Omit --runtime only if ARES_RUNTIME_BIN points to the correct installed
executable; no downloads are triggered. Port 0 chooses a free loopback port.
The process prints one private local URL containing its ephemeral access
capability in the fragment. Open that exact URL in your browser. The fragment
is never part of an HTTP request URL, and is removed by the page after reading;
the browser then sends it in an Authorization header on same-origin requests.
Tokens live only in the running server and the browser session, not in stand
files or HTTP logs. Keep this URL private; do not paste it into a public chat,
issue, or terminal log. Stop with Ctrl-C; a new run creates a new capability.

The server is always fixed to IPv4 127.0.0.1. There is no host override.
It requires the exact loopback Host header, same origin when provided, and
the private capability for snapshot data; no CORS, cookies, cache or cross-site
requests are enabled. Its static unauthenticated shell has no stand data.
Dynamic strings are inserted via DOM textContent (never HTML). Restrictive CSP,
read-only GET endpoints, no filesystem browsing, no remote assets and no
network service probe by the application. This is not an internet authentication
or multi-user RBAC system. The local OS owner may read the private data and
must trust their machine.

## Existing private Docker stand on a remote Linux server

Use the existing Compose-managed stand installation and named private
runtime-state volume from the stand deployment instructions. Update to a
version that contains this console and explicitly build the operator image
using the existing approved install step when necessary. Building is a
separate network-capable operation; the launcher itself never pulls an image
or creates/reinitializes a stand. Existing binary provenance remains pinned;
do not rewrite the stand config to hide a binary mismatch.

On the server hosting the local Linux Docker engine, run with the existing
private installation directory (the same directory passed to scripts/stand.sh):

```sh
sh scripts/stand-dashboard.sh /absolute/private/installation 8765
```

Leave it running in the attached owner terminal. The launcher verifies the
existing private installation identity, local Unix Docker engine endpoint,
Compose project and runtime-state volume labels, and the local previously-built
operator image ID. It runs that image as uid/gid 65532, a read-only root
filesystem and read-only stand volume, no privileges/caps, no Docker socket,
no broker/model credentials passed to the container, no persistent container
logs and no public port publication. Host network mode is used **only on
Linux** so the application's fixed loopback bind is the server host's
127.0.0.1; ordinary Docker port forwarding to a container's own loopback would
not reach it. On Docker Desktop or nonlocal/remote Docker contexts this launcher
does not claim support. It does not display Docker metadata or inspect other
containers/services from the web console.

From your computer, establish an authenticated SSH local forward to the server
(the local and remote ports must be equal, since the console validates its
exact Host header):

```sh
ssh -o ExitOnForwardFailure=yes -N -L 127.0.0.1:8765:127.0.0.1:8765 USER@SERVER
```

Then open the exact printed private URL in your local browser, keeping
127.0.0.1:8765 rather than a public server address. No firewall opening,
reverse proxy, public domain, dashboard port publish or direct external
connection is required. If SSH forwarding is unavailable or the owner explicitly needs temporary
direct remote access, use the separate [HTTPS-only proxy](STAND_DASHBOARD_HTTPS.md),
not a public plaintext dashboard listener.
Stop the foreground command and close the SSH tunnel when done.
This recipe is for user-operated deployment; neither an SSH connection to a
remote server nor a remote dashboard deployment has been performed by tests.

## Verify locally

Tests initialize actual local Rust-backed synthetic stands, process known and
unsupported observations, exercise a real scripted (non-network) F03 owner
task and actual scoped F04 fixture accounting, access the dashboard
over real loopback HTTP, run the CLI and deny untrusted origins/hosts,
private-file paths, tokenless requests and mutation methods. They prove
no leakage of raw/prompt/foreign-scope metadata and no change to existing
stand file bytes on readback. A distinct launcher test uses a clearly labeled
scripted Docker CLI to check arguments and fail-closed paths, not a real
Docker engine or remote deployment. The persistent stand workflow additionally
starts the real dashboard container after its actual synthetic admission and
ingestion, keeps the launch capability in a private temporary file, checks the
loopback HTTP response against the actual stand counts and tokenless denial,
and stops only the exact disposable dashboard container before the existing
stand cleanup. Actual Docker execution must be confirmed by that workflow.

```sh
PYTHONPATH=src:tests ARES_RUNTIME_BIN=/absolute/verified/ares-runtime python -m unittest -v test_stand_dashboard test_stand_observability test_stand_dashboard_launcher
```

## Owner results and current knowledge

The top **Research results & knowledge** panel shows current independently
published K01 parser, normalization and taxonomy rule heads, unpublished
candidate counts, native digests and recorded gate verdicts. The separate active
runtime bundle panel remains the only evidence of runtime activation; a
published head is not necessarily active. Active parser-preview rules are
listed with codec and lexical provisional status, never rule bodies or capture
values.

The live queue panel shows bounded observation/job/candidate/publication/task
metadata, safe closed F03 tool status/feedback categories, and actual ledger
calls and settled token counts. The provider phase/category shown for UNKNOWN
comes from the F02 effect's closed transport observation, not arbitrary
provider error text. A missing handoff receipt does not prove nonapplication.
Normalization, taxonomy and complete-chain phases distinguish staged,
independently validated/published, blocked, uncertain and replayed states.
Neither raw records, prompts, arbitrary tool arguments, free-text feedback,
credential material nor rule source is exposed.

The owner dashboard's same capability-protected loopback endpoint
`GET /api/results` refreshes these panels independently of the full snapshot.
It uses WAL-aware read-only transactions and rechecks the exact stand identity
and backend fence after the read; it can remain available while the exclusive
owner lock blocks the full snapshot. This is not a cross-database atomic view,
a model request, an activation, a health probe or a mutation API.

### Authoritative PostgreSQL results

When K01 is bound to PostgreSQL, the local UI does **not** substitute a SQLite
knowledge registry. Read current K01 heads with the already-authorized private
Compose command (same operator, no added public endpoint):

```sh
sudo python3 scripts/stand-k01.py research /absolute/private/installation results
```

When PostgreSQL control has been bound, the legacy SQLite control dashboard
and results endpoint explicitly refuse stale control metadata (even a pending
marker). The runtime remains independent; Grafana runtime metrics may continue
to be read but SQLite queue/accounting/feedback series are unavailable.
Use the private `stand_pg_occurrence_compose results` command within the
existing owner-authorized `pg-control-scan` Compose context. It opens a
REPEATABLE READ READ ONLY transaction against the exact verified PostgreSQL
binding and returns bounded queue/task/feedback/F04 ledger metadata. K01 and
control commands intentionally run separately on their private service
networks. No PG credentials are mounted into the HTTP dashboard; this is a
read-only owner CLI surface, not a fully integrated PG browser dashboard.
