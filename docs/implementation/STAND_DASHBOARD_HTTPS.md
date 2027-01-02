# Optional temporary direct HTTPS access (VPS without a domain)

The standard ARES dashboard stays owner-local at `127.0.0.1:8765`; the SSH
forwarding recipe in [STAND_DASHBOARD.md](STAND_DASHBOARD.md) remains the
recommended default. If the owner explicitly needs direct temporary browser
access, this separate launcher runs a minimal HTTPS-only Nginx reverse proxy.
It neither changes existing stand data/configuration nor starts or exposes
NATS, Temporal, a model provider, or other services. It is not permanent
multi-user authentication, a production internet gateway, or a health probe.
Use only the read-only engineering stand; do not expose real customer data.

## Start (three commands in two terminals)

Requirements: native Linux VPS with the local rootful Docker engine, `python3`
(3.12 recommended), OpenSSL, initialized persistent stand, updated already
built dashboard operator image and a free TCP port 8443. Docker Desktop,
remote Docker contexts, rootless Docker and user-namespace remap are rejected.
The example addresses below are documentation-only, **replace both** with the
client-facing public IPv4 and the actual local interface IPv4 on your VPS. They
may coincide; under NAT use its real local address in the second position.
Do not bind `0.0.0.0`. Use `ip -4 addr` locally if unsure which address is assigned.

1. Start the existing dashboard and keep its terminal open. It prints a private
   loopback URL containing the short-lived capability; **keep that fragment private**.

   ```sh
   sh scripts/stand-dashboard.sh /absolute/private/installation 8765
   ```

2. One-time optional, explicitly network-capable image installation (do not run
   if an approved exact image is already local). The pinned example is the
   official stable Nginx image, version 1.30.9, listed by
   [nginx.org](https://nginx.org/en/download.html) and the
   [Docker Official Image](https://hub.docker.com/_/nginx/). Review security
   updates before approval; `--image nginx:X.Y.Z-alpine-slim` may select a newer
   exact **approved** version already installed, or an immutable local image ID.
   No moving `latest`/`stable` tag is accepted. The launcher resolves the
   installed image once to its immutable local SHA-256 ID and passes `--pull never`.

   ```sh
   docker pull nginx:1.30.9-alpine-slim
   ```

3. In another terminal, explicitly launch the temporary direct TLS proxy. With
   no domain/certificate, generate a fresh, two-day self-signed **IP SAN** cert:

   ```sh
   sh scripts/stand-dashboard-https.sh 192.0.2.23 192.0.2.23 --self-signed
   ```

   For a server certificate already trusted by the client, replace `--self-signed`
   with `--cert-dir /absolute/private/cert-directory`. This directory must belong
   to the invoking owner, have mode 0700, and contain owner-only regular
   `server.crt` (leaf + optional chain) and unencrypted `server.key` (0600, no
   symbolic/hard links). It is read once into an isolated 0700 temporary copy;
   original certificate files are never rewritten. The leaf must match the
   public IP SAN, be unexpired, and match the key. Client trust remains the
   owner's responsibility. Add `--port 9443` only if necessary; the backend
   continues to be fixed at 8765.

The launcher checks the tokenless backend, exact local engine and image, and
local interface/port before creating a listener. `nginx -t` runs first in a
no-network container using the same generated configuration with only its
listen address changed to loopback (Nginx syntax testing also binds sockets).
A public listener starts only in the second, explicitly scoped proxy container.
Before printing the access URL, the launcher makes a local TLS request with
hostname verification and exact certificate SHA-256 fingerprint plus the
expected external Host and Origin; it must receive the dashboard's precise
403 denial **without a bearer**. It does not prove external firewall reachability.

## Open the browser securely

Use the **exact** HTTPS URL printed by the proxy, substituting only the fragment
from the dashboard's private loopback URL. For example, the structure is:

```text
https://192.0.2.23:8443/#<copy the private dashboard fragment from terminal 1>
```

The placeholder is not a token. Paste the completed URL directly into the
address bar rather than clicking a link from a different website. The browser
removes the fragment and uses it as an Authorization header; neither script
reads, prints, forwards as a query parameter, or stores the actual capability
(the original dashboard's owner terminal is where it is issued).

For a self-signed certificate, verify the SHA-256 fingerprint and exact IP SAN
through an independent trusted path (e.g. the authenticated VPS console). The
proxy prints the public certificate PEM so you can transfer and explicitly
trust **that exact certificate** on the client, or use an exact per-certificate
browser exception only if the browser exposes the verified fingerprint/SAN.
Do not accept an unverified warning, bypass TLS checks, or trust an unrelated
certificate. If your browser cannot establish that exact trust, use a trusted
IP-SAN certificate or the private SSH tunnel. Never send the private key or
private URL through a public message, issue, command argument, or shared log.
Only the public certificate and fingerprint are printed by this proxy.

The launcher does not edit a VPS/Cloud firewall, routing, host Nginx, Compose
project, or existing system services. If 8443 is blocked, the owner may explicitly
allow TCP 8443 through the existing firewall, ideally only for the client's
source IP, and remove that rule after use. Do not open the dashboard backend,
NATS, provider or any additional port. Direct HTTPS via a publicly routable IP
is inherently more exposed than a private SSH tunnel. Keep the proxy temporary;
rate/connection guards are local defensive limits, not denial-of-service proof.

## Stop and security boundaries

Ctrl-C in terminal 2 removes only the exact ephemeral, uniquely labeled proxy
container and its private temporary TLS directory, preserving the dashboard and
stand. Ctrl-C in terminal 1 terminates the dashboard and invalidates its bearer.
If the launcher is forcibly killed or its Docker daemon disconnects, inspect
and stop only the exact proxy container name printed by the launcher; remove
its separately identified temporary files after verifying it is stopped. If
cleanup cannot be confirmed the launcher reports this rather than claiming
success. No volumes are mounted by the proxy. No restart policy is enabled.
Stop both when done; remove any temporary firewall rule and client trust for
this self-signed certificate.

The template accepts only four exact raw GET paths with empty bodies and no
Transfer-Encoding. It checks exact public Host and optional same Origin and
Sec-Fetch-Site before translating Host/Origin to the original loopback contract.
All other request headers are discarded; only the necessary Authorization and
Sec-Fetch-Site survive. The original bearer, CSP and read-only snapshot policy
still apply. Static shell assets alone are unauthenticated and contain no stand
metadata. Access/error logs and Docker logging are disabled. No Docker socket,
stand volume, model key or broker credential enters the proxy. It runs as a
numeric non-root user with a read-only root filesystem, only its owner-private
certificate/config mount read-only, temporary filesystem, no capabilities and
no new privileges. Docker's automatic proxy environment injections are emptied.
The backend HTTP hop is exclusively inside the trusted Linux host's loopback;
no external plaintext port is created.

## Verification boundary

Standalone tests (not part of the existing stand CI or its Docker image):

```sh
python3 -B -m unittest discover -s scripts/tests -p test_stand_dashboard_https.py -v
```

The suite exercises configuration, exact route/header policy, Docker argument
and identity/cleanup checks via explicitly scripted fixtures, real OpenSSL
certificate generation/copy/IP-SAN rejection, and real certificate-pinned
local TLS requests against a synthetic tokenless-denial fixture. In the
implementation workspace nginx and Docker were unavailable, so the Nginx
syntax test and actual HTTPS reverse-proxy path were **not performed there**.
They are required at launch; no remote VPS deployment, public connectivity,
operator-client trust, or production hardening is claimed by these tests.

The optional approved HTTPS proxy forwards the additional exact read-only
`/api/results` route through the same bearer capability, host/origin restrictions,
GET-only policy, rate limit, and TLS boundary as `/api/snapshot`. It does not
expose raw rule content or database credentials.
