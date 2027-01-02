# Persistent Vector ingress pilot

Vector is the continuously running TCP/UDP collector. It frames incoming
bytes and sends bounded NDJSON to ARES over an **internal HTTP** network.
The ingress adapter uses the existing native RuntimeStand, returns HTTP
200 only after durable acceptance, and preserves a delivery UUID across
HTTP retries. The stand worker collects unrecognized-event receipts;
it does not automatically invoke a model, activate a new rule or publish
anything. The read-only dashboard remains at loopback TCP 8765.

This is a finite engineering pilot with synthetic inputs, not an
availability or throughput guarantee. Do not send customer logs or put
the listener on the public Internet. Vector socket sources cannot return
end-to-end application acknowledgements to their original senders.
HTTP errors trigger Vector's retry policy, but exhausted retries, process
restart (memory buffer), oversized inputs, UDP packet loss and sender
disconnection can lose data. No unlimited retention or automatic metadata
pruning is promised. A full ARES metadata quota yields backpressure, not
an acknowledgement.

## Fresh demonstration

Use an isolated native Linux rootful/unremapped Docker Engine 28 or
newer and Compose v2. Docker Engine before 28 has a known localhost
publish exposure. Reserve a free dashboard port 8765 and the chosen
collector port. Use a private absolute installation directory, not the
repository or an existing deployment. The following limits are explicit
illustrative demo inputs, not observed production optimums. Review and
authorize any new scope separately.

```sh
D="$HOME/.ares-vector-pilot"
sh scripts/stand.sh init "$D"
python3 scripts/stand-pilot.py configure "$D" \
  --source synthetic.audit --listen 127.0.0.1 --port 5514 \
  --batch-rows 8 --frame-bytes 4096 --vector-events 64 \
  --idle-seconds 10 --http-timeout-seconds 300 --retry-attempts 20 \
  --approve-local-processing
python3 scripts/stand-pilot.py install "$D"
sh scripts/stand.sh start "$D"
sh scripts/stand.sh operator "$D" init --demo-policy --source synthetic.audit
sh scripts/stand.sh sample-prepare "$D"
S=/var/lib/ares/synthetic-sample
B1=$(sh scripts/stand.sh operator "$D" admit-native \
  --rules "$S/rules-kv.json" --examples "$S/controls-kv.json" |
  python3 -c 'import json,sys; print(json.load(sys.stdin)["bundle_id"])')
OP=$(python3 -c 'from uuid import uuid4; print(uuid4())')
sh scripts/stand.sh operator "$D" activate-native \
  --bundle-id "$B1" --expected-bundle-id none --operation-id "$OP"
python3 scripts/stand-pilot.py start "$D"
```

Install is the only launcher step that downloads/builds images. It
resolves the selected official version of Vector to its immutable
repository digest and local image ID and validates the rendered config.
Start checks the exact existing stand volume, source, active native
pin and policy bounds, validates Vector again, preserves existing
NATS, starts the private dashboard and HTTP receiver, probes both,
then starts Vector and the worker. Success additionally requires the exact published TCP/UDP mapping and a bounded zero-payload TCP connect to the selected host listener. If the stand is briefly busy, retry
start at a quiescent moment. A mismatched native binary or existing
configuration is a hard failure; no implicit migration or overwrite.

For remote trusted senders, use an explicitly chosen RFC1918 interface
with `--trusted-private-link` when configuring a new stand and restrict
TCP/UDP traffic with the existing firewall/private network. This is
plaintext syslog-style input, never a public endpoint. ARES HTTP and NATS
have no host-published ports.

TCP accepts LF-delimited records; UDP accepts a single raw datagram per
event (no embedded LF splitting). For this authorized synthetic scope:

```sh
python3 - <<'PY'
import socket
with socket.create_connection(("127.0.0.1",5514)) as s:
    s.sendall(b"2026-03-10T13:15:00+03:00 user=demo-7 op=read object=doc-12 bytes=2048\n")
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
    s.sendto(b"synthetic unknown demo record",("127.0.0.1",5514))
PY
python3 scripts/stand-pilot.py status "$D"
python3 scripts/stand-pilot.py url "$D"
```

The example should eventually yield two accepted observations, one
complete and one unknown_format, and a collected K06 awaiting-plan
occurrence. HTTP batch and snapshot timings may differ. The URL contains
a private bearer fragment; do not paste it in chat or logs. For the
owner's direct **HTTPS** browser access, follow
[STAND_DASHBOARD_HTTPS.md](STAND_DASHBOARD_HTTPS.md) step 2/3 using the
URL printed by the pilot instead of foreground dashboard step 1. This
separate TLS proxy verifies the certificate/loopback origin; do not
publish port 8765 or bypass TLS trust. Close the temporary proxy once
finished; no SSH tunnel is required in this mode.

To check the pilot use `status` and `logs` (closed operational
summaries, no raw record payloads), and keep its private configuration.
If you explicitly wish to stop the pilot:
`python3 scripts/stand-pilot.py stop "$D"`. This stops only the four
pilot services, preserving NATS and all named volumes. Restart with
`start`; a new dashboard bearer is generated on process restart.
No automatic deletion or volume recreation. Do not run these commands
against an unrelated active deployment.

## Acceptance and known bounds

The disposable synthetic integration workflow
`.github/workflows/stand-smoke.yml` job `vector-pilot` requires a real Docker runner.
It builds/validates the pinned Vector version and verifies real TCP and
UDP forwarding, authenticated dashboard status, K06 receipt collection
and persistence across pilot restart. Script-only tests cannot prove
real Vector compatibility; a successful actual run is required before
claiming end-to-end readiness. CI alone enables bounded pre-input startup logs for a fresh loopback synthetic Vector container, then restores normal no-log configuration at restart. Ordinary starts never enable this diagnostic overlay.

Vector's source-level acknowledgement limitation is documented in its
[acknowledgements architecture](https://vector.dev/docs/architecture/end-to-end-acknowledgements/);
the [HTTP sink](https://vector.dev/docs/reference/configuration/sinks/http/)
still handles downstream responses. The memory buffer is intentionally
bounded and nonpersistent. This keeps the pilot out of the role of log
manager/data lake. A later production delivery model needs independently
measured traffic, retention, recovery, loss and quota policy.
