# Optional permanent Vector receiver: persistent V2 disk queue

The normal Vector pilot uses a bounded **memory** queue and remains the
default. This distinct, explicitly approved V2 profile stores **raw-bearing
(base64) events on disk** until delivery, rejection or loss. It does not make
ARES a log manager or data lake. It is not enabled by installing the software,
choosing V2 alone, or starting an existing pilot. Do not select it for customer
data unless the owner has separately made the appropriate storage, access,
retention and confidentiality decision.

Use an isolated fresh stand/profile, native Linux rootful/unremapped Docker
Engine 28+, and Compose 2.24.4+ (required for the explicit tmpfs override).
The disk queue has a separate external named volume, verified identity labels
and private marker, initialized once from a root-owned empty volume. Missing
or altered volume/marker, mismatched image/container mounts, public unexpected
ports, or incompatible memory profile are a failure; no silent fresh spool,
migration, deletion or fallback. Do not switch an existing memory/old V1
profile in place.

## Explicit fresh synthetic setup

Follow the V2 pilot runbook for creation of a new private installation and
native sample admission/activation. Below are illustrative **owner-selected**
values, not measured production capacities or grace recommendations.

```sh
D="$HOME/.ares-vector-disk-pilot"
sh scripts/stand.sh init "$D"
python3 scripts/stand-pilot.py configure "$D" --delivery-v2 --disk-buffer \
  --source synthetic.audit --port 5514 --batch-rows 8 --frame-bytes 4096 \
  --idle-seconds 10 --http-timeout-seconds 300 --retry-attempts 20 \
  --vector-disk-bytes 536870912 --disk-headroom-bytes 1073741824 \
  --vector-shutdown-seconds 60 --docker-stop-seconds 75 \
  --approve-local-processing --approve-persistent-raw-buffer
python3 scripts/stand-pilot.py install "$D" --delivery-v2 --disk-buffer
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
python3 scripts/stand-pilot.py activate-horizon "$D" --delivery-v2 --disk-buffer \
  --delivery-horizon-seconds 600 --clock-skew-seconds 2 \
  --min-completed-age-seconds 120 --max-tombstones 128 \
  --approve-v2-expiring-delivery-horizon --approve-discard-unexported-complete
python3 scripts/stand-pilot.py start "$D" --delivery-v2 --disk-buffer
python3 scripts/stand-pilot.py status "$D" --delivery-v2 --disk-buffer
```

All subsequent pilot actions for that installation explicitly include
`--delivery-v2 --disk-buffer`. Disk sizing is in bytes, not memory
`--vector-events`. Vector 0.64 requires at least 268435488 bytes for its
disk buffer. Headroom is a startup filesystem check, not a hard filesystem
quota; other applications can consume the same disk. Choose capacity based
on measured input size/rate, outage duration, recovery throughput, available
space and retention goals. The Docker grace must exceed Vector's own
graceful-shutdown limit.

The spool is on the Docker host's named volume. It is not encrypted by
this profile, nor automatically erased by receiver retention/TTL. The
V2 receiver stale horizon applies when a delivery arrives, not to
wall-clock erasure of files in the queue. Restrict access to trusted host
and Docker administrators. Do not include the spool in automatic backups
or expose storage, Vector API, ARES internal HTTP, NATS or metrics ports.
The collector retains the existing loopback/private-link bind policy.
Any later volume retirement is a separate explicit owner storage operation,
not part of this launcher.

## Observability and controlled stop

Status reads only private volume metadata and closed Prometheus metric
names from Vector loopback in its existing network namespace. The actual
logical buffer gauges (events/bytes), counters, allocated filesystem bytes,
and available filesystem space are distinct; unavailable metrics are null
or explicitly unavailable, not zero. No raw queue contents are displayed.

If senders have been explicitly quiesced, the owner may ask the pilot to
observe an empty gauge twice with unchanged receive counter:

```sh
python3 scripts/stand-pilot.py drain "$D" --delivery-v2 --disk-buffer \
  --approve-sources-quiesced --wait-seconds 120
```

This does not stop senders, guarantee all in-flight HTTP events are
acknowledged, or prove losslessness. On timeout it fails without deleting
the queue or stopping services.

An explicit stop uses the configured Vector grace and longer Docker
timeout, stops Vector before ingress/worker/dashboard, and retains the
external volume and NATS. Restart checks the original volume and resumes
the same container/configuration. It cannot recreate a missing external
queue.

```sh
python3 scripts/stand-pilot.py stop "$D" --delivery-v2 --disk-buffer
python3 scripts/stand-pilot.py start "$D" --delivery-v2 --disk-buffer
```

Vector periodically synchronizes its disk buffer; abrupt process or host
failure can lose unsynced/source/in-flight records. UDP does not offer a
sender acknowledgement and can lose packets; TCP backpressure is not a
durable sender acknowledgement either. HTTP retries are finite and
expiration, permanent HTTP rejection or retry exhaustion may drop data.
Disk persistence is not an unlimited replay or lossless guarantee.

The official [Vector buffering documentation](https://vector.dev/docs/architecture/buffering-model/),
[HTTP sink](https://vector.dev/docs/reference/configuration/sinks/http/),
and [CLI](https://vector.dev/docs/reference/cli/) describe these boundaries.
Native Vector 0.64 validation and a private loopback synthetic test proved
delivery of eight queued TCP/UDP records after forced process death with
stable UUID/raw association, an observed empty gauge and graceful exit.
The dedicated `vector-pilot-v2-disk` Docker CI tests the actual external volume
mount, receiver outage, crash/restart, exact synthetic digest receipts and
owner drain observation. A real successful Docker run is required before
claiming Compose deployment readiness.
