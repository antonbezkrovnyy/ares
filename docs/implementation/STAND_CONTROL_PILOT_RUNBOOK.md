# Fresh private ARES V2 disk/control pilot

Verified component profile revision:
`a49c3e9cd27aa2e16061b4202d22b6c34e235169`.
[Public stand CI: all seven jobs passed](https://github.com/antonbezkrovnyy/ares/actions/runs/53308793035), including actual PostgreSQL-backed Temporal restart, same synthetic coordinator container, 20 scripted calls, replay and subsequent collection. The combined owner launcher order is separately covered by host fixture tests. This runbook is for a **fresh synthetic test installation**, not migration of an existing stand, live customer data, or model-provider authorization. The standard coordinator intentionally has no provider configured and does not automatically invoke a model.

Use native Linux with rootful local Docker Engine 28+ and Compose ≥2.24.4; ensure the current user can access Docker. Keep private installation and credentials outside the checkout. Use a fresh project so no existing service or volume is affected. Values below are bounded demo choices, not production throughput or retention recommendations.

```sh
set -e
umask 077
git clone https://github.com/antonbezkrovnyy/ares.git ares-v2-test
cd ares-v2-test
git checkout --detach a49c3e9cd27aa2e16061b4202d22b6c34e235169
D="$HOME/.ares-v2-test-20270102"
test ! -e "$D"
sh scripts/stand.sh init "$D"
python3 scripts/stand-pilot.py configure "$D" \
  --delivery-v2 --disk-buffer --source synthetic.audit --port 5514 \
  --batch-rows 8 --frame-bytes 4096 --idle-seconds 10 \
  --http-timeout-seconds 300 --retry-attempts 20 \
  --vector-disk-bytes 536870912 --disk-headroom-bytes 1073741824 \
  --vector-shutdown-seconds 60 --docker-stop-seconds 75 \
  --approve-local-processing --approve-persistent-raw-buffer
python3 scripts/stand-k01.py init "$D"
cat > "$D/broker-policy.json" <<'JSON'
{"max_messages":100000,"max_bytes":134217728,"max_message_bytes":524288,"max_age":604800,"duplicate_window":120,"replicas":1,"ack_wait":30,"max_deliver":5,"max_ack_pending":32,"max_consumers":32,"max_waiting":32,"retry_delay":1,"max_retry_delay":60,"io_timeout":5,"fetch_timeout":1}
JSON
python3 scripts/stand-control.py init "$D" \
  --collect-poll-seconds 1 --collect-limit 8 \
  --temporal-poll-seconds 3 --max-ticks 64 \
  --activity-timeout-seconds 780 --docker-stop-seconds 900 \
  --retention-seconds 86400 --publish-limit 8 \
  --broker-policy "$D/broker-policy.json" \
  --broker-policy-sha256 "$(sha256sum "$D/broker-policy.json" | cut -d' ' -f1)"
python3 scripts/stand-pilot.py install "$D" --delivery-v2 --disk-buffer --control-profile
sh scripts/stand.sh start "$D"
sh scripts/stand.sh operator "$D" init --demo-policy --source synthetic.audit
python3 scripts/stand-k01.py provision "$D" --approve-fresh-k01
python3 scripts/stand-control.py provision "$D" --approve-fresh-temporal
```

Prepare and independently admit the existing synthetic native fixture, then activate the exact bundle and explicit delivery horizon:

```sh
sh scripts/stand.sh sample-prepare "$D"
S=/var/lib/ares/synthetic-sample
B1=$(sh scripts/stand.sh operator "$D" admit-native \
  --rules "$S/rules-kv.json" --examples "$S/controls-kv.json" | \
  python3 -c 'import json,sys; print(json.load(sys.stdin)["bundle_id"])')
OP=$(python3 -c 'from uuid import uuid4; print(uuid4())')
sh scripts/stand.sh operator "$D" activate-native \
  --bundle-id "$B1" --expected-bundle-id none --operation-id "$OP"
python3 scripts/stand-pilot.py activate-horizon "$D" \
  --delivery-v2 --disk-buffer --delivery-horizon-seconds 600 \
  --clock-skew-seconds 2 --min-completed-age-seconds 120 --max-tombstones 128 \
  --approve-v2-expiring-delivery-horizon --approve-discard-unexported-complete
python3 scripts/stand-pilot.py start "$D" --delivery-v2 --disk-buffer --control-profile
python3 scripts/stand-pilot.py status "$D" --delivery-v2 --disk-buffer --control-profile
```

Use only synthetic events through the default loopback receiver for this initial test:

```sh
python3 - <<'PY'
import socket
with socket.create_connection(('127.0.0.1',5514)) as s:
    s.sendall(b'2026-03-10T13:15:00+03:00 user=demo-7 op=read object=doc-12 bytes=2048\n')
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
    s.sendto(b'synthetic unknown demo record',('127.0.0.1',5514))
PY
python3 scripts/stand-pilot.py status "$D" --delivery-v2 --disk-buffer --control-profile
python3 scripts/stand-pilot.py url "$D" --delivery-v2 --disk-buffer --control-profile
```

Expect one `complete` and one `unknown_format` after delivery and independent K06 collection. The latter is not automatically sent to a model. See [HTTPS dashboard instructions](STAND_DASHBOARD_HTTPS.md) for private owner direct access without a tunnel, using the last URL above instead of a separate foreground dashboard. Keep its bearer fragment private. No internal PostgreSQL, NATS or Temporal port should be published. Stop only the selected pilot if requested:

```sh
python3 scripts/stand-pilot.py stop "$D" --delivery-v2 --disk-buffer --control-profile
```

The stop retains all named volumes and K01/Temporal/NATS services. See [the control deployment runbook](STAND_CONTROL_DEPLOYMENT.md), [K01](STAND_K01_POSTGRES.md), and [disk retention limitations](STAND_VECTOR_DISK.md) before considering an actual source. The raw spool is not encrypted by this profile and UDP is not guaranteed delivery. Do not send customer traffic or configure an external provider merely because this synthetic pilot starts.
