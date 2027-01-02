#!/bin/sh
# Destructive cleanup only for this freshly allocated, synthetic CI project.
# Never passes an existing operator installation to compose down --volumes.
set -eu
repo="$(cd "$(dirname "$0")/.." && pwd)"
sh "$repo/scripts/check-stand-launcher.sh"
umask 077
tmp="$(mktemp -d)"
d="$tmp/installation"
dashboard_pid=""
dashboard_name=""
dashboard_project=""
dashboard_cid="$tmp/dashboard.cid"
dashboard_log="$tmp/dashboard-private.log"
# The dashboard is not a Compose service. Tear down only the unique container
# launched for this fresh synthetic project, never inspect env/credentials.
dashboard_stop_named() {
    [ -n "$dashboard_name" ] || return 0
    info="$(timeout 10 docker container inspect "$dashboard_name" --format '{{.Id}} {{ index .Config.Labels "com.ares.dashboard.project" }}' 2>/dev/null || true)"
    [ -n "$info" ] || return 0
    set -- $info
    [ "$#" -eq 2 ] && printf '%s\n' "$1" | grep -Eq '^[0-9a-f]{64}$' &&
        [ "$2" = "$dashboard_project" ] || { echo 'Unexpected dashboard identity; no stop attempted.' >&2; return 1; }
    if [ -f "$dashboard_cid" ]; then
        [ ! -L "$dashboard_cid" ] && [ "$(cat "$dashboard_cid")" = "$1" ] ||
            { echo 'Dashboard container ID receipt mismatch; no stop attempted.' >&2; return 1; }
    fi
    timeout 20 docker stop --time 5 "$1" >/dev/null 2>&1 ||
        ! docker container inspect "$1" >/dev/null 2>&1 ||
        { echo 'Disposable dashboard stop failed.' >&2; return 1; }
}
stop_dashboard() {
    [ -n "$dashboard_pid" ] || return 0
    failed=0
    dashboard_stop_named || failed=1
    if kill -0 "$dashboard_pid" 2>/dev/null; then
        kill -TERM "$dashboard_pid" 2>/dev/null || true
        i=0
        while kill -0 "$dashboard_pid" 2>/dev/null && [ "$i" -lt 100 ]; do sleep 0.2; i=$((i+1)); done
        if kill -0 "$dashboard_pid" 2>/dev/null; then kill -KILL "$dashboard_pid" 2>/dev/null || true; fi
    fi
    wait "$dashboard_pid" 2>/dev/null || true
    dashboard_pid=""
    # Also cover interruption between the daemon creating the named container
    # and the CLI writing the receipt. Name was absent before launch, and the
    # project is a newly allocated synthetic CI installation.
    dashboard_stop_named || failed=1
    i=0
    while timeout 5 docker container inspect "$dashboard_name" >/dev/null 2>&1 && [ "$i" -lt 10 ]; do
        sleep 0.2; i=$((i+1))
    done
    if timeout 5 docker container inspect "$dashboard_name" >/dev/null 2>&1; then
        echo 'Disposable dashboard is still present; no broad cleanup attempted.' >&2
        failed=1
    fi
    [ "$failed" -eq 0 ] || return 1
    dashboard_name=""
    rm -f "$dashboard_cid" "$dashboard_log"
}
stand() { action="$1"; shift; sh "$repo/scripts/stand.sh" "$action" "$d" "$@"; }
cleanup() {
    status=$?
    trap - EXIT HUP INT TERM
    stop_dashboard || status=1
    if [ -f "$d/stand.env" ]; then
        project="$(sed -n '1s/^ARES_STAND_PROJECT=//p' "$d/stand.env")"
        password="$(sed -n '2s/^ARES_STAND_NATS_PASSWORD=//p' "$d/stand.env")"
        if printf '%s\n' "$project" | grep -Eq '^ares-stand-[0-9a-f]{16}$' &&
           printf '%s\n' "$password" | grep -Eq '^[0-9a-f]{48}$'; then
            export ARES_STAND_NATS_PASSWORD="$password"
            docker compose --project-name "$project" --profile operator --env-file "$d/stand.env" \
                -f "$repo/compose.stand.yaml" down --volumes --remove-orphans ||
                { echo 'Disposable stand cleanup failed.' >&2; exit 1; }
        else
            echo 'Unexpected disposable identity; no destructive cleanup attempted.' >&2
            exit 1
        fi
    fi
    rm -rf "$tmp"
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM
uid() { python3 -c 'from uuid import uuid4; print(uuid4())'; }
bundle() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["bundle_id"])' "$1"; }

stand init
stand install
stand start
stand operator init --demo-policy --source synthetic.audit > "$tmp/init.json"
stand sample-prepare > "$tmp/prepare.json"
sample=/var/lib/ares/synthetic-sample
stand operator admit-native --rules "$sample/rules-kv.json" --examples "$sample/controls-kv.json" > "$tmp/kv.json"
first="$(bundle "$tmp/kv.json")"
stand operator activate-native --bundle-id "$first" --expected-bundle-id none --operation-id "$(uid)" > "$tmp/active.json"
stand sample-ingest --approve-local-processing > "$tmp/ingress.json"
# Run the actual optional collector in this freshly allocated CI project.
# The verified --project-name selects both the existing operator image and
# the exact named volume. A hostile ambient ARES_STAND_PROJECT must not pick
# a stale/different image. Do not print Compose config or environment secrets.
worker_project="$(sed -n '1s/^ARES_STAND_PROJECT=//p' "$d/stand.env")"
worker_password="$(sed -n '2s/^ARES_STAND_NATS_PASSWORD=//p' "$d/stand.env")"
printf '%s\n' "$worker_project" | grep -Eq '^ares-stand-[0-9a-f]{16}$'
printf '%s\n' "$worker_password" | grep -Eq '^[0-9a-f]{48}$'
worker_compose() {
    COMPOSE_PROJECT_NAME="$worker_project" ARES_STAND_PROJECT=wrong-ambient-project ARES_STAND_NATS_PASSWORD="$worker_password" \
        docker compose --project-name "$worker_project" --env-file "$d/stand.env" \
        -f "$repo/compose.stand.yaml" -f "$repo/compose.stand-worker.yaml" --profile worker "$@"
}
worker_compose config --images > "$tmp/worker-images"
grep -Fxq "$worker_project-operator" "$tmp/worker-images"
! grep -Fq 'wrong-ambient-project' "$tmp/worker-images"
worker_compose up -d --no-deps --pull never --no-build worker
# Read real status while the persistent process is running. The owner lock
# can transiently be busy during collection, so poll boundedly with no output.
i=0
while [ "$i" -lt 30 ]; do
    if worker_compose exec -T worker python -m ares_core.stand_worker --root /var/lib/ares status >"$tmp/worker-live.json" 2>/dev/null && \
       python3 - "$tmp/worker-live.json" <<'PYWORKER'
import json,sys
s=json.load(open(sys.argv[1]))
r=s.get("latest_recorded_run") or {}
assert s["source"]=="synthetic.audit" and s["daemon_lock"]=="held"
assert r["state"]=="running" and r["collected_receipts_recorded"]==2 and r["jobs_started"]==0
PYWORKER
    then break; fi
    i=$((i+1)); sleep 1
done
test "$i" -lt 30
worker_compose stop worker
worker_compose rm -f worker >/dev/null
# Read the same durable journal through a new one-shot process. No worker
# credentials or broker data appear in its captured stdout.
worker_compose run --rm --no-deps --pull never worker status > "$tmp/worker-stopped.json"
python3 - "$tmp/worker-stopped.json" <<'PYWORKER'
import json,sys
s=json.load(open(sys.argv[1]));r=s["latest_recorded_run"]
assert s["daemon_lock"]=="free" and r["state"]=="stopped"
assert r["collected_receipts_recorded"]==2 and r["jobs_started"]==0
print("Worker acceptance: actual persistent network-none collector, 2 awaiting plans, no model dispatch, clean recorded stop.")
PYWORKER
stand operator pending --after 0 --limit 32 > "$tmp/pending.json"
stand operator publish-outbox --demo-policy --limit 32 > "$tmp/broker.json"
python3 - "$tmp" <<'PY'
import json,sys
from pathlib import Path
p=Path(sys.argv[1]); read=lambda n:json.loads((p/n).read_bytes())
r=read("ingress.json")
assert r["status"]=="ingested" and r["new_observations"]==3 and r["duplicate_deliveries"]==0
assert r["outcomes"]=={"complete":1,"unknown_format":2}
assert r["manifest"]["local_processing_authorized"] and not r["manifest"]["external_transfer_authorized"]
assert read("prepare.json")["status"]=="prepared_not_approved"
pending=read("pending.json")
assert len(pending["pending"])==2 and all(x["status"]=="awaiting_plan" and x["task_ref"] is None for x in pending["pending"])
assert read("broker.json")["failed"]==0  # actual authentication/JetStream stream; task outbox may be empty
PY

# Read-only dashboard over the exact already provisioned native stand. The
# access capability remains only in a private foreground output file and in
# this request process; never echo its URL or the app response.
dashboard_project="$(sed -n '1s/^ARES_STAND_PROJECT=//p' "$d/stand.env")"
printf '%s\n' "$dashboard_project" | grep -Eq '^ares-stand-[0-9a-f]{16}$'
port="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
dashboard_name="$dashboard_project-dashboard-$port"
anchor_name="$dashboard_project-dashboard-anchor-$port"
if docker container inspect "$dashboard_name" >/dev/null 2>&1; then
    echo 'Disposable dashboard name already exists; refusing launch.' >&2; exit 1
fi
sh "$repo/scripts/stand-dashboard.sh" "$d" "$port" --cidfile "$dashboard_cid" >"$dashboard_log" 2>&1 &
dashboard_pid=$!
python3 - "$dashboard_log" "$port" "$first" <<'PYDASH'
import http.client,json,re,sys,time
from pathlib import Path
log,port,bundle=Path(sys.argv[1]),int(sys.argv[2]),sys.argv[3]
deadline=time.monotonic()+40
token=None
pattern=re.compile(r"^http://127\.0\.0\.1:"+str(port)+r"/#([A-Za-z0-9_-]{43})$",re.MULTILINE)
while time.monotonic()<deadline:
    if log.is_file() and log.stat().st_size<=65536:
        match=pattern.search(log.read_text(errors="replace"))
        if match:
            token=match.group(1);break
    time.sleep(.25)
if token is None:raise SystemExit("Dashboard did not produce a private local launch receipt.")
def read(token=None):
    con=http.client.HTTPConnection("127.0.0.1",port,timeout=5)
    try:
        con.request("GET","/api/snapshot",headers={} if token is None else {"Authorization":"Bearer "+token})
        response=con.getresponse();raw=response.read(1024*1024+1)
        return response.status,dict(response.getheaders()),raw
    finally:con.close()
try:
    no_token,_,_=read()
    status,headers,raw=read(token)
    s=json.loads(raw)["snapshot"]; detail=s["dashboard_details"]
    assert no_token==403 and status==200
    assert headers["Cache-Control"]=="no-store" and "Access-Control-Allow-Origin" not in headers
    assert s["source"]=="synthetic.audit" and s["runtime"]["accepted_observations"]==3
    assert s["runtime"]["latest_outcomes"]["complete"]==1 and s["runtime"]["latest_outcomes"]["unknown_format"]==2
    assert s["feedback"]["occurrences"]["awaiting_plan"]==2
    assert s["bundle"]["active"]["bundle_id"]==bundle and s["bundle"]["executable"]=="matches_config"
    assert s["external_observations"]["nats"]=="not_probed" and detail["active_versions"]["available"]
    assert len(detail["recent_observations"]["rows"])==3 and len(detail["recent_noncomplete"]["rows"])==2
    assert all(x not in raw for x in (b"stand-kv-actor",b"stand-json-actor",b"synthetic-unstructured",token.encode()))
except Exception:
    raise SystemExit("Read-only dashboard acceptance did not match the actual stand.") from None
print("Dashboard acceptance: authenticated loopback, 3 actual observations (1 complete / 2 unknown), 2 awaiting plans; no raw or capability displayed.")
PYDASH
# Verify actual standalone helper and dashboard have distinct mount authority.
[ "$(docker container inspect "$anchor_name" --format '{{.HostConfig.NetworkMode}}')" = none ]
[ "$(docker container inspect "$anchor_name" --format '{{range .Mounts}}{{if eq .Destination "/var/lib/ares"}}{{.RW}}{{end}}{{end}}')" = true ]
[ "$(docker container inspect "$dashboard_name" --format '{{range .Mounts}}{{if eq .Destination "/var/lib/ares"}}{{.RW}}{{end}}{{end}}')" = false ]
stop_dashboard
if docker container inspect "$anchor_name" >/dev/null 2>&1; then
    echo 'Standalone dashboard anchor did not stop.' >&2; exit 1
fi

# A new operator invocation and restarted real broker reuse the same volumes.
stand stop
stand start
stand operator status > "$tmp/reopened.json"
stand sample-ingest --approve-local-processing > "$tmp/duplicate.json"
python3 - "$tmp" "$first" <<'PY'
import json,sys
from pathlib import Path
p=Path(sys.argv[1]); read=lambda n:json.loads((p/n).read_bytes())
s=read("reopened.json"); dup=read("duplicate.json")
assert s["active"]["bundle_id"]==sys.argv[2] and s["runtime"]["accepted"]==3 and type(s["model_calls_added_by_command"]) is int and s["model_calls_added_by_command"] == 0
assert dup["new_observations"]==0 and dup["duplicate_deliveries"]==3
assert [x["observation_id"] for x in dup["rows"]]==[x["observation_id"] for x in read("ingress.json")["rows"]]
PY

# Explicit owner-supplied teaching expansion, not a simulated automatic agent.
stand operator admit-native --rules "$sample/rules-expanded.json" --examples "$sample/controls-expanded.json" \
    --previous-bundle-id "$first" > "$tmp/expanded.json"
second="$(bundle "$tmp/expanded.json")"
stand operator activate-native --bundle-id "$second" --expected-bundle-id "$first" --operation-id "$(uid)" > "$tmp/active2.json"
observation="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["rows"][1]["observation_id"])' "$tmp/ingress.json")"
unknown="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["rows"][2]["observation_id"])' "$tmp/ingress.json")"
stand operator replay-native --observation-id "$observation" --expected-bundle-id "$second" --operation-id "$(uid)" > "$tmp/replay.json"
stand operator observation --observation-id "$unknown" > "$tmp/unknown.json"
stand operator feedback --observation-id "$observation" --attempt 1 > "$tmp/feedback.json"
export_op="$(uid)"
stand operator export --operation-id "$export_op" > "$tmp/export-receipt.json"
stand copy-export "$export_op" "$tmp/events.json"
python3 - "$tmp" "$first" "$second" <<'PY'
import hashlib,json,sys
from pathlib import Path
p=Path(sys.argv[1]); read=lambda n:json.loads((p/n).read_bytes())
replay=read("replay.json")
assert replay["outcome"]=="complete" and replay["attempt"]==2 and replay["pin"]["bundle_id"]==sys.argv[3]
assert replay["feedback_resolved"] is False and read("feedback.json")["status"]=="awaiting_plan"
assert read("unknown.json")["outcome"]=="unknown_format"
receipt=read("export-receipt.json"); data=(p/"events.json").read_bytes()
assert receipt["status"]=="confirmed" and receipt["count"]==2 and hashlib.sha256(data).hexdigest()==receipt["digest"]
events=json.loads(data)
assert {x["core"]["subject"] for x in events}=={"stand-kv-actor","stand-json-actor"}
assert {x["bundle_id"] for x in events}=={sys.argv[2],sys.argv[3]}
assert {x["interpretation_revision"] for x in events}=={1,2}
print("Persistent stand acceptance: 3 observations, deduplicated restart, 1 manual replay, 1 still unresolved, 2 verified exported events.")
PY
stand stop
