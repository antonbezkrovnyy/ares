#!/bin/sh
# Destructive cleanup only for this freshly allocated, synthetic CI project.
# Never passes an existing operator installation to compose down --volumes.
set -eu
repo="$(cd "$(dirname "$0")/.." && pwd)"
sh "$repo/scripts/check-stand-launcher.sh"
umask 077
tmp="$(mktemp -d)"
d="$tmp/installation"
stand() { action="$1"; shift; sh "$repo/scripts/stand.sh" "$action" "$d" "$@"; }
cleanup() {
    status=$?
    trap - EXIT HUP INT TERM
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
stand operator collect --limit 32 > "$tmp/collect.json"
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
