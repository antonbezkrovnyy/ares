#!/usr/bin/env bash
# Fresh Ubuntu 24.04 amd64 pilot. Never sends example traffic.
set -euo pipefail
umask 077
die(){ printf 'Installer: %s\n' "$*" >&2; exit 1; }
release= commit= base=/opt/ares-v2 listen=127.0.0.1 port=5514 public= bind= cert= approve=0 raw=0 https=0 trusted=0 public_vector=0 dry=0 live=0 live_until=9007199254740 live_jobs=100 live_buffer= live_metadata=9007199254740991 live_parallel=12 live_deadline=3600 live_timeout=900 live_model_calls=120 live_tool_calls=240
while (($#)); do
    case "$1" in
      --release|--source-commit|--directory|--vector-listen|--vector-port|--web-public-ip|--web-bind-ip|--web-cert-dir|--live-until-epoch|--live-max-jobs|--live-buffer-count|--live-metadata-limit|--live-parallel|--live-task-deadline|--live-model-timeout|--live-model-calls|--live-tool-calls)
        (($# >= 2)) || die "Missing argument: $1"
        case "$1" in
          --release) release=$2;; --source-commit) commit=$2;; --directory) base=$2;;
          --vector-listen) listen=$2;; --vector-port) port=$2;; --web-public-ip) public=$2;;
          --web-bind-ip) bind=$2;; --web-cert-dir) cert=$2;;
          --live-until-epoch) live_until=$2;; --live-max-jobs) live_jobs=$2;;
          --live-buffer-count) live_buffer=$2;; --live-metadata-limit) live_metadata=$2;;
          --live-parallel) live_parallel=$2;; --live-task-deadline) live_deadline=$2;;
          --live-model-timeout) live_timeout=$2;; --live-model-calls) live_model_calls=$2;;
          --live-tool-calls) live_tool_calls=$2;;
        esac; shift 2;;
      --approve-fresh-install) approve=1; shift;;
      --approve-persistent-raw-buffer) raw=1; shift;;
      --trusted-private-link) trusted=1; shift;;
      --approve-public-vector-ingress) public_vector=1; shift;;
      --approve-direct-https) https=1; shift;;
      --approve-live-neuraldeep) live=1; shift;;
      --dry-run) dry=1; shift;;
      *) die "Unknown option: $1";;
    esac
done
[[ "$release" =~ ^v[0-9][A-Za-z0-9._-]{0,80}$ && "$commit" =~ ^[a-f0-9]{40}$ ]] || die 'Exact release tag and source commit required.'
[[ "$base" =~ ^/opt/[a-zA-Z0-9_-]+$ ]] || die 'Choose a dedicated /opt/name directory.'
[[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] && ((port<=65535)) || die 'Invalid Vector port.'
[[ "$listen" == 127.0.0.1 || "$trusted" == 1 || "$public_vector" == 1 ]] || die 'Non-loopback requires explicit private-link or public listener approval.'
if [[ -n "$public$bind$cert" || "$https" == 1 ]]; then
    [[ "$https" == 1 && -n "$public" && -n "$bind" ]] || die 'Direct HTTPS needs both IPs and explicit approval.'
    [[ -z "$cert" || "$cert" =~ ^/[a-zA-Z0-9_./-]+$ ]] || die 'Invalid certificate directory.'
fi
# Validate addresses without relying on packages that will be installed below.
python3 - "$listen" "$trusted" "$public" "$bind" "$public_vector" <<'PY'
import ipaddress,sys
v,t,p,b,x=sys.argv[1:]
def parse(x):
    a=ipaddress.IPv4Address(x)
    if str(a)!=x:raise ValueError()
    return a
try:
    a=parse(v)
    nets=[ipaddress.IPv4Network(x) for x in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')]
    if x=='1':
        if t=='1' or a.is_unspecified or a.is_multicast or a.is_loopback or a.is_link_local or a.is_reserved:raise ValueError()
    elif v!='127.0.0.1' and not (t=='1' and any(a in n for n in nets)):raise ValueError()
    if p or b:
        for x in (p,b):
            a=parse(x)
            if a.is_unspecified or a.is_multicast or a.is_loopback:raise ValueError()
except ValueError:raise SystemExit('Installer: invalid IPv4 address or private Vector link.')
PY
[[ "$approve" == 1 && "$raw" == 1 ]] || die 'Explicit fresh-host system upgrade and persistent RAW buffer approvals required.'
plan=$(printf '%s\n' "release=$release" "commit=$commit" "listen=$listen" "port=$port" "trusted=$trusted" "public=$public" "bind=$bind" "cert=$cert" "https=$https")
if ((public_vector)); then plan+=$'\npublic_vector_ingress=1'; fi
if ((live)); then
    [[ -n "$live_buffer" ]] || live_buffer=$live_jobs
    for v in "$live_until" "$live_jobs" "$live_buffer" "$live_metadata" "$live_parallel" "$live_deadline" "$live_timeout" "$live_model_calls" "$live_tool_calls"; do
        [[ "$v" =~ ^[1-9][0-9]{0,15}$ ]] || die 'Invalid positive live learning parameter.'
    done
    ((live_until<=9007199254740 && live_parallel<=12 && live_jobs>=live_parallel && live_buffer>=live_parallel && live_buffer<=live_metadata && live_buffer<=2199023255551 && live_metadata<=9007199254740991 && live_deadline<=86400 && live_timeout+25<live_deadline && live_model_calls<=120 && live_tool_calls<=240)) || die 'Live learning plan exceeds current provider/engine bounds.'
    plan+=$(printf '\nlive_neuraldeep=1\nlive_until_epoch=%s\nlive_max_jobs=%s\nlive_buffer_count=%s\nlive_metadata_limit=%s\nlive_parallel=%s\nlive_deadline=%s\nlive_timeout=%s\nlive_model_calls=%s\nlive_tool_calls=%s' "$live_until" "$live_jobs" "$live_buffer" "$live_metadata" "$live_parallel" "$live_deadline" "$live_timeout" "$live_model_calls" "$live_tool_calls")
fi
if ((dry)); then
    printf '%s\n' "$plan" 'Fresh rootful Docker; NATS/PG/Temporal private; Vector V2 disk buffer; dashboard loopback or TLS; no corpus or model dispatch during dry run. No changes made.'
    exit 0
fi
[[ "$EUID" == 0 ]] || die 'Run with sudo/root.'
[[ "$(uname -m)" == x86_64 ]] || die 'x86_64 required.'
# shellcheck disable=SC1091
. /etc/os-release
[[ "$ID" == ubuntu && "$VERSION_ID" == 24.04 && "$(dpkg --print-architecture)" == amd64 ]] || die 'Ubuntu 24.04 amd64 required.'
private_dir(){ [[ -d "$1" && ! -L "$1" && "$(stat -c '%u:%a' "$1")" == 0:700 ]] || die "Private directory required: $1"; }
private_file(){ [[ -f "$1" && ! -L "$1" && "$(stat -c '%u:%a:%h' "$1")" == 0:600:1 ]] || die "Private receipt invalid: $1"; }
if [[ ! -e "$base" && ! -L "$base" ]]; then
    mkdir -m700 "$base"
    printf '%s\n' "$plan" > "$base/plan"
fi
private_dir "$base"; private_file "$base/plan"
[[ "$(cat "$base/plan")" == "$plan" ]] || die 'Existing installation uses another immutable plan. No upgrade or migration performed.'
exec 9>"$base/.install.lock"; flock -n 9 || die 'Another installer is running.'
mkdir -p -m700 "$base/phases"; private_dir "$base/phases"
mark(){ local f="$base/phases/$1"; [[ ! -e "$f" && ! -L "$f" ]] || die 'Unexpected phase receipt'; printf 'complete\n' > "$f.tmp"; mv -T "$f.tmp" "$f"; }
done_phase(){ local f="$base/phases/$1"; [[ -e "$f" || -L "$f" ]] || return 1; private_file "$f"; [[ "$(cat "$f")" == complete ]] || die 'Invalid phase receipt'; }
phase(){ local n=$1; shift; if done_phase "$n"; then return; fi; printf '== %s ==\n' "$n"; "$@"; mark "$n"; }
fresh_packages(){
    # Do not change packages under unrelated existing containers or conflicting engine installs.
    if command -v docker >/dev/null; then
        local ids; ids=$(docker --host unix:///var/run/docker.sock ps -aq) || die 'Existing Docker must be locally inspectable.'
        [[ -z "$ids" ]] || die 'Existing containers found; use a fresh host.'
    fi
    for p in docker.io docker-compose docker-compose-v2 podman-docker containerd runc; do
        if [[ "$(dpkg-query -W -f='${db:Status-Abbrev}' "$p" 2>/dev/null || true)" == ii* ]]; then die "Conflicting package: $p; no removal performed."; fi
    done
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get upgrade -y
    DEBIAN_FRONTEND=noninteractive apt-get install -y ca-certificates curl gnupg git python3 python3-venv openssl util-linux iproute2
    install -d -m0755 /etc/apt/keyrings
    local key; key=$(mktemp "$base/docker-key.XXXXXX")
    curl -fsSL --proto '=https' https://download.docker.com/linux/ubuntu/gpg -o "$key"
    [[ "$(gpg --batch --show-keys --with-colons "$key" | awk -F: '$1=="fpr"{print $10;exit}')" == 9DC858229FC7DD38854AE2D88D81803C0EBFCD88 ]] || die 'Docker repository signing key changed.'
    if [[ -e /etc/apt/keyrings/docker.asc || -L /etc/apt/keyrings/docker.asc ]]; then
        [[ ! -L /etc/apt/keyrings/docker.asc ]] && cmp -s "$key" /etc/apt/keyrings/docker.asc || die 'Existing Docker key differs.'
    else install -m0644 "$key" /etc/apt/keyrings/docker.asc; fi
    rm -f "$key"
    local sources="$base/docker.sources"
    printf '%s\n' 'Types: deb' 'URIs: https://download.docker.com/linux/ubuntu' 'Suites: noble' 'Components: stable' 'Architectures: amd64' 'Signed-By: /etc/apt/keyrings/docker.asc' > "$sources"
    if [[ -e /etc/apt/sources.list.d/docker.sources || -L /etc/apt/sources.list.d/docker.sources ]]; then
        [[ ! -L /etc/apt/sources.list.d/docker.sources ]] && cmp -s "$sources" /etc/apt/sources.list.d/docker.sources || die 'Existing Docker apt source differs.'
    else install -m0644 "$sources" /etc/apt/sources.list.d/docker.sources; fi
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
    systemctl enable --now docker
}
# Remove ambient Docker/Compose selectors and provider credentials from the host launcher environment.
unset DOCKER_HOST DOCKER_CONTEXT COMPOSE_FILE COMPOSE_PROJECT_NAME COMPOSE_PROFILES ARES_MODEL_API_KEY PARSER_AI_API_KEY || true
phase packages fresh_packages
[[ ! -e /var/run/reboot-required ]] || printf 'Ubuntu requests reboot; installer will not reboot automatically.\n' >&2
src="$base/source"; D="$base/stand"
checkout(){
    [[ ! -e "$src" && ! -L "$src" ]] || die 'Interrupted source checkout; inspect it before proceeding.'
    git init -q "$src"
    git -C "$src" remote add origin https://github.com/antonbezkrovnyy/ares.git
    git -C "$src" fetch --quiet --depth=1 origin "refs/tags/$release:refs/tags/$release"
    [[ "$(git -C "$src" rev-parse "$release^{commit}")" == "$commit" ]] || die 'Release commit mismatch.'
    # The installation parent is private; public tracked bind-mounted code must be readable by container UIDs.
    (umask 022; git -C "$src" checkout --quiet --detach "$commit")
}
phase source checkout
[[ "$(git -C "$src" rev-parse HEAD)" == "$commit" && "$(git -C "$src" rev-parse "$release^{commit}")" == "$commit" && -z "$(git -C "$src" status --porcelain --untracked-files=all)" ]] || die 'Source is not the exact clean release.'
cd "$src"
stand(){ sh scripts/stand.sh "$@"; }
pilot(){ python3 scripts/stand-pilot.py "$@"; }
flags=(--delivery-v2 --disk-buffer --control-profile)
vector_flags=(); ((trusted==0)) || vector_flags+=(--trusted-private-link); ((public_vector==0)) || vector_flags+=(--approve-public-vector-ingress)
phase stand-init stand init "$D"
phase collector-config pilot configure "$D" --delivery-v2 --disk-buffer --source synthetic.audit --listen "$listen" --port "$port" "${vector_flags[@]}" --batch-rows 8 --frame-bytes 4096 --idle-seconds 10 --http-timeout-seconds 300 --retry-attempts 20 --vector-disk-bytes 536870912 --disk-headroom-bytes 1073741824 --vector-shutdown-seconds 60 --docker-stop-seconds 75 --approve-local-processing --approve-persistent-raw-buffer
phase knowledge-init python3 scripts/stand-k01.py init "$D"
broker_policy(){
    [[ ! -e "$D/broker-policy.json" && ! -L "$D/broker-policy.json" ]] || die 'Interrupted broker configuration.'
    printf '%s\n' '{"max_messages":100000,"max_bytes":134217728,"max_message_bytes":524288,"max_age":604800,"duplicate_window":120,"replicas":1,"ack_wait":30,"max_deliver":5,"max_ack_pending":32,"max_consumers":32,"max_waiting":32,"retry_delay":1,"max_retry_delay":60,"io_timeout":5,"fetch_timeout":1}' > "$D/broker-policy.json"
}
phase broker-policy broker_policy
private_file "$D/broker-policy.json"
phase control-init python3 scripts/stand-control.py init "$D" --collect-poll-seconds 1 --collect-limit 8 --temporal-poll-seconds 3 --max-ticks 64 --activity-timeout-seconds 780 --docker-stop-seconds 900 --retention-seconds 86400 --publish-limit 8 --broker-policy "$D/broker-policy.json" --broker-policy-sha256 "$(sha256sum "$D/broker-policy.json" | cut -d' ' -f1)"
phase images pilot install "$D" "${flags[@]}"
phase broker-start stand start "$D"
if ((live)); then phase runtime-init stand operator "$D" init --demo-policy --source synthetic.audit --ttl-seconds "$live_deadline" --buffer-count "$live_buffer" --buffer-bytes "$((live_buffer*4096))" --max-observations "$live_metadata"; else phase runtime-init stand operator "$D" init --demo-policy --source synthetic.audit; fi
phase knowledge-provision python3 scripts/stand-k01.py provision "$D" --approve-fresh-k01
temporal_provision(){
    # If provisioning completed but the installer phase receipt was not written,
    # verify the original live namespace instead of trying to initialize it again.
    # An empty partial database requires the separate explicit resume command.
    if [[ -e "$D/control-provisioned.json" || -L "$D/control-provisioned.json" ]]; then
        python3 scripts/stand-control.py verify-provision "$D"
    else
        python3 scripts/stand-control.py provision "$D" --approve-fresh-temporal
    fi
}
phase temporal-provision temporal_provision
phase baseline-files stand sample-prepare "$D"
admit_baseline(){
    [[ ! -e "$base/baseline-id" ]] || die 'Interrupted baseline admission; inspect receipts.'
    stand operator "$D" admit-native --rules /var/lib/ares/synthetic-sample/rules-kv.json --examples /var/lib/ares/synthetic-sample/controls-kv.json | python3 -c 'import json,re,sys; b=json.load(sys.stdin)["bundle_id"]; assert re.fullmatch("[a-f0-9]{64}",b); print(b)' > "$base/baseline-id"
}
phase baseline-admission admit_baseline
private_file "$base/baseline-id"; B1=$(cat "$base/baseline-id")
[[ "$B1" =~ ^[a-f0-9]{64}$ ]] || die 'Invalid baseline receipt.'
activate(){
    local active
    active=$(stand operator "$D" status | python3 -c 'import json,sys; a=json.load(sys.stdin)["active"]; print(a["bundle_id"] if a else "none")')
    [[ "$active" != "$B1" ]] || return
    [[ "$active" == none ]] || die 'Unexpected active bundle. No replacement.'
    stand operator "$D" activate-native --bundle-id "$B1" --expected-bundle-id none --operation-id "$(cat /proc/sys/kernel/random/uuid)"
}
phase baseline-activate activate
phase horizon pilot activate-horizon "$D" --delivery-v2 --disk-buffer --delivery-horizon-seconds 600 --clock-skew-seconds 2 --min-completed-age-seconds 120 --max-tombstones 128 --approve-v2-expiring-delivery-horizon --approve-discard-unexported-complete
if ((live)); then
    configure_live_origin(){
        local info="$base/live-origin-info.json" policy="$base/live-origin-policy.json"
        pilot live-origin-info "$D" "${flags[@]}" > "$info"
        # Stable owner generation is persisted once, before any input. A
        # standing provider approval is explicit; there is no expiry guessed
        # from a source IP, sender text or event content.
        if [[ ! -e "$policy" ]]; then
            python3 - "$info" "$policy" "$live_until" "$live_deadline" <<'PYTHON'
import json,sys,uuid
from pathlib import Path
src,dst,expiry,ttl=sys.argv[1:];i=json.loads(Path(src).read_text());p={'format':'ares.runtime.live-origin.policy/1.0.0',**{k:i[k] for k in ('scope','source','operator_id','runtime_stream_id','collector_config_sha256')},'generation_id':str(uuid.uuid4()),'classification':'customer_live_local','expires_at_epoch':int(expiry),'max_raw_ttl_seconds':int(ttl),'local_capture_authorized':True}
Path(dst).write_text(json.dumps(p,sort_keys=True,separators=(',',':'),ensure_ascii=False))
PYTHON
        fi
        private_file "$policy"
        pilot approve-live-origin "$D" "${flags[@]}" --policy "$policy" --policy-sha256 "$(sha256sum "$policy"|cut -d' ' -f1)" --approve-local-live-origin --approve-per-occurrence-research
    }
    phase live-origin configure_live_origin
    provision_live(){
        local key
        printf 'NeuralDeep API key (input hidden): ' >/dev/tty
        IFS= read -rs key </dev/tty; printf '\n' >/dev/tty
        [[ -n "$key" ]] || die 'NeuralDeep API key required.'
        printf '%s\n' "$key" | pilot provision-live-learning "$D" "${flags[@]}" --approve-live-neuraldeep --deadline "$live_deadline" --timeout "$live_timeout" --model-calls "$live_model_calls" --tool-calls "$live_tool_calls" --poll-seconds 1 --parallel "$live_parallel" --expires-at-epoch "$live_until" --max-jobs "$live_jobs"
        unset key
    }
    phase live-provider provision_live
fi
# Do not recreate, stop or delete existing services/volumes.
pilot start "$D" "${flags[@]}"
if ((live)); then pilot start-live-learning "$D" "${flags[@]}" --approve-live-neuraldeep; fi
pilot status "$D" "${flags[@]}"
if ((https)); then
    phase https-image docker pull nginx:1.30.9-alpine-slim
    args=("$public" "$bind" --port 8443)
    if [[ -n "$cert" ]]; then args+=(--cert-dir "$cert"); else args+=(--self-signed); fi
    unit="ares-dashboard-$(sha256sum "$base/plan" | cut -c1-16)"
    if ! systemctl is-active --quiet "$unit"; then
        systemd-run --unit "$unit" --property=Type=simple --property=Restart=no --working-directory="$src" /usr/bin/python3 "$src/scripts/stand-dashboard-https.py" "${args[@]}"
    fi
    ready=0
    for ((i=0;i<60;i++)); do
        systemctl is-active --quiet "$unit" || die 'HTTPS proxy failed; inspect its owner-local journal.'
        if journalctl -u "$unit" --no-pager -o cat | grep '^Temporary HTTPS dashboard:' >/dev/null; then ready=1; break; fi
        sleep 1
    done
    ((ready)) || die 'HTTPS proxy readiness not confirmed.'
    printf 'Direct HTTPS: https://%s:8443/ (verify certificate fingerprint in journalctl -u %s).\n' "$public" "$unit"
    printf 'Copy the private fragment from the following owner-local dashboard URL.\n'
fi
pilot url "$D" "${flags[@]}"
if ((live)); then
    printf 'Vector TCP/UDP: %s:%s. Live Parser learning enabled; no automatic corpus feed. Parser-only provisional output is not normalized output.\n' "$listen" "$port"
else
    printf 'Vector TCP/UDP: %s:%s. No logs sent, no corpus loaded, no model dispatched.\n' "$listen" "$port"
fi
