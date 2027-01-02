#!/usr/bin/env bash
# Fresh Ubuntu 24.04 amd64 pilot. Never sends example traffic.
set -euo pipefail
umask 077
die(){ printf 'Installer: %s\n' "$*" >&2; exit 1; }
release= commit= base=/opt/ares-v2 listen=127.0.0.1 port=5514 public= bind= cert= approve=0 raw=0 https=0 trusted=0 public_vector=0 dry=0 live=0 live_until=9007199254740 live_jobs= live_expected_eps=10 pg=0 retire=0 live_tombstones=128 live_buffer= live_metadata= live_parallel=12 live_deadline=3600 live_timeout=900 live_model_calls=120 live_tool_calls=240 search_catalog= search_sha= search=0 search_default=0 embedding=0 monitor=0 monitor_port= monitor_days= monitor_bytes=
while (($#)); do
    case "$1" in
      --release|--source-commit|--directory|--vector-listen|--vector-port|--web-public-ip|--web-bind-ip|--web-cert-dir|--live-until-epoch|--live-max-jobs|--live-expected-eps|--live-buffer-count|--live-metadata-limit|--live-parallel|--live-task-deadline|--live-model-timeout|--live-model-calls|--live-tool-calls|--search-catalog|--search-catalog-sha256|--monitoring-port|--monitoring-retention-days|--monitoring-retention-bytes)
        (($# >= 2)) || die "Missing argument: $1"
        case "$1" in
          --release) release=$2;; --source-commit) commit=$2;; --directory) base=$2;;
          --vector-listen) listen=$2;; --vector-port) port=$2;; --web-public-ip) public=$2;;
          --web-bind-ip) bind=$2;; --web-cert-dir) cert=$2;;
          --live-until-epoch) live_until=$2;; --live-max-jobs) live_jobs=$2;; --live-expected-eps) live_expected_eps=$2;;
          --live-buffer-count) live_buffer=$2;; --live-metadata-limit) live_metadata=$2;;
          --live-parallel) live_parallel=$2;; --live-task-deadline) live_deadline=$2;;
          --live-model-timeout) live_timeout=$2;; --live-model-calls) live_model_calls=$2;;
          --live-tool-calls) live_tool_calls=$2;;
          --search-catalog) search_catalog=$2;; --search-catalog-sha256) search_sha=$2;;
          --monitoring-port) monitor_port=$2;; --monitoring-retention-days) monitor_days=$2;; --monitoring-retention-bytes) monitor_bytes=$2;;
        esac; shift 2;;
      --approve-fresh-install) approve=1; shift;;
      --approve-persistent-raw-buffer) raw=1; shift;;
      --trusted-private-link) trusted=1; shift;;
      --approve-public-vector-ingress) public_vector=1; shift;;
      --approve-direct-https) https=1; shift;;
      --approve-live-neuraldeep) live=1; shift;;
      --approve-postgres-control) pg=1; shift;;
      --approve-expired-provisional-retirement) retire=1; shift;;
      --approve-live-embedding) embedding=1; shift;;
      --approve-public-query-egress) search=1; shift;;
      --approve-monitoring) monitor=1; shift;;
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
if ((retire)); then
    ((pg && live)) || die 'Expired provisional retirement requires explicit PG live approval.'
    plan+=$'\npostgres_expired_retirement=1'
fi
if ((pg)); then
    ((live)) || die 'PostgreSQL control requires explicit live NeuralDeep approval.'
    plan+=$'\npostgres_control=1'
fi
if ((live)); then
    # Size pending capacity from the explicit input rate and retention, not
    # an arbitrary number of formats/tasks. Default 10 EPS is the owner’s
    # observed pilot workload; this is a capacity plan, not a throughput claim.
    [[ "$live_expected_eps" =~ ^[1-9][0-9]{0,8}$ && "$live_deadline" =~ ^[1-9][0-9]{0,4}$ ]] || die 'Invalid expected event rate or retention.'
    [[ -n "$live_jobs" ]] || live_jobs=$((live_expected_eps*live_deadline))
    [[ -n "$live_buffer" ]] || live_buffer=$live_jobs
    live_tombstones=$((live_expected_eps*600))
    if [[ -z "$live_metadata" ]]; then
        if ((retire)); then live_metadata=$((live_expected_eps*(live_deadline+600))); else live_metadata=9007199254740991; fi
    fi

    for v in "$live_until" "$live_jobs" "$live_buffer" "$live_metadata" "$live_parallel" "$live_deadline" "$live_timeout" "$live_model_calls" "$live_tool_calls"; do
        [[ "$v" =~ ^[1-9][0-9]{0,15}$ ]] || die 'Invalid positive live learning parameter.'
    done
    ((live_until<=9007199254740 && live_parallel<=12 && live_jobs>=live_parallel && live_buffer>=live_parallel && live_buffer<=live_metadata && live_buffer<=2199023255551 && live_metadata<=9007199254740991 && live_deadline<=86400 && live_timeout+25<live_deadline && live_model_calls<=120 && live_tool_calls<=240)) || die 'Live learning plan exceeds current provider/engine bounds.'
    plan+=$(printf '\nlive_neuraldeep=1\nlive_expected_eps=%s\nlive_horizon_tombstones=%s\nlive_until_epoch=%s\nlive_max_jobs=%s\nlive_buffer_count=%s\nlive_metadata_limit=%s\nlive_parallel=%s\nlive_deadline=%s\nlive_timeout=%s\nlive_model_calls=%s\nlive_tool_calls=%s' "$live_expected_eps" "$live_tombstones" "$live_until" "$live_jobs" "$live_buffer" "$live_metadata" "$live_parallel" "$live_deadline" "$live_timeout" "$live_model_calls" "$live_tool_calls")
fi
if ((embedding)); then
    ((live)) || die 'Embedding requires explicit live NeuralDeep approval.'
    plan+=$'\nlive_embedding=1'
fi
if [[ -n "$search_catalog$search_sha" || "$search" == 1 ]]; then
    [[ "$live" == 1 && "$search" == 1 ]] || die 'Public search requires live learning and explicit approval.'
    if [[ -z "$search_catalog$search_sha" ]]; then
        search_default=1
        plan+=$'\nlive_search=1\nsearch_catalog_sha256=source-pinned-general-public-topics'
    else
        [[ "$search_catalog" == /* && "$search_sha" =~ ^[a-f0-9]{64}$ ]] || die 'Custom public search requires private catalog and exact SHA.'
        python3 -I - "$search_catalog" "$search_sha" <<'PYSEARCH'
import hashlib,json,os,re,stat,sys,unicodedata
try:
    path,sha=sys.argv[1:]
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno());assert stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and stat.S_IMODE(st.st_mode)==0o600 and st.st_nlink==1 and 0<st.st_size<=65536
        raw=f.read(65537);assert len(raw)==st.st_size and hashlib.sha256(raw).hexdigest()==sha
    def pairs(xs):
        d={}
        for k,v in xs:
            assert k not in d
            d[k]=v
        return d
    p=json.loads(raw,object_pairs_hook=pairs);fields={'format','max_queries','max_results','timeout_seconds','max_response_bytes','max_result_chars','topics'}
    assert type(p) is dict and set(p)==fields and p['format']=='ares.parser.searxng.catalog/1'
    assert all(type(p[k]) is int and p[k]>0 for k in fields-{'format','topics'})
    assert type(p['topics']) is list and 0<len(p['topics'])<=128 and p['max_queries']<=len(p['topics']) and p['max_results']<=10 and p['timeout_seconds']<=60 and p['max_response_bytes']<=2*1024*1024 and p['max_result_chars']<=2048
    seen=set()
    for t in p['topics']:
        assert type(t) is dict and set(t)=={'id','label','public_query'} and all(type(t[k]) is str and t[k] for k in t)
        assert re.fullmatch(r'[a-z][a-z0-9_.-]{0,63}',t['id']) and t['id'] not in seen;seen.add(t['id'])
        assert len(t['label'])<=128 and len(t['public_query'])<=300 and all(not unicodedata.category(c).startswith('C') for c in t['label']+t['public_query'])
        assert not re.search(r'(?i)bearer\s+|sk-[a-z0-9_-]{8,}|(?:password|passwd|secret|api[_-]?key|token)\s*[:=]|https?://|\b(?:\d{1,3}\.){3}\d{1,3}\b|\b(?:[a-f0-9]{0,4}:){2,}[a-f0-9]{0,4}\b',t['public_query'])
except (AssertionError,OSError,ValueError,TypeError,KeyError):
    raise SystemExit('Installer: invalid private public-search catalog or digest.')
PYSEARCH
        plan+=$(printf '\nlive_search=1\nsearch_catalog_sha256=%s' "$search_sha")
    fi
fi
if [[ -n "$monitor_port$monitor_days$monitor_bytes" || "$monitor" == 1 ]]; then
    [[ "$monitor" == 1 ]] || die 'Monitoring requires explicit approval.'
    for v in "$monitor_port" "$monitor_days" "$monitor_bytes"; do
        [[ "$v" =~ ^[1-9][0-9]{0,15}$ ]] || die 'Explicit positive monitoring port and retention limits required.'
    done
    ((monitor_port>=1024 && monitor_port<=65535 && monitor_port!=port && monitor_port!=8443 && monitor_port!=8765 && monitor_bytes<=9007199254740991)) || die 'Monitoring port or retention limit invalid.'
    plan+=$(printf '\nmonitoring=1\nmonitoring_port=%s\nmonitoring_retention_days=%s\nmonitoring_retention_bytes=%s' "$monitor_port" "$monitor_days" "$monitor_bytes")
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
phase horizon pilot activate-horizon "$D" --delivery-v2 --disk-buffer --delivery-horizon-seconds 600 --clock-skew-seconds 2 --min-completed-age-seconds 120 --max-tombstones "$live_tombstones" --approve-v2-expiring-delivery-horizon --approve-discard-unexported-complete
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
    if ((pg)); then
        pg_retire_flags=(); ((retire==0)) || pg_retire_flags+=(--approve-expired-provisional-retirement)
        phase pg-control-init python3 scripts/stand-pg-control.py init "$D" --max-jobs "$live_jobs" --parallel "$live_parallel" --expires-at-epoch "$live_until" --deadline "$live_deadline" --timeout "$live_timeout" --model-calls "$live_model_calls" --tool-calls "$live_tool_calls" --approve-fresh-postgres-control "${pg_retire_flags[@]}"
    fi
    provision_live(){
        local key
        printf 'NeuralDeep API key (input hidden): ' >/dev/tty
        IFS= read -rs key </dev/tty; printf '\n' >/dev/tty
        [[ -n "$key" ]] || die 'NeuralDeep API key required.'
        if ((pg)); then
            printf '%s\n' "$key" | python3 scripts/stand-pg-control.py provision "$D" --approve-live-neuraldeep
        else
            printf '%s\n' "$key" | pilot provision-live-learning "$D" "${flags[@]}" --approve-live-neuraldeep --deadline "$live_deadline" --timeout "$live_timeout" --model-calls "$live_model_calls" --tool-calls "$live_tool_calls" --poll-seconds 1 --parallel "$live_parallel" --expires-at-epoch "$live_until" --max-jobs "$live_jobs"
        fi
        unset key
    }
    phase live-provider provision_live
    if ((embedding)); then
        provision_embedding(){
            local key
            printf 'NeuralDeep separate embedding API key (input hidden): ' >/dev/tty
            IFS= read -rs key </dev/tty; printf '\n' >/dev/tty
            [[ -n "$key" ]] || die 'Embedding API key required.'
            if ((pg)); then
                printf '%s\n' "$key" | python3 scripts/stand-pg-control.py provision-embedding "$D" --approve-live-embedding
            else
                printf '%s\n' "$key" | pilot provision-live-embedding "$D" "${flags[@]}" --approve-live-embedding --expires-at-epoch "$live_until" --timeout-seconds "$live_timeout" --lease-seconds "$live_deadline"
            fi
            unset key
        }
        phase live-embedding provision_embedding
    fi
    if ((search)); then
        if ((search_default)); then
            search_catalog="$base/public-search-catalog.json"
            if [[ ! -e "$search_catalog" && ! -L "$search_catalog" ]]; then install -m0600 deploy/public-search-catalog.json "$search_catalog"; fi
            private_file "$search_catalog"
            cmp -s deploy/public-search-catalog.json "$search_catalog" || die 'Default public search catalogue differs from pinned source.'
            search_sha=$(sha256sum "$search_catalog"|cut -d' ' -f1)
        fi
        if ((pg)); then
            phase live-search-policy python3 scripts/stand-pg-control.py provision-search "$D" --catalog "$search_catalog" --catalog-sha256 "$search_sha" --approve-public-query-egress
            python3 scripts/stand-pg-control.py start-search "$D"
        else
            phase live-search-policy pilot provision-live-search "$D" "${flags[@]}" --catalog "$search_catalog" --catalog-sha256 "$search_sha" --expires-at-epoch "$live_until" --approve-public-query-egress
            pilot start-live-search "$D" "${flags[@]}"
        fi
    fi
fi
# Do not recreate, stop or delete existing services/volumes.
if ((pg)); then flags+=(--pg-control-profile); fi
pilot start "$D" "${flags[@]}"
if ((pg)); then
    python3 scripts/stand-pg-control.py start "$D" --approve-live-neuraldeep --approve-provisional-publication
elif ((live)); then
    pilot start-live-learning "$D" "${flags[@]}" --approve-live-neuraldeep
fi
pilot status "$D" "${flags[@]}"
if ((monitor)); then
    monitor_init(){
        local args=(--port "$monitor_port" --retention-days "$monitor_days" --retention-bytes "$monitor_bytes")
        if ((https)); then
            local tls="$base/monitoring-tls"
            if [[ ! -e "$tls" && ! -L "$tls" ]]; then
                mkdir -m700 "$tls"
                openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 365 -subj '/CN=ARES Grafana' -addext "subjectAltName=IP:$public" -keyout "$tls/key.pem" -out "$tls/cert.pem" >/dev/null 2>&1
                chmod 600 "$tls/key.pem" "$tls/cert.pem"
            fi
            private_dir "$tls"; private_file "$tls/key.pem"; private_file "$tls/cert.pem"
            args+=(--listen "$bind" --access-ip "$public" --approve-direct-https --tls-cert "$tls/cert.pem" --tls-key "$tls/key.pem")
        fi
        python3 scripts/stand-monitoring.py init "$D" "${args[@]}"
    }
    phase monitoring-init monitor_init
    phase monitoring-install python3 scripts/stand-monitoring.py install "$D"
    python3 scripts/stand-monitoring.py start "$D"
    if ((https)); then
        printf 'Grafana: https://%s:%s/d/ares-operations (username ares; verify certificate fingerprint).\n' "$public" "$monitor_port"
        openssl x509 -in "$base/monitoring-tls/cert.pem" -noout -fingerprint -sha256
    else
        printf 'Grafana local: http://127.0.0.1:%s/d/ares-operations (username ares).\n' "$monitor_port"
    fi
fi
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
    if ((search)); then printf 'Private SearXNG enabled for approved public documentation topics only. No search was submitted by installer.\n'; fi
else
    printf 'Vector TCP/UDP: %s:%s. No logs sent, no corpus loaded, no model dispatched.\n' "$listen" "$port"
fi
