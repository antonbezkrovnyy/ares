#!/bin/sh
# Foreground read-only owner dashboard on a Linux Docker host. Never pull,
# never mount the Docker socket, never publish a container port publicly.
set -eu
umask 077
fail() { printf '%s\n' "$1" >&2; exit 2; }
case "$#" in 1|2|4) ;; *) fail 'Usage: sh scripts/stand-dashboard.sh <absolute-private-install-directory> [loopback-port] [--cidfile <new-private-file>]' ;; esac
local_dir=$1
port=${2:-8765}
cidfile=""
if [ "$#" -eq 4 ]; then
    [ "$3" = "--cidfile" ] || fail 'Unknown dashboard option.'
    cidfile="$4"
    case "$cidfile" in /*) ;; *) fail 'Use an absolute private container ID receipt path.';; esac
fi
case "$local_dir" in /*) ;; *) fail 'Use an absolute private installation directory.';; esac
[ "$(uname -s)" = Linux ] || fail 'This Docker launcher requires a Linux host.'
printf '%s\n' "$port" | grep -Eq '^[0-9]{4,5}$' && [ "$port" -ge 1024 ] && [ "$port" -le 65535 ] || fail 'Use an explicit port 1024–65535.'
private_entry() {
    [ ! -L "$1" ] && [ "$(stat -c '%u' "$1")" = "$(id -u)" ] &&
      [ "$(LC_ALL=C ls -ld "$1" | cut -c 5-10)" = '------' ] ||
        fail 'Installation directory and environment file must belong to the private local OS owner.'
}
[ -d "$local_dir" ] && [ -f "$local_dir/stand.env" ] || fail 'Use an initialized existing ARES stand.'
private_entry "$local_dir"
private_entry "$local_dir/stand.env"
if [ -n "$cidfile" ]; then
    private_entry "$(dirname "$cidfile")"
    [ ! -e "$cidfile" ] && [ ! -L "$cidfile" ] || fail 'Container ID receipt must be a new private file.'
    set -- --cidfile "$cidfile"
else
    set --
fi
project="$(sed -n '1s/^ARES_STAND_PROJECT=//p' "$local_dir/stand.env")"
[ "$(wc -l < "$local_dir/stand.env" | tr -d ' ')" = 2 ] &&
    printf '%s\n' "$project" | grep -Eq '^ares-stand-[0-9a-f]{16}$' &&
    sed -n '2p' "$local_dir/stand.env" | grep -Eq '^ARES_STAND_NATS_PASSWORD=[0-9a-f]{48}$' ||
    fail 'Invalid private stand environment file.'
# No broker credential is exported/read into an argument. The dashboard sees
# only one verified runtime volume and the owner-local loopback socket.
command -v docker >/dev/null 2>&1 || fail 'Linux Docker is required.'
[ -z "${DOCKER_HOST:-}" ] && [ -z "${DOCKER_CONTEXT:-}" ] || fail 'Select the local host Docker engine explicitly; remote Docker contexts are not supported.'
context="$(docker context show 2>/dev/null)" || fail 'Cannot read local Docker context.'
endpoint="$(docker context inspect "$context" --format '{{.Endpoints.docker.Host}}' 2>/dev/null)" || fail 'Cannot verify Docker endpoint.'
case "$endpoint" in unix:///*) ;; *) fail 'Refusing non-local Docker endpoint.';; esac
[ "$(docker info --format '{{.OSType}}' 2>/dev/null)" = linux ] || fail 'A local Linux Docker engine is required.'
volume="${project}_runtime-state"
label_project="$(docker volume inspect "$volume" --format '{{ index .Labels "com.docker.compose.project" }}' 2>/dev/null)" ||
    fail 'Existing runtime-state volume is unavailable; initialize the stand first.'
label_volume="$(docker volume inspect "$volume" --format '{{ index .Labels "com.docker.compose.volume" }}' 2>/dev/null)" ||
    fail 'Cannot verify existing runtime-state volume.'
[ "$label_project" = "$project" ] && [ "$label_volume" = runtime-state ] || fail 'Runtime volume does not match this stand.'
# Use the existing Compose-built operator image, by immutable local image ID.
# The launcher does not inspect container environments or print image metadata.
image="$(docker image inspect "${project}-operator" --format '{{.Id}}' 2>/dev/null)" ||
    fail 'Dashboard requires an updated existing operator image. Build it with the approved stand install step first.'
printf '%s\n' "$image" | grep -Eq '^sha256:[0-9a-f]{64}$' || fail 'Invalid local operator image.'
# The private read-only dashboard needs SQLite WAL/index sidecars even when
# no writer is currently connected. Own one isolated helper for this launch;
# it holds query-only, autocommit connections and no read transaction.
anchor=""
cleanup_anchor() {
    [ -n "$anchor" ] || return 0
    timeout 20 docker stop --time 5 "$anchor" >/dev/null 2>&1 ||
        ! docker container inspect "$anchor" >/dev/null 2>&1 ||
        { printf '%s\n' 'Dashboard WAL anchor stop not verified.' >&2; return 1; }
}
trap 'status=$?; trap - EXIT HUP INT TERM; cleanup_anchor || status=1; exit "$status"' EXIT
trap 'exit 130' INT
trap 'exit 143' HUP TERM
anchor="$(docker run --rm -d --pull never --network none --read-only --cap-drop ALL \
    --name "$project-dashboard-anchor-$port" --label "com.ares.dashboard.anchor.project=$project" \
    --security-opt no-new-privileges:true --init --log-driver none --user 65532:65532 \
    --mount "type=volume,src=$volume,dst=/var/lib/ares" \
    --entrypoint python "$image" -m ares_core.stand_observation_anchor --root /var/lib/ares)" ||
    fail 'Cannot start private dashboard WAL anchor.'
if ! printf '%s\n' "$anchor" | grep -Eq '^[0-9a-f]{64}$'; then
    anchor=""
    fail 'Invalid dashboard WAL anchor container receipt.'
fi
i=0
until timeout 5 docker exec "$anchor" python -m ares_core.stand_observation_anchor --root /var/lib/ares --check >/dev/null 2>&1; do
    i=$((i+1)); [ "$i" -lt 20 ] || fail 'Dashboard WAL anchor did not become ready.'
    sleep 0.25
done
# Host network is Linux-only. The application itself is fixed to IPv4
# 127.0.0.1; there is no -p, no public listener and no Docker socket mount.
# The private access URL is streamed to this attached owner terminal, not
# persisted by a Docker logging driver.
docker run --rm --pull never --network host --read-only --cap-drop ALL \
    --name "$project-dashboard-$port" --label "com.ares.dashboard.project=$project" "$@" \
    --security-opt no-new-privileges:true --init --log-driver none --user 65532:65532 \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777 \
    --mount "type=volume,src=$volume,dst=/var/lib/ares,readonly" \
    --entrypoint python "$image" -m ares_core.stand_dashboard --root /var/lib/ares --port "$port"
