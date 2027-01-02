#!/bin/sh
# Keep LF line endings for Docker/Linux, including Windows checkouts.
# Run in a fresh Compose project. Never use an existing customer's database.
set -eu
cd "$(dirname "$0")/.."
# Validate the optional shard before allocating any disposable resources.
case "$#" in
    0) ;;
    1) test "$1" = --extras-only || exit 2 ;;
    4) test "$1" = --shard-index && test "$3" = --shard-count || exit 2
       case "$2:$4" in *[!0-9:]*|:*|*:) exit 2 ;; esac
       test "$4" -ge 2 && test "$2" -ge 0 && test "$2" -lt "$4" || exit 2 ;;
    *) echo 'Invalid acceptance shard selection.' >&2; exit 2 ;;
esac
command -v docker >/dev/null 2>&1 || { echo 'Docker with Compose v2 is required.' >&2; exit 2; }
docker compose version
# Hex strings are safe in DSNs, Compose variables and command arguments.
random_hex() { od -An -N16 -tx1 /dev/urandom | tr -d ' \n'; }
export ARES_SMOKE_PG_PASSWORD="$(random_hex)"
export ARES_SMOKE_TEMPORAL_PASSWORD="$(random_hex)"
export ARES_SMOKE_NATS_PASSWORD="$(random_hex)"
project="ares-smoke-$(random_hex)"
compose() { docker compose --project-name "$project" "$@"; }
cleanup() {
    status=$?
    trap - EXIT HUP INT TERM
    compose down -v --remove-orphans || { echo 'Cleanup failed for project:' "$project" >&2; exit 1; }
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM
# Pull/build are the only network-capable steps. Runtime has an internal network.
echo "Disposable Compose project: $project"
compose build app
compose up --pull missing --detach --wait --wait-timeout 180 postgres nats temporal-db
compose run --rm --no-deps temporal-schema
compose up --pull missing --detach --wait --wait-timeout 420 temporal
compose run --rm --no-deps temporal-namespace
if [ "$#" -eq 0 ]; then
    compose run --rm --no-deps app
else
    compose run --rm --no-deps app sh /opt/ares/scripts/container-check.sh "$@"
fi
