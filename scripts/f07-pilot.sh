#!/bin/sh
# Run the synthetic F07 CLI in a network-disabled container and copy its
# verified artifacts to a new host directory. No services or credentials.
set -eu
cd "$(dirname "$0")/.."
command -v docker >/dev/null 2>&1 || { echo 'Docker is required.' >&2; exit 2; }
random_hex() { od -An -N8 -tx1 /dev/urandom | tr -d ' \n'; }
destination="${1:-artifacts/f07-$(random_hex)}"
test ! -e "$destination" || { echo 'Output directory must not already exist.' >&2; exit 2; }
image="ares-f07-pilot:local"
cid=
cleanup() {
    status=$?
    trap - EXIT HUP INT TERM
    if [ -n "$cid" ]; then docker rm -f "$cid" >/dev/null || { echo 'Container cleanup failed:' "$cid" >&2; exit 1; }; fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM
docker build -t "$image" .
cid=$(docker create --network none "$image" python -m ares_core.f07_pilot --vectors schemas/f01/fixtures/contract-vectors.json --output-dir /tmp/f07-result)
docker start -a "$cid"
test "$(docker inspect --format '{{.State.ExitCode}}' "$cid")" = 0
mkdir -p "$(dirname "$destination")"
docker cp "$cid:/tmp/f07-result" "$destination"
test -f "$destination/report.json"
echo "F07 artifacts: $destination"
