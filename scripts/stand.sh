#!/bin/sh
# Persistent local engineering stand. No customer data, model credential or
# container host-port is provisioned by this launcher. LF lines on all hosts.
set -eu

repo="$(cd "$(dirname "$0")/.." && pwd)"
fail() { printf '%s\n' "$1" >&2; exit 2; }
usage() {
    cat >&2 <<'HELP'
Usage: sh scripts/stand.sh <action> <absolute-private-install-directory> [args...]
  init                       Create fresh private local Compose identity/credential.
  install                    Explicitly download/build images (network-capable).
  start                      Start existing local broker; never pull or build.
  status                     Show actual broker and persistent runtime CLI status.
  operator <command> ...     Run one bounded RuntimeStand operator command.
  sample-prepare             Prepare synthetic rules, controls and unapproved input.
  sample-ingest --approve-local-processing
                             Explicitly process the prepared synthetic input.
  ingest-local <file> <explicit fixture approval flags...>
                             Process one selected non-customer local file.
  copy-export <operation-id> <new-output-file>
                             Copy a confirmed, digest-verified event export.
  stop                       Stop broker; preserve both named data volumes.
No command deletes stand data.
HELP
    exit 2
}
[ "$#" -ge 2 ] || usage
action="$1"; local_dir="$2"; shift 2
case "$local_dir" in /*) ;; *) fail 'Use an absolute private installation directory.';; esac
case "$local_dir" in *'
'*) fail 'Invalid installation directory.';; esac
umask 077

random_hex() { od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'; }
private_entry() {
    # Refuse symbolic links and group/other permission bits. The invoking
    # OS account and Docker administrator are the trusted local operators.
    [ ! -L "$1" ] && [ "$(LC_ALL=C ls -ld "$1" | cut -c 5-10)" = "------" ] ||
        fail 'Installation directory and environment file must be private.'
}
if [ "$action" = init ]; then
    [ "$#" -eq 0 ] || usage
    [ ! -e "$local_dir" ] && [ ! -L "$local_dir" ] || fail 'Installation directory already exists; refusing overwrite.'
    mkdir -m 700 "$local_dir"
    project="ares-stand-$(random_hex 8)"
    password="$(random_hex 24)"
    printf '%s\n' "ARES_STAND_PROJECT=$project" "ARES_STAND_NATS_PASSWORD=$password" > "$local_dir/stand.env"
    chmod 600 "$local_dir/stand.env"
    printf '%s\n' 'Private installation identity created. Run install, then start.'
    exit 0
fi

[ -d "$local_dir" ] && [ -f "$local_dir/stand.env" ] || fail 'Initialize a private installation directory first.'
private_entry "$local_dir"
private_entry "$local_dir/stand.env"
# Parse exact two fields, not shell code. Refuse ambient override of the local
# broker credential/project. Never print or place a model key in any argument.
project="$(sed -n '1s/^ARES_STAND_PROJECT=//p' "$local_dir/stand.env")"
password="$(sed -n '2s/^ARES_STAND_NATS_PASSWORD=//p' "$local_dir/stand.env")"
[ "$(wc -l < "$local_dir/stand.env" | tr -d ' ')" = 2 ] &&
    printf '%s\n' "$project" | grep -Eq '^ares-stand-[0-9a-f]{16}$' &&
    printf '%s\n' "$password" | grep -Eq '^[0-9a-f]{48}$' ||
    fail 'Invalid private stand environment file.'
export ARES_STAND_NATS_PASSWORD="$password"
command -v docker >/dev/null 2>&1 || fail 'Docker with Compose v2 is required.'
compose() {
    docker compose --project-name "$project" --env-file "$local_dir/stand.env" -f "$repo/compose.stand.yaml" "$@"
}
run_operator() {
    compose run --rm --no-deps --pull never -T operator "$@"
}
run_helper() {
    compose run --rm --no-deps --pull never -T --entrypoint python operator \
        -m ares_core.stand_sample --root /var/lib/ares "$@"
}
case "$action" in
    install)
        [ "$#" -eq 0 ] || usage
        compose version
        compose pull nats
        compose build operator
        ;;
    start)
        [ "$#" -eq 0 ] || usage
        compose up --pull never --no-build --detach --wait --wait-timeout 180 nats
        ;;
    status)
        [ "$#" -eq 0 ] || usage
        # Command/Cmd fields may contain the generated local broker password.
        # Show only service state and health, not the full Compose command line.
        compose ps --format '{{.Name}} {{.Service}} {{.State}} {{.Health}}' nats
        run_operator status
        ;;
    operator)
        [ "$#" -gt 0 ] || usage
        case "$1" in
            init|status|observe|collect|pending|observation|feedback|admit-native|activate-native|rollback-native|replay-native|export|read-export|publish-outbox) ;;
            *) fail 'Choose a RuntimeStand command; the operator root and executable are fixed.';;
        esac
        run_operator "$@"
        ;;
    sample-prepare)
        [ "$#" -eq 0 ] || usage
        run_helper prepare
        ;;
    sample-ingest)
        [ "$#" -eq 1 ] && [ "$1" = "--approve-local-processing" ] ||
            fail 'Sample ingress requires explicit --approve-local-processing.'
        run_helper ingest --approve-local-processing
        ;;
    ingest-local)
        [ "$#" -ge 2 ] || usage
        input="$1"; shift
        [ -f "$input" ] && [ ! -L "$input" ] || fail 'Select one regular non-customer local input file.'
        for arg in "$@"; do
            case "$arg" in --root|--root=*|--runtime|--runtime=*) fail 'The operator root and executable are fixed.';; esac
        done
        # Explicit digest/scope/classification/approval flags are mandatory in
        # the container command; it never reads stdin before their validation.
        compose run --rm --no-deps --pull never -T --entrypoint python operator \
            -m ares_core.stand_input --root /var/lib/ares "$@" < "$input"
        ;;
    copy-export)
        [ "$#" -eq 2 ] || usage
        operation="$1"; target="$2"
        [ ! -e "$target" ] && [ ! -L "$target" ] || fail 'Output destination already exists; refusing overwrite.'
        [ -d "$(dirname "$target")" ] || fail 'Output parent directory does not exist.'
        temp="$(mktemp "$(dirname "$target")/.ares-export.XXXXXX")"
        cleanup() { rm -f "$temp"; }
        trap cleanup EXIT
        trap 'exit 130' HUP INT TERM
        run_operator read-export --operation-id "$operation" > "$temp"
        # Atomic no-replace on the same filesystem; a platform without local
        # hard link support fails closed instead of substituting a partial file.
        ln -T -- "$temp" "$target" || fail 'Cannot publish the copied export without replacement.'
        echo 'Confirmed event export copied to the requested private file.'
        ;;
    stop)
        [ "$#" -eq 0 ] || usage
        compose stop nats
        ;;
    *) usage;;
esac
