#!/bin/sh
# Local launcher contract verification with a fake docker executable: no
# Docker daemon, network, real provider or merchant credential is accessed.
set -eu
repo="$(cd "$(dirname "$0")/.." && pwd)"
umask 077
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
trap 'exit 130' HUP INT TERM
mkdir "$tmp/bin"
export LAUNCH_LOG="$tmp/commands"
touch "$LAUNCH_LOG"
cat > "$tmp/bin/docker" <<'SH'
#!/bin/sh
set -eu
# Record command tokens but never inspect or print a credential.
printf '%s\n' "$@" >> "$LAUNCH_LOG"
case " $* " in
    *" read-export "*) printf '%s' '[]';;
    *) :;;
esac
SH
chmod 700 "$tmp/bin/docker"
export PATH="$tmp/bin:$PATH"
d="$tmp/private installation"
run() { action="$1"; shift; sh "$repo/scripts/stand.sh" "$action" "$d" "$@"; }
run init
[ ! -s "$LAUNCH_LOG" ]
if run init; then exit 1; fi
chmod 644 "$d/stand.env"
if run start; then exit 1; fi
[ ! -s "$LAUNCH_LOG" ]
chmod 600 "$d/stand.env"
run install
run start
run status
run sample-prepare
before="$(wc -l < "$LAUNCH_LOG")"
if run sample-ingest; then exit 1; fi
[ "$(wc -l < "$LAUNCH_LOG")" = "$before" ]
run sample-ingest --approve-local-processing
if run operator --root /wrong init; then exit 1; fi
uid=00000000-0000-4000-8000-000000000001
run copy-export "$uid" "$tmp/events.json"
[ "$(cat "$tmp/events.json")" = '[]' ]
if run copy-export "$uid" "$tmp/events.json"; then exit 1; fi
run stop
grep -qx 'pull' "$LAUNCH_LOG"
grep -qx 'build' "$LAUNCH_LOG"
grep -qx 'never' "$LAUNCH_LOG"
grep -qx 'stop' "$LAUNCH_LOG"
grep -qx 'read-export' "$LAUNCH_LOG"
if grep -Eq '^(down|--volumes|--publish|--service-ports)$' "$LAUNCH_LOG"; then exit 1; fi
echo 'Local launcher contract passed (fake Docker; actual lifecycle requires Docker CI).'
