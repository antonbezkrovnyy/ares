#!/bin/sh
# Optional TLS-only proxy. No network listener unless explicitly launched.
set -eu
repo="$(cd "$(dirname "$0")" && pwd)"
exec python3 "$repo/stand-dashboard-https.py" "$@"
