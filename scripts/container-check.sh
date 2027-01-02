#!/bin/sh
# Keep LF line endings for Docker/Linux, including Windows checkouts.
set -eu
case "${ARES_TEST_POSTGRES_DSN:?}" in postgresql://ares:*@postgres:5432/ares) ;; *) echo 'Refusing non-smoke PostgreSQL DSN' >&2; exit 2;; esac
case "${ARES_TEST_NATS_URL:?}" in nats://ares:*@nats:4222) ;; *) echo 'Refusing non-smoke NATS URL' >&2; exit 2;; esac
test "${TEMPORAL_ADDRESS:?}" = temporal:7233
# Installed package used rather than source PYTHONPATH.
# Use an importable main so multiprocessing.spawn can load child targets.
case "$#" in
    0) python -m ares_core.acceptance ;;
    1) test "$1" = --extras-only || exit 2 ;;
    4) test "$1" = --shard-index && test "$3" = --shard-count || exit 2
       python -m ares_core.acceptance "$@"
       exit 0 ;;
    *) echo 'Invalid acceptance shard selection.' >&2; exit 2 ;;
esac
# Full default or the one independent extras lane only.
python -m ares_core.pilot --vectors schemas/f01/fixtures/contract-vectors.json

# All F07 Rust tests have already run in the builder; this runs the installed
# Python coordinator with the separately built Rust executable.
python -m ares_core.f07_pilot --vectors schemas/f01/fixtures/contract-vectors.json

# K06 exercises actual owner tools with a scripted provider, real PostgreSQL,
# Temporal and Rust. It does not read model credentials or send provider traffic.
python -m ares_core.knowledge_pilot --services
