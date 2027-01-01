#!/bin/sh
# Keep LF line endings for Docker/Linux, including Windows checkouts.
set -eu
case "${ARES_TEST_POSTGRES_DSN:?}" in postgresql://ares:*@postgres:5432/ares) ;; *) echo 'Refusing non-smoke PostgreSQL DSN' >&2; exit 2;; esac
case "${ARES_TEST_NATS_URL:?}" in nats://ares:*@nats:4222) ;; *) echo 'Refusing non-smoke NATS URL' >&2; exit 2;; esac
test "${TEMPORAL_ADDRESS:?}" = temporal:7233
# Installed package used rather than source PYTHONPATH.
python - <<'PYTEST'
import sys
import unittest
suite = unittest.defaultTestLoader.discover("tests")
result = unittest.TextTestRunner(verbosity=2).run(suite)
if result.skipped:
    print("Container acceptance cannot skip tests:", result.skipped, file=sys.stderr)
sys.exit(0 if result.wasSuccessful() and not result.skipped else 1)
PYTEST
python -m ares_core.pilot --vectors schemas/f01/fixtures/contract-vectors.json

# All F07 Rust tests have already run in the builder; this runs the installed
# Python coordinator with the separately built Rust executable.
python -m ares_core.f07_pilot --vectors schemas/f01/fixtures/contract-vectors.json

# K06 exercises actual owner tools with a scripted provider, real PostgreSQL,
# Temporal and Rust. It does not read model credentials or send provider traffic.
python -m ares_core.knowledge_pilot --services
