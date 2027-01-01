#!/bin/sh
# Keep LF line endings for Docker/Linux, including Windows checkouts.
# TCP alone is insufficient: wait for real gRPC health, create default namespace,
# then require the namespace to be describable.
set -eu
for attempt in $(seq 1 60); do
  if temporal operator cluster health --address temporal:7233 >/dev/null 2>&1; then
    if temporal operator namespace describe -n default --address temporal:7233 >/dev/null 2>&1; then
      exit 0
    fi
    temporal operator namespace create -n default --address temporal:7233 >/dev/null 2>&1 || true
  fi
  sleep 3
done
echo 'Temporal namespace was not ready' >&2
exit 1
