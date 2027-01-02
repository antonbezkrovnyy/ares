#!/bin/sh
# Explicit fresh cluster only; database creation belongs to bootstrap.
set -eu
export SQL_PASSWORD="$(cat /run/temporal/runtime)"
sql() { temporal-sql-tool --plugin postgres12 --ep temporal-db -u temporal -p 5432 "$@"; }
for db in temporal temporal_visibility; do
  sql --db "$db" setup-schema -v 0.0
  case "$db" in temporal) schema=/etc/temporal/schema/postgresql/v12/temporal/versioned;; temporal_visibility) schema=/etc/temporal/schema/postgresql/v12/visibility/versioned;; esac
  sql --db "$db" update-schema -d "$schema"
done
unset SQL_PASSWORD
