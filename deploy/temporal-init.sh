#!/bin/sh
# Keep LF line endings for Docker/Linux, including Windows checkouts.
# Fresh disposable Temporal database only. Never run on an existing installation.
set -eu
: "${SQL_PASSWORD:?Disposable Temporal database password required}"
sql() {
  temporal-sql-tool --plugin postgres12 --ep temporal-db -u temporal -p 5432 "$@"
}
for db in temporal temporal_visibility; do
  sql --db "$db" create
  sql --db "$db" setup-schema -v 0.0
  case "$db" in
    temporal) schema=/etc/temporal/schema/postgresql/v12/temporal/versioned ;;
    temporal_visibility) schema=/etc/temporal/schema/postgresql/v12/visibility/versioned ;;
  esac
  sql --db "$db" update-schema -d "$schema"
done
