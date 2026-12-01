#!/bin/bash
# Applies every migration to an existing database, on every start.
#
# `docker-entrypoint-initdb.d` runs only when PGDATA is empty, so a migration
# written after the volume was created never reached it: the local database was
# missing `approval_requests.diff` from 0013 and the console's detail view
# answered 500 (#402). `postgres-roles` solved the same problem for the service
# roles in #392; this is the same shape for the schema.
#
# Every statement in `migrations/` is idempotent (`IF NOT EXISTS`,
# `DROP POLICY IF EXISTS` before `CREATE POLICY`), so re-applying the directory
# is a no-op once the schema is current - and it is what makes the stack
# self-heal a volume created at an older commit.
set -euo pipefail

# The server container authenticates over its local socket; this sidecar has no
# socket of its own and gets PGHOST/PGPASSWORD_FILE instead.
if [ -n "${PGPASSWORD_FILE:-}" ]; then
    export PGPASSWORD="$(cat "$PGPASSWORD_FILE")"
fi

applied=0
for migration in /migrations/*.sql; do
    echo "applying $migration"
    psql -v ON_ERROR_STOP=1 --quiet --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
        -f "$migration"
    applied=$((applied + 1))
done

if [ "$applied" -eq 0 ]; then
    echo "no migrations found in /migrations; refusing to report success" >&2
    exit 1
fi
echo "$applied migration(s) applied; schema is current"
