#!/bin/bash
# Runs on an empty data directory, and again on every start from the one-shot
# `postgres-roles` service: `docker-entrypoint-initdb.d` is only executed for an
# empty PGDATA, so a volume created before #354 kept no role at all and the three
# services could not log in (#392). Everything below is idempotent.
#
# Keycloak, Temporal and OpenFGA used to connect as POSTGRES_USER. That role is
# a superuser, so it bypasses row-level security on every database of the
# server, including `citadel`: a compromise of the SSO provider or the queue was
# not contained to its own tables (#354). Each gets a LOGIN NOBYPASSRLS role of
# its own, the same way `citadel_app` does, and owns only its own database.
set -euo pipefail

export KEYCLOAK_DB_PASSWORD="$(cat "${KEYCLOAK_DB_PASSWORD_FILE:?KEYCLOAK_DB_PASSWORD_FILE must be set}")"
export TEMPORAL_DB_PASSWORD="$(cat "${TEMPORAL_DB_PASSWORD_FILE:?TEMPORAL_DB_PASSWORD_FILE must be set}")"
export OPENFGA_DB_PASSWORD="$(cat "${OPENFGA_DB_PASSWORD_FILE:?OPENFGA_DB_PASSWORD_FILE must be set}")"
# The server container authenticates over the local socket; the sidecar has no
# socket of its own and gets PGHOST/PGPASSWORD_FILE instead.
if [ -n "${PGPASSWORD_FILE:-}" ]; then
    export PGPASSWORD="$(cat "$PGPASSWORD_FILE")"
fi

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
\getenv keycloak_pw KEYCLOAK_DB_PASSWORD
\getenv temporal_pw TEMPORAL_DB_PASSWORD
\getenv openfga_pw OPENFGA_DB_PASSWORD

SELECT format('CREATE ROLE keycloak LOGIN NOBYPASSRLS PASSWORD %L', :'keycloak_pw')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'keycloak')
\gexec
SELECT format('CREATE ROLE openfga LOGIN NOBYPASSRLS PASSWORD %L', :'openfga_pw')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openfga')
\gexec
SELECT format('CREATE ROLE temporal LOGIN NOBYPASSRLS PASSWORD %L', :'temporal_pw')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'temporal')
\gexec

-- Temporal's auto-setup creates `temporal` and `temporal_visibility` itself and
-- connects to the `postgres` maintenance database to do it. CREATEDB allows
-- that; it is not BYPASSRLS and it grants nothing on another role's tables.
ALTER ROLE temporal CREATEDB;

-- The volume outlives the checkout. `provision-secrets.sh` generates a role
-- password per checkout and keeps it, so a second checkout presents a password
-- the role was never created with; without this the store answers "password
-- authentication failed" for the life of the volume and the rebuild looks like a
-- broken image (#494). `postgres-roles` completes before any dependant starts,
-- so the role follows the mounted file and both checkouts converge on the last
-- `up`.
SELECT format('ALTER ROLE %I LOGIN NOBYPASSRLS PASSWORD %L', role_name, pw)
FROM (VALUES
    ('keycloak', :'keycloak_pw'),
    ('openfga', :'openfga_pw'),
    ('temporal', :'temporal_pw')
) AS roles(role_name, pw)
\gexec
SQL

# Ownership, not a grant: the owner of a database is a member of
# pg_database_owner, which holds CREATE on the `public` schema since Postgres 15.
# On a volume that predates #354 every object in these databases still belongs to
# POSTGRES_USER, so the role has to take them one by one: REASSIGN OWNED refuses,
# because POSTGRES_USER also owns pg_catalog/pg_toast there (Postgres 16+ makes
# the database owner own them), and those are system-required objects.
for pair in keycloak:keycloak openfga:openfga temporal:temporal temporal_visibility:temporal; do
    db="${pair%%:*}"
    role="${pair##*:}"
    # Temporal's two databases exist only once auto-setup has run.
    if ! psql -tA --username "$POSTGRES_USER" --dbname postgres \
            -c "SELECT 1 FROM pg_database WHERE datname = '$db'" | grep -qx 1; then
        continue
    fi
    psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres \
        -c "ALTER DATABASE $db OWNER TO $role" >/dev/null
    psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$db" \
        -v role="$role" >/dev/null <<'SQL'
SELECT format('ALTER %s OWNER TO %I',
              CASE c.relkind
                  WHEN 'S' THEN 'SEQUENCE ' || c.oid::regclass
                  WHEN 'v' THEN 'VIEW ' || c.oid::regclass
                  WHEN 'm' THEN 'MATERIALIZED VIEW ' || c.oid::regclass
                  WHEN 'f' THEN 'FOREIGN TABLE ' || c.oid::regclass
                  ELSE 'TABLE ' || c.oid::regclass
              END,
              :'role')
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public'
  AND c.relowner = current_user::regrole
  AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
  -- A sequence owned by a column follows its table and cannot be moved alone.
  AND NOT (c.relkind = 'S' AND EXISTS (
        SELECT 1 FROM pg_depend d
        WHERE d.objid = c.oid AND d.classid = 'pg_class'::regclass
          AND d.refclassid = 'pg_class'::regclass AND d.refobjid <> c.oid))
\gexec
SQL
done
