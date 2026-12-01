#!/bin/bash
# Runs once, on an empty data directory.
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

-- Ownership, not a grant: the owner of a database is a member of
-- pg_database_owner, which is what holds CREATE on the `public` schema since
-- Postgres 15. Keycloak and OpenFGA run their own migrations into it.
ALTER DATABASE keycloak OWNER TO keycloak;
ALTER DATABASE openfga OWNER TO openfga;

-- Temporal's auto-setup creates `temporal` and `temporal_visibility` itself and
-- connects to the `postgres` maintenance database to do it. CREATEDB allows
-- that; it is not BYPASSRLS and it grants nothing on another role's tables.
ALTER ROLE temporal CREATEDB;
SQL
