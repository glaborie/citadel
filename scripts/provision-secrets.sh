#!/usr/bin/env bash
# Materialise the Docker secrets that read-only services mount as files.
#
# `make up` runs this inside `sops exec-env`, so the values arrive through the
# environment and no plaintext copy is committed. The files are gitignored.
set -euo pipefail

dir="${CITADEL_SECRETS_DIR:-./secrets}"
mkdir -p "$dir"
# Compose mounts a file secret as a bind mount, so the container user reads the
# host mode: 0644 is required for uid 10001. This host is single-user; the
# directory stays out of git.
umask 022

# The DSN is derived rather than stored a second time: one password to rotate.
if [ -z "${CITADEL_DB_DSN:-}" ]; then
    : "${CITADEL_DB_PASSWORD:?CITADEL_DB_PASSWORD must be set}"
    : "${POSTGRES_DB:?POSTGRES_DB must be set}"
    export CITADEL_DB_DSN="postgresql://citadel_app:${CITADEL_DB_PASSWORD}@postgres:5432/${POSTGRES_DB}"
fi

write() {
    local name="$1" var="$2"
    : "${!var:?$var must be set to provision secrets/$name}"
    printf '%s' "${!var}" > "$dir/$name"
    chmod 0644 "$dir/$name"
}

# An internal key nobody should have to type. SOPS may supply it; otherwise keep
# the first generated value, so a `make up` does not rotate a key out from under
# a service that read the old one at start-up.
keep_or_generate() {
    local name="$1" var="$2"
    if [ -n "${!var:-}" ]; then
        printf '%s' "${!var}" > "$dir/$name"
    elif [ ! -s "$dir/$name" ]; then
        openssl rand -hex 32 > "$dir/$name"
    fi
    chmod 0644 "$dir/$name"
}

write db_dsn CITADEL_DB_DSN
write run_token_private_key CITADEL_RUN_TOKEN_PRIVATE_KEY
write console_session_key CITADEL_CONSOLE_SESSION_KEY
write gh_write_token GH_WRITE_TOKEN
write gh_read_token GH_READ_TOKEN
write postgres_password POSTGRES_PASSWORD
write citadel_db_password CITADEL_DB_PASSWORD
# Per-service database roles (#354): generated, not typed, and kept across
# `make up` runs so a role password does not rotate out from under a service
# that logged in with the old one. The roles are created from these files by
# docker/postgres/init/03-service-roles.sh.
keep_or_generate keycloak_db_password KEYCLOAK_DB_PASSWORD
keep_or_generate temporal_db_password TEMPORAL_DB_PASSWORD
keep_or_generate openfga_db_password OPENFGA_DB_PASSWORD
write keycloak_admin_password KEYCLOAK_ADMIN_PASSWORD
write omniroute_jwt_secret OMNIROUTE_JWT_SECRET
write omniroute_api_key_secret OMNIROUTE_API_KEY_SECRET
write omniroute_storage_encryption_key OMNIROUTE_STORAGE_ENCRYPTION_KEY
write omniroute_admin_password OMNIROUTE_ADMIN_PASSWORD
write omniroute_api_key OMNIROUTE_API_KEY

# The control-plane stores authenticate their callers (#238).
keep_or_generate openfga_api_token OPENFGA_API_TOKEN
keep_or_generate qdrant_api_key QDRANT_API_KEY
keep_or_generate qdrant_read_only_key QDRANT_READ_ONLY_API_KEY

# OpenFGA's image is distroless, so the server cannot export the key from a file
# at start-up; it reads /etc/openfga/config.yaml instead. Derived from the token
# above rather than stored twice: one value to rotate.
{
    printf 'authn:\n  method: preshared\n  preshared:\n    keys:\n'
    printf '      - "%s"\n' "$(cat "$dir/openfga_api_token")"
} > "$dir/openfga_config"
chmod 0644 "$dir/openfga_config"

# The scrape token is infrastructure-local. SOPS may supply one; otherwise keep
# the first generated value, so a `make up` does not rotate it away from a
# running Prometheus. It never leaves secrets/ except as a Docker secret.
if [ -n "${CITADEL_METRICS_TOKEN:-}" ]; then
    printf '%s' "$CITADEL_METRICS_TOKEN" > "$dir/metrics_token"
elif [ ! -s "$dir/metrics_token" ]; then
    openssl rand -hex 32 > "$dir/metrics_token"
fi
chmod 0644 "$dir/metrics_token"

# The Grafana admin password is operator-local. SOPS may supply one; otherwise
# keep the first generated value so a later `make up` does not lock the operator
# out of a browser session they saved. Read it from this file to log in.
if [ -n "${GRAFANA_ADMIN_PASSWORD:-}" ]; then
    printf '%s' "$GRAFANA_ADMIN_PASSWORD" > "$dir/grafana_admin_password"
elif [ ! -s "$dir/grafana_admin_password" ]; then
    openssl rand -hex 24 > "$dir/grafana_admin_password"
fi
chmod 0644 "$dir/grafana_admin_password"

# pgx (OpenFGA) reads this instead of taking the password in argv or env.
# Format: host:port:database:user:password (libpq escapes `\` and `:`).
pgpass_pw=$(cat "$dir/openfga_db_password")
pgpass_pw=${pgpass_pw//\\/\\\\}
pgpass_pw=${pgpass_pw//:/\\:}
printf 'postgres:5432:openfga:openfga:%s\n' "$pgpass_pw" \
    > "$dir/openfga_pgpass"
chmod 0644 "$dir/openfga_pgpass"

echo "provisioned the Docker secrets in $dir"
