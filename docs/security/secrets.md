# Secrets: custody, rotation and the surfaces that must stay clean

Ground rule 7: no plaintext secret in the repository, a skill pack, a trace, an
audit event, an eval fixture, an approval view or the sandbox. This note is the
custody and rotation procedure behind that rule. Issue #132.

## Custody

`secrets/citadel.env` is the one tracked file under `secrets/`. It is
SOPS-encrypted: AES-256-GCM values under a data key that `.sops.yaml` wraps to an
age recipient. The age **private** key lives in
`~/.config/sops/age/keys.txt` (mode 0600) and is never committed; `.gitignore`
also covers `*.age.key`.

`make up` and `make rebuild` run inside `sops exec-env`, so decrypted values
exist only in the provisioning process environment. `scripts/provision-secrets.sh`
writes the gitignored files under `secrets/`, and Compose mounts those as files.
No service reads a credential from its container environment (`Config.Env` is
readable through the socket proxy; see `issue-21-secrets.md`).

Two values are derived rather than stored twice:

- `db_dsn` comes from `CITADEL_DB_PASSWORD` and `POSTGRES_DB`.
- `openfga_pgpass` comes from `OPENFGA_DB_PASSWORD`.

## Who connects as whom

`POSTGRES_USER` is a cluster **superuser**, and a superuser bypasses row-level
security on every database of the server. It is used by the Postgres container's
init scripts only (`docker/postgres/init/`). Every service logs in as a
`LOGIN NOBYPASSRLS` role of its own (#354), and `tests/test_compose_db_roles.py`
fails if that stops being true:

| Role | Used by | Scope |
|---|---|---|
| `citadel_app` | `api`, workers, `operator` | `citadel`, RLS on, table grants from `migrations/` |
| `keycloak` | `keycloak` | owner of `keycloak` |
| `openfga` | `openfga`, `openfga-migrate` | owner of `openfga` |
| `temporal` | `temporal` | `CREATEDB`, so auto-setup can create `temporal` and `temporal_visibility` |

`keycloak_db_password`, `temporal_db_password` and `openfga_db_password` are
generated once by `scripts/provision-secrets.sh` and kept, like the other
internal keys. The roles themselves are created by the init scripts, which only
run on a fresh volume: on a volume that predates them, run `make db-roles` once
before recreating `keycloak`, `temporal`, `openfga` and `openfga-migrate`
(otherwise those four start and fail to authenticate).

`.env` is not part of that flow: it is the gitignored Compose variable file next
to `compose.yaml`, unrelated to the SOPS ciphertext, and it holds non-secret
host values. `DOCKER_GID` is the one that has no workable placeholder — it must
be the host's docker group id (`getent group docker | cut -d: -f3`) because
Compose passes it as `group_add` to `operator`, and an empty value fails the
whole `up` with `unable to find group : no matching entries in group file`.

Secrets files are mode 0644 because Compose mounts them as bind files and the
container user is uid 10001. This is a single-user host; the `secrets/`
directory stays out of git.

Compose resolves those files against the directory it runs in and stores the
resolved path in each container, so a stack started from a worktree keeps that
worktree's paths. Once the worktree is pruned, a stopped container cannot start
at all: the daemon fails the bind mount before the process exists and
`docker compose up` aborts, taking the rest of the stack with it. `make up` and
`make rebuild` retire those containers first (`scripts/reconcile-mounts.py`,
issue #271) so compose recreates them from the checkout you invoked from. That
includes a *running* container still reading another checkout's file secret: the
mounted file is live, so the other checkout's token stays in effect after this
one rotates its own (#332), and OpenFGA answers the drift check with 401.

Check the invariant:

```bash
git ls-files secrets/                 # only secrets/citadel.env
sops -d secrets/citadel.env | sed 's/=.*/=<redacted>/'   # names, never values
uv run pytest tests/test_secrets_custody.py
```

## Rotating one value

The source of truth is the SOPS file; the mounted files are generated. Rotating a
value is therefore an edit plus a re-run, never a code change:

```bash
sops edit secrets/citadel.env
make up                      # rewrites secrets/ from the edited file
```

`docker compose up -d` does **not** recreate a container just because a mounted
file changed. A process that read the value at startup keeps the old one, so
restart the consumers named below (or `docker compose up -d --force-recreate
<service>`). Services that call `citadel.env.secret()` per request pick the new
file up without a restart, but restarting is the safe default.

### age key

`age-keygen -o /tmp/age-new.key` prints the public key. Put that recipient in
`.sops.yaml`, then re-wrap the file's data key:

```bash
sops updatekeys -y secrets/citadel.env
SOPS_AGE_KEY_FILE=/tmp/age-new.key sops -d secrets/citadel.env > /dev/null
mv /tmp/age-new.key ~/.config/sops/age/keys.txt && chmod 600 ~/.config/sops/age/keys.txt
```

`updatekeys` re-wraps the data key; it does not change the secret values. A
retired private key still decrypts every commit made before the rotation, so keep
it until the old ciphertext no longer matters. Treat the age-key rotation as a
custody change, and rotate the values themselves (below) if the old key may have
leaked.

### Database password

`CITADEL_DB_PASSWORD` is the `citadel_app` role password; `POSTGRES_PASSWORD` is
the `POSTGRES_USER` superuser password. Both are applied by the Postgres init
scripts **on a fresh volume only**. Two one-shot services are the exception,
because `docker-entrypoint-initdb.d` runs only on an empty `PGDATA`:

- `postgres-roles` re-runs `03-service-roles.sh` on every start (#354, #392). That
  re-creates a missing `keycloak`/`openfga`/`temporal` role and moves the
  `public`-schema objects of its database from `POSTGRES_USER` to it, which is what
  a volume created before #354 needs to start at all. It never writes a password
  onto an existing role, so rotation is still the manual step below.
- `postgres-migrate` applies the migrations that `schema_migrations` does not
  already record, on every start (#402, #404), as the superuser: DDL and the
  grants to `citadel_app` belong to the schema owner. A recorded file is never
  executed again, so an applied schema is a no-op without the files having to be
  idempotent.

Both hold the superuser password for the length of one script, not for the life of
a container.

On an existing volume, change the role first, then the SOPS value:

```bash
# POSTGRES_USER and POSTGRES_DB default to `citadel`; substitute the real names.
docker exec -it citadel-postgres-1 psql -U citadel -d citadel \
  -c "ALTER ROLE citadel_app PASSWORD '<new>'"
sops edit secrets/citadel.env        # CITADEL_DB_PASSWORD
make up
docker compose restart api approval-ui operator \
  worker-orchestrator worker-docker worker-github
```

For the superuser, `ALTER ROLE citadel PASSWORD '<new>'` against the `postgres`
database, then update `POSTGRES_PASSWORD`, `make up`, and recreate `postgres`
(`docker compose up -d --force-recreate <services>`; `make up` alone does not
restart a container whose config did not change). Expect a brief gap between the
database change and the restart; a service that restarts in between still
presents the old password.

The per-service roles (#354) rotate the same way, from their generated files
rather than from SOPS: `docker exec -it citadel-postgres-1 psql -U citadel -d
citadel -c "ALTER ROLE keycloak PASSWORD '<new>'"`, write the value to
`secrets/keycloak_db_password`, then `docker compose up -d --force-recreate
keycloak`. `temporal` and `openfga` are the same, and OpenFGA's new password
also has to be re-derived into `secrets/openfga_pgpass` — simplest is
`OPENFGA_DB_PASSWORD=<new> scripts/provision-secrets.sh` followed by
`--force-recreate openfga openfga-migrate`.

### Run-token keypair

The API signs with `CITADEL_RUN_TOKEN_PRIVATE_KEY` (a Docker secret); workers
verify with `CITADEL_RUN_TOKEN_PUBLIC_KEY` (public, supplied as an environment
variable). Both are DER, base64-encoded:

```bash
python3 - <<'PY'
import base64
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

key = Ed25519PrivateKey.generate()
private = key.private_bytes(
    serialization.Encoding.DER,
    serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption(),
)
public = key.public_key().public_bytes(
    serialization.Encoding.DER,
    serialization.PublicFormat.SubjectPublicKeyInfo,
)
print("CITADEL_RUN_TOKEN_PRIVATE_KEY=" + base64.b64encode(private).decode())
print("CITADEL_RUN_TOKEN_PUBLIC_KEY=" + base64.b64encode(public).decode())
PY
```

Update both keys in the same edit, `make up`, then restart `api` and every
worker. Tokens minted with the old key stop verifying immediately, so rotate
between runs; a run in flight fails closed rather than continuing with an
unverifiable identity.

### GitHub tokens

`GH_READ_TOKEN` is the sandbox's read-only token (mapped to `GH_TOKEN` for the
call); `GH_WRITE_TOKEN` belongs to the operator and is never exposed to the
sandbox. Replace the token in GitHub, update the matching SOPS value, `make up`,
then restart `operator` and `worker-github`. The read token is re-read on each
sandbox call, so it takes the new file without a restart.

Separately, the `Renovate` workflow mints its own token from a GitHub App on
every run instead of holding a PAT (`renovate.yml`, #378). Nothing to rotate and
no SOPS entry: the token lives for the run. Set it up once:

1. Create a GitHub App owned by `glaborie` with **Contents: Read & write**,
   **Pull requests: Read & write**, **Issues: Read & write**, **Workflows: Read
   & write** (Renovate bumps the SHAs pinned in `.github/workflows/*.yml`, which
   a token without that permission cannot do) and **Metadata: Read**.
2. Install it on `glaborie/citadel` only.
3. Add `RENOVATE_APP_CLIENT_ID` (the app page's Client ID) as a repository **variable** and the generated private
   key as the secret `RENOVATE_APP_PRIVATE_KEY`.
4. Delete the `RENOVATE_TOKEN` secret.

The workflow asks for the token scoped to this repository (`owner` +
`repositories`), so an installation that reaches further cannot be used from
here. Until the app exists the scheduled run fails at that step — deliberately,
because the alternative is a silent fall back to a long-lived PAT.

### Console session key

`CITADEL_CONSOLE_SESSION_KEY` signs the approval console's cookie. Update it,
`make up`, and restart `approval-ui`; every console session is logged out.

The cookie is `HttpOnly`, `SameSite=Lax`, `Secure` and named
`__Host-citadel_console` by default, because it carries a Keycloak refresh
token. `CITADEL_CONSOLE_COOKIE_SECURE=false` selects the unprefixed form for the
stock loopback-http stack; a deployment behind TLS must leave it unset (or
true), since a `__Host-` cookie without `Secure` is refused by the browser and
the session would never stick.

### Metrics scrape token

`CITADEL_METRICS_TOKEN` is the bearer token for `/metrics` on the API and every
worker. It is optional in SOPS: if unset, `scripts/provision-secrets.sh` generates
`secrets/metrics_token` once and keeps it. To rotate, set a new value in
`secrets/citadel.env` (or delete `secrets/metrics_token`), `make up`, and restart
Prometheus so it reloads the file. The API and workers read it per request. An
unset or unreadable file makes the endpoint answer `503`; it never falls back to
an open scrape.

### Control-plane store keys

`OPENFGA_API_TOKEN`, `QDRANT_API_KEY` and `QDRANT_READ_ONLY_API_KEY` are optional
in SOPS, like the metrics token: unset, `scripts/provision-secrets.sh` generates
`secrets/openfga_api_token`, `secrets/qdrant_api_key` and
`secrets/qdrant_read_only_key` once and keeps them. OpenFGA runs with
`authn.method: preshared` and its image is distroless, so `secrets/openfga_config`
is derived from the token file and mounted at `/etc/openfga/config.yaml`; do not
edit it by hand. Qdrant reads both keys at start-up from mounted files that its
entrypoint exports, never from `Config.Env` (#221). See ADR-029.

To rotate the policy key: `sops edit secrets/citadel.env` (or delete
`secrets/openfga_api_token` to regenerate), `make up`, then recreate every
reader: `api`, all four workers and `policy-bootstrap`. Qdrant reads its keys
once, so rotate `QDRANT_API_KEY` and `QDRANT_READ_ONLY_API_KEY` in the same edit
and recreate `qdrant` with its readers (`worker-orchestrator`, `ingest`).

### Grafana admin password

`GRAFANA_ADMIN_PASSWORD` is optional in SOPS: if unset,
`scripts/provision-secrets.sh` generates `secrets/grafana_admin_password` once and
keeps it. It is mounted as a Docker secret and read by Grafana through
`GF_SECURITY_ADMIN_PASSWORD__FILE`, so it never appears in a container's config.
To change it, set a new value in `secrets/citadel.env` (or delete the file),
`make up`, and restart `grafana`. The UI is internal-only and reached through the
loopback sidecar in `docs/architecture/metrics.md`; anonymous access and sign-up
are disabled.

### Keycloak admin and OmniRoute

`KEYCLOAK_ADMIN_PASSWORD` is a bootstrap value
(`KC_BOOTSTRAP_ADMIN_PASSWORD`). Changing it in SOPS does not change an existing
realm; change it in Keycloak first, then record it in SOPS. It reaches the
container as a Docker secret that the entrypoint exports at runtime, never as an
environment entry (#221), so `docker compose config` shows the bootstrap
username and no password (`tests/test_compose_env_custody.py` guards this). Use
the bootstrap user for bootstrap and break-glass only; day-to-day console work
runs as a dedicated administrator created in the master realm after bootstrap.

The OmniRoute entrypoint reads `OMNIROUTE_JWT_SECRET`, `OMNIROUTE_API_KEY_SECRET`,
`OMNIROUTE_STORAGE_ENCRYPTION_KEY` and `OMNIROUTE_ADMIN_PASSWORD` at start.
Rotating the JWT or API-key secret invalidates issued sessions and keys;
rotating the storage key makes the existing SQLite store unreadable, so re-enter
provider credentials (or start from a fresh volume). `OMNIROUTE_API_KEY` is
Citadel's client key: rotate it in the OmniRoute dashboard and in SOPS together,
then restart the workers and the orchestrator.

## Surfaces and what proves each one

| Surface | Control | Check |
|---|---|---|
| Repository and secret store | only the SOPS ciphertext is tracked | `tests/test_secrets_custody.py`, gitleaks CI |
| Compose `Config.Env` | credentials enter a container only as Docker secrets, read through `*_FILE` variables or the entrypoint | `tests/test_compose_env_custody.py` |
| Skill packs | content only; the loader refuses changes by hash | gitleaks, sweep |
| Eval fixtures | authored, not captured from a live run | gitleaks, sweep |
| Traces | every tool output passes `dlp.gate(surface="output")` before it is recorded | `tests/test_dlp.py`, sweep of MLflow |
| Audit events | the `record` surface redacts PII and blocks a credential | `tests/test_dlp.py`, `tests/test_approval_route.py`, sweep |
| Approval console | arguments are gated on the `input` surface before `record_request`; the view escapes what the row holds | `tests/test_activities.py::test_a_secret_in_t1_arguments_denies_before_recording`, `tests/test_dlp.py::test_input_is_blocked_instead_of_rewritten` |
| Sandbox | no secret is mounted; only the read token is placed in the call environment | `tests/test_socket_proxy_live.py`, `issue-21-secrets.md` |

The live sweep for issue #132
(`tests/test_secret_surfaces_live.py`, `CITADEL_LIVE_TESTS=1`) reads the
provisioned values from the files without printing them and searches the source,
tests, eval fixtures, skill packs, docs, policy, migrations, the Postgres
audit/approval/tool tables and the MLflow database and artifacts. Result: no
value found on any surface (`docs/implementation-notes/issue-132-secrets.md`).

CI enforces the repository half on every push: the `gitleaks` job scans full
history with `.gitleaks.toml`. A planted PAT exits 1; `.env.example` with its
placeholders exits 0. Keep the two narrow allowlists empty of anything but the
synthetic DLP fixtures.
