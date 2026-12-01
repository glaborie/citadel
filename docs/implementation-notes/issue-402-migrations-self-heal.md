# #402 — migrations reach an existing database

## What drifted, and why

While verifying #248 the approval detail view answered 500: `approval_requests`
had no `diff` column, although `migrations/0013_approval_diff.sql` exists in the
tree and `diff_error` (its sibling, same file) was present. `make migrate` fixed
it.

The mechanism was not a bug in 0013. `docker/postgres/init/02-app-role.sh` applied
`/migrations/*.sql`, and Docker runs `docker-entrypoint-initdb.d` **only when
PGDATA is empty**. The `citadel` volume on this host was created before 0013 was
written, so 0013 never ran there; every later `make up` started the API against a
database missing the column. `diff_error` was present because 0013's own first
statement had been applied by a hand-run `make migrate` at some point — the two
columns of one file disagreeing is the fingerprint of a manual, partial fix.

`postgres-roles` had already hit the same wall for the service roles (#392) and
solved it with a one-shot service that re-runs the role script on every start.
The schema never got that treatment; `make migrate` was the only path, and nothing
in `make up` said it was needed.

## What changed

| Piece | Change |
| --- | --- |
| `docker/postgres/init/apply-migrations.sh` | New applier: every `migrations/*.sql` with `ON_ERROR_STOP=1`, refusing to report success on an empty mount. |
| `compose.yaml` — `postgres-migrate` | One-shot service, `restart: "no"`, ordered after `postgres` healthy and `postgres-roles` completed, on `internal`. |
| `compose.yaml` — `api`, five workers, `operator` | `depends_on: postgres-migrate: service_completed_successfully`, so a new column exists before the process that reads it starts. |
| `02-app-role.sh` | Stops applying migrations: one path writes the schema. |
| `make migrate` | Runs the same service (`docker compose run --rm postgres-migrate`) instead of a second hand-written loop. |

`postgres-migrate` connects as `${POSTGRES_USER}`, like `postgres-roles`: the DDL
and the `GRANT … TO citadel_app` in each migration belong to the schema owner, and
`citadel_app` is neither the database owner nor a superuser, so it cannot create
in `public` on Postgres 18. The credential is held for one script, not for the
life of a container; `tests/test_compose_db_roles.py` was extended to name both
one-shot services as the only superuser users.

## Verification (this host, live stack)

- `docker compose up postgres-migrate` → `14 migration(s) applied; schema is
  current`, exit 0. The 0014 run printed
  `column "expires_at" … already exists, skipping`, which is the idempotence the
  service relies on.
- **Resurrection proof:** `ALTER TABLE approval_requests DROP COLUMN diff` (the
  exact drift that broke the console) → column count `0`; `make migrate` (i.e.
  `docker compose run --rm postgres-migrate`) → `14 migration(s) applied`, exit 0
  → column count `1`. Repeated once more after the script edit, same result.
- `docker compose up -d --wait api worker-evals` started `postgres-roles` →
  `postgres-migrate` (exited 0) → `keycloak` → the two services, both healthy:
  the `depends_on` chain is what actually gates a start.
- Full `docker compose up -d --wait`: 24 healthy, unchanged from master's count.
- `make check`: 1304 passed / 53 skipped, mypy strict, 0 new smells.

## Remaining gap, recorded rather than fixed

The migrator applies migrations every start but keeps no `schema_migrations`
ledger, so it re-runs the whole directory (cheap: 14 files, sub-second) and a
migration that is not idempotent would fail loudly on the second start rather
than silently half-apply. A ledger is the natural upgrade if a migration ever
needs a destructive step (`DROP COLUMN`, backfill with a transaction). Today the
directory is idempotent by convention and this is enforced by review, not by
tooling.
