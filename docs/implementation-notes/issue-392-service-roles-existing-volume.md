# Issue #392 — the service roles are reconciled on every start

**Decision:** a one-shot `postgres-roles` service runs
`docker/postgres/init/03-service-roles.sh` on every `make up`, and Keycloak,
Temporal and OpenFGA wait for it to exit 0. The script gained the second half of
the job: moving the `public`-schema objects of each service database from
`POSTGRES_USER` to that service's role. Nothing else about #354 changes — the
roles stay `LOGIN NOBYPASSRLS`, ownership replaces a grant, and the superuser
still reaches no long-running service except `postgres` itself.

## Why

`docker-entrypoint-initdb.d` runs only when `PGDATA` is empty. A volume created
before #354 therefore has no `keycloak`, `openfga` or `temporal` role at all, and
the three containers exited 1 on `password authentication failed for user ...
Temporal's auto-setup then reported `Unable to setup SQL schema`. CI and the
clean-clone check start from an empty volume, where the init scripts do run, so
no gate saw it.

Creating the role alone is not enough. On such a volume every object of those
databases belongs to the superuser, and `REASSIGN OWNED BY citadel TO temporal`
fails:

```
ERROR:  cannot reassign ownership of objects owned by role citadel
        because they are required by the database system
```

Postgres 16+ makes the database owner own `pg_catalog`, `information_schema` and
`pg_toast` inside it, so the superuser always owns system-required objects there.
Ownership has to move object by object, in `public`, and sequences that belong to
a column have to be skipped: they follow their table and cannot be moved alone.

## Verified on 2026-12-01

- **Migrated volume (the bug):** a scratch cluster with `keycloak`, `openfga`,
  `temporal`, `temporal_visibility` created and owned by `citadel`, tables in
  each and a standalone sequence. Before: 5/2/4/3 `public` relations owned by
  `citadel`, no role. After one sidecar run over TCP: all four databases owned by
  their role, every relation re-owned, exit 0. A second run is a no-op (exit 0),
  and the `keycloak` role could `INSERT` into its table and `CREATE TABLE`.
- **Fresh volume:** the real entrypoint ran `01`, `02`, `03` with the migration
  set; `keycloak` and `openfga` ended up owned by their roles,
  `temporal` carried `CREATEDB` and not `BYPASSRLS`, and the `keycloak` role
  could create a table. The `temporal`/`temporal_visibility` databases do not
  exist yet at that point, and the loop skips them.
- **Live stack:** the host volume that reproduced the failure came up with
  `temporal`, `keycloak` and `openfga` healthy after the same statements, with no
  data loss.

## Limits

- The bootstrap never writes a password onto an existing role, so rotating a
  per-service password stays the manual step in `docs/security/secrets.md`. Only
  a missing role gets one.
- The ownership walk covers tables, partitioned tables, views, materialized
  views, foreign tables and standalone sequences in `public`. None of the three
  services owns a routine or a type there today; a future one is not moved.
- `postgres-roles` is the only non-`postgres` service that logs in as the
  superuser, because creating a role needs one. `tests/test_compose_db_roles.py`
  allows it there and fails if it stops being one-shot.
