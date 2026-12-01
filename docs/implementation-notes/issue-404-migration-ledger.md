# #404 — a `schema_migrations` ledger

## Problem

#402 made `postgres-migrate` apply the whole `migrations/` directory on every
start. That worked because every file is written to be idempotent (`CREATE TABLE
IF NOT EXISTS`, `DROP POLICY IF EXISTS` before `CREATE POLICY`), a convention
enforced only by review. The first migration needing `DROP COLUMN`, `ALTER TYPE`
or a one-shot backfill would either fail on every start forever or silently repeat
work, and nothing in the tree would have caught that before a container restart.

## The ledger

`src/citadel/migrate.py`, run by the one-shot `postgres-migrate` service as
`python -m citadel.migrate` in the app image (so `pytest` covers it, unlike the
shell applier it replaces).

`CREATE TABLE schema_migrations (version text PRIMARY KEY, checksum text NOT NULL,
applied_at timestamptz NOT NULL DEFAULT now())`, where `version` is the filename
stem and `checksum` is the SHA-256 of the bytes.

Each pending file runs in its own transaction that first takes
`pg_advisory_xact_lock(404)`, re-reads the row under the lock, then executes the
file and inserts the row — so the file and its record commit together. A crash
mid-file rolls back both: a half-applied migration is never marked done, and a
recorded one is never re-run.

Three refusals, each with a message that says what to do instead:

| Condition | Message |
| --- | --- |
| recorded checksum ≠ file checksum | `0015_x changed after it was applied; write a new migration instead of editing this one` |
| recorded version has no file | `recorded in schema_migrations but missing from the directory: 0001_…` |
| two processes, second sees different bytes under the lock | `… was applied with different bytes by another process` |

## Bootstrapping

A fresh database and one created before the ledger both start with no rows, so
the whole directory is applied once and recorded. That pass is the last time the
directory has to be idempotent; every file up to 0014 already is. From 0015 on, a
migration may be destructive, because it runs exactly once.

## Live measurements (this host)

- Existing database, empty ledger: `14 migration(s) recorded, 14 applied now`,
  exit 0 — the bootstrap pass.
- Immediately re-run: `14 migration(s) recorded, 0 applied now`, exit 0.
- **Non-idempotent proof.** A copy of `migrations/` plus
  `0015_probe.sql` = `CREATE TABLE migration_probe (id int);` under
  `CITADEL_MIGRATIONS_DIR`: first run `1 applied now`, second run `0 applied now`
  — `CREATE TABLE` would have raised `42P07` on a re-run without the ledger.
- **Drift refusal.** Changing the probe's bytes and re-running:
  `migration failed: 0015_probe changed after it was applied`, exit 1, nothing
  touched.
- **Orphan refusal.** Pointing the migrator at a directory missing the 14 real
  files: `recorded in schema_migrations but missing from the directory: 0001_…`,
  exit 1 — which is also why a probe has to be a copy of the real directory, not
  a directory of its own.
- Probe removed afterwards (`DROP TABLE`, ledger row deleted): ledger back to 14
  rows, no stray run containers.
- `make check`: see the PR. Tests: `tests/test_migrate.py` (discover, plan, the
  three refusals, single execution, skip under the lock) and
  `tests/test_compose_migrations.py` (the service runs the module, mounts the
  directory, every schema consumer waits for it).

## Recorded, not fixed

- No `--check` / dry-run mode: `plan()` is pure and could back one, but nothing
  in CI asks for it yet.
- No down migrations. Rolling back is a new forward migration; the ledger has no
  `reverted_at` and nothing pretends otherwise.
- The advisory lock serialises migrators; it does not stop a *running* API from
  querying during a migration. That is what the `depends_on: … service_completed_
  successfully` ordering gives at start time, and nothing more.
