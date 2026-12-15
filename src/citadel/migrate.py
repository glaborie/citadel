"""Apply each migration exactly once, recorded in a ``schema_migrations`` ledger.

The ledger is what lets a migration stop having to be idempotent by convention: a
file that was recorded is never executed again, so a one-shot ``UPDATE`` backfill,
``ALTER TYPE`` or ``DROP COLUMN`` is safe to write (#404).

Two properties the ledger has to keep:

- **the file and its row commit together.** A crash mid-file rolls the whole
  transaction back, so a half-applied file is never marked done, and a recorded
  file is never re-run.
- **a recorded file is frozen.** If the bytes change, that is a different
  migration and it must get a new version; otherwise two databases with the same
  ledger would hold different schemas.

Bootstrapping: a fresh database and one created before the ledger both have no
rows, so the whole directory is applied once and recorded. That first pass is the
last time the directory has to be idempotent - every file up to 0014 is.
"""

from __future__ import annotations

import hashlib
import os
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

import psycopg

LEDGER: Final = "schema_migrations"
# Any constant works: the point is that two migrators queue instead of racing.
LOCK_KEY: Final = 404


class MigrationError(RuntimeError):
    """A migration cannot be applied safely; nothing from it is committed."""


@dataclass(frozen=True)
class Migration:
    version: str
    path: Path
    checksum: str


def discover(directory: Path) -> list[Migration]:
    """Every ``*.sql`` in the directory, in filename order, with its checksum."""
    paths = sorted(directory.glob("*.sql"))
    if not paths:
        raise MigrationError(f"no migrations in {directory}; refusing to report success")
    return [
        Migration(
            version=path.stem,
            path=path,
            checksum=hashlib.sha256(path.read_bytes()).hexdigest(),
        )
        for path in paths
    ]


def _is_pending(applied: Mapping[str, str], migration: Migration) -> bool:
    """True when the file has not run yet; refuses a file that changed under a row."""
    recorded = applied.get(migration.version)
    if recorded is None:
        return True
    if recorded != migration.checksum:
        raise MigrationError(
            f"{migration.version} changed after it was applied; "
            "write a new migration instead of editing this one"
        )
    return False


def plan(applied: Mapping[str, str], migrations: Sequence[Migration]) -> list[Migration]:
    """The migrations to apply, or a refusal explaining why none can be."""
    orphaned = sorted(set(applied) - {migration.version for migration in migrations})
    if orphaned:
        raise MigrationError(
            f"recorded in {LEDGER} but missing from the directory: {', '.join(orphaned)}"
        )
    return [migration for migration in migrations if _is_pending(applied, migration)]


def ensure_ledger(conn: psycopg.Connection[Any]) -> None:
    conn.execute(
        f"CREATE TABLE IF NOT EXISTS {LEDGER} ("
        "version text PRIMARY KEY, "
        "checksum text NOT NULL, "
        "applied_at timestamptz NOT NULL DEFAULT now()"
        ")"
    )
    conn.commit()


def applied_checksums(conn: psycopg.Connection[Any]) -> dict[str, str]:
    # nosemgrep: python.lang.security.audit.formatted-sql-query.formatted-sql-query, python.sqlalchemy.security.sqlalchemy-execute-raw-query.sqlalchemy-execute-raw-query  # noqa: E501
    rows = conn.execute(f"SELECT version, checksum FROM {LEDGER}").fetchall()  # nosec B608
    return {str(version): str(checksum) for version, checksum in rows}


def _recorded_checksum(conn: psycopg.Connection[Any], version: str) -> str | None:
    """What this database recorded for `version`, read inside the caller's lock.

    Bandit reads any f-string inside `execute` as injection (B608). `LEDGER` is a
    module constant and the version is a bound parameter; naming the check is what
    keeps a real finding on this line visible.
    """
    # nosemgrep: python.sqlalchemy.security.sqlalchemy-execute-raw-query.sqlalchemy-execute-raw-query  # noqa: E501
    row = conn.execute(
        f"SELECT checksum FROM {LEDGER} WHERE version = %s",  # nosec B608
        (version,),
    ).fetchone()
    return None if row is None else str(row[0])


def _record(conn: psycopg.Connection[Any], migration: Migration) -> None:
    """Run the file and mark it done. The caller's transaction covers both."""
    # One call, one transaction: psycopg sends a parameterless query and the
    # server runs every statement in the file, aborting them all on the first
    # error.
    conn.execute(migration.path.read_text(encoding="utf-8"))
    # nosemgrep: python.sqlalchemy.security.sqlalchemy-execute-raw-query.sqlalchemy-execute-raw-query  # noqa: E501
    conn.execute(
        f"INSERT INTO {LEDGER} (version, checksum) VALUES (%s, %s)",  # nosec B608
        (migration.version, migration.checksum),
    )


def _apply_locked(conn: psycopg.Connection[Any], migration: Migration) -> bool:
    """Apply inside the caller's transaction. False when another process got there first."""
    # Queue behind any other migrator, then look again: the row may have appeared
    # while this process was waiting for the lock.
    conn.execute("SELECT pg_advisory_xact_lock(%s)", (LOCK_KEY,))
    recorded = _recorded_checksum(conn, migration.version)
    if recorded is None:
        _record(conn, migration)
        return True
    if recorded != migration.checksum:
        raise MigrationError(
            f"{migration.version} was applied with different bytes by another "
            "process; the schema now depends on a file that changed"
        )
    return False


def _apply(conn: psycopg.Connection[Any], migration: Migration) -> bool:
    with conn.transaction():
        return _apply_locked(conn, migration)


def apply_pending(conn: psycopg.Connection[Any], pending: Sequence[Migration]) -> list[str]:
    """Apply each pending file in its own transaction, recorded in the same one."""
    return [migration.version for migration in pending if _apply(conn, migration)]


def _connect() -> psycopg.Connection[Any]:
    missing = [name for name in ("PGUSER", "PGDATABASE") if not os.environ.get(name)]
    if missing:
        raise MigrationError(f"missing environment: {', '.join(missing)}")
    password_file = os.environ.get("PGPASSWORD_FILE")
    if not password_file:
        raise MigrationError(
            "PGPASSWORD_FILE is not set; the migrator takes its password from a file"
        )
    return psycopg.connect(
        host=os.environ.get("PGHOST", "postgres"),
        port=int(os.environ.get("PGPORT", "5432")),
        user=os.environ["PGUSER"],
        dbname=os.environ["PGDATABASE"],
        password=Path(password_file).read_text(encoding="utf-8").strip(),
    )


def main(directory: Path | None = None) -> None:
    """Apply everything pending. Raises MigrationError instead of returning a code."""
    try:
        configured = directory or Path(os.environ.get("CITADEL_MIGRATIONS_DIR", "/migrations"))
        migrations = discover(configured)
        with _connect() as conn:
            ensure_ledger(conn)
            recorded = applied_checksums(conn)
            pending = plan(recorded, migrations)
            for migration in pending:
                print(f"applying {migration.version}")  # noqa: T201 - container log
            applied = apply_pending(conn, pending)
    except (OSError, psycopg.Error) as exc:
        raise MigrationError(str(exc)) from exc

    print(  # noqa: T201 - container log
        f"schema is current: {len(migrations)} recorded, {len(applied)} applied now"
    )


if __name__ == "__main__":
    try:
        main()
    except MigrationError as failure:
        print(f"migration failed: {failure}", file=sys.stderr)  # noqa: T201 - container log
        raise SystemExit(1) from failure
