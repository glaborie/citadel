"""#404: a migration is applied exactly once, tracked in `schema_migrations`.

The interesting behaviour is not "the SQL ran". It is the three refusals and the
single execution: a recorded file is skipped, a changed file is rejected, a
recorded version with no file is rejected, and a file with a destructive
statement (which the current directory cannot have) runs once and never again.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, cast

import psycopg
import pytest

from citadel.migrate import (
    LEDGER,
    MigrationError,
    _connect,
    applied_checksums,
    apply_pending,
    discover,
    ensure_ledger,
    main,
    plan,
)

ROOT = Path(__file__).resolve().parents[1]
MIGRATIONS = ROOT / "migrations"


class FakeCursor:
    def __init__(self, rows: list[tuple[Any, ...]]) -> None:
        self._rows = rows

    def fetchone(self) -> tuple[Any, ...] | None:
        return self._rows[0] if self._rows else None

    def fetchall(self) -> list[tuple[Any, ...]]:
        return self._rows


class FakeConnection:
    """Records what a real connection would have done, in order."""

    def __init__(self, ledger: dict[str, str] | None = None) -> None:
        self.ledger = dict(ledger or {})
        self.executed: list[tuple[str, tuple[Any, ...] | None]] = []
        self.committed = 0
        self.rolled_back = 0

    def execute(self, sql: str, params: tuple[Any, ...] | None = None) -> FakeCursor:
        # A stored file is recognised by its leading comment; the ledger rows are
        # the only two other shapes this module issues.
        self.executed.append((sql, params))
        if sql.startswith("SELECT version, checksum"):
            return FakeCursor(sorted(self.ledger.items()))
        if sql.startswith("SELECT checksum FROM"):
            version = str(params[0]) if params else ""
            checksum = self.ledger.get(version)
            return FakeCursor([(checksum,)] if checksum else [])
        if sql.startswith(f"INSERT INTO {LEDGER}"):
            assert params is not None
            self.ledger[str(params[0])] = str(params[1])
        return FakeCursor([])

    def commit(self) -> None:
        self.committed += 1

    # `main` opens the connection as a context manager, which on a real psycopg
    # connection ends the transaction.
    def __enter__(self) -> FakeConnection:
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    @contextmanager
    def transaction(self) -> Iterator[None]:
        try:
            yield
        except Exception:
            self.rolled_back += 1
            raise


def fake(conn: FakeConnection) -> psycopg.Connection[Any]:
    return cast("psycopg.Connection[Any]", conn)


def write(directory: Path, name: str, body: str) -> Path:
    path = directory / name
    path.write_text(body, encoding="utf-8")
    return path


def test_discover_checksums_and_orders(tmp_path: Path) -> None:
    write(tmp_path, "0002_second.sql", "SELECT 2;")
    write(tmp_path, "0001_first.sql", "SELECT 1;")

    migrations = discover(tmp_path)

    assert [m.version for m in migrations] == ["0001_first", "0002_second"]
    assert migrations[0].checksum == hashlib.sha256(b"SELECT 1;").hexdigest()


def test_discover_refuses_an_empty_directory(tmp_path: Path) -> None:
    with pytest.raises(MigrationError, match="no migrations"):
        discover(tmp_path)


def test_plan_applies_new_files_and_skips_recorded_ones(tmp_path: Path) -> None:
    first = write(tmp_path, "0001_first.sql", "SELECT 1;")
    write(tmp_path, "0002_second.sql", "SELECT 2;")
    migrations = discover(tmp_path)
    recorded = {migrations[0].version: hashlib.sha256(first.read_bytes()).hexdigest()}

    assert [m.version for m in plan(recorded, migrations)] == ["0002_second"]


def test_plan_refuses_a_file_edited_after_it_was_applied(tmp_path: Path) -> None:
    write(tmp_path, "0001_first.sql", "SELECT 1;")
    migrations = discover(tmp_path)
    recorded = {"0001_first": "a-different-checksum"}

    with pytest.raises(MigrationError, match="changed after it was applied"):
        plan(recorded, migrations)


def test_plan_refuses_a_recorded_version_with_no_file(tmp_path: Path) -> None:
    write(tmp_path, "0001_first.sql", "SELECT 1;")

    with pytest.raises(MigrationError, match="missing from the directory"):
        plan({"0000_deleted": "abc"}, discover(tmp_path))


def test_the_real_directory_is_accepted_by_an_empty_and_a_full_ledger() -> None:
    migrations = discover(MIGRATIONS)

    # Not a count: a new migration must not have to touch this test. What matters
    # is that the real directory plans cleanly both ways.
    assert migrations, "the real migrations directory is empty"
    assert [m.version for m in migrations] == sorted(m.version for m in migrations)
    assert len(plan({}, migrations)) == len(migrations)
    assert plan({m.version: m.checksum for m in migrations}, migrations) == []


def test_the_audit_ledger_indexes_run_lookups() -> None:
    """Run timelines and the planned flag probe by tenant and payload run_id (#532)."""
    sql = "\n".join(path.read_text(encoding="utf-8") for path in sorted(MIGRATIONS.glob("*.sql")))

    assert "ON audit_events (tenant_id, (payload->>'run_id'), seq)" in sql


def test_apply_pending_runs_a_destructive_file_exactly_once(tmp_path: Path) -> None:
    """The point of the ledger: `DROP COLUMN` is fine, because it runs once."""
    write(tmp_path, "0001_drop.sql", "ALTER TABLE runs DROP COLUMN IF EXISTS user_id;")
    migrations = discover(tmp_path)
    conn = FakeConnection()

    assert apply_pending(fake(conn), migrations) == ["0001_drop"]
    assert [sql for sql, _ in conn.executed if sql.startswith("ALTER TABLE")] == [
        migrations[0].path.read_text(encoding="utf-8")
    ]
    assert conn.ledger == {"0001_drop": migrations[0].checksum}

    second = FakeConnection(conn.ledger)

    assert apply_pending(fake(second), plan(applied_checksums(fake(second)), migrations)) == []
    assert not [sql for sql, _ in second.executed if sql.startswith("ALTER TABLE")]


def test_apply_pending_skips_a_file_recorded_under_the_lock(tmp_path: Path) -> None:
    """Two migrators: the loser re-reads the ledger inside the lock and stands down."""
    write(tmp_path, "0001_drop.sql", "SELECT 1;")
    migrations = discover(tmp_path)
    conn = FakeConnection({migrations[0].version: migrations[0].checksum})

    assert apply_pending(fake(conn), migrations) == []
    assert not [sql for sql, _ in conn.executed if sql.startswith("SELECT 1;")]


def test_apply_pending_refuses_a_checksum_that_changed_under_the_lock(tmp_path: Path) -> None:
    write(tmp_path, "0001_drop.sql", "SELECT 1;")
    migrations = discover(tmp_path)
    conn = FakeConnection({migrations[0].version: "somebody-else"})

    with pytest.raises(MigrationError, match="applied with different bytes"):
        apply_pending(fake(conn), migrations)
    assert conn.rolled_back == 1


def test_ensure_ledger_creates_the_table_and_commits_it() -> None:
    """The table itself is DDL, so it is committed before anything is planned."""
    conn = FakeConnection()

    ensure_ledger(fake(conn))

    creates = [sql for sql, _ in conn.executed if sql.startswith("CREATE TABLE IF NOT EXISTS")]
    assert len(creates) == 1, creates
    assert LEDGER in creates[0]
    assert conn.committed == 1


def test_connect_refuses_a_partial_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PGUSER", raising=False)
    monkeypatch.setenv("PGDATABASE", "citadel")
    monkeypatch.setenv("PGPASSWORD_FILE", "/run/secrets/postgres")

    with pytest.raises(MigrationError, match="missing environment: PGUSER"):
        _connect()


def test_connect_refuses_to_take_the_password_from_the_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A password in the environment is in the container's argv neighbours and ps."""
    monkeypatch.setenv("PGUSER", "citadel")
    monkeypatch.setenv("PGDATABASE", "citadel")
    monkeypatch.delenv("PGPASSWORD_FILE", raising=False)

    with pytest.raises(MigrationError, match="PGPASSWORD_FILE is not set"):
        _connect()


def test_connect_reads_the_password_from_the_named_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    secret = write(tmp_path, "postgres-password", "from-the-file\n")
    captured: dict[str, Any] = {}
    sentinel = object()

    def record(**kwargs: Any) -> Any:
        captured.update(kwargs)
        return sentinel

    monkeypatch.setenv("PGUSER", "citadel")
    monkeypatch.setenv("PGDATABASE", "citadel")
    monkeypatch.setenv("PGPASSWORD_FILE", str(secret))
    monkeypatch.delenv("PGHOST", raising=False)
    monkeypatch.delenv("PGPORT", raising=False)
    monkeypatch.setattr(psycopg, "connect", record)

    assert _connect() is sentinel
    assert captured["host"] == "postgres"
    assert captured["port"] == 5432
    assert captured["user"] == "citadel"
    assert captured["dbname"] == "citadel"
    assert captured["password"] == "from-the-file", "the trailing newline is not part of it"


def test_main_applies_the_pending_files_and_reports_the_totals(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write(tmp_path, "0001_first.sql", "SELECT 1;")
    conn = FakeConnection()
    monkeypatch.setattr("citadel.migrate._connect", lambda: fake(conn))

    main(tmp_path)

    assert conn.ledger == {"0001_first": hashlib.sha256(b"SELECT 1;").hexdigest()}
    out = capsys.readouterr().out
    assert "applying 0001_first" in out
    assert "1 recorded, 1 applied now" in out


def test_main_fails_closed_when_the_database_cannot_be_reached(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    write(tmp_path, "0001_first.sql", "SELECT 1;")

    def refuse() -> Any:
        raise psycopg.OperationalError("no route to postgres")

    monkeypatch.setattr("citadel.migrate._connect", refuse)

    with pytest.raises(MigrationError, match="no route to postgres"):
        main(tmp_path)
