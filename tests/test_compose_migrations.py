"""#402: migrations reach an existing database, not only a fresh volume.

`docker-entrypoint-initdb.d` runs once, when PGDATA is empty, so a migration
written after the volume was created never reached it: the local database was
missing `approval_requests.diff` from 0013 and the approval detail view answered
500 until `make migrate` was run by hand. `postgres-roles` (#392) already solved
the same problem for the service roles with a one-shot service; the schema now
gets the same treatment (#402), and the one-shot records what it applied so a
migration runs exactly once instead of having to be idempotent (#404).

These are text gates: PyYAML is not a dependency of this repository.
"""

from __future__ import annotations

import re
from pathlib import Path

from tests.test_compose_bootstrap import _service_block

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "compose.yaml"
SCRIPT = ROOT / "docker" / "postgres" / "init" / "apply-migrations.sh"
MODULE = ROOT / "src" / "citadel" / "migrate.py"
INIT_ROLE = ROOT / "docker" / "postgres" / "init" / "02-app-role.sh"

# Services that hold `db_dsn`: each one reads or writes the schema, so each one
# must wait for the migration to finish rather than race it.
DB_CONSUMERS = (
    "api",
    "worker-orchestrator",
    "worker-docker",
    "worker-github",
    "worker-researcher",
    "worker-evals",
    "operator",
)


def test_the_migrator_is_one_shot_and_runs_the_ledger() -> None:
    compose = COMPOSE.read_text(encoding="utf-8")
    block = _service_block(compose, "postgres-migrate")

    assert 'restart: "no"' in block, "the migrator must not linger between runs"
    assert 'command: ["python", "-m", "citadel.migrate"]' in block, (
        "the ledger is the Python module pytest covers (#404); a shell applier has no tests"
    )
    assert "PGPASSWORD_FILE: /run/secrets/postgres_password" in block, (
        "the superuser password must come from a file, never from the environment"
    )
    assert "./migrations:/migrations:ro" in block, "it cannot apply what it cannot see"
    assert "postgres-roles" in block, "the roles have to exist before the schema"


def test_every_service_that_uses_the_database_waits_for_the_migrator() -> None:
    compose = COMPOSE.read_text(encoding="utf-8")
    for service in DB_CONSUMERS:
        block = _service_block(compose, service)
        assert "postgres-migrate" in block, (
            f"{service} reads the schema but does not depend on postgres-migrate; "
            "a new column would be missing when it starts (#402)"
        )
        assert re.search(
            r"postgres-migrate:\s*\n\s+condition: service_completed_successfully", block
        ), f"{service} must wait for the migrator to finish, not just start"


def test_no_service_applies_migrations_from_a_shell_script() -> None:
    """One path writes the schema, and it is the one with unit tests."""
    compose = COMPOSE.read_text(encoding="utf-8")

    assert MODULE.exists(), "the ledger module is the writer; it has to be there"
    assert "apply-migrations.sh" not in compose
    assert not SCRIPT.exists(), (
        "the shell applier is back; the ledger in citadel.migrate is the only writer (#404)"
    )


def test_the_init_script_stopped_applying_migrations() -> None:
    """One path applies the schema. Two would drift the moment one changes."""
    init = INIT_ROLE.read_text(encoding="utf-8")

    assert "/migrations/" not in init, (
        "02-app-role.sh still applies migrations; postgres-migrate is the only writer (#402)"
    )
