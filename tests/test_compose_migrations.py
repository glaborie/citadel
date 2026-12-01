"""#402: migrations reach an existing database, not only a fresh volume.

`docker-entrypoint-initdb.d` runs once, when PGDATA is empty, so a migration
written after the volume was created never reached it: the local database was
missing `approval_requests.diff` from 0013 and the approval detail view answered
500 until `make migrate` was run by hand. `postgres-roles` (#392) already solved
the same problem for the service roles with a one-shot service; the schema now
gets the same treatment, and a service that needs the schema waits for it.

These are text gates: PyYAML is not a dependency of this repository.
"""

from __future__ import annotations

import re
from pathlib import Path

from tests.test_compose_bootstrap import _service_block

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "compose.yaml"
SCRIPT = ROOT / "docker" / "postgres" / "init" / "apply-migrations.sh"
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


def test_the_migrator_is_one_shot_and_holds_the_migrations() -> None:
    compose = COMPOSE.read_text(encoding="utf-8")
    block = _service_block(compose, "postgres-migrate")

    assert 'restart: "no"' in block, "the migrator must not linger between runs"
    assert "/docker-entrypoint-initdb.d/apply-migrations.sh" in block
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


def test_the_applier_is_idempotent_and_fails_loudly() -> None:
    script = SCRIPT.read_text(encoding="utf-8")

    assert "/migrations/*.sql" in script
    assert "ON_ERROR_STOP=1" in script, "a half-applied schema is worse than a loud failure"
    assert "PGPASSWORD_FILE" in script, "the sidecar has no local socket to trust"
    assert "no migrations found" in script, "an empty mount must not look like success"


def test_the_init_script_stopped_applying_migrations() -> None:
    """One path applies the schema. Two would drift the moment one changes."""
    init = INIT_ROLE.read_text(encoding="utf-8")

    assert "/migrations/" not in init, (
        "02-app-role.sh still applies migrations; postgres-migrate is the only writer (#402)"
    )
