"""#354: no service but `postgres` logs in as the cluster superuser.

`POSTGRES_USER` is a superuser, and a superuser bypasses row-level security on
every database of the server — including `citadel`, whose tenant boundary is RLS
on `runs`, `approval_tokens` and the rest. Keycloak, Temporal and OpenFGA each
connect as their own LOGIN NOBYPASSRLS role instead, created by
`docker/postgres/init/03-service-roles.sh` exactly the way `citadel_app` is.

These are text gates: PyYAML is not a dependency of this repository.
"""

from __future__ import annotations

import re
from pathlib import Path

from tests.test_compose_bootstrap import _service_block

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "compose.yaml"
INIT = ROOT / "docker" / "postgres" / "init" / "03-service-roles.sh"
PROVISION = ROOT / "scripts" / "provision-secrets.sh"


def test_no_service_but_postgres_uses_the_superuser() -> None:
    """The acceptance gate: the superuser reaches every database on the server.

    Two exceptions, and they must stay exceptions: `postgres-roles` has to log in
    as the superuser, because creating a role and handing it a database is what a
    superuser is for; `postgres-migrate` has to as well, because DDL and the grants
    to `citadel_app` belong to the schema owner. Both are one-shot (#392, #402), so
    each holds that credential for the length of one script, not for the life of
    the container.
    """
    compose = COMPOSE.read_text(encoding="utf-8")
    superuser_refs = compose.count("${POSTGRES_USER}")
    allowed = sum(
        _service_block(compose, service).count("${POSTGRES_USER}")
        for service in ("postgres", "postgres-roles", "postgres-migrate")
    )

    assert superuser_refs, "no reference to POSTGRES_USER at all; this test is asleep"
    for one_shot in ("postgres-roles", "postgres-migrate"):
        assert 'restart: "no"' in _service_block(compose, one_shot), (
            f"{one_shot} holds the superuser credential; it must be one-shot"
        )
    assert superuser_refs == allowed, (
        "a service other than `postgres`, `postgres-roles` or `postgres-migrate` "
        "connects as ${POSTGRES_USER}; give it its own NOBYPASSRLS role (#354)"
    )


def test_each_data_service_has_its_own_role_and_secret() -> None:
    """Keycloak, Temporal and OpenFGA: own username, own password file, no superuser secret."""
    compose = COMPOSE.read_text(encoding="utf-8")
    expected = {
        "keycloak": ("KC_DB_USERNAME: keycloak", "keycloak_db_password"),
        "temporal": ("POSTGRES_USER: temporal", "temporal_db_password"),
        "openfga": ("postgres://openfga@", "openfga_pgpass"),
        "openfga-migrate": ("postgres://openfga@", "openfga_pgpass"),
    }

    for service, (marker, secret) in expected.items():
        block = _service_block(compose, service)
        assert marker in block, f"{service} does not log in as its own role"
        assert secret in block, f"{service} does not mount its own credential"
        assert "postgres_password" not in block, f"{service} still mounts the superuser secret"


def test_the_init_script_creates_restricted_roles() -> None:
    """Ownership of its own database, never BYPASSRLS, never SUPERUSER."""
    script = INIT.read_text(encoding="utf-8")

    for role in ("keycloak", "openfga", "temporal"):
        assert re.search(rf"CREATE ROLE {role} LOGIN NOBYPASSRLS", script), (
            f"{role} is not created as a NOBYPASSRLS role"
        )
    assert "SUPERUSER" not in script
    assert "GRANT ALL" not in script, "ownership moves objects; it does not re-grant them"
    # Temporal's auto-setup creates its own two databases; CREATEDB is what that
    # needs, and it is not BYPASSRLS.
    assert "ALTER ROLE temporal CREATEDB;" in script


def test_the_init_script_rotates_an_existing_role_password() -> None:
    """A volume outlives a checkout: `CREATE ROLE ... PASSWORD` only wins once.

    `provision-secrets.sh` generates a role password per checkout and keeps it,
    so a second checkout presents a password the role was never created with.
    Without an ALTER the server answers "password authentication failed" for the
    life of the volume, and the rebuild that follows looks like a broken image
    (#494).
    """
    script = INIT.read_text(encoding="utf-8")

    assert "ALTER ROLE %I LOGIN NOBYPASSRLS PASSWORD %L" in script, (
        "the ALTER is gone; a role keeps whatever password the volume was created with"
    )
    for role in ("keycloak", "openfga", "temporal"):
        assert f"('{role}', :'{role}_pw')" in script, f"{role} is not rotated"


def test_the_init_script_reconciles_a_volume_created_before_the_roles() -> None:
    """#392: on an existing volume the roles are absent and the objects belong to POSTGRES_USER.

    `REASSIGN OWNED` cannot fix it — POSTGRES_USER also owns `pg_catalog` there,
    and those are system-required objects — so every database the three services
    use has to be walked object by object.
    """
    script = INIT.read_text(encoding="utf-8")

    assert (
        "keycloak:keycloak openfga:openfga temporal:temporal temporal_visibility:temporal" in script
    ), "the ownership loop lost one of the four databases the services log in to"
    assert "ALTER DATABASE $db OWNER TO $role" in script
    assert "\\gexec" in script, "the per-object ALTERs are generated but never executed"
    # A sequence owned by a column belongs to its table; PostgreSQL refuses to
    # move it alone, and the loop would abort half-way through.
    assert "d.refobjid <> c.oid" in script
    # The sidecar has no socket of its own.
    assert "PGPASSWORD_FILE" in script


def test_the_role_bootstrap_runs_before_every_service_that_uses_a_role() -> None:
    """`make up` on a pre-#354 volume is the acceptance case: nobody may race the roles."""
    compose = COMPOSE.read_text(encoding="utf-8")
    bootstrap = _service_block(compose, "postgres-roles")

    assert "03-service-roles.sh" in bootstrap
    assert re.search(r"postgres:\n        condition: service_healthy", bootstrap), (
        "the role bootstrap must wait for the server to accept connections"
    )
    for service in ("keycloak", "temporal", "openfga-migrate"):
        block = _service_block(compose, service)
        assert "postgres-roles:\n        condition: service_completed_successfully" in block, (
            f"{service} can start before the roles exist and fails on password auth"
        )


def test_the_pgpass_names_the_openfga_role() -> None:
    """pgx reads the password from .pgpass, so the role there is the one that logs in."""
    provision = PROVISION.read_text(encoding="utf-8")

    assert "'postgres:5432:openfga:openfga:%s\\n'" in provision
    for name in ("keycloak_db_password", "temporal_db_password", "openfga_db_password"):
        assert f"keep_or_generate {name} " in provision
