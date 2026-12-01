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
    """The acceptance gate: the superuser reaches every database on the server."""
    compose = COMPOSE.read_text(encoding="utf-8")
    superuser_refs = compose.count("${POSTGRES_USER}")

    assert superuser_refs, "no reference to POSTGRES_USER at all; this test is asleep"
    assert superuser_refs == _service_block(compose, "postgres").count("${POSTGRES_USER}"), (
        "a service other than `postgres` connects as ${POSTGRES_USER}; "
        "give it its own NOBYPASSRLS role (#354)"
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
    assert "ALTER DATABASE keycloak OWNER TO keycloak;" in script
    assert "ALTER DATABASE openfga OWNER TO openfga;" in script
    # Temporal's auto-setup creates its own two databases; CREATEDB is what that
    # needs, and it is not BYPASSRLS.
    assert "ALTER ROLE temporal CREATEDB;" in script


def test_the_pgpass_names_the_openfga_role() -> None:
    """pgx reads the password from .pgpass, so the role there is the one that logs in."""
    provision = PROVISION.read_text(encoding="utf-8")

    assert "'postgres:5432:openfga:openfga:%s\\n'" in provision
    for name in ("keycloak_db_password", "temporal_db_password", "openfga_db_password"):
        assert f"keep_or_generate {name} " in provision
