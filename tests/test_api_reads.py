"""The read routes the console renders (#248): one gate, one whitelist, one page.

Every console view is now an authenticated API read, so these tests are what the
console's old per-view checks became: the role set is applied once, the ORDER BY
target is a key from `citadel.reads` or the default, and a tenant sees only its
own rows through RLS.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from citadel.api import app as api_module
from citadel.api.app import create_app
from citadel.identity import KeycloakVerifier
from citadel.reads import PAGE_LIMIT
from tests.conftest import AUDIENCE, ISSUER, StaticKeys, user_token

RUN = "11111111-1111-1111-1111-111111111111"
REQUEST = "22222222-2222-2222-2222-222222222222"


class Answer:
    def __init__(self, rows: list[Any]) -> None:
        self._rows = rows

    def fetchall(self) -> list[Any]:
        return self._rows

    def fetchone(self) -> Any:
        return self._rows[0] if self._rows else None


class FakeDB:
    """Answers by statement prefix and records what was asked, in order."""

    def __init__(self) -> None:
        self.statements: list[tuple[str, tuple[Any, ...]]] = []
        self.tenants: list[str] = []
        self.known = True
        self.runs = [(RUN, "lab-a", "user-alice", "docker", "T1", "created", "2026-01-01", True)]
        self.events = [(1, "policy.decision", "agent", "docker", {"run_id": RUN}, "now")]
        self.calls = [("restart_service", "executed", "now")]
        self.pending: list[tuple[Any, ...]] = [
            (
                REQUEST,
                RUN,
                "restart_service",
                "docker",
                "T1",
                "user-alice",
                "2026-01-01",
                [],
                "2026-01-01 00:05:00+00:00",
            )
        ]
        self.row: tuple[Any, ...] = (
            REQUEST,
            RUN,
            "restart_service",
            "docker",
            {"service": "checkout-api"},
            "T1",
            "policy.tier_requires_approval",
            "user-alice",
            "pending",
            "2026-01-01",
            [],
            None,
            None,
            "2026-01-01 00:05:00+00:00",
        )

    @contextmanager
    def connect(self, _dsn: str, tenant: str) -> Iterator[FakeDB]:
        self.tenants.append(tenant)
        yield self

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> Answer:
        statement = " ".join(sql.split())
        self.statements.append((statement, params))
        if statement.startswith("SELECT id, tenant_id, user_id"):
            return Answer(self.runs)
        if statement.startswith("SELECT 1 FROM runs"):
            return Answer([(1,)] if self.known else [])
        if statement.startswith("SELECT seq, event_type"):
            return Answer(self.events)
        if statement.startswith("SELECT tool, status, created_at"):
            return Answer(self.calls)
        if statement.startswith("SELECT id, run_id, tool, agent_id, tier"):
            return Answer(self.pending)
        if statement.startswith("SELECT id, run_id, tool, agent_id, arguments"):
            return Answer([self.row] if self.known else [])
        raise AssertionError(f"unexpected SQL: {statement}")

    def last(self) -> tuple[str, tuple[Any, ...]]:
        return self.statements[-1]


@pytest.fixture
def env(
    monkeypatch: pytest.MonkeyPatch, rsa_key: rsa.RSAPrivateKey
) -> tuple[TestClient, FakeDB, rsa.RSAPrivateKey]:
    db = FakeDB()
    monkeypatch.setattr(api_module, "tenant_connection", db.connect)
    verifier = KeycloakVerifier(ISSUER, AUDIENCE, StaticKeys(rsa_key.public_key()))
    client = TestClient(
        create_app(
            verifier=verifier,
            dsn="postgres://fake",
            private_key=Ed25519PrivateKey.generate(),
        )
    )
    return client, db, rsa_key


def _get(
    client: TestClient,
    key: rsa.RSAPrivateKey,
    path: str,
    roles: list[str] | None = None,
) -> Any:
    token = user_token(key, roles=roles if roles is not None else ["operator"])
    return client.get(path, headers={"Authorization": f"Bearer {token}"})


READS = ("/runs", f"/runs/{RUN}/events", "/approvals", f"/approvals/{REQUEST}", "/audit")


@pytest.mark.parametrize("path", READS)
def test_a_role_without_a_console_grant_is_refused(
    env: tuple[TestClient, FakeDB, rsa.RSAPrivateKey], path: str
) -> None:
    """One gate for every read: a token with no console role gets 403, not a row."""
    client, db, key = env
    response = _get(client, key, path, roles=[])
    assert response.status_code == 403
    assert db.statements == [], "the refusal happens before any read"


def test_the_sort_whitelist_is_the_only_thing_that_reaches_sql(
    env: tuple[TestClient, FakeDB, rsa.RSAPrivateKey],
) -> None:
    """Red team: a sort parameter is a key in a dict, never SQL text."""
    client, db, key = env
    response = _get(client, key, "/runs?sort=id%3B%20DROP%20TABLE%20runs&dir=asc")
    assert response.status_code == 200
    sql, params = db.last()
    assert sql.endswith("ORDER BY created_at ASC LIMIT %s")
    # The page cap is the last bound value, not text spliced into the query.
    assert params[-1] == PAGE_LIMIT
    assert "DROP" not in sql


@pytest.mark.parametrize(("sort", "column"), [("user", "user_id"), ("tier", "risk_tier")])
def test_a_known_sort_key_selects_its_column(
    env: tuple[TestClient, FakeDB, rsa.RSAPrivateKey], sort: str, column: str
) -> None:
    client, db, key = env
    assert _get(client, key, f"/runs?sort={sort}").status_code == 200
    sql, _ = db.last()
    assert f"ORDER BY {column} DESC LIMIT %s" in sql


def test_runs_filters_are_bound_parameters(
    env: tuple[TestClient, FakeDB, rsa.RSAPrivateKey],
) -> None:
    client, db, key = env
    assert _get(client, key, "/runs?user=alice&status=created").status_code == 200
    sql, params = db.last()
    assert "user_id ILIKE" in sql
    assert "%alice%" in params and "%created%" in params


def test_like_wildcards_in_filters_are_literal(
    env: tuple[TestClient, FakeDB, rsa.RSAPrivateKey],
) -> None:
    """#535: searching for `%` or `_` must not turn into a wildcard."""
    client, db, key = env

    assert _get(client, key, "/runs?user=a_b%25c").status_code == 200
    sql, params = db.last()
    assert "user_id ILIKE %s ESCAPE '\\'" in sql
    assert "%a\\_b\\%c%" in params

    assert _get(client, key, "/audit?q=a_b%25c").status_code == 200
    sql, params = db.last()
    assert "payload::text ILIKE %s ESCAPE '\\'" in sql
    assert "%a\\_b\\%c%" in params


def test_the_run_list_is_scoped_to_the_token_tenant(
    env: tuple[TestClient, FakeDB, rsa.RSAPrivateKey],
) -> None:
    client, db, key = env
    response = _get(client, key, "/runs")
    assert response.status_code == 200
    assert response.json()["tenant_id"] == "lab-a"
    assert db.tenants == ["lab-a"]
    assert response.json()["runs"][0]["created_at"] == "2026-01-01"
    assert response.json()["runs"][0]["planned"] is True


def test_another_tenants_run_events_are_404(
    env: tuple[TestClient, FakeDB, rsa.RSAPrivateKey],
) -> None:
    """RLS plus the existence check: a run outside the tenant is not a 500 or a leak."""
    client, db, key = env
    db.known = False
    response = _get(client, key, f"/runs/{RUN}/events")
    assert response.status_code == 404
    assert response.json()["detail"] == "run not found"


def test_a_non_uuid_is_a_404_not_a_500(
    env: tuple[TestClient, FakeDB, rsa.RSAPrivateKey],
) -> None:
    client, db, key = env
    assert _get(client, key, "/approvals/not-a-uuid").status_code == 404
    assert _get(client, key, "/runs/not-a-uuid/events").status_code == 404
    assert db.statements == []


def test_pending_approvals_serve_pending_only(
    env: tuple[TestClient, FakeDB, rsa.RSAPrivateKey],
) -> None:
    client, db, key = env
    assert _get(client, key, "/approvals?status=closed").status_code == 400

    response = _get(client, key, "/approvals?status=pending")
    assert response.status_code == 200
    sql, _ = db.last()
    assert "status = 'pending' AND expires_at > now()" in sql
    assert response.json()["approvals"][0]["id"] == REQUEST
    assert response.json()["approvals"][0]["expires_at"] == "2026-01-01 00:05:00+00:00"


def test_the_detail_view_carries_the_derived_status(
    env: tuple[TestClient, FakeDB, rsa.RSAPrivateKey],
) -> None:
    """#245: the API derives `expired`; the console only renders what it is told."""
    client, db, key = env
    db.row = (*db.row[:8], "expired", *db.row[9:])
    response = _get(client, key, f"/approvals/{REQUEST}")
    assert response.status_code == 200
    assert response.json()["status"] == "expired"
    assert "CASE WHEN status = 'pending'" in db.last()[0]


def test_audit_filters_and_sort_are_bound(
    env: tuple[TestClient, FakeDB, rsa.RSAPrivateKey],
) -> None:
    client, db, key = env
    response = _get(client, key, "/audit?event_type=policy.decision&q=requires&sort=event&dir=asc")
    assert response.status_code == 200
    sql, params = db.last()
    assert sql.endswith("ORDER BY event_type ASC LIMIT %s")
    assert params == (
        "policy.decision",
        "policy.decision",
        "",
        "%%",
        "requires",
        "%requires%",
        PAGE_LIMIT,
    )
    assert response.json()["events"][0]["actor_id"] == "docker"
