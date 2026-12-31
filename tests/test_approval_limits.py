"""Approval decisions are budgeted and their fields are bounded (#304).

The budget is charged after authentication and before the handler, so a refused
request never reaches the ledger, the detector or a workflow signal. The field
caps are enforced while the body is parsed, which is earlier still.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any
from unittest import mock

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from citadel import approval_requests, dlp
from citadel.api import app as api_module
from citadel.api.app import create_app
from citadel.identity import KeycloakVerifier
from citadel.limits import MAX_ARGUMENTS_BYTES, MAX_REASON_CHARS
from tests.conftest import AUDIENCE, ISSUER, AnalyzerResponse, StaticKeys, user_token
from tests.redteam.support import REQUEST_ID, FakeDB

ARGS = {"service": "checkout-api"}
SECOND_REQUEST = "22222222-2222-2222-2222-222222222222"


def _add_second_row(db: FakeDB) -> None:
    """A second pending call, so a test can make two real decisions."""
    db.pending[SECOND_REQUEST] = (
        "run-1",
        "restart_service",
        [],
        "run-run-1-1-restart_service",
        "pending",
        240.0,
    )


def _payload(**overrides: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "request_id": REQUEST_ID,
        "run_id": "run-1",
        "tool": "restart_service",
        "agent_id": "docker",
        "arguments": ARGS,
        "approved": True,
        "reason": "looks fine",
    }
    body.update(overrides)
    return body


@pytest.fixture
def env(
    monkeypatch: pytest.MonkeyPatch,
    rsa_key: rsa.RSAPrivateKey,
    analyzer: dict[str, list[dict[str, Any]]],
) -> tuple[TestClient, list[dict[str, Any]], str, FakeDB]:
    db = FakeDB()
    events: list[dict[str, Any]] = []

    def append(**kwargs: Any) -> SimpleNamespace:
        events.append(kwargs)
        return SimpleNamespace(audit_id=f"audit-{len(events)}")

    monkeypatch.setattr(api_module, "tenant_connection", db.connect)
    monkeypatch.setattr(approval_requests, "tenant_connection", db.connect)
    monkeypatch.setattr(api_module, "AuditLedger", lambda _dsn: SimpleNamespace(append=append))
    # Two decisions: enough to prove the allow half, small enough that the
    # third request is the one the deny half needs.
    monkeypatch.setenv("CITADEL_APPROVALS_PER_MINUTE", "2")
    verifier = KeycloakVerifier(ISSUER, AUDIENCE, StaticKeys(rsa_key.public_key()))
    client = TestClient(
        create_app(
            verifier=verifier,
            dsn="postgres://fake",
            private_key=Ed25519PrivateKey.generate(),
        )
    )
    return client, events, user_token(rsa_key, roles=["approver"], sub="carol"), db


async def _no_signal(_app: Any, _workflow_id: str, _decision: Any) -> None:
    """The signal needs a live Temporal; the route logic under test does not."""
    return None


def _decide(client: TestClient, token: str, **overrides: Any) -> Any:
    return client.post(
        "/approvals",
        json=_payload(**overrides),
        headers={"Authorization": f"Bearer {token}"},
    )


def test_the_allowance_is_spent_then_refused_with_retry_after(
    env: tuple[TestClient, list[dict[str, Any]], str, FakeDB],
) -> None:
    client, events, token, db = env
    _add_second_row(db)
    with mock.patch("citadel.api.app.signal_decision", new=_no_signal):
        assert _decide(client, token).status_code == 200
        assert _decide(client, token, request_id=SECOND_REQUEST).status_code == 200
        refused = _decide(client, token, request_id="33333333-3333-3333-3333-333333333333")

    assert refused.status_code == 429
    assert int(refused.headers["Retry-After"]) >= 1
    # A refusal is counted, not written: the limiter must not create the work
    # it exists to stop.
    assert [event["event_type"] for event in events] == [
        "approval.decision",
        "approval.decision",
    ]


def test_an_unauthenticated_decision_does_not_consume_a_budget(
    env: tuple[TestClient, list[dict[str, Any]], str, FakeDB],
) -> None:
    """Otherwise anyone could drain an approver's allowance without a token."""
    client, _events, token, db = env
    _add_second_row(db)
    for _ in range(3):
        assert client.post("/approvals", json=_payload()).status_code == 401

    with mock.patch("citadel.api.app.signal_decision", new=_no_signal):
        assert _decide(client, token).status_code == 200
        assert _decide(client, token, request_id=SECOND_REQUEST).status_code == 200


def test_an_oversize_reason_is_refused_before_dlp_or_the_ledger(
    monkeypatch: pytest.MonkeyPatch,
    env: tuple[TestClient, list[dict[str, Any]], str, FakeDB],
) -> None:
    client, events, token, _db = env
    seen: list[str] = []

    def counting(request: Any, timeout: Any = None) -> AnalyzerResponse:
        seen.append(json.loads(request.data)["text"])
        return AnalyzerResponse([])

    monkeypatch.setattr(dlp, "urlopen", counting)

    response = _decide(client, token, reason="x" * (MAX_REASON_CHARS + 1))

    assert response.status_code == 422
    assert seen == [], "the detector must not read an oversize field"
    assert events == []


def test_oversize_arguments_are_refused_before_dlp_or_the_ledger(
    monkeypatch: pytest.MonkeyPatch,
    env: tuple[TestClient, list[dict[str, Any]], str, FakeDB],
) -> None:
    client, events, token, _db = env
    seen: list[str] = []

    def counting(request: Any, timeout: Any = None) -> AnalyzerResponse:
        seen.append(json.loads(request.data)["text"])
        return AnalyzerResponse([])

    monkeypatch.setattr(dlp, "urlopen", counting)

    response = _decide(client, token, arguments={"body": "x" * MAX_ARGUMENTS_BYTES})

    assert response.status_code == 422
    assert seen == []
    assert events == []
