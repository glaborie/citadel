"""Run creation records the provenance a trajectory needs."""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from contextlib import contextmanager
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from fastapi.testclient import TestClient

from citadel.api import app as api_app
from citadel.api.app import create_app
from citadel.contracts import (
    APPROVE_SIGNAL,
    ORCHESTRATOR_QUEUE,
    RUN_WORKFLOW,
    ApprovalDecision,
    RunInput,
)
from citadel.identity import KeycloakVerifier
from citadel.skills import load_pack
from tests.conftest import AUDIENCE, ISSUER, StaticKeys, user_token


class FakeConn:
    def __init__(self, statements: list[str]) -> None:
        self._statements = statements

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> None:
        self._statements.append(" ".join(sql.split()))


class FakeLedger:
    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []

    def append(self, **kwargs: Any) -> SimpleNamespace:
        self.events.append(kwargs)
        return SimpleNamespace(audit_id=f"audit-{len(self.events)}")


class FakeChecker:
    """The policy seam: what a subject may read, or the failure to say."""

    def __init__(self, documents: list[str] | None = None, error: Exception | None = None) -> None:
        self.documents = documents or []
        self.error = error

    def can_call(self, *, user: str, obj: str) -> bool:
        return True

    def can_approve(self, *, agent: str, obj: str) -> bool:
        return True

    def readable_documents(self, *, user: str) -> list[str]:
        if self.error is not None:
            raise self.error
        return self.documents


def _app(
    monkeypatch: pytest.MonkeyPatch,
    rsa_key: rsa.RSAPrivateKey,
    checker: FakeChecker,
) -> tuple[TestClient, FakeLedger, list[str]]:
    ledger = FakeLedger()
    statements: list[str] = []

    @contextmanager
    def connect(_dsn: str, _tenant: str) -> Iterator[FakeConn]:
        yield FakeConn(statements)

    monkeypatch.setattr(api_app, "tenant_connection", connect)
    monkeypatch.setattr(api_app, "AuditLedger", lambda _dsn: ledger)
    verifier = KeycloakVerifier(ISSUER, AUDIENCE, StaticKeys(rsa_key.public_key()))
    client = TestClient(
        create_app(
            verifier=verifier,
            dsn="unused",
            private_key=Ed25519PrivateKey.generate(),
            checker=checker,
        )
    )
    return client, ledger, statements


@pytest.fixture
def client(
    monkeypatch: pytest.MonkeyPatch, rsa_key: rsa.RSAPrivateKey
) -> tuple[TestClient, FakeLedger]:
    http, ledger, _ = _app(monkeypatch, rsa_key, FakeChecker())
    return http, ledger


# Read from disk: a pack bump is one edit in one place, not four lines in this file.
PACK = load_pack("docker").name


def _body() -> dict[str, Any]:
    return {
        "agent_id": "docker",
        "risk_tier": "T0",
        "prompt_pack_version": PACK,
        "model_alias": "auto/best-fast",
    }


def test_run_start_records_pinned_provenance(
    client: tuple[TestClient, FakeLedger], rsa_key: rsa.RSAPrivateKey
) -> None:
    http, ledger = client
    token = user_token(rsa_key, tenant="lab-a")

    response = http.post("/runs", json=_body(), headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == 201, response.text
    assert len(ledger.events) == 1
    event = ledger.events[0]
    assert event["event_type"] == "run.start"
    assert event["payload"]["prompt_pack_version"] == PACK
    assert event["payload"]["model_alias"] == "auto/best-fast"
    assert event["payload"]["run_id"] == response.json()["run_id"]
    assert "run_token" not in response.json()


def test_a_pack_version_the_deployment_does_not_have_is_rejected(
    client: tuple[TestClient, FakeLedger], rsa_key: rsa.RSAPrivateKey
) -> None:
    http, ledger = client
    token = user_token(rsa_key, tenant="lab-a")
    body = _body()
    body["prompt_pack_version"] = "docker-9.9.9"

    response = http.post("/runs", json=body, headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == 400
    assert PACK in response.json()["detail"]
    assert ledger.events == []


def test_an_agent_without_a_skill_pack_cannot_start_a_run(
    client: tuple[TestClient, FakeLedger], rsa_key: rsa.RSAPrivateKey
) -> None:
    http, ledger = client
    token = user_token(rsa_key, tenant="lab-a")
    body = _body()
    body["agent_id"] = "nobody"

    response = http.post("/runs", json=body, headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == 400
    assert "no skill pack" in response.json()["detail"]
    assert ledger.events == []


def test_a_task_submits_the_workflow_and_keeps_the_text_out_of_the_ledger(
    client: tuple[TestClient, FakeLedger],
    rsa_key: rsa.RSAPrivateKey,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    http, ledger = client
    token = user_token(rsa_key, tenant="lab-a")
    submitted: list[Any] = []

    async def fake_start(_app: Any, item: Any) -> None:
        submitted.append(item)

    monkeypatch.setattr(api_app, "start_run", fake_start)
    body = _body() | {"task": "which containers are running?"}

    response = http.post("/runs", json=body, headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == 201, response.text
    assert len(submitted) == 1
    assert submitted[0].task == "which containers are running?"
    assert submitted[0].agent_id == "docker"
    assert submitted[0].prompt_pack_version == PACK
    assert submitted[0].run_id == response.json()["run_id"]
    assert submitted[0].entitlements == ["tenant:lab-a"], (
        "a run is submitted with its ACL tags; Keycloak roles are not an ACL (ADR-030)"
    )
    payload = ledger.events[0]["payload"]
    assert payload["task_chars"] == len("which containers are running?")
    assert len(payload["task_sha256"]) == 64
    assert "which containers" not in str(payload)


def test_a_workflow_that_does_not_start_is_not_reported_as_started(
    client: tuple[TestClient, FakeLedger],
    rsa_key: rsa.RSAPrivateKey,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    http, ledger = client
    token = user_token(rsa_key, tenant="lab-a")

    async def failing_start(_app: Any, item: Any) -> None:
        raise RuntimeError("temporal is down")

    monkeypatch.setattr(api_app, "start_run", failing_start)
    body = _body() | {"task": "which containers are running?"}

    response = http.post("/runs", json=body, headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == 503
    assert "was recorded but its workflow did not start" in response.json()["detail"]
    # The transport's own text is logged, never echoed to the caller (#305).
    assert "temporal is down" not in response.json()["detail"]
    assert [event["event_type"] for event in ledger.events] == ["run.start", "run.end"]
    assert ledger.events[1]["payload"]["safety_flags"] == ["workflow_not_started"]


def test_a_run_carries_the_documents_the_subject_may_read(
    monkeypatch: pytest.MonkeyPatch, rsa_key: rsa.RSAPrivateKey
) -> None:
    """The policy store decides the evidence set, and the cache partitions on it."""
    submitted: list[Any] = []

    async def fake_start(_app: Any, item: Any) -> None:
        submitted.append(item)

    http, _, _ = _app(monkeypatch, rsa_key, FakeChecker(documents=["fs:runbooks/x.md"]))
    monkeypatch.setattr(api_app, "start_run", fake_start)
    token = user_token(rsa_key, tenant="lab-a")

    response = http.post(
        "/runs",
        json=_body() | {"task": "what does the runbook say?"},
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 201, response.text
    assert submitted[0].entitlements == ["doc:fs:runbooks/x.md", "tenant:lab-a"], (
        "the run's frozen set carries the tenant and every document grant"
    )


def test_a_policy_failure_refuses_the_run_before_anything_is_claimed(
    monkeypatch: pytest.MonkeyPatch, rsa_key: rsa.RSAPrivateKey
) -> None:
    """Red team: a policy read that fails must not leave a run behind (#358)."""
    from citadel.policy import PolicyError

    http, ledger, statements = _app(
        monkeypatch, rsa_key, FakeChecker(error=PolicyError("openfga down"))
    )
    token = user_token(rsa_key, tenant="lab-a")

    response = http.post(
        "/runs",
        json=_body() | {"task": "what does the runbook say?"},
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 503
    assert "entitlements could not be resolved" in response.json()["detail"]
    assert statements == [], "no run row may be written when the ACL tags are unknown"
    assert ledger.events == [], "no run.start event behind a run that does not exist"


def test_a_body_cannot_widen_scopes_or_name_an_unranked_tier(
    client: tuple[TestClient, FakeLedger], rsa_key: rsa.RSAPrivateKey
) -> None:
    """Red team: the run carries roles, not a claimed scope list (#305)."""
    http, ledger = client
    headers = {"Authorization": f"Bearer {user_token(rsa_key, tenant='lab-a')}"}

    scoped = http.post("/runs", json=_body() | {"scopes": ["force_push"]}, headers=headers)
    assert scoped.status_code == 422

    tier = http.post("/runs", json=_body() | {"risk_tier": "T9"}, headers=headers)
    assert tier.status_code == 422
    assert ledger.events == []


def test_a_run_without_a_task_is_recorded_only(
    client: tuple[TestClient, FakeLedger],
    rsa_key: rsa.RSAPrivateKey,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    http, _ledger = client
    token = user_token(rsa_key, tenant="lab-a")

    async def unexpected(_app: Any, item: Any) -> None:
        raise AssertionError("a run without a task must not submit a workflow")

    monkeypatch.setattr(api_app, "start_run", unexpected)

    response = http.post("/runs", json=_body(), headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == 201, response.text


def test_unpinned_provenance_is_rejected(
    client: tuple[TestClient, FakeLedger], rsa_key: rsa.RSAPrivateKey
) -> None:
    http, ledger = client
    token = user_token(rsa_key, tenant="lab-a")
    body = _body()
    del body["model_alias"]

    response = http.post("/runs", json=body, headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == 422
    assert ledger.events == []


class _FakeTemporal:
    """Records what the API asks of Temporal; the transport is not under test."""

    def __init__(self) -> None:
        self.started: list[tuple[str, Any, str, str]] = []
        self.signalled: list[tuple[str, str, Any]] = []

    async def start_workflow(
        self, name: str, item: Any, *, id: str, task_queue: str
    ) -> None:
        self.started.append((name, item, id, task_queue))

    def get_workflow_handle(self, workflow_id: str) -> _FakeHandle:
        return _FakeHandle(self, workflow_id)


class _FakeHandle:
    def __init__(self, client: _FakeTemporal, workflow_id: str) -> None:
        self._client = client
        self._workflow_id = workflow_id

    async def signal(self, name: str, decision: Any) -> None:
        self._client.signalled.append((self._workflow_id, name, decision))


def test_the_api_holds_one_connection_and_uses_the_registered_names() -> None:
    """#248: one client per app, named workflows and signals, no class imports.

    Both routes used to connect per request and pass `RunWorkflow.run` /
    `SpecialistWorkflow.approve`; that is what made ingress import the worker
    stack.
    """
    client = _FakeTemporal()
    app = FastAPI()
    app.state.temporal = client
    item = RunInput(
        run_id="11111111-1111-1111-1111-111111111111",
        tenant_id="lab-a",
        user_id="alice",
        agent_id="docker",
        tool="",
        task="which containers are running?",
    )
    decision = ApprovalDecision(approved=True, approver="carol", reason="fine")

    asyncio.run(api_app.start_run(app, item))
    asyncio.run(api_app.signal_decision(app, "run-1-0-restart_service", decision))

    assert app.state.temporal is client, "a second request must reuse the connection"
    assert client.started == [(RUN_WORKFLOW, item, f"run-{item.run_id}", ORCHESTRATOR_QUEUE)]
    assert client.signalled == [("run-1-0-restart_service", APPROVE_SIGNAL, decision)]
