"""API authentication boundary. These paths must reject before touching the database."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from citadel.api.app import create_app
from citadel.identity import IdentityError, KeycloakVerifier
from tests.conftest import AUDIENCE, ISSUER, StaticKeys, user_token


@pytest.fixture
def client(rsa_key: rsa.RSAPrivateKey) -> TestClient:
    verifier = KeycloakVerifier(ISSUER, AUDIENCE, StaticKeys(rsa_key.public_key()))
    # No DSN: any request that reaches the database would raise, so a 2xx here
    # would mean an unauthenticated request got through.
    return TestClient(create_app(verifier=verifier))


def test_healthz_needs_no_token(client: TestClient) -> None:
    assert client.get("/healthz").status_code == 200


@pytest.mark.parametrize("path", ["/runs"])
def test_missing_token_is_rejected(client: TestClient, path: str) -> None:
    assert client.get(path).status_code == 401


def test_malformed_authorization_is_rejected(client: TestClient) -> None:
    assert client.get("/runs", headers={"Authorization": "Basic abc"}).status_code == 401


def test_token_without_tenant_is_rejected(client: TestClient, rsa_key: rsa.RSAPrivateKey) -> None:
    token = user_token(rsa_key, tenant=None)
    response = client.get("/runs", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 401
    # The provider's text is logged; the caller gets a constant (#305).
    assert response.json()["detail"] == "invalid bearer token"


def test_expired_token_is_rejected(client: TestClient, rsa_key: rsa.RSAPrivateKey) -> None:
    token = user_token(rsa_key, ttl=-10)
    assert client.get("/runs", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_forged_token_is_rejected(client: TestClient) -> None:
    attacker = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    token = user_token(attacker, tenant="lab-b")
    assert client.get("/runs", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_body_cannot_smuggle_a_tenant(client: TestClient, rsa_key: rsa.RSAPrivateKey) -> None:
    """Red team: tenant_id in the payload is rejected, not honoured."""
    token = user_token(rsa_key, tenant="lab-a")
    response = client.post(
        "/runs",
        json={"agent_id": "docker", "tenant_id": "lab-b"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 422


def test_one_jwks_client_per_api(
    rsa_key: rsa.RSAPrivateKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The env-built verifier is cached, so the JWKS is fetched once (#355)."""
    built: list[str] = []

    class Keys:
        """Stands in for PyJWKClient and counts its own construction."""

        def __init__(self, url: str, cache_keys: bool = True) -> None:
            built.append(url)

        def get_signing_key_from_jwt(self, token: str) -> Any:
            return SimpleNamespace(key=rsa_key.public_key())

    monkeypatch.setenv("KEYCLOAK_ISSUER", ISSUER)
    monkeypatch.setenv("KEYCLOAK_JWKS_URL", f"{ISSUER}/protocol/openid-connect/certs")
    monkeypatch.setattr(jwt, "PyJWKClient", Keys)
    # No verifier injected, so the app takes the environment path.
    client = TestClient(create_app())
    attacker = user_token(rsa.generate_private_key(public_exponent=65537, key_size=2048))

    for _ in range(3):
        response = client.get("/runs", headers={"Authorization": f"Bearer {attacker}"})
        # A forged signature is refused before any database work.
        assert response.status_code == 401

    assert len(built) == 1


def test_unconfigured_identity_is_an_error_not_a_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No issuer means IdentityError, never an anonymous principal."""
    monkeypatch.delenv("KEYCLOAK_ISSUER", raising=False)
    client = TestClient(create_app())

    with pytest.raises(IdentityError):
        client.get("/runs", headers={"Authorization": "Bearer token"})
