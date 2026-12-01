"""API authentication boundary. These paths must reject before touching the database."""

from __future__ import annotations

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from citadel.api.app import _verifier_from_env, create_app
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


def test_one_jwks_client_serves_many_authenticated_requests(
    monkeypatch: pytest.MonkeyPatch, rsa_key: rsa.RSAPrivateKey
) -> None:
    """#355: the key cache lives in the client, so unused builds refetch JWKS."""
    built: list[str] = []

    def counting(url: str, *, cache_keys: bool) -> StaticKeys:
        built.append(url)
        return StaticKeys(rsa_key.public_key())

    monkeypatch.setenv("KEYCLOAK_ISSUER", ISSUER)
    monkeypatch.setattr(jwt, "PyJWKClient", counting)
    _verifier_from_env.cache_clear()
    try:
        # No DSN: the handler fails after the token verified, so a 401 would mean
        # the request never reached the client built from the environment.
        client = TestClient(create_app(), raise_server_exceptions=False)
        headers = {"Authorization": f"Bearer {user_token(rsa_key, tenant='lab-a')}"}
        for _ in range(5):
            assert client.get("/runs", headers=headers).status_code != 401
    finally:
        _verifier_from_env.cache_clear()
    assert built == [f"{ISSUER}/protocol/openid-connect/certs"]


def test_unconfigured_identity_is_a_denial(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("KEYCLOAK_ISSUER", raising=False)
    _verifier_from_env.cache_clear()
    with pytest.raises(IdentityError):
        _verifier_from_env()
