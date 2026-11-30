"""The enforcing OpenFGA model id: read, held for its window, or unavailable."""

from __future__ import annotations

import json
from typing import Any

import pytest

from citadel.policy import version
from citadel.policy.version import (
    AUTHZ_MODEL_TTL_SECONDS,
    VersionUnavailable,
    authorization_model_id,
)

STORES = {"stores": [{"name": "citadel", "id": "01STORE"}]}
MODEL = {"authorization_models": [{"id": "01MODEL"}]}


class Page:
    def __init__(self, body: object) -> None:
        self._body = json.dumps(body).encode()

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> Page:
        return self

    def __exit__(self, *_: object) -> None:
        return None


class Opener:
    """A transport that answers from a script and remembers what it was asked."""

    def __init__(self, *bodies: object) -> None:
        self.pages = list(bodies)
        self.urls: list[str] = []
        self.headers: list[dict[str, str]] = []

    def __call__(self, request: Any, timeout: float = 0.0) -> Page:  # noqa: ANN401
        self.urls.append(request.full_url)
        self.headers.append(dict(request.header_items()))
        return Page(self.pages.pop(0))


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def monotonic(self) -> float:
        return self.now


@pytest.fixture(autouse=True)
def offline(monkeypatch: pytest.MonkeyPatch) -> None:
    """No test reaches the real OpenFGA, and no id survives a test."""
    monkeypatch.setattr(version, "_model_id", None)
    monkeypatch.setenv("OPENFGA_API_URL", "http://openfga:8080")
    monkeypatch.setenv("OPENFGA_STORE_NAME", "citadel")
    monkeypatch.delenv("OPENFGA_STORE_ID", raising=False)
    monkeypatch.setenv("CITADEL_OPENFGA_API_TOKEN", "test-token")


def test_the_enforcing_model_id_is_read_through_the_store() -> None:
    opener = Opener(STORES, MODEL)

    assert authorization_model_id(opener=opener) == "01MODEL"
    assert opener.urls == [
        "http://openfga:8080/stores?page_size=100",
        "http://openfga:8080/stores/01STORE/authorization-models?page_size=1",
    ]
    assert opener.headers[0]["Authorization"] == "Bearer test-token"


def test_an_explicit_store_id_skips_the_listing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENFGA_STORE_ID", "01STORE")
    opener = Opener(MODEL)

    assert authorization_model_id(opener=opener) == "01MODEL"
    assert opener.urls == ["http://openfga:8080/stores/01STORE/authorization-models?page_size=1"]


def test_the_id_is_held_for_the_stated_window(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = Clock()
    monkeypatch.setattr(version, "time", clock)
    opener = Opener(STORES, MODEL, STORES, MODEL)

    assert authorization_model_id(opener=opener) == "01MODEL"
    clock.now += AUTHZ_MODEL_TTL_SECONDS - 1
    assert authorization_model_id(opener=opener) == "01MODEL"
    assert len(opener.urls) == 2, "inside the window nothing is re-read"

    clock.now += 2
    assert authorization_model_id(opener=opener) == "01MODEL"
    assert len(opener.urls) == 4, "past the window the store is read again"


def test_a_transport_failure_is_unavailable() -> None:
    def opener(request: Any, timeout: float = 0.0) -> Page:  # noqa: ANN401
        raise OSError("connection refused")

    with pytest.raises(VersionUnavailable):
        authorization_model_id(opener=opener)


def test_a_store_that_is_not_there_is_unavailable() -> None:
    opener = Opener({"stores": [{"name": "other", "id": "01OTHER"}]})

    with pytest.raises(VersionUnavailable):
        authorization_model_id(opener=opener)


def test_no_enforcing_model_is_unavailable() -> None:
    opener = Opener(STORES, {"authorization_models": []})

    with pytest.raises(VersionUnavailable):
        authorization_model_id(opener=opener)


def test_an_answer_that_is_not_an_object_is_unavailable() -> None:
    opener = Opener(["not an object"])

    with pytest.raises(VersionUnavailable):
        authorization_model_id(opener=opener)
