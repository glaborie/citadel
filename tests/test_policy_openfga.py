"""The OpenFGA adapter: two checks, the store lookup and the one header.

`policy/authorize.py` is the chokepoint and is tested on its own; this is the SDK
seam under it. Every branch that can raise here has to deny rather than answer, so
a transport error is the case that gets the most attention.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from citadel.policy import PolicyError, openfga


class Check:
    """The one SDK call the checker makes, without OpenFGA."""

    def __init__(self, allowed: bool = True, error: Exception | None = None) -> None:
        self.allowed = allowed
        self.error = error
        self.request: Any = None

    def check(self, request: Any) -> SimpleNamespace:
        self.request = request
        if self.error is not None:
            raise self.error
        return SimpleNamespace(allowed=self.allowed)


def test_can_call_asks_the_can_call_relation() -> None:
    client = Check()
    checker = openfga.OpenFgaChecker(client)  # type: ignore[arg-type]

    assert checker.can_call(user="agent:lab-a/docker", obj="tool:lab-a/restart_service") is True
    assert (client.request.relation, client.request.object) == (
        "can_call",
        "tool:lab-a/restart_service",
    )
    assert client.request.user == "agent:lab-a/docker", (
        "the caller names the subject, not this layer"
    )


def test_can_approve_asks_the_can_approve_relation() -> None:
    client = Check()
    checker = openfga.OpenFgaChecker(client)  # type: ignore[arg-type]

    checker.can_approve(agent="user:sub-a", obj="tool:lab-a/restart_service")

    assert (client.request.user, client.request.relation) == (
        "user:sub-a",
        "can_approve",
    )


def test_a_denied_check_is_false_not_an_error() -> None:
    checker = openfga.OpenFgaChecker(Check(allowed=False))  # type: ignore[arg-type]

    assert checker.can_call(user="agent:lab-a/docker", obj="tool:lab-a/restart_service") is False


def test_a_check_that_cannot_be_answered_raises() -> None:
    """Fail closed: a transport error must not read as an allow, and `False` would
    hide a broken policy server behind ordinary denials."""
    checker = openfga.OpenFgaChecker(Check(error=RuntimeError("down")))  # type: ignore[arg-type]

    with pytest.raises(PolicyError, match="openfga check failed: down"):
        checker.can_call(user="agent:lab-a/docker", obj="tool:lab-a/restart_service")


class Stores:
    def __init__(self, *names: str | None, error: Exception | None = None) -> None:
        self.stores = [SimpleNamespace(name=name, id=f"id-{name}") for name in names]
        self.error = error

    def list_stores(self, *_args: Any, **_kwargs: Any) -> SimpleNamespace:
        if self.error is not None:
            raise self.error
        return SimpleNamespace(stores=self.stores)


def test_the_store_is_found_by_name(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(openfga, "OpenFgaClient", lambda _config: Stores("other", "citadel"))

    assert openfga.resolve_store_id("http://openfga:8080", "citadel") == "id-citadel"


def test_a_missing_store_names_the_repair(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(openfga, "OpenFgaClient", lambda _config: Stores("other"))

    with pytest.raises(PolicyError, match="run the policy bootstrap"):
        openfga.resolve_store_id("http://openfga:8080", "citadel")


def test_a_store_listing_that_fails_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        openfga, "OpenFgaClient", lambda _config: Stores(error=RuntimeError("refused"))
    )

    with pytest.raises(PolicyError, match="cannot list openfga stores: refused"):
        openfga.resolve_store_id("http://openfga:8080", "citadel")


def test_the_checker_is_bound_to_the_resolved_store(monkeypatch: pytest.MonkeyPatch) -> None:
    """A checker built against no store would ask the default one, which holds nothing."""
    configurations: list[Any] = []
    monkeypatch.setattr(openfga, "auth_headers", dict)
    monkeypatch.setattr(openfga, "resolve_store_id", lambda *_args: "store-from-name")
    def client(config: Any) -> Check:
        configurations.append(config)
        return Check()

    monkeypatch.setattr(openfga, "OpenFgaClient", client)

    checker = openfga.build_checker("http://openfga:8080", "citadel")

    assert isinstance(checker, openfga.OpenFgaChecker)
    assert configurations[0].store_id == "store-from-name"
    assert configurations[0].api_url == "http://openfga:8080"
