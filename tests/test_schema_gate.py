"""Every Citadel FastAPI app closes its schema endpoints by default (#233).

The API got this gate in #220; the console, fetcher, operator and tool runner
kept FastAPI's defaults, so each answered /docs, /redoc and /openapi.json before
any authentication ran. Here the default is the deny test, the flag is the allow
test where one exists, and a structural test fails on a new app that keeps the
defaults.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import citadel
from citadel.env import schema_endpoints
from citadel.operator.app import app as operator_app
from citadel.research.service import app as fetcher_app
from citadel.tools.runner import app as runner_app
from citadel.ui.app import create_app

SCHEMA_PATHS = ("/docs", "/redoc", "/openapi.json")

# Services whose callers are containers. They are built with `opt_in=False`, so
# no environment value may open them.
INTERNAL = {"fetcher": fetcher_app, "operator": operator_app, "tool-runner": runner_app}


@pytest.mark.parametrize("name", sorted(INTERNAL))
def test_an_internal_service_never_serves_its_schema(name: str) -> None:
    client = TestClient(INTERNAL[name])
    for path in SCHEMA_PATHS:
        assert client.get(path).status_code == 404, f"{name} served {path}"
    # The control: the app is fine, only the schema paths are gone.
    assert client.get("/healthz").status_code == 200


def test_no_opt_in_service_ignores_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """The flag cannot reach a service that was not built to read it."""
    monkeypatch.setenv("CITADEL_EXPOSE_API_DOCS", "true")

    assert schema_endpoints(opt_in=False) == {
        "docs_url": None,
        "redoc_url": None,
        "openapi_url": None,
    }


@pytest.mark.parametrize("value", ["1", "true", "True", "YES", " on "])
def test_the_opt_in_opens_docs_and_schema_but_never_redoc(
    value: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CITADEL_EXPOSE_API_DOCS", value)

    assert schema_endpoints(opt_in=True) == {
        "docs_url": "/docs",
        "redoc_url": None,
        "openapi_url": "/openapi.json",
    }


@pytest.mark.parametrize("value", ["", "false", "0", "off", "junk", "  "])
def test_a_non_truthy_value_keeps_the_schema_closed(
    value: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CITADEL_EXPOSE_API_DOCS", value)

    assert schema_endpoints(opt_in=True)["openapi_url"] is None


@pytest.mark.parametrize("path", SCHEMA_PATHS)
def test_the_console_schema_is_404_by_default(
    path: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("CITADEL_EXPOSE_API_DOCS", raising=False)

    assert TestClient(create_app()).get(path).status_code == 404


@pytest.mark.parametrize("value", ["", "false", "0", "off", "junk"])
def test_the_console_stays_closed_for_non_truthy_values(
    value: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CITADEL_EXPOSE_API_DOCS", value)

    assert TestClient(create_app()).get("/openapi.json").status_code == 404


@pytest.mark.parametrize("value", ["1", "true", "YES"])
def test_the_console_opt_in_serves_its_schema(
    value: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CITADEL_EXPOSE_API_DOCS", value)
    client = TestClient(create_app())

    assert client.get("/docs").status_code == 200
    assert client.get("/openapi.json").json()["info"]["title"] == "Citadel Approval Console"
    assert client.get("/redoc").status_code == 404


def test_the_console_opt_in_does_not_open_its_pages(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CITADEL_EXPOSE_API_DOCS", "true")
    client = TestClient(create_app())

    # The approval views still refuse without a session; only the schema is served.
    assert client.get("/healthz").status_code == 200
    assert client.get("/", follow_redirects=False).status_code == 303


def _constructor_calls(path: Path) -> list[tuple[int, str]]:
    """Each `FastAPI(...)` call in a file, with its line number, as source text."""
    text = path.read_text(encoding="utf-8")
    calls: list[tuple[int, str]] = []
    for match in re.finditer(r"FastAPI\(", text):
        depth = 0
        start = match.end() - 1
        for index in range(start, len(text)):
            if text[index] == "(":
                depth += 1
            elif text[index] == ")":
                depth -= 1
                if depth == 0:
                    line = text.count("\n", 0, match.start()) + 1
                    calls.append((line, text[match.start() : index + 1]))
                    break
    return calls


def test_every_app_closes_its_schema_endpoints_through_the_gate() -> None:
    """A new app that keeps FastAPI's defaults fails here, not in an audit."""
    root = Path(citadel.__file__).parent

    ungated = [
        f"{path.relative_to(root)}:{line}"
        for path in sorted(root.rglob("*.py"))
        for line, call in _constructor_calls(path)
        if "schema_endpoints(" not in call
    ]

    assert ungated == [], "use schema_endpoints(opt_in=...): " + ", ".join(ungated)


def test_the_scan_sees_the_apps_it_is_supposed_to_guard() -> None:
    """A broken scanner would pass the test above by finding nothing."""
    root = Path(citadel.__file__).parent
    found = [path.name for path in root.rglob("*.py") if _constructor_calls(path)]

    assert {"app.py", "runner.py", "service.py"} <= set(found)
    assert len(found) >= 5, "the API, console, fetcher, operator and runner all build one"
