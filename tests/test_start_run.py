"""The run launcher's contract with the API, which is stricter than it looks.

`RunRequest` forbids extra fields, so a body with one key too many is a 422 that reads like
an auth failure. These tests keep the launcher's body and the API's model in step.
"""

from __future__ import annotations

import importlib.util
import pathlib
import urllib.error
from email.message import Message
from typing import Any

import pytest

from citadel.skills import load_pack

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "start-run.py"


def _launcher() -> Any:
    spec = importlib.util.spec_from_file_location("start_run", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_body_is_exactly_the_fields_the_api_accepts() -> None:
    from citadel.api.app import RunRequest

    body = _launcher().run_body(
        agent="docker",
        risk_tier="T0",
        pack=load_pack("docker").name,
        alias="auto/best-fast",
        task="hi",
    )
    assert set(body) == set(RunRequest.model_fields)
    assert RunRequest.model_validate(body)


def test_without_an_agent_the_body_lets_the_api_route_and_pick_the_pack() -> None:
    from citadel.api.app import RunRequest
    from citadel.routing import load_table, route

    launcher = _launcher()
    body = launcher.run_body(
        agent=None, risk_tier="T0", pack="", alias="auto/best-fast", task="Open a draft PR"
    )
    assert "agent_id" not in body
    assert "prompt_pack_version" not in body
    assert RunRequest.model_validate(body)
    assert route(body["task"], load_table()).primary == "github"


def test_the_tenant_and_user_are_never_in_the_body() -> None:
    """Both come from the token; a body that names them is a request to be someone else."""
    body = _launcher().run_body(
        agent="docker",
        risk_tier="T0",
        pack=load_pack("docker").name,
        alias="auto/best-fast",
        task="",
    )
    assert "tenant_id" not in body
    assert "user_id" not in body


def test_the_launcher_reads_the_current_docker_pack_name() -> None:
    launcher = _launcher()
    assert launcher.default_pack("docker") == load_pack("docker").name


def test_without_an_alias_the_deployment_routes_the_model() -> None:
    """An absent field means "route it"; `auto/*` is a combo with a moving price."""
    from citadel.api.app import RunRequest

    body = _launcher().run_body(agent=None, risk_tier="T0", pack="", alias=None, task="hi")

    assert "model_alias" not in body
    assert RunRequest.model_validate(body)


def test_a_setting_prefers_the_environment_and_then_the_secret_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    launcher = _launcher()
    monkeypatch.setattr(launcher, "SECRETS_DIR", tmp_path)
    (tmp_path / "keycloak_admin_password").write_text("from-file\n", encoding="utf-8")

    monkeypatch.delenv("KEYCLOAK_ADMIN_PASSWORD", raising=False)
    monkeypatch.delenv("KEYCLOAK_ADMIN_PASSWORD_FILE", raising=False)
    assert launcher.setting("KEYCLOAK_ADMIN_PASSWORD") == "from-file"

    monkeypatch.setenv("KEYCLOAK_ADMIN_PASSWORD", "from-env")
    assert launcher.setting("KEYCLOAK_ADMIN_PASSWORD") == "from-env"


def test_a_setting_that_exists_nowhere_is_empty_not_an_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
) -> None:
    launcher = _launcher()
    monkeypatch.setattr(launcher, "SECRETS_DIR", tmp_path)
    monkeypatch.delenv("CITADEL_DEV_PASSWORD", raising=False)
    monkeypatch.delenv("CITADEL_DEV_PASSWORD_FILE", raising=False)
    assert launcher.setting("CITADEL_DEV_PASSWORD") == ""


def _awaiting(launcher: Any, monkeypatch: pytest.MonkeyPatch, tokens: list[str]) -> None:
    """Drive `main --wait` with the clock stopped and a fake API."""
    minted = iter(tokens)
    monkeypatch.setattr(launcher, "user_token", lambda user: next(minted))
    monkeypatch.setattr(
        launcher, "submit", lambda token, body: {"run_id": "r1", "agent_id": "docker"}
    )
    monkeypatch.setattr(launcher.time, "sleep", lambda seconds: None)
    monkeypatch.setattr("sys.argv", ["start-run.py", "--task", "hi", "--wait"])


def test_a_poll_after_the_token_expired_re_mints_instead_of_failing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The access token lives 300 s, and `--wait --timeout 300` outlives it (#501)."""
    launcher = _launcher()
    _awaiting(launcher, monkeypatch, ["stale", "fresh"])

    def status_of(token: str, run_id: str) -> str:
        if token == "stale":
            raise urllib.error.HTTPError(launcher.API_URL, 401, "Unauthorized", Message(), None)
        return "completed"

    monkeypatch.setattr(launcher, "status_of", status_of)

    assert launcher.main() == 0
    assert "run r1: completed" in capsys.readouterr().out


def test_a_poll_that_keeps_failing_reports_the_status_as_unknown(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    launcher = _launcher()
    _awaiting(launcher, monkeypatch, ["stale", "fresh"])

    def status_of(token: str, run_id: str) -> str:
        raise urllib.error.HTTPError(launcher.API_URL, 401, "Unauthorized", Message(), None)

    monkeypatch.setattr(launcher, "status_of", status_of)

    assert launcher.main() == 1
    out = capsys.readouterr().out
    assert "status unknown" in out
    assert "Traceback" not in out
