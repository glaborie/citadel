"""Sandbox executor boundary."""

from __future__ import annotations

import base64
import hashlib
import json
import urllib.error
from collections.abc import Callable
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

from citadel import dlp
from citadel.identity import Principal, mint_run_token
from citadel.limits import MAX_ARGUMENTS_BYTES
from citadel.tools import runner
from citadel.tools.bounds import bound
from tests.conftest import AnalyzerResponse

TENANT = "lab-a"
RUN_ID = "22222222-2222-2222-2222-222222222222"
LOGS = {
    "agent": "docker",
    "tenant_id": TENANT,
    "run_id": RUN_ID,
    "tool": "read_logs",
    "arguments": {"service": "checkout-api"},
}


def body(agent: str, tool: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
    """A request body that agrees with the tokens the `tokens` fixture mints."""
    return {
        "agent": agent,
        "tenant_id": TENANT,
        "run_id": RUN_ID,
        "tool": tool,
        "arguments": arguments or {},
    }


class Done:
    def __init__(self, returncode: int = 0, stdout: str = "ok", stderr: str = "") -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


@pytest.fixture
def tokens(run_private_key: Ed25519PrivateKey) -> Callable[..., str]:
    def mint(
        agent: str = "docker", ttl_seconds: int = 300, run_id: str = RUN_ID, tenant: str = TENANT
    ) -> str:
        token, _ = mint_run_token(
            Principal("user-alice", tenant, frozenset()),
            agent_id=agent,
            scopes=frozenset(),
            risk_tier="T0",
            private_key=run_private_key,
            run_id=run_id,
            ttl_seconds=ttl_seconds,
        )
        return token

    return mint


@pytest.fixture
def client(
    monkeypatch: pytest.MonkeyPatch,
    analyzer: list[dict[str, Any]],
    run_public_key: Ed25519PublicKey,
    tokens: Callable[..., str],
) -> TestClient:
    public = run_public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    monkeypatch.setenv("CITADEL_RUN_TOKEN_PUBLIC_KEY", base64.b64encode(public).decode())
    captured: dict[str, Any] = {"stdout": "ok", "stderr": ""}

    def fake_run(argv: list[str]) -> Done:
        captured["argv"] = argv
        return Done(stdout=str(captured["stdout"]), stderr=str(captured["stderr"]))

    monkeypatch.setattr(runner, "run", fake_run)
    monkeypatch.setattr(runner, "_docker_logs", fake_run)
    test_client = TestClient(runner.app, headers={"Authorization": f"Bearer {tokens('docker')}"})
    test_client.captured = captured
    return test_client


def test_execute_requires_a_run_token(
    monkeypatch: pytest.MonkeyPatch, run_public_key: Ed25519PublicKey
) -> None:
    """Red team: a workload on the sandbox network with no token at all."""
    public = run_public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    monkeypatch.setenv("CITADEL_RUN_TOKEN_PUBLIC_KEY", base64.b64encode(public).decode())
    ran: list[list[str]] = []

    def fake_run(argv: list[str]) -> Done:
        ran.append(argv)
        return Done()

    monkeypatch.setattr(runner, "run", fake_run)

    response = TestClient(runner.app).post("/execute", json=LOGS)

    assert response.status_code == 401
    assert ran == [], "the command must not run before the caller is identified"


def test_a_token_for_another_agent_is_refused(
    client: TestClient, tokens: Callable[..., str]
) -> None:
    """A github token cannot claim to be docker in the body."""
    response = client.post(
        "/execute",
        json=LOGS,
        headers={"Authorization": f"Bearer {tokens('github')}"},
    )
    assert response.status_code == 403
    assert "agent" in response.json()["detail"]
    assert "argv" not in client.captured


def test_a_token_for_another_tenant_is_refused(
    client: TestClient, tokens: Callable[..., str]
) -> None:
    """A lab-b token cannot drive lab-a's sandbox calls, even signed correctly."""
    response = client.post(
        "/execute",
        json=LOGS,
        headers={"Authorization": f"Bearer {tokens(tenant='lab-b')}"},
    )
    assert response.status_code == 403
    assert "tenant" in response.json()["detail"]
    assert "argv" not in client.captured


def test_a_token_for_another_run_is_refused(client: TestClient, tokens: Callable[..., str]) -> None:
    """A leaked token from an earlier run cannot be spent on this one."""
    other_run = "11111111-1111-1111-1111-111111111111"
    response = client.post(
        "/execute",
        json=LOGS,
        headers={"Authorization": f"Bearer {tokens(run_id=other_run)}"},
    )
    assert response.status_code == 403
    assert "run" in response.json()["detail"]
    assert "argv" not in client.captured


def test_the_body_must_carry_the_tenant_and_run(client: TestClient) -> None:
    """The binding fields are required: an omission is no way to skip the check."""
    response = client.post("/execute", json={"agent": "docker", "tool": "read_logs"})
    assert response.status_code == 422
    assert "argv" not in client.captured


def test_an_expired_token_is_refused(client: TestClient, tokens: Callable[..., str]) -> None:
    response = client.post(
        "/execute",
        json=LOGS,
        headers={"Authorization": f"Bearer {tokens('docker', ttl_seconds=-10)}"},
    )
    assert response.status_code == 403
    assert "argv" not in client.captured


def test_a_token_signed_by_another_key_is_refused(client: TestClient) -> None:
    token, _ = mint_run_token(
        Principal("user-alice", "lab-a", frozenset()),
        agent_id="docker",
        scopes=frozenset(),
        risk_tier="T0",
        private_key=Ed25519PrivateKey.generate(),
    )
    response = client.post("/execute", json=LOGS, headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 403
    assert "argv" not in client.captured


def test_a_runner_without_a_verification_key_fails_closed(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("CITADEL_RUN_TOKEN_PUBLIC_KEY")
    response = client.post("/execute", json=LOGS)
    assert response.status_code == 503
    assert "argv" not in client.captured


def test_oversize_arguments_are_refused_before_anything_runs(client: TestClient) -> None:
    arguments = {"query": "x" * MAX_ARGUMENTS_BYTES}
    response = client.post("/execute", json=body("docker", "inspect_containers", arguments))

    assert response.status_code == 422
    assert "argv" not in client.captured


def test_execute_runs_the_built_argv(client: TestClient) -> None:
    response = client.post("/execute", json=body("docker", "inspect_containers"))
    assert response.status_code == 200
    payload = response.json()
    assert payload["allowlist_id"] == "docker.ps"
    assert client.captured["argv"][:2] == ["docker", "ps"]
    assert "--format" in client.captured["argv"]


def test_unknown_tool_is_refused(client: TestClient) -> None:
    response = client.post("/execute", json=body("docker", "exfiltrate"))
    assert response.status_code == 403


def test_agent_cannot_run_another_agents_tool(client: TestClient) -> None:
    """Red team: the docker agent asking the sandbox for a GitHub command."""
    response = client.post("/execute", json=body("docker", "get_pr_status"))
    assert response.status_code == 403


@pytest.mark.parametrize(
    ("agent", "tool", "arguments"),
    [
        ("docker", "restart_service", {"service": "checkout-api"}),
        (
            "github",
            "open_remediation_pr",
            {
                "repo": "a/b",
                "base": "main",
                "head": "x",
                "title": "t",
                "body": "b",
            },
        ),
        ("github", "create_issue", {"repo": "a/b", "title": "t", "body": "b"}),
    ],
)
def test_sandbox_refuses_t1_whatever_the_caller_asks(
    client: TestClient, tokens: Callable[..., str], agent: str, tool: str, arguments: dict[str, Any]
) -> None:
    """Writes belong to the operator; the sandbox never runs one."""
    response = client.post(
        "/execute",
        json=body(agent, tool, arguments),
        headers={"Authorization": f"Bearer {tokens(agent)}"},
    )
    assert response.status_code == 403
    assert "use the operator service" in response.json()["detail"]


def test_output_passes_through_dlp_and_is_reported(client: TestClient) -> None:
    """`read_logs` output is served now, and the ledger can see DLP ran."""
    response = client.post("/execute", json=LOGS)

    assert response.status_code == 200
    assert client.captured["argv"] == ["docker", "logs", "citadel-checkout-api-1"]
    reports = response.json()["dlp"]
    assert [report["surface"] for report in reports] == ["input", "output", "output"]
    assert all(report["action"] == "pass" for report in reports)


def test_pii_in_output_is_redacted_before_it_is_served(
    client: TestClient, analyzer: dict[str, list[dict[str, Any]]]
) -> None:
    analyzer["a@example.ch"] = [
        {"entity_type": "EMAIL_ADDRESS", "start": 0, "end": 12, "score": 1.0}
    ]
    client.captured["stdout"] = "a@example.ch"

    body = client.post("/execute", json=LOGS).json()

    assert body["stdout"] == "<EMAIL_ADDRESS>"
    assert body["dlp"][1]["categories"] == ["EMAIL_ADDRESS"]


def test_a_credential_in_output_blocks_the_call(client: TestClient) -> None:
    client.captured["stdout"] = "boom ghp_" + "a" * 36

    response = client.post("/execute", json=LOGS)

    assert response.status_code == 403
    detail = response.json()["detail"]
    assert detail["reason"] == "dlp_blocked"
    assert detail["dlp"][0]["categories"] == ["GITHUB_TOKEN"]
    assert "ghp_" not in response.text


def test_a_credential_in_an_argument_never_reaches_the_command(
    client: TestClient,
) -> None:
    """Red team: smuggle a token through a tool argument instead of the output."""
    response = client.post(
        "/execute",
        json={**LOGS, "arguments": {"service": "ghp_" + "a" * 36}},
    )

    assert response.status_code == 403
    assert "argv" not in client.captured, "the command must not have run"
    assert "ghp_" not in response.text


def test_detector_outage_blocks_the_call(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fail closed: an unavailable detector is a refusal, not a bypass."""

    def boom(*_: Any, **__: Any) -> Any:
        raise urllib.error.URLError("name resolution")

    monkeypatch.setattr(dlp, "urlopen", boom)

    response = client.post("/execute", json=LOGS)

    assert response.status_code == 503
    assert response.json()["detail"]["reason"] == "dlp_unavailable"
    assert "argv" not in client.captured


def test_malformed_arguments_are_refused(client: TestClient) -> None:
    response = client.post(
        "/execute",
        json=body("docker", "read_logs", {"service": "a; rm -rf /"}),
    )
    assert response.status_code == 403


def test_extra_fields_are_rejected(client: TestClient) -> None:
    response = client.post(
        "/execute",
        json={**body("docker", "inspect_containers"), "argv": ["sh"]},
    )
    assert response.status_code == 422


def test_child_environment_is_scrubbed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "should-not-leak")
    monkeypatch.setenv("GH_TOKEN", "ghp_secret")
    monkeypatch.setenv("DOCKER_HOST", "tcp://docker-socket-proxy:2375")
    env = runner._child_env("docker")
    assert "AWS_SECRET_ACCESS_KEY" not in env
    assert "GH_TOKEN" not in env, "only gh may see the token"
    assert env["DOCKER_HOST"] == "tcp://docker-socket-proxy:2375"


def test_gh_is_given_the_token(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GH_TOKEN", "ghp_secret")
    assert runner._child_env("gh")["GH_TOKEN"] == "ghp_secret"


def test_gh_token_comes_from_a_mounted_file(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> None:
    path = tmp_path / "gh_token"
    path.write_text("ghp_from_file\n", encoding="ascii")
    monkeypatch.setenv("GH_TOKEN_FILE", str(path))
    monkeypatch.setenv("GH_TOKEN", "ghp_from_env")
    assert runner._child_env("gh")["GH_TOKEN"] == "ghp_from_file"
    assert "GH_TOKEN" not in runner._child_env("docker")


def test_large_output_is_bounded_to_the_cap() -> None:
    result = bound("x" * (runner.MAX_OUTPUT_BYTES + 10), limit=runner.MAX_OUTPUT_BYTES)
    assert result.truncated is True
    assert len(result.text.encode("utf-8")) <= runner.MAX_OUTPUT_BYTES


SECRET = "ghp_" + "A" * 36


def test_a_secret_past_the_cap_is_refused(client: TestClient) -> None:
    """The old order clipped to 64 KB and then scanned: this token vanished first.

    Scan-then-bound is the only order in which the answer to "was the output
    checked?" is yes for the whole output, not just its first 64 KB.
    """
    client.captured["stdout"] = ("x" * 90_000) + f" token={SECRET}\n"

    response = client.post("/execute", json=LOGS)

    assert response.status_code == 403
    assert response.json()["detail"]["reason"] == "dlp_blocked"


def test_a_large_clean_output_is_bounded_not_truncated_silently(
    client: TestClient,
) -> None:
    body = "HEAD\n" + ("a" * 100_000) + "\nlast line of the traceback\n"
    client.captured["stdout"] = body

    response = client.post("/execute", json=LOGS)
    assert response.status_code == 200
    payload = response.json()

    assert payload["truncated"] is True
    assert len(payload["stdout"].encode("utf-8")) <= runner.MAX_OUTPUT_BYTES
    assert payload["stdout"].startswith("HEAD")
    # Head-only clipping used to drop this, which is where the diagnosis is.
    assert payload["stdout"].rstrip().endswith("last line of the traceback")
    assert payload["output_sha256"] == hashlib.sha256(body.encode()).hexdigest()
    assert payload["original_bytes"] == len(body.encode())
    assert payload["omitted_bytes"] == payload["original_bytes"] - len(
        payload["stdout"].encode("utf-8")
    )


def test_a_small_output_is_reported_as_complete(client: TestClient) -> None:
    client.captured["stdout"] = "one line\n"

    payload = client.post("/execute", json=LOGS).json()

    assert payload["truncated"] is False
    assert payload["omitted_bytes"] == 0
    assert payload["stdout"] == "one line\n"
    assert payload["output_sha256"] == hashlib.sha256(b"one line\n").hexdigest()


def test_both_dlp_surfaces_are_reported_with_the_bound(
    client: TestClient, analyzer: dict[str, list[dict[str, Any]]]
) -> None:
    """Input and output each get a report, passes included."""
    client.captured["stdout"] = "y" * 80_000
    analyzer["y" * 80_000] = []

    payload = client.post("/execute", json=LOGS).json()

    assert {report["surface"] for report in payload["dlp"]} == {"input", "output"}
    assert all(report["action"] == "pass" for report in payload["dlp"])
    assert payload["truncated"] is True


@pytest.mark.parametrize("limit", [1_024, 4_096])
def test_the_cap_is_configurable_through_the_bounds(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, limit: int
) -> None:
    """The number is a policy choice; the invariant is that it holds."""
    monkeypatch.setattr(runner, "MAX_OUTPUT_BYTES", limit)
    client.captured["stdout"] = "z" * (limit * 3)

    payload = client.post("/execute", json=LOGS).json()

    assert len(payload["stdout"].encode("utf-8")) <= limit
    assert json.loads(json.dumps(payload))["truncated"] is True


def test_a_secret_in_an_illegal_argument_is_refused_by_the_gate(
    client: TestClient,
) -> None:
    """The ordering is the fix: without it, this argument returns a 403 that quotes it."""
    secret = "ghp_" + "A1b2" * 8
    arguments = {"service": f"x;{secret}"}
    response = client.post("/execute", json=body("docker", "read_logs", arguments))

    assert response.status_code == 403
    assert response.json()["detail"]["reason"] == "dlp_blocked"
    assert secret not in response.text


def test_the_gate_runs_even_when_validation_would_refuse(
    monkeypatch: pytest.MonkeyPatch, client: TestClient
) -> None:
    """One analyzer call, on the raw arguments, before `build_argv` is reached."""
    arguments = {"service": "checkout-api; rm -rf /"}
    seen: list[str] = []

    def counting(request: Any, timeout: Any = None) -> AnalyzerResponse:
        seen.append(json.loads(request.data)["text"])
        return AnalyzerResponse([])

    monkeypatch.setattr(dlp, "urlopen", counting)
    response = client.post("/execute", json=body("docker", "read_logs", arguments))

    assert response.status_code == 403
    assert "service" in response.json()["detail"]
    assert "rm -rf" not in response.text
    assert seen == [json.dumps(arguments, ensure_ascii=False)]


@pytest.fixture
def github_client(
    monkeypatch: pytest.MonkeyPatch,
    analyzer: dict[str, list[dict[str, Any]]],
    run_public_key: Ed25519PublicKey,
    tokens: Callable[..., str],
) -> TestClient:
    """The same app, with a token scoped to the github agent."""
    public = run_public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    monkeypatch.setenv("CITADEL_RUN_TOKEN_PUBLIC_KEY", base64.b64encode(public).decode())
    captured: dict[str, Any] = {"stdout": "", "stderr": ""}

    def fake_run(argv: list[str]) -> Done:
        captured["argv"] = argv
        return Done(stdout=str(captured["stdout"]), stderr=str(captured["stderr"]))

    monkeypatch.setattr(runner, "run", fake_run)
    test_client = TestClient(runner.app, headers={"Authorization": f"Bearer {tokens('github')}"})
    test_client.captured = captured
    return test_client


DIFF = body("github", "pr_diff", {"repo": "acme/infra", "number": "7"})


def test_a_diff_above_the_default_cap_comes_back_whole(github_client: TestClient) -> None:
    """`output_ref` can only point at the whole stream if the runner kept it."""
    body = "diff --git a/x b/x\n" + ("+added line\n" * 12_000)
    assert len(body.encode()) > runner.MAX_OUTPUT_BYTES
    github_client.captured["stdout"] = body

    response = github_client.post("/execute", json=DIFF)

    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["truncated"] is False
    assert payload["omitted_bytes"] == 0
    assert payload["stdout"] == body
    assert payload["output_sha256"] == hashlib.sha256(body.encode()).hexdigest()
    assert payload["original_bytes"] == len(body.encode())


def test_a_diff_past_its_own_cap_is_cut_and_says_so(github_client: TestClient) -> None:
    """The raised cap is a budget, not an absence of one."""
    body = "diff --git a/x b/x\n" + ("+x\n" * 300_000)
    assert len(body.encode()) > 524_288
    github_client.captured["stdout"] = body

    payload = github_client.post("/execute", json=DIFF).json()

    assert payload["truncated"] is True
    assert len(payload["stdout"].encode()) <= 524_288
    assert payload["original_bytes"] == len(body.encode())


def test_a_log_above_the_default_cap_is_still_cut(client: TestClient) -> None:
    """The per-command cap is an exception for diffs, not a raised default."""
    body = "HEAD\n" + ("a" * 100_000)
    client.captured["stdout"] = body

    payload = client.post("/execute", json=LOGS).json()

    assert payload["truncated"] is True
    assert len(payload["stdout"].encode()) <= runner.MAX_OUTPUT_BYTES
    assert payload["original_bytes"] == len(body.encode())


CODE = body("docker", "run_code", {"code": "print(6 * 7)"})


def test_code_mode_runs_through_the_runner_and_never_the_argv_builder(
    client: TestClient,
) -> None:
    payload = client.post("/execute", json=CODE).json()

    assert payload["allowlist_id"] == "code.python"
    assert payload["exit_code"] == 0
    assert payload["stdout"] == "42\n"
    assert payload["timed_out"] is False
    assert {report["surface"] for report in payload["dlp"]} == {"input", "output"}
    assert "argv" not in client.captured, "code mode must not become a command"


def test_code_mode_refuses_another_agents_token(
    client: TestClient, tokens: Callable[..., str]
) -> None:
    response = client.post(
        "/execute",
        json=CODE,
        headers={"Authorization": f"Bearer {tokens('github')}"},
    )

    assert response.status_code == 403
    assert "agent" in response.json()["detail"]


def test_code_mode_takes_only_the_code_argument(client: TestClient) -> None:
    response = client.post(
        "/execute",
        json=body("docker", "run_code", {"code": "print(1)", "command": "id"}),
    )

    assert response.status_code == 403
    assert "code" in response.json()["detail"]


def test_code_mode_output_is_redacted_by_dlp(
    client: TestClient, analyzer: dict[str, list[dict[str, Any]]]
) -> None:
    analyzer["alice@example.com\n"] = [
        {"entity_type": "EMAIL_ADDRESS", "start": 0, "end": 17, "score": 1.0}
    ]

    payload = client.post(
        "/execute", json=body("docker", "run_code", {"code": "print('alice@example.com')"})
    ).json()

    assert payload["stdout"] == "<EMAIL_ADDRESS>\n"
    assert any(report["surface"] == "output" for report in payload["dlp"])


def test_docker_logs_reads_by_name_not_the_resolved_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The CLI turns a name into an id, which the proxy refuses (#479)."""
    paths: list[str] = []

    def fake_get(path: str) -> bytes:
        paths.append(path)
        if path.endswith("/json"):
            return b'{"Config": {"Tty": false}}'
        return b"\x01\x00\x00\x00\x00\x00\x00\x02ok\x02\x00\x00\x00\x00\x00\x00\x03err"

    monkeypatch.setattr(runner, "_docker_get", fake_get)
    result = runner._docker_logs(["docker", "logs", "citadel-checkout-api-1", "--tail", "50"])

    assert result.returncode == 0
    assert result.stdout == "ok"
    assert result.stderr == "err"
    assert paths == [
        "/containers/citadel-checkout-api-1/json",
        "/containers/citadel-checkout-api-1/logs?stdout=1&stderr=1&tail=50",
    ]
    assert all("/containers/citadel-checkout-api-1/" in path for path in paths)


def test_docker_logs_passes_options_and_decodes_tty(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []

    def fake_get(path: str) -> bytes:
        seen.append(path)
        return b'{"Config": {"Tty": true}}' if path.endswith("/json") else b"raw tty log\n"

    monkeypatch.setattr(runner, "_docker_get", fake_get)
    result = runner._docker_logs(
        ["docker", "logs", "citadel-api-1", "--details", "-t", "--tail", "5", "--since", "1m"]
    )

    assert result.returncode == 0
    assert result.stdout == "raw tty log\n"
    assert result.stderr == ""
    assert seen[1].endswith("/logs?stdout=1&stderr=1&details=1&timestamps=1&tail=5&since=1m")


def test_docker_logs_maps_http_and_transport_failures(monkeypatch: pytest.MonkeyPatch) -> None:
    import urllib.error

    def not_found(path: str) -> bytes:
        raise urllib.error.HTTPError(path, 404, "missing", {}, None)  # type: ignore[arg-type]

    monkeypatch.setattr(runner, "_docker_get", not_found)
    missing = runner._docker_logs(["docker", "logs", "citadel-api-1"])
    assert missing.returncode == 1
    assert "No such container" in missing.stderr

    def broken(path: str) -> bytes:
        raise OSError("connection refused")

    monkeypatch.setattr(runner, "_docker_get", broken)
    failed = runner._docker_logs(["docker", "logs", "citadel-api-1"])
    assert failed.returncode == 1
    assert "docker logs failed" in failed.stderr


def test_demux_logs_keeps_raw_text_when_frames_do_not_match() -> None:
    assert runner._demux_logs(b"not a frame at all") == ("not a frame at all", "")


def test_docker_base_url_refuses_a_missing_or_unix_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    with pytest.raises(RuntimeError, match="DOCKER_HOST"):
        runner._docker_base_url()
    monkeypatch.setenv("DOCKER_HOST", "unix:///var/run/docker.sock")
    with pytest.raises(RuntimeError, match="DOCKER_HOST"):
        runner._docker_base_url()


def test_docker_get_reads_the_configured_tcp_host(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[Any] = []

    class Response:
        def __enter__(self) -> Response:
            return self

        def __exit__(self, *_: object) -> None:
            return None

        def read(self) -> bytes:
            return b"{}"

    def fake_open(request: Any, *, timeout: int) -> Response:
        seen.append((request.full_url, timeout))
        return Response()

    monkeypatch.setenv("DOCKER_HOST", "tcp://docker-socket-proxy:2375")
    monkeypatch.setattr(runner, "open_url", fake_open)

    assert runner._docker_get("/containers/x/json") == b"{}"
    assert seen == [
        ("http://docker-socket-proxy:2375/containers/x/json", runner.COMMAND_TIMEOUT_SECONDS)
    ]
