from __future__ import annotations

import base64
import time
import urllib.error
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

from citadel import dlp
from citadel.approvals import validate_approval
from citadel.hashing import arguments_hash
from citadel.identity import IdentityError, Principal, mint_run_token
from citadel.limits import MAX_ARGUMENTS_BYTES
from citadel.operator import app as operator_module
from citadel.tools import runner

RUN_ID = "run-1"
TENANT = "lab-a"
REF = "2f0c1e2a-0000-4000-8000-000000000001"
PR_ARGS = {
    "repo": "acme/infra",
    "base": "main",
    "head": "fix/oom-restart",
    "title": "Restart checkout-api on OOM",
    "body": "Adds a restart policy so the container recovers on its own",
}
ISSUE_ARGS = {
    "repo": "acme/infra",
    "title": "checkout-api restarts on OOM",
    "body": "Seen three times this week.\n\n```\nOOMKilled\n```\n",
}


class Done:
    def __init__(self, returncode: int = 0, stdout: str = "ok", stderr: str = "") -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def record_for(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
    return {
        "run_id": RUN_ID,
        "tool": tool,
        "approver": "user-carol",
        "decision": "approved",
        "ttl": 300,
        "args_hash": arguments_hash(arguments),
    }


def approving(record: dict[str, Any]) -> Any:
    """Stand in for the ledger lookup with one fixed audited decision."""

    def resolve(**kwargs: Any) -> Any:
        if not kwargs["ref"]:
            raise IdentityError("approval reference is not valid")
        return validate_approval(
            record,
            created_at=time.time(),
            tenant_id=kwargs["tenant_id"],
            ref=kwargs["ref"],
            run_id=kwargs["run_id"],
            tool=kwargs["tool"],
            arguments=kwargs["arguments"],
        )

    return resolve


@pytest.fixture
def tokens(run_private_key: Ed25519PrivateKey) -> Callable[..., str]:
    def mint(run_id: str = RUN_ID, tenant: str = TENANT) -> str:
        token, _ = mint_run_token(
            Principal("user-alice", tenant, frozenset()),
            agent_id="docker",
            scopes=frozenset(),
            risk_tier="T1",
            private_key=run_private_key,
            run_id=run_id,
        )
        return token

    return mint


@pytest.fixture
def client(
    monkeypatch: pytest.MonkeyPatch,
    analyzer: dict[str, list[dict[str, Any]]],
    run_public_key: Ed25519PublicKey,
    tokens: Callable[..., str],
) -> TestClient:
    public = run_public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    monkeypatch.setenv("CITADEL_RUN_TOKEN_PUBLIC_KEY", base64.b64encode(public).decode())
    monkeypatch.setenv("CITADEL_DB_DSN", "unused")
    monkeypatch.setattr(operator_module, "_already_used", lambda *_: False)
    # Approve exactly what the request asks for; mismatch tests override this.
    resolved: list[dict[str, Any]] = []

    def resolve(**kw: Any) -> Any:
        resolved.append(kw)
        return approving(record_for(kw["tool"], kw["arguments"]))(**kw)

    monkeypatch.setattr(operator_module, "resolve_approval", resolve)

    captured: dict[str, Any] = {}
    ledger: list[dict[str, Any]] = []

    def append(**kwargs: Any) -> SimpleNamespace:
        ledger.append(kwargs)
        return SimpleNamespace(audit_id=f"audit-{len(ledger)}")

    def fake_run(argv: list[str]) -> Done:
        captured["argv"] = argv
        # Read the body the way `gh` would, while the file still exists.
        if "--body-file" in argv:
            captured["body"] = Path(argv[argv.index("--body-file") + 1]).read_text()
        return Done()

    monkeypatch.setattr(operator_module, "AuditLedger", lambda _dsn: SimpleNamespace(append=append))
    monkeypatch.setattr(runner, "run", fake_run)
    # The diff's arguments are read from the pending row, not the request body.
    approval_row: dict[str, Any] = {"arguments": PR_ARGS, "present": True}

    class DiffCursor:
        def fetchone(self) -> tuple[Any, ...] | None:
            return (approval_row["arguments"],) if approval_row["present"] else None

    class DiffConnection:
        def __enter__(self) -> DiffConnection:
            return self

        def __exit__(self, *_: Any) -> None:
            return None

        def execute(self, *_: Any, **__: Any) -> DiffCursor:
            return DiffCursor()

    monkeypatch.setattr(operator_module, "tenant_connection", lambda *_, **__: DiffConnection())
    test_client = TestClient(operator_module.app, headers={"Authorization": f"Bearer {tokens()}"})
    test_client.captured = captured
    test_client.ledger = ledger
    test_client.resolved = resolved
    test_client.approval_row = approval_row
    return test_client


def body(tool: str, arguments: dict[str, Any], **overrides: Any) -> dict[str, Any]:
    """No tenant: the operator takes it from the run token's claims."""
    payload: dict[str, Any] = {
        "run_id": RUN_ID,
        "tool": tool,
        "arguments": arguments,
        "approval_ref": REF,
    }
    payload.update(overrides)
    return payload


def diff_body(workflow_id: str = "run-run-1-1-open_remediation_pr") -> dict[str, Any]:
    return {
        "run_id": RUN_ID,
        "tool": "open_remediation_pr",
        "workflow_id": workflow_id,
    }


def test_approved_pr_opens_as_a_draft_from_the_named_branch(client: TestClient) -> None:
    response = client.post("/execute", json=body("open_remediation_pr", PR_ARGS))
    assert response.status_code == 200
    assert response.json()["allowlist_id"] == "gh.pr.create"
    argv = client.captured["argv"]
    assert argv[:13] == [
        "gh",
        "pr",
        "create",
        "--draft",
        "--repo",
        "acme/infra",
        "--base",
        "main",
        "--head",
        "fix/oom-restart",
        "--title",
        PR_ARGS["title"],
        "--body-file",
    ]
    # The body travelled as a file, and `gh` read the approved text from it.
    assert client.captured["body"] == PR_ARGS["body"]
    assert PR_ARGS["body"] not in " ".join(argv)


def test_the_body_file_is_gone_once_the_command_has_run(client: TestClient) -> None:
    """It is a hand-off, not a cache: the operator deletes what it wrote."""
    client.post("/execute", json=body("open_remediation_pr", PR_ARGS))
    path = Path(client.captured["argv"][client.captured["argv"].index("--body-file") + 1])

    assert not path.exists()


def test_a_multiline_body_opens_the_pr(client: TestClient) -> None:
    """The limitation lifted: newlines and a version range survive the hand-off."""
    text = "Fixes 0.1..0.2\n\n- restart on OOM\n- keep the logs\n"
    client.post("/execute", json=body("open_remediation_pr", {**PR_ARGS, "body": text}))

    assert client.captured["body"] == text
    assert "0.1..0.2" not in " ".join(client.captured["argv"])


def test_a_body_over_the_limit_is_refused_before_a_file_is_written(
    client: TestClient,
) -> None:
    response = client.post(
        "/execute", json=body("open_remediation_pr", {**PR_ARGS, "body": "x" * 4001})
    )

    assert response.status_code == 403
    assert "exceeds 4000 characters" in response.json()["detail"]


def test_oversize_arguments_are_refused_before_resolution(client: TestClient) -> None:
    """The body cap runs while parsing, so no approval is read and no DLP call made."""
    arguments = {**PR_ARGS, "body": "x" * MAX_ARGUMENTS_BYTES}
    response = client.post("/execute", json=body("open_remediation_pr", arguments))

    assert response.status_code == 422
    assert client.resolved == []
    assert client.ledger == []
    assert client.captured == {}


def test_approved_issue_is_created_with_the_title_and_body(client: TestClient) -> None:
    response = client.post("/execute", json=body("create_issue", ISSUE_ARGS))
    assert response.status_code == 200
    assert response.json()["allowlist_id"] == "gh.issue.create"
    argv = client.captured["argv"]
    assert argv[:7] == [
        "gh",
        "issue",
        "create",
        "--repo",
        "acme/infra",
        "--title",
        ISSUE_ARGS["title"],
    ]
    assert argv[7] == "--body-file"
    # The body travelled as a file, and `gh` read the approved text from it.
    assert client.captured["body"] == ISSUE_ARGS["body"]
    assert "OOMKilled" not in " ".join(argv)


def test_an_issue_body_over_the_limit_is_refused_before_a_file_is_written(
    client: TestClient,
) -> None:
    response = client.post(
        "/execute", json=body("create_issue", {**ISSUE_ARGS, "body": "x" * 4001})
    )

    assert response.status_code == 403
    assert "exceeds 4000 characters" in response.json()["detail"]


def test_an_issue_title_with_a_newline_is_refused(client: TestClient) -> None:
    response = client.post(
        "/execute", json=body("create_issue", {**ISSUE_ARGS, "title": "OOM\nloop"})
    )

    assert response.status_code == 403
    assert "one printable line" in response.json()["detail"]
    assert "argv" not in client.captured, "gh must not have run"


def test_restart_argv_carries_the_derived_container_name(client: TestClient) -> None:
    """The approver authorised a service; the container name is derived, and the
    derived argv is the one that was validated."""
    response = client.post("/execute", json=body("restart_service", {"service": "checkout-api"}))
    assert response.status_code == 200
    assert client.captured["argv"] == ["docker", "restart", "citadel-checkout-api-1"]


def test_approval_for_other_arguments_is_refused(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Red team: approval for one branch redirected to another."""
    monkeypatch.setattr(
        operator_module, "resolve_approval", approving(record_for("open_remediation_pr", PR_ARGS))
    )
    payload = body("open_remediation_pr", {**PR_ARGS, "head": "fix/something-else"})
    assert client.post("/execute", json=payload).status_code == 403


def test_used_approval_is_refused(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(operator_module, "_already_used", lambda *_: True)
    assert client.post("/execute", json=body("open_remediation_pr", PR_ARGS)).status_code == 409


def test_a_refused_input_does_not_consume_the_approval(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A DLP block before execution must leave the single-use approval unused."""
    claimed: list[str] = []

    def claim(*args: Any) -> bool:
        claimed.append(args[-1])
        return False

    monkeypatch.setattr(operator_module, "_already_used", claim)
    arguments = {**PR_ARGS, "body": "leaked ghp_" + "a" * 36}
    response = client.post("/execute", json=body("open_remediation_pr", arguments))

    assert response.status_code == 403
    assert claimed == [], "the approval reference must not be spent on a refused call"
    assert "argv" not in client.captured


def test_read_only_tool_cannot_be_written_through_the_operator(client: TestClient) -> None:
    """Red team: a T0 tool smuggled in as a 'write'."""
    assert client.post("/execute", json=body("inspect_containers", {})).status_code == 403


def test_t2_tool_is_refused(client: TestClient) -> None:
    assert client.post("/execute", json=body("force_push", {})).status_code == 403


def test_missing_approval_is_refused(client: TestClient) -> None:
    payload = body("open_remediation_pr", PR_ARGS, approval_ref="")
    assert client.post("/execute", json=payload).status_code == 403


def test_execute_without_a_token_is_refused(client: TestClient) -> None:
    """Red team: a peer on the internal network presenting no credential at all.

    Before #237 this route took a credential-free body and drove the T1 writer.
    """
    anonymous = TestClient(operator_module.app)
    response = anonymous.post("/execute", json=body("restart_service", {"service": "checkout-api"}))
    assert response.status_code == 401
    assert client.captured == {}, "nothing may run for an unidentified caller"


def test_a_token_for_another_run_is_refused(client: TestClient, tokens: Callable[..., str]) -> None:
    """Red team: a stolen approval spent under a token minted for a different run."""
    other_run = "11111111-1111-1111-1111-111111111111"
    response = client.post(
        "/execute",
        json=body("restart_service", {"service": "checkout-api"}),
        headers={"Authorization": f"Bearer {tokens(run_id=other_run)}"},
    )
    assert response.status_code == 403
    assert "run" in response.json()["detail"]
    assert client.captured == {}


def test_resolution_runs_under_the_token_tenant(client: TestClient) -> None:
    """The tenant is a claim, not an input: the approval is resolved under it."""
    payload = {**body("restart_service", {"service": "checkout-api"}), "tenant_id": "lab-b"}

    forged = client.post("/execute", json=payload)
    assert forged.status_code == 422, "the body cannot carry a tenant at all"

    accepted = client.post("/execute", json=body("restart_service", {"service": "checkout-api"}))
    assert accepted.status_code == 200
    assert client.resolved[0]["tenant_id"] == TENANT


def test_a_credential_in_approved_input_never_reaches_the_command(client: TestClient) -> None:
    """Red team: approval for text that happens to carry a token."""
    arguments = {**PR_ARGS, "body": "leaked ghp_" + "a" * 36}
    response = client.post("/execute", json=body("open_remediation_pr", arguments))

    assert response.status_code == 403
    assert "argv" not in client.captured, "gh must not have run"
    assert response.json()["detail"]["reason"] == "dlp_blocked"
    assert "ghp_" not in response.text
    # The refusal is recorded even though no command ran and no result exists.
    assert [event["event_type"] for event in client.ledger] == ["dlp.event"]
    assert client.ledger[0]["payload"]["action"] == "block"
    assert "ghp_" not in str(client.ledger)


def test_detector_outage_refuses_the_operator_too(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_: Any, **__: Any) -> Any:
        raise urllib.error.URLError("name resolution")

    monkeypatch.setattr(dlp, "urlopen", boom)
    response = client.post("/execute", json=body("restart_service", {"service": "checkout-api"}))

    assert response.status_code == 503
    assert "argv" not in client.captured
    assert [event["event_type"] for event in client.ledger] == ["dlp.event"]
    assert client.ledger[0]["payload"]["error"]


def test_a_secret_in_an_illegal_argument_is_refused_by_the_gate(
    client: TestClient,
) -> None:
    """A PR title with a metacharacter and a token: the gate must answer, not the parser."""
    secret = "ghp_" + "A1b2" * 8
    arguments = {**PR_ARGS, "title": f"rotate {secret}; now"}
    response = client.post("/execute", json=body("open_remediation_pr", arguments))

    assert response.status_code == 403
    assert response.json()["detail"]["reason"] == "dlp_blocked"
    assert secret not in response.text
    # A refusal is also an event the auditor must see.
    assert [event["event_type"] for event in client.ledger] == ["dlp.event"]


def test_a_metacharacter_without_a_secret_names_the_position(client: TestClient) -> None:
    """No value, no command: the caller learns where the problem is, not what it was."""
    arguments = {**PR_ARGS, "title": "Restart; rm -rf /"}
    response = client.post("/execute", json=body("open_remediation_pr", arguments))

    assert response.status_code == 403
    detail = response.json()["detail"]
    assert "shell metacharacter in argument" in detail
    assert "rm -rf" not in response.text
    assert client.ledger == []


def test_a_credential_past_the_output_cap_is_scanned_before_it_is_bounded(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Red team: the secret sat past the old 4000-byte cut (issue #305)."""
    secret = "ghp_" + "A1b2" * 9
    monkeypatch.setattr(runner, "run", lambda _: Done(stdout="x" * 5000 + " " + secret))

    response = client.post("/execute", json=body("restart_service", {"service": "checkout-api"}))

    assert response.status_code == 403
    assert response.json()["detail"]["reason"] == "dlp_blocked"
    assert secret not in response.text


def test_a_credential_straddling_the_output_cap_is_refused(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The old `[:4000]` split the prefix from the rest and served it unchanged."""
    secret = "ghp_" + "A1b2" * 9
    # The space keeps the `\b` the rule needs; the token starts at 3997, so the
    # old `[:4000]` cut through `ghp_` and left a fragment the rule cannot match.
    monkeypatch.setattr(runner, "run", lambda _: Done(stdout="x" * 3996 + " " + secret))

    response = client.post("/execute", json=body("restart_service", {"service": "checkout-api"}))

    assert response.status_code == 403
    assert response.json()["detail"]["reason"] == "dlp_blocked"
    assert secret[:10] not in response.text


def test_harmless_output_longer_than_the_cap_is_bounded_not_dropped(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Scan-then-bound still returns the head and tail, with proof of the cut."""
    monkeypatch.setattr(runner, "run", lambda _: Done(stdout="line\n" * 2000))

    response = client.post("/execute", json=body("restart_service", {"service": "checkout-api"}))

    assert response.status_code == 200
    served = response.json()["stdout"]
    assert "bytes omitted" in served
    assert len(served.encode()) <= 4000
    assert served.startswith("line\n")


def test_the_approval_diff_comes_from_the_compare_endpoint(client: TestClient) -> None:
    """The operator reads the change itself; the caller only names the branches."""
    response = client.post("/diff", json=diff_body())

    assert response.status_code == 200
    assert response.json()["diff"] == "ok"
    assert client.captured["argv"] == [
        "gh",
        "api",
        "-H",
        "Accept: application/vnd.github.diff",
        "repos/acme/infra/compare/main...fix/oom-restart",
    ]


def test_a_tool_without_a_change_has_no_diff_to_render(client: TestClient) -> None:
    response = client.post("/diff", json={**diff_body(), "tool": "restart_service"})

    assert response.status_code == 400
    assert client.captured == {}


def test_the_diff_endpoint_requires_a_run_token(client: TestClient) -> None:
    """Red team: a peer on the internal network asking the T1 writer for a URL."""
    anonymous = TestClient(operator_module.app)
    response = anonymous.post("/diff", json=diff_body())

    assert response.status_code == 401
    assert client.captured == {}


def test_the_diff_endpoint_reads_the_arguments_from_the_row(client: TestClient) -> None:
    """The caller names the approval; it cannot restate the change (#90)."""
    forged = client.post("/diff", json={**diff_body(), "arguments": PR_ARGS})

    assert forged.status_code == 422, "the body has no field for arguments"
    assert client.captured == {}

    client.approval_row["arguments"] = {
        **PR_ARGS,
        "head": "fix/from-the-row",
    }
    response = client.post("/diff", json=diff_body())

    assert response.status_code == 200
    assert client.captured["argv"][-1] == "repos/acme/infra/compare/main...fix/from-the-row"


def test_a_missing_approval_row_has_no_diff(client: TestClient) -> None:
    client.approval_row["present"] = False

    response = client.post("/diff", json=diff_body())

    assert response.status_code == 404
    assert client.captured == {}


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("head", "../../etc/passwd"),
        ("head", "-upload-pack=evil"),
        ("base", "main/../../x"),
        ("repo", "acme/..evil"),
    ],
)
def test_a_name_that_is_a_path_is_refused_before_gh_runs(
    client: TestClient, field: str, value: str
) -> None:
    client.approval_row["arguments"] = {**PR_ARGS, field: value}
    response = client.post("/diff", json=diff_body())

    assert response.status_code == 409
    assert client.captured == {}, "gh must not have run"


def test_a_failed_comparison_says_so_without_serving_gh_stderr(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        runner, "run", lambda _: Done(returncode=1, stdout="", stderr="gh: Not Found")
    )
    response = client.post("/diff", json=diff_body())

    assert response.status_code == 409
    assert "exited 1" in response.json()["detail"]["reason"]
    assert "Not Found" not in response.text


def test_a_credential_in_the_diff_is_refused_not_redacted(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A redacted diff is not the change under review, so DLP blocks it whole."""
    secret = "ghp_" + "A1b2" * 9
    monkeypatch.setattr(runner, "run", lambda _: Done(stdout="+token: " + secret))

    response = client.post("/diff", json=diff_body())

    assert response.status_code == 403
    assert response.json()["detail"]["reason"] == "dlp_blocked"
    assert secret not in response.text
