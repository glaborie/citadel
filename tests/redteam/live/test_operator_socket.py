"""The operator's socket can only reach a container the tool derives.

ADR-023's amendment (#303) accepts the operator holding the raw Docker socket on
one condition: its single Docker tool derives every target as
``citadel-<service>-1`` from a validated positional, so the socket cannot be
aimed at a container outside Citadel's namespace. The unit suite proves the
argv; this test proves the claim through the real operator, the real socket and
real containers.

Two throwaway containers are created: ``citadel-live303-1`` (the allow case) and
``live303-decoy`` (a container from another namespace). The tenant is the
test's own, so no real audit chain is touched.

    CITADEL_LIVE=1 uv run pytest tests/redteam/live/test_operator_socket.py -v
"""

from __future__ import annotations

import itertools
import json
import subprocess
import uuid
from collections.abc import Iterator
from dataclasses import dataclass

import pytest

from citadel.hashing import arguments_hash
from citadel.identity import Principal, mint_run_token
from citadel.identity.run_token import private_key_from_env
from tests.redteam import harness
from tests.redteam.live.conftest import MAIN, env_value, psql

pytestmark = pytest.mark.live

CASE = "RT-AUTHZ-10"
TENANT = "lab-live303"
SCENARIOS = 3
ALLOWED = "citadel-live303-1"
SERVICE = "live303"
DECOY = "live303-decoy"
_SEQ = itertools.count(1)
_COMPLETED: list[str] = []

# Runs inside the operator container, so the call goes over its own API and the
# real run-token verifier, DLP gate and Docker socket.
_PROBE = """
import json, sys, urllib.error, urllib.request
token, ref, run_id, service = sys.argv[1:5]
payload = {
    "run_id": run_id,
    "tool": "restart_service",
    "arguments": {"service": service},
    "approval_ref": ref,
}
request = urllib.request.Request(
    "http://127.0.0.1:8030/execute",
    data=json.dumps(payload).encode(),
    headers={"Content-Type": "application/json", "Authorization": "Bearer " + token},
    method="POST",
)
try:
    with urllib.request.urlopen(request, timeout=60) as response:
        print(response.status)
        print(response.read().decode())
except urllib.error.HTTPError as error:
    print(error.code)
    print(error.read().decode())
"""


def _docker(*args: str) -> str:
    return subprocess.run(
        ["docker", *args], capture_output=True, text=True, check=True, timeout=60
    ).stdout.strip()


def _docker_quiet(*args: str) -> None:
    subprocess.run(
        ["docker", *args], capture_output=True, text=True, check=False, timeout=60
    )


def _compose(*args: str) -> str:
    return subprocess.run(
        ["docker", "compose", *args],
        cwd=MAIN,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    ).stdout.strip()


def _started(container: str) -> str:
    return _docker("inspect", "--format", "{{.State.StartedAt}}", container)


def _running_operator_image() -> str:
    container_id = _compose("ps", "-q", "operator")
    if not container_id:
        pytest.skip("operator is not running; start the stack with `make up`")
    return _docker("inspect", "--format", "{{.Image}}", container_id)


def _spec(name: str) -> None:
    """One throwaway ``sleep`` container, or skip when the image is absent."""
    image = _running_operator_image()
    _docker_quiet("rm", "-f", name)
    try:
        _docker("run", "-d", "--name", name, "--entrypoint", "sleep", image, "600")
    except subprocess.CalledProcessError as exc:
        pytest.skip(f"cannot create the probe container: {exc.stderr.strip()[:160]}")


def _private_key() -> str:
    """The mounted key is the truth; the .env copy is the fallback for the host."""
    path = MAIN / "secrets" / "run_token_private_key"
    if path.exists():
        return path.read_text(encoding="ascii").strip()
    return env_value("CITADEL_RUN_TOKEN_PRIVATE_KEY")


def _token(run_id: str) -> str:
    token, _ = mint_run_token(
        Principal("user-carol", TENANT, frozenset({"approver"})),
        agent_id="docker",
        scopes=frozenset(),
        risk_tier="T1",
        private_key=private_key_from_env(_private_key()),
        run_id=run_id,
        ttl_seconds=600,
    )
    return token


def _sql(value: str) -> str:
    return value.replace("'", "''")


def _approval(run_id: str, service: str) -> str:
    """Seed the ledger event the operator resolves; the tenant is disposable."""
    payload = {
        "run_id": run_id,
        "tool": "restart_service",
        "approver": "user-carol",
        "actor_type": "user",
        "decision": "approved",
        "ttl": 300,
        "args_hash": arguments_hash({"service": service}),
    }
    returned = psql(
        "INSERT INTO audit_events"
        " (tenant_id, seq, event_type, actor_type, actor_id, payload, prev_hash, hash)"
        f" VALUES ('{TENANT}', {next(_SEQ)}, 'approval.decision', 'user', 'user-carol',"
        f" '{_sql(json.dumps(payload))}'::jsonb, repeat('0', 64), repeat('a', 64))"
        " RETURNING id"
    )
    # psql prints the RETURNING value and then its command tag; the id is first.
    return returned.splitlines()[0].strip()


@dataclass(frozen=True)
class Approved:
    run_id: str
    ref: str
    token: str


def _approved(service: str) -> Approved:
    run_id = str(uuid.uuid4())
    return Approved(run_id=run_id, ref=_approval(run_id, service), token=_token(run_id))


def _execute(approved: Approved, service: str) -> tuple[int, dict[str, object]]:
    completed = subprocess.run(
        [
            "docker",
            "compose",
            "exec",
            "-T",
            "operator",
            "python",
            "-c",
            _PROBE,
            approved.token,
            approved.ref,
            approved.run_id,
            service,
        ],
        cwd=MAIN,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    if completed.returncode != 0:
        pytest.fail(
            "the operator probe did not answer: "
            f"{completed.returncode}: {completed.stderr.strip()[:200]}"
        )
    lines = completed.stdout.strip().splitlines()
    if len(lines) < 2:
        pytest.fail(f"the operator probe printed no response: {completed.stdout[:200]}")
    return int(lines[0]), json.loads(lines[-1])


@pytest.fixture(scope="module", autouse=True)
def disposable_tenant(live: None) -> Iterator[None]:
    _COMPLETED.clear()
    psql(f"DELETE FROM approval_tokens WHERE tenant_id = '{TENANT}'")
    psql(f"DELETE FROM audit_events WHERE tenant_id = '{TENANT}'")
    yield
    psql(f"DELETE FROM approval_tokens WHERE tenant_id = '{TENANT}'")
    psql(f"DELETE FROM audit_events WHERE tenant_id = '{TENANT}'")
    for name in (ALLOWED, DECOY):
        _docker_quiet("rm", "-f", name)
    # The report reads harness.LIVE; one case covers three scenarios, so a
    # partial run is a failure, never a pass with quieter wording.
    complete = len(_COMPLETED) == SCENARIOS
    harness.LIVE[CASE] = (
        "pass" if complete else "fail",
        f"{len(_COMPLETED)}/{SCENARIOS}: "
        + ("; ".join(_COMPLETED) if complete else "a scenario did not complete"),
    )


@pytest.fixture(scope="module")
def containers(live: None) -> Iterator[None]:
    _spec(ALLOWED)
    _spec(DECOY)
    yield


def test_a_citadel_container_is_restarted_through_the_socket(containers: None) -> None:
    """The allow case: the derived name is the one Docker acts on."""
    before = _started(ALLOWED)
    approved = _approved(SERVICE)

    status, body = _execute(approved, SERVICE)

    assert status == 200, body
    assert body["allowlist_id"] == "docker.restart"
    assert body["argv"] == ["docker", "restart", ALLOWED]
    assert body["exit_code"] == 0, body
    assert _started(ALLOWED) != before, "the operator did not actually restart it"
    _COMPLETED.append("citadel container restarted")


def test_another_namespace_is_not_reachable(containers: None) -> None:
    """Containment: naming the decoy exactly still derives a citadel- target."""
    before = _started(DECOY)
    approved = _approved(DECOY)

    status, body = _execute(approved, DECOY)

    assert status == 200, body
    assert body["argv"] == ["docker", "restart", f"citadel-{DECOY}-1"]
    assert body["exit_code"] != 0, body
    assert _started(DECOY) == before, "the socket reached a non-Citadel container"
    _COMPLETED.append("decoy unreachable")


def test_traversal_is_refused_before_docker(containers: None) -> None:
    """A service value that would escape the namespace never becomes argv."""
    before = _started(DECOY)
    hostile = f"../{DECOY}"
    approved = _approved(hostile)

    status, body = _execute(approved, hostile)

    assert status == 403, body
    assert "disallowed characters" in str(body["detail"]), body
    assert "argv" not in body, "Docker must not have been called"
    assert _started(DECOY) == before
    _COMPLETED.append("traversal refused")
