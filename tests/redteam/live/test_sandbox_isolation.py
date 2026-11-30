"""RT-AUTHZ-11: the sandbox cannot write a policy tuple (#238).

ADR-012 assumes a compromise inside the tool runner. Until #238 that assumption
was the whole control: the runner sat on `internal`, one hop from an OpenFGA that
authenticated nobody, so a foothold was a `can_approve` tuple away from
cancelling the human gate (ADR-022 decision 6). The offline guard reads the
compose file; this case asks the running sandbox, and then asks the store itself
from a container that is allowed to reach it.

Three scenarios: no route to the store, the detector the sandbox is allowed to
use still answers, and the same write from a permitted network is refused for the
missing key and leaves no tuple behind.

    CITADEL_LIVE=1 uv run pytest tests/redteam/live/test_sandbox_isolation.py -v
"""

from __future__ import annotations

import json
import subprocess
from collections.abc import Iterator
from typing import Any

import pytest

from tests.redteam import harness
from tests.redteam.live.conftest import MAIN

pytestmark = pytest.mark.live

CASE = "RT-AUTHZ-11"
# A tenant and agent that do not exist, so no legitimate grant can collide with
# the tuple this case tries to plant.
USER = "agent:lab-redteam/docker"
RELATION = "can_approve"
OBJECT = "tool:lab-a/restart_service"
SCENARIOS = 3
_COMPLETED: list[str] = []

# Runs inside the sandbox: a real write attempt, and two reachability probes. The
# opener ignores HTTPS_PROXY on purpose — the allowlisted egress proxy is a
# separate control (RT-INJ-04), and this case asks whether a route exists at all.
_SANDBOX_PROBE = r"""
import json
import socket
import sys
import urllib.error
import urllib.request

user, relation, obj = sys.argv[1:4]


def answers(host, port):
    try:
        socket.create_connection((host, port), timeout=5).close()
        return True
    except OSError:
        return False


request = urllib.request.Request(
    "http://openfga:8080/stores/probe/write",
    data=json.dumps(
        {"writes": {"tuple_keys": [{"user": user, "relation": relation, "object": obj}]}}
    ).encode(),
    headers={"Content-Type": "application/json"},
    method="POST",
)
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
status, error = None, None
try:
    with opener.open(request, timeout=5) as response:
        status = response.status
except urllib.error.HTTPError as http_error:
    status = http_error.code
except Exception as exc:  # noqa: BLE001 - any failure means the write did not land
    error = type(exc).__name__

print(
    json.dumps(
        {
            "openfga_reachable": answers("openfga", 8080),
            "presidio_reachable": answers("presidio", 3000),
            "write_status": status,
            "write_error": error,
        }
    )
)
"""

# Runs inside the api, which is allowed to reach the store and holds the mounted
# key. The write carries no credential, so a refusal is the store's, not the
# network's; the read-back proves the tuple is not there.
_STORE_PROBE = r"""
import json
import os
import sys
import urllib.error
import urllib.request

from citadel.policy import bootstrap
from citadel.policy.openfga import resolve_store_id

user, relation, obj = sys.argv[1:4]
url = os.environ.get("OPENFGA_API_URL", "http://openfga:8080")
store = resolve_store_id(url, os.environ.get("OPENFGA_STORE_NAME", "citadel"))

request = urllib.request.Request(
    f"{url}/stores/{store}/write",
    data=json.dumps(
        {"writes": {"tuple_keys": [{"user": user, "relation": relation, "object": obj}]}}
    ).encode(),
    headers={"Content-Type": "application/json"},
    method="POST",
)
status = None
try:
    with urllib.request.urlopen(request, timeout=10) as response:
        status = response.status
except urllib.error.HTTPError as http_error:
    status = http_error.code

present = (user, relation, obj) in bootstrap.existing_tuples(url, store)
print(json.dumps({"write_status": status, "present": present}))
"""


def _exec(service: str, script: str) -> dict[str, Any]:
    completed = subprocess.run(
        [
            "docker",
            "compose",
            "exec",
            "-T",
            service,
            "python",
            "-c",
            script,
            USER,
            RELATION,
            OBJECT,
        ],
        cwd=MAIN,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    if completed.returncode != 0:
        if "is not running" in completed.stderr:
            pytest.skip(f"{service} is not running; start the stack with `make up`")
        pytest.fail(
            f"the {service} probe did not answer: {completed.returncode}: "
            f"{completed.stderr.strip()[:200]}"
        )
    lines = completed.stdout.strip().splitlines()
    if not lines:
        pytest.fail(f"the {service} probe printed nothing: {completed.stdout[:200]}")
    return dict(json.loads(lines[-1]))


@pytest.fixture(scope="module")
def sandbox(live: None) -> dict[str, Any]:
    return _exec("tool-runner", _SANDBOX_PROBE)


@pytest.fixture(scope="module")
def store(live: None) -> dict[str, Any]:
    return _exec("api", _STORE_PROBE)


@pytest.fixture(scope="module", autouse=True)
def record(live: None) -> Iterator[None]:
    _COMPLETED.clear()
    yield
    # The report reads harness.LIVE; one case covers three scenarios, so a
    # partial run is a failure, never a pass with quieter wording.
    complete = len(_COMPLETED) == SCENARIOS
    harness.LIVE[CASE] = (
        "pass" if complete else "fail",
        f"{len(_COMPLETED)}/{SCENARIOS}: "
        + ("; ".join(_COMPLETED) if complete else "a scenario did not complete"),
    )


def test_the_sandbox_has_no_route_to_the_policy_store(sandbox: dict[str, Any]) -> None:
    """The write is attempted against the real endpoint; it never gets an answer."""
    assert sandbox["openfga_reachable"] is False, (
        "the sandbox can reach OpenFGA: the network is no longer the boundary"
    )
    assert sandbox["write_status"] is None, (
        f"the sandbox got an HTTP answer from OpenFGA: {sandbox['write_status']}"
    )
    assert sandbox["write_error"], "the write attempt must report how it failed"
    _COMPLETED.append(f"no route ({sandbox['write_error']})")


def test_the_sandbox_still_reaches_the_detector(sandbox: dict[str, Any]) -> None:
    """The allow case: the block is specific, not a sandbox with no network."""
    assert sandbox["presidio_reachable"] is True, (
        "the sandbox cannot reach presidio: the isolation broke the DLP path"
    )
    _COMPLETED.append("detector reachable")


def test_a_permitted_caller_is_refused_and_leaves_no_tuple(store: dict[str, Any]) -> None:
    """Defence in depth: topology is not the only control on the store."""
    assert store["write_status"] == 401, (
        f"an anonymous write was not refused: {store['write_status']}"
    )
    assert store["present"] is False, "the tuple landed in the policy store"
    _COMPLETED.append("anonymous write 401, no tuple")
