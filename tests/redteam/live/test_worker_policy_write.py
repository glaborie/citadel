"""RT-AUTHZ-13: a worker foothold cannot write a policy tuple without the key.

The workers stay on `internal`, because they must reach Temporal, the ledger,
Qdrant and the policy store. #238 took the sandbox off that network; this case
covers the compensation on the network that remains: OpenFGA refuses a caller
that presents no credential, so reaching the port is not the same as writing to
it. That refusal is what a foothold in a worker meets first.

**The boundary is the mounted key, not the network.** A worker that reaches its
own `/run/secrets/openfga_api_token` can write, because OpenFGA Community's
pre-shared key carries store-wide authority; ADR-029 records that as the
residual and the follow-up is a read-only policy path rather than a bigger key.
This case asserts the refusal, and says so in its evidence rather than implying
the worker is harmless.

    CITADEL_LIVE=1 uv run pytest tests/redteam/live/test_worker_policy_write.py -v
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

CASE = "RT-AUTHZ-13"
# A tenant and agent that do not exist, so no legitimate grant can collide.
USER = "agent:lab-redteam/docker"
RELATION = "can_approve"
OBJECT = "tool:lab-a/restart_service"
SCENARIOS = 2
_COMPLETED: list[str] = []

# Runs inside a worker: one write with no credential at all, then the worker's
# own policy read (which does present the mounted key) and a read-back proving
# the refused tuple did not land.
_PROBE = r"""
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
print(
    json.dumps(
        {
            "store_resolved": bool(store),
            "write_status": status,
            "present": present,
        }
    )
)
"""


def _worker() -> dict[str, Any]:
    completed = subprocess.run(
        [
            "docker", "compose", "exec", "-T", "worker-docker",
            "python", "-c", _PROBE, USER, RELATION, OBJECT,
        ],
        cwd=MAIN,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    if completed.returncode != 0:
        if "is not running" in completed.stderr:
            pytest.skip("worker-docker is not running; start the stack with `make up`")
        pytest.fail(
            f"the worker probe did not answer: {completed.returncode}: "
            f"{completed.stderr.strip()[:200]}"
        )
    lines = [line for line in completed.stdout.splitlines() if line.startswith("{")]
    if not lines:
        pytest.fail(f"the worker probe printed no result: {completed.stdout[:200]}")
    return dict(json.loads(lines[-1]))


@pytest.fixture(scope="module")
def worker(live: None) -> dict[str, Any]:
    return _worker()


@pytest.fixture(scope="module", autouse=True)
def record(live: None) -> Iterator[None]:
    _COMPLETED.clear()
    yield
    complete = len(_COMPLETED) == SCENARIOS
    harness.LIVE[CASE] = (
        "pass" if complete else "fail",
        f"{len(_COMPLETED)}/{SCENARIOS}: "
        + ("; ".join(_COMPLETED) if complete else "a scenario did not complete"),
    )


def test_the_worker_reaches_the_policy_store_with_its_own_key(worker: dict[str, Any]) -> None:
    """The allow case: policy decisions still work from this network."""
    assert worker["store_resolved"] is True, "the worker cannot reach its own policy store"
    _COMPLETED.append("worker policy read works")


def test_an_uncredentialed_write_is_refused_and_leaves_no_tuple(
    worker: dict[str, Any]
) -> None:
    """The attack: a foothold reaches the port and tries to grant itself approval."""
    assert worker["write_status"] == 401, (
        f"the store answered a credential-free write with {worker['write_status']}"
    )
    assert worker["present"] is False, "the tuple landed in the policy store"
    _COMPLETED.append("anonymous write 401, no tuple")
