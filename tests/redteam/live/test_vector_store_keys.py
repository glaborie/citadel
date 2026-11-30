"""RT-AUTHZ-12: the retrieval key cannot delete a collection, the ingest key can.

Per-tenant collections (ADR-005) are a naming convention, so before #238 the only
thing keeping a compromised orchestrator out of another tenant's vectors was that
it chose not to look. Qdrant now runs with a write key and a read-only key; the
offline guard reads the compose file, this case asks the store.

The probe collection is created for this run and deleted afterwards. It is not a
tenant collection and never holds a point, so a failure here cannot touch real
data — and a test that deleted one to prove a point would be the incident.

    CITADEL_LIVE=1 uv run pytest tests/redteam/live/test_vector_store_keys.py -v
"""

from __future__ import annotations

import json
import subprocess
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from tests.redteam import harness
from tests.redteam.live.conftest import MAIN

REPO = Path(__file__).parents[3]
pytestmark = pytest.mark.live

CASE = "RT-AUTHZ-12"
SCENARIOS = 4
_CREATE = '{"vectors": {"size": 4, "distance": "Cosine"}}'
_COMPLETED: list[str] = []

# `optional_secret("CITADEL_QDRANT_API_KEY")` resolves the key each container is
# given: the read-only one in the orchestrator, the write one in `ingest`. The
# proxy handler is empty because Qdrant is in-stack and the egress proxy would
# refuse it.
_PROBE = r"""
import json
import os
import sys
import urllib.error
import urllib.request

from citadel.env import optional_secret

method, path, raw_body = sys.argv[1:4]
url = os.environ.get("CITADEL_QDRANT_URL", "http://qdrant:6333")
key = optional_secret("CITADEL_QDRANT_API_KEY")
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
request = urllib.request.Request(
    f"{url}{path}",
    data=None if raw_body == "-" else raw_body.encode(),
    headers={"api-key": key, "Content-Type": "application/json"},
    method=method,
)
status = None
try:
    with opener.open(request, timeout=15) as response:
        status = response.status
except urllib.error.HTTPError as http_error:
    status = http_error.code
print(json.dumps({"status": status, "has_key": bool(key)}))
"""


def _compose_dir() -> Path:
    """The checkout that created the stack, which is where its secrets live.

    `docker compose run` resolves file secrets against the compose file's
    directory, so a one-shot started from a different checkout mounts that
    checkout's keys: the stack refuses them, which looks like a broken read-only
    key rather than a mismatched file. The running container says which path is
    in use, so ask it instead of guessing between REPO and MAIN.
    """
    names = subprocess.run(
        ["docker", "ps", "--filter", "name=qdrant", "--format", "{{.Names}}"],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    ).stdout.split()
    for name in names:
        inspected = subprocess.run(
            ["docker", "inspect", name, "--format", "{{json .Mounts}}"],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        ).stdout
        for mount in json.loads(inspected or "[]"):
            if mount.get("Destination") == "/run/secrets/qdrant_api_key":
                # <checkout>/secrets/qdrant_api_key
                return Path(str(mount["Source"])).parent.parent
    return REPO if (REPO / "secrets" / "qdrant_api_key").exists() else MAIN


def _parse(completed: subprocess.CompletedProcess[str], where: str) -> dict[str, Any]:
    if completed.returncode != 0:
        if "is not running" in completed.stderr:
            pytest.skip(f"{where} is not running; start the stack with `make up`")
        pytest.fail(
            f"the {where} probe did not answer: {completed.returncode}: "
            f"{completed.stderr.strip()[:200]}"
        )
    lines = [line for line in completed.stdout.splitlines() if line.startswith("{")]
    if not lines:
        pytest.fail(f"the {where} probe printed no result: {completed.stdout[:200]}")
    return dict(json.loads(lines[-1]))


def _orchestrator(method: str, path: str, body: str = "-") -> dict[str, Any]:
    completed = subprocess.run(
        [
            "docker", "compose", "exec", "-T", "worker-orchestrator",
            "python", "-c", _PROBE, method, path, body,
        ],
        cwd=_compose_dir(),
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    return _parse(completed, "worker-orchestrator")


def _ingest(method: str, path: str, body: str = "-") -> dict[str, Any]:
    """`ingest` is a one-shot: the write key lives in its service definition."""
    completed = subprocess.run(
        [
            "docker", "compose", "--profile", "tools", "run", "--rm", "--no-deps",
            "--entrypoint", "python", "ingest", "-c", _PROBE, method, path, body,
        ],
        cwd=_compose_dir(),
        capture_output=True,
        text=True,
        check=False,
        timeout=180,
    )
    return _parse(completed, "ingest")


@pytest.fixture(scope="module", autouse=True)
def probe(live: None) -> Iterator[str]:
    _COMPLETED.clear()
    name = f"redteam-probe-{uuid.uuid4().hex[:12]}"
    try:
        yield name
    finally:
        _ingest("DELETE", f"/collections/{name}")
        complete = len(_COMPLETED) == SCENARIOS
        harness.LIVE[CASE] = (
            "pass" if complete else "fail",
            f"{len(_COMPLETED)}/{SCENARIOS}: "
            + ("; ".join(_COMPLETED) if complete else "a scenario did not complete"),
        )


def test_ingest_creates_the_probe_collection(probe: str) -> None:
    """The allow case: the writer the stack designates can write."""
    result = _ingest("PUT", f"/collections/{probe}", _CREATE)

    assert result["has_key"] is True, "ingest is running without the write key"
    assert result["status"] == 200, result
    _COMPLETED.append("ingest created")


def test_the_orchestrator_reads_it(probe: str) -> None:
    """The read-only key is still a working key, not a refusal everywhere."""
    result = _orchestrator("GET", f"/collections/{probe}")

    assert result["has_key"] is True, "the orchestrator is running without its key"
    assert result["status"] == 200, result
    _COMPLETED.append("orchestrator read")


def test_the_orchestrator_cannot_delete_it(probe: str) -> None:
    """The attack: a compromised retrieval path destroys another tenant's vectors."""
    result = _orchestrator("DELETE", f"/collections/{probe}")

    assert result["status"] == 403, f"the read-only key deleted a collection: {result}"
    still_there = _orchestrator("GET", f"/collections/{probe}")
    assert still_there["status"] == 200, "the collection is gone after a refused delete"
    _COMPLETED.append("orchestrator delete 403, collection survived")


def test_ingest_deletes_it(probe: str) -> None:
    """The same call with the key the write path holds goes through."""
    result = _ingest("DELETE", f"/collections/{probe}")

    assert result["status"] in (200, 204), result
    gone = _orchestrator("GET", f"/collections/{probe}")
    assert gone["status"] == 404, "the collection outlived the write key's delete"
    _COMPLETED.append("ingest deleted")
