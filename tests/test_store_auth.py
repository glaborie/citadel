"""#238: the policy and vector stores authenticate their callers.

Segregation takes the sandbox off the control-plane network. This is the layer
under it: a caller that does reach OpenFGA or Qdrant still has to present a key,
so a foothold in a worker is not the same as write access to policy, and a
read-only retrieval path cannot delete a collection.

Both secrets arrive as mounted files. `Config.Env` is readable through the socket
proxy (#221), so neither key may appear in an `environment:` block.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from citadel.policy import openfga

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "compose.yaml"
PROVISION = ROOT / "scripts" / "provision-secrets.sh"

OPENFGA_CALLERS = (
    "api",
    "worker-orchestrator",
    "worker-docker",
    "worker-github",
    "worker-researcher",
    "policy-bootstrap",
)


def service_block(name: str) -> str:
    lines = COMPOSE.read_text(encoding="utf-8").splitlines()
    for index, line in enumerate(lines):
        if line == f"  {name}:":
            block: list[str] = []
            for following in lines[index + 1 :]:
                if following[:2] == "  " and following[:4] != "    " and following.strip():
                    break
                block.append(following)
            return "\n".join(block)
    raise AssertionError(f"service {name!r} not found in compose.yaml")


def test_openfga_refuses_an_anonymous_caller() -> None:
    block = service_block("openfga")

    assert "target: /etc/openfga/config.yaml" in block, (
        "OpenFGA must read its pre-shared key from the derived config file: the "
        "image is distroless, so there is no entrypoint to export it"
    )
    assert "openfga_config" in block
    assert "method: preshared" in PROVISION.read_text(encoding="utf-8"), (
        "the provisioning script is what makes the server enforce authentication"
    )


def test_every_openfga_caller_carries_the_token_and_the_sandbox_does_not() -> None:
    for name in OPENFGA_CALLERS:
        block = service_block(name)
        assert "CITADEL_OPENFGA_API_TOKEN_FILE: /run/secrets/openfga_api_token" in block, (
            f"{name} calls OpenFGA and would be refused without the key"
        )
        assert re.search(r"^      - openfga_api_token$", block, re.MULTILINE), (
            f"{name} must mount the secret it points at"
        )

    assert "openfga_api_token" not in service_block("tool-runner"), (
        "the sandbox has no route to OpenFGA; giving it the key would undo that"
    )


def test_qdrant_reads_its_keys_from_mounts_not_the_environment() -> None:
    block = service_block("qdrant")

    assert "environment:" not in block, (
        "Qdrant's keys must be exported at start-up from the mounted files; an "
        "environment entry is Config.Env, which the socket proxy exposes"
    )
    assert 'QDRANT__SERVICE__API_KEY="$$(cat /run/secrets/qdrant_api_key)"' in block
    assert (
        'QDRANT__SERVICE__READ_ONLY_API_KEY="$$(cat /run/secrets/qdrant_read_only_key)"' in block
    )


def test_only_ingest_holds_the_write_key() -> None:
    ingest = service_block("ingest")
    orchestrator = service_block("worker-orchestrator")

    assert "CITADEL_QDRANT_API_KEY_FILE: /run/secrets/qdrant_api_key" in ingest
    assert "qdrant_read_only_key" not in ingest, "the writer needs no read-only key"
    assert "CITADEL_QDRANT_API_KEY_FILE: /run/secrets/qdrant_read_only_key" in orchestrator, (
        "retrieval only reads, so it gets the read-only key"
    )


@pytest.fixture
def token_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "openfga_api_token"
    path.write_text("mounted-preshared-key\n", encoding="ascii")
    monkeypatch.setenv("CITADEL_OPENFGA_API_TOKEN_FILE", str(path))
    monkeypatch.delenv("CITADEL_OPENFGA_API_TOKEN", raising=False)
    return path


def test_the_raw_api_calls_send_the_mounted_key(token_file: Path) -> None:
    assert openfga.auth_headers() == {"Authorization": "Bearer mounted-preshared-key"}


def test_no_key_means_no_header(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CITADEL_OPENFGA_API_TOKEN_FILE", raising=False)
    monkeypatch.delenv("CITADEL_OPENFGA_API_TOKEN", raising=False)

    assert openfga.auth_headers() == {}


def test_the_sdk_client_sends_the_same_header_as_the_raw_calls(token_file: Path) -> None:
    config = openfga.configuration("http://openfga:8080")

    assert config.headers == {"Authorization": "Bearer mounted-preshared-key"}
