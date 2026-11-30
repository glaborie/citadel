"""#238: the sandbox shares no network with a control-plane store.

The runner executes model-chosen commands and parses output from untrusted
sources, and ADR-012 assumes a compromise there rather than betting against one.
On `internal` a foothold reached the policy store (unauthenticated writes, so a
`can_approve` tuple), every tenant's vector collection, Temporal and the operator
with its raw socket: the network was the whole difference between "contained"
and "control plane". These guards keep the runner on `tools` and `sandbox` only,
and fail if a store is quietly put back on either one.
"""

from __future__ import annotations

import re
from pathlib import Path

COMPOSE = Path(__file__).resolve().parents[1] / "compose.yaml"

# Stores whose reachability from the sandbox was the finding. Named rather than
# derived from the network membership: this is the list that must stay out.
CONTROL_PLANE = (
    "openfga",
    "qdrant",
    "temporal",
    "postgres",
    "operator",
    "api",
    "keycloak",
    "mlflow",
    "omniroute",
)

# The services the sandbox is allowed to talk to, and why it shares `tools`.
CALLERS = (
    "presidio",
    "worker-orchestrator",
    "worker-docker",
    "worker-github",
    "worker-researcher",
    "github-egress",
)


def service_block(compose: str, name: str) -> str:
    lines = compose.splitlines()
    for index, line in enumerate(lines):
        if line == f"  {name}:":
            block: list[str] = []
            for following in lines[index + 1 :]:
                if following[:2] == "  " and following[:4] != "    " and following.strip():
                    break
                block.append(following)
            return "\n".join(block)
    raise AssertionError(f"service {name!r} not found in compose.yaml")


def networks(block: str) -> list[str]:
    found = re.search(r"^    networks:\n((?:      (?:#.*|- \S+)(?:\n|$))+)", block, re.MULTILINE)
    assert found is not None, "the service must declare its networks explicitly"
    return re.findall(r"- (\S+)", found.group(1))


def test_the_sandbox_joins_only_its_callers_and_the_socket_proxy() -> None:
    joined = networks(service_block(COMPOSE.read_text(encoding="utf-8"), "tool-runner"))

    assert sorted(joined) == ["sandbox", "tools"], (
        "the tool runner belongs on `tools` (its callers) and `sandbox` (the "
        "socket proxy) only; anything else puts a foothold next to a store"
    )


def test_no_control_plane_store_shares_a_network_with_the_sandbox() -> None:
    compose = COMPOSE.read_text(encoding="utf-8")
    runner = set(networks(service_block(compose, "tool-runner")))

    for name in CONTROL_PLANE:
        shared = runner & set(networks(service_block(compose, name)))
        assert not shared, (
            f"{name} is reachable from the tool runner on {sorted(shared)}: a "
            "sandbox compromise would be policy, tenant data or workflow authority"
        )


def test_the_callers_and_the_detector_are_the_ones_on_tools() -> None:
    compose = COMPOSE.read_text(encoding="utf-8")

    for name in CALLERS:
        joined = networks(service_block(compose, name))
        assert "tools" in joined, (
            f"{name} calls the sandbox, or the sandbox calls it, and `internal` "
            "is no longer a path between them"
        )


NO_SEGREGATION = """\
services:
  tool-runner:
    image: example
    networks:
      - internal
      - sandbox
  openfga:
    image: example
    networks:
      - internal
"""


def test_the_guard_notices_a_sandbox_left_on_the_internal_network() -> None:
    runner = set(networks(service_block(NO_SEGREGATION, "tool-runner")))
    store = set(networks(service_block(NO_SEGREGATION, "openfga")))

    assert runner & store == {"internal"}, "the extractor must see the shared network"
    assert runner != {"sandbox", "tools"}, "the first guard must reject this shape"
    assert "presidio" not in service_block(NO_SEGREGATION, "tool-runner"), (
        "the extractor must stop at the next service"
    )
