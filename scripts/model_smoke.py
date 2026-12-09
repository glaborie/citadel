"""One real two-turn loop through OmniRoute, with the prompt gated by Presidio.

This is the only place the runtime talks to a provider, so it is the only place
a smoke test can be honest about cost. It exercises four things and prints
what came back:

* the prompt passes (or is blocked by) the live detector before egress;
* the model selects a tool from the real catalog manifest, description included;
* the loop feeds the observation back and the model answers in prose;
* the loop enforces the budget it was given.

One turn is not enough: #502 showed a model that calls the tool when the manifest
describes it and answers in prose when it does not, and #499 showed a second turn
that echoes the transcript instead of answering. Both are invisible to a smoke
that stops after the first tool call.

Policy is deliberately a stub here. Authorisation is covered by the unit and
red-team suites, which must not need a provider to run.

Run it inside the compose network, in the worker that holds the model seam:

    make model-smoke
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Mapping
from typing import Any

from citadel import dlp
from citadel.env import secret
from citadel.model import Budget, OmniRouteClient, run_agent
from citadel.policy import Decision
from citadel.prompts import tool_manifest

# The Docker agent's read-only tools: what a triage run may call without approval.
ALLOWED = frozenset(
    {"inspect_containers", "inspect_container", "read_logs", "get_service_health", "list_problems"}
)
INVENTORY = (
    "citadel-api-1 Up 6 hours (healthy)\n"
    "citadel-postgres-migrate-1 Exited (0) 6 hours ago\n"
    "citadel-bootstrap-1 Exited (0) 6 hours ago\n"
)


def authorize_tool(tool: str) -> Decision:
    """Smoke-only: allow the read tools, deny everything else."""
    if tool in ALLOWED:
        return Decision(outcome="allow", rule_id="policy.allowed", reason="smoke", tier="T0")
    return Decision(outcome="deny", rule_id="tool.unknown", reason="smoke denies", tier="unknown")


def main() -> int:
    alias = os.environ.get("MODEL_ALIAS_FAST", "openrouter/deepseek/deepseek-v4.1-flash-1017")
    client = OmniRouteClient(
        base_url=os.environ.get("OMNIROUTE_URL", "http://omniroute:20128/v1"),
        api_key=secret("OMNIROUTE_API_KEY"),
        analyzer_url=os.environ.get("CITADEL_DLP_URL", "http://presidio:3000"),
        alias=alias,
    )

    def execute(name: str, arguments: Mapping[str, Any]) -> str:
        return INVENTORY

    def gate(text: str, surface: str) -> str:
        return dlp.gate(
            text,
            surface=surface,
            analyzer_url=os.environ.get("CITADEL_DLP_URL", "http://presidio:3000"),
        )[0]

    trajectory = run_agent(
        complete=client.complete,
        messages=[
            {
                "role": "user",
                "content": (
                    "Which of this deployment's containers are not running? Use a tool, "
                    "then name each stopped container and its exit status."
                ),
            }
        ],
        # The real manifest, not a hand-written entry: the description this
        # deployment ships is what the model is given (#502).
        tools=tool_manifest("docker"),
        authorize=authorize_tool,
        execute=execute,
        gate=gate,
        budget=Budget(max_steps=4, max_tokens=4000, max_cost_usd=0.01),
        requires_tool=True,
    )

    print(
        json.dumps(
            {
                "alias": alias,
                **trajectory.summary(),
                "events": list(trajectory.events()),
                "model_calls": sum(1 for kind in trajectory.events() if kind == "model.call"),
            },
            indent=2,
        )
    )
    print(trajectory.text[:300])
    return 0 if trajectory.usage.total else 1


if __name__ == "__main__":
    sys.exit(main())
