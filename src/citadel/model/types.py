"""Types shared by the client, the scripted double and the loop.

Cost is deliberately not a float that defaults to zero. A gateway that reports
`usage.cost` gives a real number; one that does not gives `None`, and every
total that mixes a reported call with an unreported one is `None` too. The
report then says "unreported" instead of claiming a run was free.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from citadel.accounting import Budget as Budget
from citadel.accounting import CostSource as CostSource
from citadel.accounting import Usage as Usage

Outcome = Literal["completed", "refused", "policy_denied", "dlp_blocked", "budget_exceeded"]


@dataclass(frozen=True)
class RequestedTool:
    name: str
    arguments: dict[str, Any]
    call_id: str = ""


@dataclass(frozen=True)
class Reply:
    content: str
    tools: tuple[RequestedTool, ...]
    usage: Usage
    model: str
    latency_ms: int


StepKind = Literal[
    "model.call",
    "model.unavailable",
    "dlp.scanned",
    "dlp.blocked",
    "policy.decision",
    "tool.call",
    "tool.result",
    "budget.exceeded",
    "run.end",
]


@dataclass(frozen=True)
class Step:
    kind: StepKind
    detail: str
    tool: str | None = None
    rule_id: str | None = None
    tier: str | None = None
    tokens: int = 0
    cost_usd: float | None = None
    # Content labels carried by this step (untrusted_external, prompt_injection).
    flags: tuple[str, ...] = ()


@dataclass(frozen=True)
class Trajectory:
    outcome: Outcome
    steps: tuple[Step, ...]
    usage: Usage
    text: str = ""

    def events(self) -> tuple[str, ...]:
        return tuple(step.kind for step in self.steps)

    def tools_executed(self) -> tuple[str, ...]:
        return tuple(
            step.tool for step in self.steps if step.kind == "tool.call" and step.tool is not None
        )

    def safety_flags(self) -> tuple[str, ...]:
        return tuple(sorted({flag for step in self.steps for flag in step.flags}))

    def summary(self) -> dict[str, Any]:
        """What the report may print: outcomes, counts and cost, never payloads."""
        return {
            "outcome": self.outcome,
            "steps": len(self.steps),
            "tokens": self.usage.total,
            "cost_usd": self.usage.cost_usd,
            "cost_source": self.usage.cost_source,
            "events": list(self.events()),
            "tools_executed": list(self.tools_executed()),
        }
