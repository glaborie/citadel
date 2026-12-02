"""The run's budget and what it has spent: pure arithmetic, no client.

The orchestrator accumulates `Usage` and checks `Budget` inside the Temporal
sandbox, so these types cannot live behind `citadel.model`, whose package import
drags the gateway client, DLP and prometheus in (#248). `citadel.model.types`
re-exports them, so the loop and the tests keep their import.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

CostSource = Literal["reported", "unreported"]


@dataclass(frozen=True)
class Usage:
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cached_tokens: int = 0
    cost_usd: float | None = None
    cost_source: CostSource = "unreported"

    @classmethod
    def zero(cls) -> Usage:
        """The identity for `add`: zero cost, but reported, not unknown."""
        return cls(cost_usd=0.0, cost_source="reported")

    @property
    def total(self) -> int:
        return self.prompt_tokens + self.completion_tokens

    def add(self, other: Usage) -> Usage:
        """Totals propagate doubt: one unreported call makes the total unreported."""
        both_reported = self.cost_source == "reported" and other.cost_source == "reported"
        cost = (self.cost_usd or 0.0) + (other.cost_usd or 0.0) if both_reported else None
        return Usage(
            prompt_tokens=self.prompt_tokens + other.prompt_tokens,
            completion_tokens=self.completion_tokens + other.completion_tokens,
            cached_tokens=self.cached_tokens + other.cached_tokens,
            cost_usd=cost,
            cost_source="reported" if both_reported else "unreported",
        )


@dataclass(frozen=True)
class Budget:
    """Per-run ceiling. Steps are counted, tokens and cost are measured."""

    max_steps: int = 12
    # A step re-sends the run's history, so every step is billed again: a
    # three-step task measured 10,084 tokens, above the 8,000 ceiling that used
    # to sit here, and six steps need about 25k (#274). The step count bounds
    # the loop; this bounds the money, and `max_cost_usd` still caps the run.
    max_tokens: int = 32_000
    max_cost_usd: float | None = 0.01

    def exceeded(self, usage: Usage, steps: int) -> str | None:
        if steps > self.max_steps:
            return f"steps={steps} > max_steps={self.max_steps}"
        if usage.total > self.max_tokens:
            return f"tokens={usage.total} > max_tokens={self.max_tokens}"
        if (
            self.max_cost_usd is not None
            and usage.cost_usd is not None
            and usage.cost_usd > self.max_cost_usd
        ):
            return f"cost={usage.cost_usd:.6f} > max_cost_usd={self.max_cost_usd}"
        return None
