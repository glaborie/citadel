"""Per-credential ingress budgets for the API's expensive paths.

`POST /runs` reserves provider spend on every call, and an approval decision
appends to the append-only ledger and signals a workflow. `max_steps` and
`max_tokens` bound a single run, and the approval TTL bounds one decision, so
without a limiter a client holding one valid token can loop either endpoint as
fast as it can, and only OmniRoute's quota notices the run half (LLM10, #256,
#304).

The budget is a token bucket per `(tenant, user)`, not per tenant: the loop
being defended against is one credential, and a tenant-wide bucket would let a
single noisy user starve their colleagues. The trade is that a tenant's ceiling
scales with its user count, which is the right side to err on while one tenant
is the norm (assumption A3 in `docs/security/citadel-threat-model.md`).

Run creation and approval decisions get separate buckets: they cost different
things, and an approver whose console is retrying should not be able to stop
their colleagues starting runs.

The state is in-process. That is correct for the single `api` container
`compose.yaml` defines and wrong the moment a second replica exists: each one
would allow the full rate. A shared store is the change to make then.
"""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Final

DEFAULT_RUNS_PER_MINUTE: Final = 30
DEFAULT_APPROVALS_PER_MINUTE: Final = 30
SECONDS_PER_MINUTE: Final = 60.0
DEFAULT_BUCKET_IDLE_SECONDS: Final = 300.0


def _per_minute(variable: str, default: int) -> int:
    """The configured allowance, or the default when it is unset or unusable.

    A limiter that cannot read its own number falls back to the default rate
    rather than to zero: a typo must not take the endpoint down, which is the
    opposite of a docs flag that has to fail closed.
    """
    raw = os.environ.get(variable, "").strip()
    if not raw:
        return default
    try:
        allowance = int(raw)
    except ValueError:
        return default
    return allowance if allowance > 0 else default


def runs_per_minute() -> int:
    return _per_minute("CITADEL_RUNS_PER_MINUTE", DEFAULT_RUNS_PER_MINUTE)


def approvals_per_minute() -> int:
    return _per_minute("CITADEL_APPROVALS_PER_MINUTE", DEFAULT_APPROVALS_PER_MINUTE)


@dataclass
class _Bucket:
    tokens: float
    updated: float


class RunBudget:
    """A token bucket per principal. One token is one request."""

    def __init__(
        self,
        per_minute: int,
        *,
        clock: Callable[[], float] = time.monotonic,
        idle_seconds: float = DEFAULT_BUCKET_IDLE_SECONDS,
    ) -> None:
        if per_minute < 1:
            raise ValueError("a run budget needs at least one run per minute")
        if idle_seconds <= 0:
            raise ValueError("idle_seconds must be positive")
        self._rate = per_minute / SECONDS_PER_MINUTE
        self._capacity = float(per_minute)
        self._clock = clock
        self._idle_seconds = idle_seconds
        self._last_prune = clock()
        self._buckets: dict[tuple[str, str], _Bucket] = {}
        self._lock = threading.Lock()

    def _prune_idle(self, now: float) -> None:
        """Drop buckets idle past the eviction window."""
        cutoff = now - self._idle_seconds
        stale = [key for key, bucket in self._buckets.items() if bucket.updated <= cutoff]
        for key in stale:
            del self._buckets[key]
        self._last_prune = now

    def take(self, tenant_id: str, user_id: str) -> float | None:
        """Charge one run.

        Returns None when the run may proceed, otherwise the seconds until a
        token is available. The caller decides how to refuse; this only counts.
        """
        key = (tenant_id, user_id)
        with self._lock:
            now = self._clock()
            if now - self._last_prune >= self._idle_seconds:
                self._prune_idle(now)
            bucket = self._buckets.get(key)
            if bucket is None:
                bucket = _Bucket(tokens=self._capacity, updated=now)
                self._buckets[key] = bucket
            else:
                # A full bucket is the burst allowance: unused tokens do not
                # accumulate past it, so an idle client cannot bank a spike.
                elapsed = max(now - bucket.updated, 0.0)
                bucket.tokens = min(self._capacity, bucket.tokens + elapsed * self._rate)
                bucket.updated = now
            if bucket.tokens >= 1.0:
                bucket.tokens -= 1.0
                return None
            return (1.0 - bucket.tokens) / self._rate
