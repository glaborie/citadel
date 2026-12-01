"""The read shapes the API and the console agree on.

A query parameter names a column only if it is in one of these maps. Both sides
import them, so the console's sort headers and the API's ORDER BY cannot drift
apart, and nothing a caller types reaches SQL (#248).
"""

from __future__ import annotations

import urllib.parse
from typing import Final

from pydantic import BaseModel

RUN_SORTS: Final = {
    "id": "id",
    "user": "user_id",
    "agent": "agent_id",
    "tier": "risk_tier",
    "status": "status",
    "created": "created_at",
}

AUDIT_SORTS: Final = {"seq": "seq", "event": "event_type", "actor": "actor_id", "at": "created_at"}

# One page of a view, never the whole ledger: the console shows what fits and the
# API refuses to hold a tenant's history in one response.
PAGE_LIMIT: Final = 100


def order_by(columns: dict[str, str], sort: str, direction: str, default: str) -> str:
    """Only a whitelisted column reaches SQL; an unknown sort falls back."""
    column = columns.get(sort, columns[default])
    return f"{column} {'DESC' if direction == 'desc' else 'ASC'}"


class RunQuery(BaseModel):
    """The run list's query: five filters, one whitelisted sort, one direction.

    A model rather than seven parameters, so the console and the API parse the
    same names the same way and neither grows a parameter list (#248).
    """

    sort: str = "created"
    dir: str = "desc"
    run: str = ""
    user: str = ""
    agent: str = ""
    tier: str = ""
    status: str = ""

    def filters(self) -> dict[str, str]:
        return {
            "run": self.run,
            "user": self.user,
            "agent": self.agent,
            "tier": self.tier,
            "status": self.status,
        }

    def as_query(self) -> str:
        return urllib.parse.urlencode({**self.filters(), "sort": self.sort, "dir": self.dir})


class AuditQuery(BaseModel):
    """The audit view's query: an event type, an actor, a payload search and a sort."""

    sort: str = "seq"
    dir: str = "desc"
    event_type: str = ""
    actor: str = ""
    q: str = ""

    def stripped(self) -> AuditQuery:
        return AuditQuery(
            sort=self.sort,
            dir=self.dir,
            event_type=self.event_type.strip(),
            actor=self.actor.strip(),
            q=self.q.strip(),
        )

    def filters(self) -> dict[str, str]:
        return {"event_type": self.event_type, "actor": self.actor, "q": self.q}

    def as_query(self) -> str:
        return urllib.parse.urlencode({**self.filters(), "sort": self.sort, "dir": self.dir})
