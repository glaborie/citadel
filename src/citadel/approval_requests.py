"""The pending-approval row: written by the specialist, closed by the API.

The row is what the console lists and reads, so the arguments in it have
already passed the DLP gate. Nothing here decides anything; the API remains
the only writer of a decision and the workflow stays the only enforcer.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from citadel import metrics
from citadel.db import tenant_connection

if TYPE_CHECKING:
    from citadel.workflows.types import ToolCall


_INSERT_REQUEST = (
    "INSERT INTO approval_requests"
    " (tenant_id, run_id, tool, agent_id, arguments, content_flags, tier, rule_id,"
    " requested_by, workflow_id, diff, diff_error)"
    " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)"
    " ON CONFLICT (workflow_id) DO NOTHING"
)


def _request_row(
    call: ToolCall, tier: str, rule_id: str, diff: str | None, diff_error: str | None
) -> tuple[Any, ...]:
    return (
        call.tenant_id,
        call.run_id,
        call.tool,
        call.agent_id,
        json.dumps(call.arguments, ensure_ascii=False),
        json.dumps(call.content_flags, ensure_ascii=False),
        tier,
        rule_id,
        call.user_id,
        call.workflow_id,
        diff,
        diff_error,
    )


def record_request(
    *,
    dsn: str,
    call: ToolCall,
    tier: str,
    rule_id: str,
    review: tuple[str | None, str | None] = (None, None),
) -> None:
    """A T1 call is waiting; a retry of that child must not add a second row.

    Each parked child is one call, so the conflict is on `call.workflow_id` (#244).
    `review` is (diff, diff_error): the reviewer's view of the change or the
    reason there is none (issue #90). At most one of the two is set.
    """
    diff, diff_error = review
    with tenant_connection(dsn, call.tenant_id) as conn:
        conn.execute(_INSERT_REQUEST, _request_row(call, tier, rule_id, diff, diff_error))


def close_request(
    *,
    dsn: str,
    tenant_id: str,
    request_id: str,
    approved: bool,
    approver: str,
    reason: str,
) -> None:
    """Mirror the decision onto the row so the console stops listing it.

    Addressed by the row's id, since a second proposal of the same tool is
    another row. Elapsed time comes from the database clock, which both
    timestamps use: a skewed worker clock must not decide how long a human took.
    """
    with tenant_connection(dsn, tenant_id) as conn:
        closed = conn.execute(
            "UPDATE approval_requests"
            " SET status = %s, decided_by = %s, reason = %s, decided_at = now()"
            " WHERE id = %s::uuid AND status = 'pending'"
            " RETURNING EXTRACT(EPOCH FROM (now() - created_at))",
            ("approved" if approved else "denied", approver, reason, request_id),
        ).fetchone()
    if closed is not None:
        metrics.approval_decision("approved" if approved else "denied", float(closed[0]))
