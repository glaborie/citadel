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
    from citadel.contracts import ToolCall


# `expires_at` comes from the database clock and from this call's own TTL, so the
# deadline the workflow arms and the one the console displays are one number (#245).
_INSERT_REQUEST = (
    "INSERT INTO approval_requests"
    " (tenant_id, run_id, tool, agent_id, arguments, content_flags, tier, rule_id,"
    " requested_by, workflow_id, expires_at)"
    " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s,"
    " now() + (%s * interval '1 second'))"
    " ON CONFLICT (workflow_id) DO NOTHING"
)


def _request_row(call: ToolCall, tier: str, rule_id: str) -> tuple[Any, ...]:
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
        call.approval_ttl_seconds,
    )


def record_request(*, dsn: str, call: ToolCall, tier: str, rule_id: str) -> None:
    """A T1 call is waiting; a retry of that child must not add a second row.

    Each parked child is one call, so the conflict is on `call.workflow_id` (#244).
    The reviewer's view of the change is attached separately, once the operator
    has produced it (issue #90).
    """
    with tenant_connection(dsn, call.tenant_id) as conn:
        conn.execute(_INSERT_REQUEST, _request_row(call, tier, rule_id))


def _transition(dsn: str, tenant_id: str, sql: str, params: tuple[Any, ...]) -> None:
    with tenant_connection(dsn, tenant_id) as conn:
        conn.execute(sql, params)


def set_request_status(
    *, dsn: str, tenant_id: str, status: str, workflow_id: str = "", request_id: str = ""
) -> None:
    """TTL timer closes by workflow_id; a released claim reopens by request_id."""
    if workflow_id:
        _transition(
            dsn,
            tenant_id,
            "UPDATE approval_requests SET status = %s, decided_at = now()"
            " WHERE workflow_id = %s AND status = 'pending'",
            (status, workflow_id),
        )
        return
    _transition(
        dsn,
        tenant_id,
        "UPDATE approval_requests SET status = %s WHERE id = %s::uuid AND status = 'deciding'",
        (status, request_id),
    )


def attach_review(
    *,
    dsn: str,
    tenant_id: str,
    workflow_id: str,
    diff: str | None,
    diff_error: str | None,
) -> None:
    """Attach the operator's diff, or why there is none, to the parked child's row.

    Addressed by `workflow_id`, which is unique to the child that proposed the
    call, so a retried activity updates its own row and no other (#90).
    """
    with tenant_connection(dsn, tenant_id) as conn:
        conn.execute(
            "UPDATE approval_requests SET diff = %s, diff_error = %s WHERE workflow_id = %s",
            (diff, diff_error, workflow_id),
        )


def claim_request(*, dsn: str, tenant_id: str, request_id: str) -> tuple[str, float] | None:
    """Take one pending, unexpired row for a decision, atomically.

    The first caller moves the row to `deciding`; a concurrent decision finds no
    pending row and refuses instead of signalling the same parked child twice.
    Returns `(workflow_id, seconds_of_ttl_left)` or None.
    """
    with tenant_connection(dsn, tenant_id) as conn:
        row = conn.execute(
            "UPDATE approval_requests SET status = 'deciding'"
            " WHERE id = %s::uuid AND status = 'pending' AND expires_at > now()"
            " RETURNING workflow_id, EXTRACT(EPOCH FROM (expires_at - now()))",
            (request_id,),
        ).fetchone()
    if row is None:
        return None
    return str(row[0]), float(row[1])


def existing_decision(
    *, dsn: str, tenant_id: str, run_id: str, request_id: str
) -> tuple[str, dict[str, Any]] | None:
    """The recorded decision for this row, when a retry is delivering the same one.

    The audit row is written before the Temporal signal, so a failed signal
    leaves a decision in the ledger and the row pending. A retry must reuse that
    reference rather than append a second, contradictory decision.
    """
    with tenant_connection(dsn, tenant_id) as conn:
        row = conn.execute(
            "SELECT id, payload FROM audit_events"
            " WHERE event_type = 'approval.decision'"
            " AND payload->>'run_id' = %s"
            " AND payload->>'request_id' = %s"
            " ORDER BY seq DESC LIMIT 1",
            (run_id, request_id),
        ).fetchone()
    if row is None:
        return None
    payload = row[1] if isinstance(row[1], dict) else json.loads(row[1])
    return str(row[0]), payload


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
            " WHERE id = %s::uuid AND status IN ('pending', 'deciding')"
            " RETURNING EXTRACT(EPOCH FROM (now() - created_at))",
            ("approved" if approved else "denied", approver, reason, request_id),
        ).fetchone()
    if closed is not None:
        metrics.approval_decision("approved" if approved else "denied", float(closed[0]))
