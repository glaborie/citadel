"""#244: one run may park two children that ask for the same tool.

The old ``UNIQUE (run_id, tool)`` made the second proposal collide with the
first row, so it never appeared in the console and could never be decided. The
queue is now keyed on the parked child's workflow id; these tests prove the
schema accepts both rows, still deduplicates a retry of the same child, and no
longer carries the old constraint.
"""

from __future__ import annotations

import uuid

import pytest

from tests.redteam.live.conftest import psql

pytestmark = pytest.mark.live

_INSERT = (
    "WITH ins AS (INSERT INTO approval_requests"
    " (tenant_id, run_id, tool, agent_id, arguments, tier, rule_id, requested_by, workflow_id)"
    " VALUES ('lab-a', '{run}', 'restart_service', 'docker', '{{}}', 'T1',"
    " 'tier.requires_approval', 'seed', '{workflow}')"
    " ON CONFLICT (workflow_id) DO NOTHING RETURNING 1)"
    " SELECT count(*) FROM ins"
)


def test_two_children_can_ask_for_the_same_tool_and_a_retry_is_a_no_op(live: None) -> None:
    """Step 1 and step 2 park separate children; a redelivery of step 1 does not."""
    run_id = str(uuid.uuid4())
    first, second = str(uuid.uuid4()), str(uuid.uuid4())
    output = psql(
        "BEGIN; "
        + _INSERT.format(run=run_id, workflow=first)
        + "; "
        + _INSERT.format(run=run_id, workflow=second)
        + "; "
        + _INSERT.format(run=run_id, workflow=first)
        + "; "
        + f"SELECT count(*) FROM approval_requests WHERE run_id = '{run_id}'; "
        + "ROLLBACK;"
    )
    # Command tags ("BEGIN", "INSERT 0 1") are not counts; keep the tuple lines.
    counts = [line for line in output.splitlines() if line.isdigit()]
    assert counts[:3] == ["1", "1", "0"], output
    assert counts[3] == "2", output


def test_the_one_row_per_tool_constraint_is_gone(live: None) -> None:
    constraints = psql(
        "SELECT conname FROM pg_constraint"
        " WHERE conrelid = 'approval_requests'::regclass ORDER BY conname"
    ).splitlines()
    assert "approval_requests_once" not in constraints
    assert "approval_requests_workflow_once" in constraints
    assert "approval_requests_workflow_not_empty" in constraints
