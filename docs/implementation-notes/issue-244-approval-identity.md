# #244 — a pending approval is one parked child, not one (run, tool)

## What was wrong

`migrations/0006_approval_requests.sql` created
`CONSTRAINT approval_requests_once UNIQUE (run_id, tool)`, written when one
child workflow existed per run. #161 gave every task-run step its own child
(`child_workflow_id(run_id, tool, step)`), but the constraint stayed.

`record_request` inserted with `ON CONFLICT (run_id, tool) DO NOTHING`, so a run
that proposed `restart_service`, was denied, and proposed it again in a later
step parked a second child whose row was silently dropped. The call never
appeared in the console and could never be decided; the approval TTL then
denied it inside the workflow, but no human ever saw it.

Both the API and `close_request` also addressed the row by `(run_id, tool)`, so
even with two rows the decision could have closed the wrong one.

## What changed

| Surface | Change |
| --- | --- |
| `migrations/0011_approval_request_identity.sql` | Drops `approval_requests_once`; adds `UNIQUE (workflow_id)` and `CHECK (workflow_id <> '')`. Rows with no workflow id are deleted: the API already refused to resume one (`409 approval recorded no workflow to resume`), so nobody could decide them. |
| `citadel/approval_requests.py` | `record_request` conflicts on `workflow_id` (a redelivery of the same child is still a no-op; a different child of the same run is a new row). `close_request` updates by row id. |
| `citadel/api/app.py` | `POST /approvals` requires `request_id`; the row is read by id, and `run_id`/`tool` in the body are a consistency check (409 on mismatch). The row's `content_flags` and `workflow_id` are what the agent-approval path and the signal use. Identity checks (role, self-approval, run token) still run before the row is read. |
| `citadel/ui/app.py` | The console forwards the row id it just read. |

The `approval_requests_once` constraint was the only thing enforcing "a retry
must not add a second row"; that intent is now carried by
`UNIQUE (workflow_id)` and the `ON CONFLICT` target.

## Verification

- Offline: `tests/test_approval_route.py` covers a decision addressed to the
  second of two pending rows for the same tool (signals the second workflow,
  leaves the first pending), a `request_id` mismatched against run/tool (409,
  nothing written), an unknown id (404) and a re-decision of a closed row (409).
  `tests/test_approval_limits.py`, `tests/redteam/harness.py` and the live
  self-approval case carry the new field.
- Live: `tests/redteam/live/test_approval_repeat.py` inserts two rows for the
  same `(run_id, tool)` with different workflow ids (both land), re-inserts the
  first (no-op), and asserts the old constraint is gone and the two new ones
  exist.
