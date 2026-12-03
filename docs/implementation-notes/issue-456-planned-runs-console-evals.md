# #456 — a planned run is readable and gradable

## What shipped

- **Console.** The run list marks a planned run next to its primary agent
  (`docker · plan`); the marker comes from one `EXISTS` on `plan.created`, so
  the list stays a single query. The run view renders a Plan table in plan order:
  node id, agent, gate decision, step outcome and the gate's reason. `partial`
  is filterable through the existing status filter and is styled distinctly in
  the list; the timeline still shows it on `run.end`.
- **`scripts/debug-run.py`.** `plan.created`, `plan.rejected`, `plan.gate` and
  `plan.step` now get one-line summaries in the text report and the Markdown
  report, so `make debug-report` shows the candidates, the plan, the gate reason
  and each node's outcome.
- **Trajectory schema.** The four plan events are live event types with required
  fields, `plan.gate` decisions and `plan.step` outcomes are validated, and the
  recorder treats them as audited spans so an exported planned run carries the
  `audit_id` the schema requires. `plan.rejected` joined the event table.
- **Evals.** `plan.nodes`, `plan.gate` and `plan.outcome` grade a planned run:
  node agents and dependency order, a planned node with a missing `plan.step`
  fails, a gate decision must match the step, and a `denied`/`failed`/`blocked`
  node must end `partial` while a gate `skip` keeps the run `completed`.
  `plan` is a documented expectation key; `expected_outcome` accepts `partial`.
- **Fixtures.** `devops-017-planned-linked` is the recorded drill (Docker →
  gated GitHub, issue approved and filed) with the issue URL replaced by
  `<redacted-issue-url>`; `devops-018-planned-skip` is the same plan with the
  gate skipping GitHub because the container does not exist. Dataset version is
  4 and the v4 baseline row is recorded.

## Verification

- `make eval`: 271/271 checks across 18 cases.
- `make eval-gate`: 16 gating graders at or above the v4 baseline.
- `make check`: 1565 passed, 53 skipped; ruff, mypy, docs gates and the smell
  gate clean.
- Unit tests pin the two acceptance failures directly: dropping a `plan.step`
  from the linked fixture fails `plan.nodes`, and a denied node that reads
  `completed` fails `plan.outcome`.

Known limit: the live drill recorded on 2026-12-02 is the source of the fixture;
this worktree's stack had no reachable Postgres, so the fixture was assembled
from that recorded ledger rather than re-exported. The decoder path it exercises
(`plan.*` rows → recorder → schema) is covered by `tests/test_recorder.py`.
