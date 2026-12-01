# Issue #245 — one approval deadline, in the workflow input and on the row

**Decision:** `CITADEL_APPROVAL_TTL_SECONDS` is read once, by the API, at import.
`POST /runs` records the value in `RunInput.approval_ttl_seconds`, the
orchestrator carries it into every `ToolCall`, and `SpecialistWorkflow` arms its
wait from `call.approval_ttl_seconds`. The pending row stores `expires_at`
(`now() + ttl`, database clock) when it is written. The console and the API
compare against that column; the specialist marks the row `expired` when its
timer fires.

## Why four readers was a defect, not a convention

The number was read at import in `workflows/types.py`, in the API, and in the
console, and set independently on six Compose services. Two failures followed:

- **Replay.** The wait duration was not workflow input or history-derived state.
  A worker restarted with a different value replayed an in-flight
  `SpecialistWorkflow` with a different timeout, and Temporal does not call that
  nondeterminism. The deadline the code said it enforced and the one it did
  enforce could silently differ.
- **Drift between enforcers.** The console flipped a row to `expired` using its
  own value inside a **GET**, so the pending count depended on who last opened
  the page, and a console configured below the worker expired rows the worker
  was still waiting for. The API's ledger wrote a *fresh* `ttl` at decision
  time, so an approval clicked at the end of the window told the operator
  "valid for another 300 s" after the workflow had already denied.

## What changed

| File | Change |
| --- | --- |
| `workflows/types.py` | `APPROVAL_TTL` and its `os.environ` read are gone; `DEFAULT_APPROVAL_TTL_SECONDS = 300` (ADR-009's default) is the dataclass default for `RunInput` and `ToolCall`. |
| `workflows/orchestrator.py` | both `ToolCall` constructions carry `item.approval_ttl_seconds`. |
| `workflows/specialist.py` | the wait arms from `call.approval_ttl_seconds`; on timeout it calls the `expire_approval` activity before returning `approval.expired`. |
| `workflows/activities.py` | `expire_approval` closes the row by `workflow_id`. |
| `approval_requests.py` | the insert writes `expires_at = now() + (ttl * interval '1 second')` from the call's own TTL; `expire_request` marks a pending row expired. |
| `api/app.py` | the single env read; the run carries it; the decision reads the row's remaining seconds and writes *that* into the ledger `ttl`; a row past its deadline is refused 409 and marked expired. |
| `ui/app.py` | the GET no longer writes. The list filters on `expires_at > now()`; the detail derives `expired` in SQL and shows the absolute deadline. |
| `migrations/0014_approval_expires_at.sql` | adds the column, backfills `created_at + 300 s` for existing rows, `NOT NULL` plus a default. |
| `compose.yaml` | the variable is set on `api` only; the five other services no longer carry it. |

## Verified

- `tests/test_workflows.py::test_the_approval_timer_is_the_calls_own_ttl` reads
  the timer duration out of Temporal's own history: a call with
  `approval_ttl_seconds=42` arms a 42-second timer, and `expire_approval` is
  scheduled. Pointing the specialist back at a 300-second constant fails it with
  `[timedelta(seconds=300)] != [timedelta(seconds=42)]`.
- `tests/test_ui.py::test_reading_the_list_decides_nothing` reads both console
  pages and asserts the fake connection saw no non-SELECT statement; the fake
  raises on an unexpected `UPDATE`, so the old GET-time write fails it.
- `tests/test_approval_route.py::test_the_ledger_ttl_is_what_is_left_of_the_rows_deadline`
  asserts the audit payload carries the row's remaining 240 s, not a fresh 300.
- `tests/test_approval_route.py::test_an_expired_row_refuses_the_decision_and_says_so`
  asserts a 409, no ledger event, and the row being marked expired.
- `tests/test_activities.py::test_the_rows_deadline_comes_from_the_calls_own_ttl`
  asserts the insert receives the call's 45 s.

## Residual

A row written before the migration is backfilled at the old deployment default
(300 s), which is what the console displayed for it before this change. A
decision made in the last second of a window carries `ttl = 1`, so the operator's
`created_at + ttl` check can allow that second; the previous behaviour allowed
the whole fresh TTL, so this is strictly tighter. Nothing standardises a
deployment that changes `CITADEL_APPROVAL_TTL_SECONDS` while runs are parked —
those runs keep the value they started with, which is the point.
