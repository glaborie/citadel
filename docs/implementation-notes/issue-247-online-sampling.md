# Issue #247 — online sampling leaves `finish_run`

Implementation note for the audit finding: grading ran inside `finish_run`'s 30 s
budget after `run.end`, so a slow detector or MLflow timeout exhausted the attempt
and the Temporal retry returned early at the existing `run.end` — the sample was
lost with no event and no metric.

No settled decision changed. ADR-017 decision 3 still samples real runs; this note
records where the work runs and how a loss becomes visible.

## What changed

- `RunActivities.finish_run` updates `runs`, appends `run.end`, writes the two spans
  and returns. Its 30 s budget now covers Postgres and nothing else.
- `EvalActivities.sample_run` (new, `src/citadel/workflows/activities.py`) holds the
  draw, the export, the DLP gate, the grading and the `eval.sample` row.
- `EvalSampleWorkflow` (new, `src/citadel/workflows/evals.py`) calls that activity
  with a 3-minute timeout and three attempts, and polls `evals` — its own queue, so a
  slow sample cannot occupy the orchestrator's or a specialist's activity slots.
- `RunWorkflow._finish` starts the workflow as a child with
  `ParentClosePolicy.ABANDON` after `finish_run` returns. Starting it is best
  effort: the run is already closed, so a failure is a workflow log line.
- `fill_run` keeps `MLFLOW_*` for trace export; the `CITADEL_EVAL_*` settings moved
  to `worker-evals` in `compose.yaml`.

## Idempotency and visible loss

`sample_run` checks for an accepted `eval.sample` event (`status` absent or not
`skipped`) for the run before doing anything. A retry after the row landed is a
no-op; a retry after a skipped event still tries, because a skipped event records a
failure, not a result.

A drawn run that cannot be exported appends `eval.sample` with `status="skipped"`,
one of four bounded reasons (`trajectory_invalid`, `dlp_blocked`, `dlp_unavailable`,
`mlflow_unavailable`) and a 300-character detail. `dlp_blocked` and
`trajectory_invalid` are deterministic and are not retried; the two `*_unavailable`
reasons are retried, and the skip is written only on the last attempt so a recovered
detector or MLflow still exports the row.

`citadel_eval_samples_total{result}` separates `recorded`, `skipped`, `not_drawn`
(the draw or the daily cap) and `disabled` (rate 0 or no tracking URI). A run that
was never selected leaves no ledger row: at rate 0 that would add one event per run
to say nothing happened.

## Verification

- Unit: the activity's four outcomes (recorded, skipped, re-raised before the last
  attempt, idempotent replay), and the orchestrator starting the child on `evals`.
- `make check`: ruff, mypy strict, pytest, smell gate.
- Live: one run with `CITADEL_EVAL_SAMPLE_RATE=1` against the stack, then the
  `finish_run` duration and the child's queue/outcome in Temporal and the
  `eval.sample` row in the ledger. Measurements are appended below.

## Measurements

Run against the local stack on 2026-11-30, with `CITADEL_EVAL_SAMPLE_RATE=1` and a
temporary non-acting pack so the run produces a cacheable first-step answer:

- `finish_run`: **0.088 s** in Temporal history (`retrieve` 8.363 s and
  `next_step` 2.068 s in the same run spent their own budgets).
- Child `run-5381498e-…-eval-sample`: `COMPLETED`, **task queue `evals`**, started
  78 ms after `run.end` (15:28:50.953) and `eval.sample` written at 15:28:51.315
  (0.44 s after `run.end`), dataset `d-9dc90770dc7342dd8b0c74c0ae9a63b7`.
- Cap path: with the cap already used (`CITADEL_EVAL_SAMPLE_CAP=1`), the same
  child ran and the worker reported `citadel_eval_samples_total{result="not_drawn"} 1`
  with no ledger row, so "not selected" is visible without adding an event per run.

### Side finding

The first sampled run was refused (`status=skipped`, `reason=trajectory_invalid`,
`detail="event 3 cache.lookup: missing alias"`). `_record_cache` produced a
`cache.lookup` miss without `alias`, `model` or `expected`, while
`evals/schema.py` requires all three on every `cache.lookup`. A run that touched
the cache therefore could never be exported. `_record_cache` now defaults every
schema field (`src/citadel/workflows/model_step.py`), and
`test_every_cache_event_carries_the_trajectory_schema_fields` pins the miss and
`uncacheable_alias` shapes. The re-run recorded normally, as above.
