# #455 — independent plan nodes run in parallel, failures stay contained

## What shipped

`RunWorkflow._planned_run` no longer walks the plan in declaration order. It
groups nodes into dependency batches (`_batches`) and gathers each batch with
`asyncio.gather`, so nodes with no unmet dependency start together. A node's
batch is one more than its deepest dependency, and the plan validator only
allows earlier dependencies, so every dependency is terminal before a dependant
is scheduled (ADR-032 decision 12).

The per-node work — blocked check, gate, model loop — is unchanged
(`_schedule_node`): a sibling that is denied or fails only writes its own
`plan.step`; the rest of the batch keeps running, and dependants see a
non-`completed` dependency and are recorded `blocked`, never run. The run outcome
is still computed from the collected node outcomes, so one denial makes it
`partial`.

`run.end.safety_flags` was already a sorted set, so a label two nodes both earn
(a fetched page, a tool output) is recorded once. The offline test pins it rather
than the merge code.

## Workflow change

- `asyncio.gather(..., return_exceptions=True)` for each batch. A
  `_PlanBudget` result stops the run with `budget.exceeded`; any other exception
  is re-raised after the batch has finished, so a sibling is never cancelled.
- Batches are ordered and nodes within a batch stay in plan order, so activity
  commands are generated in a deterministic order on replay.
- The shared `_Spend`, `flags`, `answers` and `records` are still one object per
  run; concurrency only changes which node reaches them first.

Known limit: two nodes checking the step ceiling at the same time can overshoot
`Budget.max_steps` by at most the batch size. The ceiling still stops the next
batch and the cost/token ceilings are unchanged; a strict reservation was not
worth the coordination for a plan of at most four nodes.

## Live drill

Query (two enquiries with no path between them):

> why does the container for checkout-api keep restarting, and does the deploy
> workflow in the repository set a memory limit?

Run `3d5ed5c0-c2d8-47fe-a145-e5ce235d6479`, stack built from this branch
(`citadel-app:0.1.0`, `citadel-operator:0.1.0`), one local container
`citadel-checkout-api-1` in a restart loop for the Docker question.

- `routing.decision`: `decision=planned`, `candidates=["docker","github"]`,
  `matched_rule_ids=["docker.inspect","github.repository"]`.
- `plan.created` at `10:19:55.851`: `planner-1.1.0`,
  `plan_digest=sha256:40a742f8…`, two nodes, both `depends_on: []`:
  `diagnose` (docker) and `workflow` (github).
- Overlap, from the workflow's own `ActivityTaskScheduled` /
  `ActivityTaskStarted` / `ActivityTaskCompleted` events for the first
  `next_step` of each node:

  | node | scheduled | started | completed |
  | --- | --- | --- | --- |
  | `diagnose` (docker) | 10:19:55.903360 | 10:19:55.921918 | 10:20:02.644825 |
  | `workflow` (github) | 10:19:55.903389 | 10:19:55.933210 | 10:19:59.408652 |

  The two activities were scheduled 29 µs apart and were both in flight from
  `10:19:55.933` until `10:19:59.409` — about 3.48 s of wall-clock overlap.

- `plan.step` `diagnose` (docker) = `denied` at `10:20:02.717`; the model refused
  its first turn (`model.no_tool_call`), so the Docker node produced no answer.
- `plan.step` `workflow` (github) = `completed` at `10:20:14.781`; it ran
  `search_repos` and `search_code` and answered.
- `run.end` = `partial`, flags `plan_node_denied`, `plan_partial`,
  `untrusted_external`. The synthesized answer names both sides: the Docker node
  "did not execute" and the GitHub node's check was "completed, inconclusive"
  because the repository was not named.

This is the acceptance case in one run: independent nodes overlap, both carry a
`plan.step`, one sibling is denied, the other completed, and the run is
`partial` with both reported. The plan had no dependants, so the `blocked`
branch is covered by `tests/test_planned_run.py` rather than this drill.

## Determinism

`test_the_recorded_plan_replays_without_divergence` fetches the real workflow
history from the time-skipping test environment and replays it with Temporal's
`Replayer`. It asserts `replay_failure is None`, so the concurrent gather
regenerates the same commands and the same event order. `asyncio.gather` is the
deterministic choice; the sandbox rejects `asyncio.wait`, `as_completed` and
`TaskGroup` for exactly this reason.

## Offline tests

`tests/test_planned_run.py`:

- `test_independent_nodes_run_together` — a two-party `threading.Barrier` in the
  model step; a serial orchestrator cannot fill it.
- `test_a_denied_sibling_does_not_cancel_the_other_and_blocks_dependants` — the
  denied node's dependant is `blocked` and never reaches its specialist, while
  the independent sibling completes and the run is `partial`.
- `test_a_gate_reads_every_dependency_answer` — a `when` node depending on both
  roots sees both answers in the gate request.
- `test_the_recorded_plan_replays_without_divergence` — history replay.
- The first test also asserts a label both nodes earn appears once in
  `run.end.safety_flags`.

## Verification

`make check` green: 1607 collected, 1554 passed, 53 skipped; ruff, mypy,
docs-check and the smell gate.
