# #455 — independent plan nodes run in parallel, failures stay contained

## What shipped

`RunWorkflow._planned_run` no longer walks the plan in declaration order. It
groups nodes into dependency batches (`_batches`) and gathers each batch with
`asyncio.gather`, so nodes with no unmet dependency start together. A node's
batch is one more than its deepest dependency, and the plan validator only
allows earlier dependencies, so every dependency is terminal before a dependant
is scheduled (ADR-032 decision 12).

The per-node work — blocked check, gate, model loop — is unchanged
(`_run_planned_node`): a sibling that is denied or fails only writes its own
`plan.step`; the rest of the batch keeps running, and dependants see a
non-`completed` dependency and are recorded `blocked`, never run. The run outcome
is still computed from the collected node outcomes, so one denial makes it
`partial`.

`run.end.safety_flags` was already a sorted set, so a label two nodes both earn
(a fetched page, a tool output) is recorded once. The offline test pins it rather
than the merge code.

## Workflow change

- `_gather_nodes` runs one dependency level with
  `asyncio.gather(..., return_exceptions=True)`; `_failure` returns the first
  exception so a `_PlanBudget` stops the run with `budget.exceeded`, while any
  other exception is re-raised only after the whole batch has finished. A
  sibling is never cancelled by another one's failure.
- Batches are ordered and nodes within a batch stay in plan order, so activity
  commands are generated in a deterministic order on replay.
- The shared `_Spend`, `flags`, `answers` and `records` are still one object per
  run; concurrency only changes which node reaches them first.

Known limit: two nodes checking the step ceiling at the same time can overshoot
`Budget.max_steps` by at most the batch size. The ceiling still stops the next
batch and the cost/token ceilings are unchanged; a strict reservation was not
worth the coordination for a plan of at most four nodes.

## Live drill

Query (two enquiries with no path between them), with the repository named so
the GitHub node can search instead of guessing:

> Docker part: call inspect_container with container citadel-checkout-api-1 and
> explain why it keeps restarting. GitHub part: call search_code with repo
> glaborie/citadel and query mem_limit to see whether the deploy workflow sets a
> memory limit.

Stack built from this branch (`citadel-app:0.1.0`, `citadel-operator:0.1.0`),
one local container `citadel-checkout-api-1` in a restart loop for the Docker
question. Model alias
`openrouter/deepseek/deepseek-v4.1-flash-1017`: the shipped `auto/best-fast`
combo answered this run's tool turns with empty content or prose about calling a
tool often enough to make the drill about the gateway, not the orchestrator.
That is recorded in `run.start`, and the alias is irrelevant to the concurrency
being measured.

### Completed run `7d1ba9d7-16cc-43be-ac3a-2b738452e73d`

- `routing.decision` at `11:36:43.157`: `decision=planned`,
  `candidates=["docker","github"]`,
  `matched_rule_ids=["docker.inspect","github.repository"]`.
- `plan.created` at `11:36:45.657`: `planner-1.1.0`,
  `plan_digest=sha256:56c37d5e…`, two nodes, both `depends_on: []`:
  `inspect-container` (docker) and `search-code` (github).
- Overlap, from the workflow's own `ActivityTaskScheduled` /
  `ActivityTaskStarted` / `ActivityTaskCompleted` events for the first
  `next_step` of each node:

  | node | scheduled | started | completed |
  | --- | --- | --- | --- |
  | `inspect-container` (docker) | 11:36:45.695701 | 11:36:45.717046 | 11:36:47.165643 |
  | `search-code` (github) | 11:36:45.695723 | 11:36:45.707995 | 11:36:48.563143 |

  The two activities were scheduled 22 µs apart and were both in flight from
  `11:36:45.717` until `11:36:47.166` — about 1.45 s of wall-clock overlap on
  the first step. The rest of the run stays interleaved: docker's fourth
  `next_step` (`11:36:57.722`–`11:37:02.263`) overlaps github's fifth
  (`11:36:59.484`–`11:37:06.567`) by about 2.78 s while neither node has
  finished.
- `plan.step` `search-code` (github) = `completed` at `11:37:06.622`; it called
  `search_code` repeatedly, found `mem_limit` only in documentation and not in
  any `.github/workflows/` file.
- `plan.step` `inspect-container` (docker) = `completed` at `11:37:15.649`; it
  read the container twice (`inspect_container`, `get_service_health`) and
  reported 59 restarts, exit code 1 and an active crash loop.
- `run.end` at `11:37:26.818` = `completed`, flags `untrusted_external`. The
  synthesized answer answers both halves: the container is in a deterministic
  exit-1 crash loop a restart will not fix, and the deploy workflow sets no
  memory limit (the `mem_limit` hits are prose).

### Containment run `3d5ed5c0-c2d8-47fe-a145-e5ce235d6479`

The same shape with a denied sibling: the planner produced `diagnose` (docker)
and `workflow` (github), both `depends_on: []`. Docker's first model turn
refused (`model.no_tool_call`), `plan.step` = `denied`, while the GitHub node
kept running and completed; `run.end` = `partial` with
`plan_node_denied, plan_partial, untrusted_external`, and the answer named the
missing Docker inspection alongside the GitHub result. The plan had no
dependants, so the `blocked` branch is covered by the offline test rather than
this drill.

The live drifts above the orchestrator were model-side: the planner returned
non-JSON in some attempts, and `auto/best-fast` sometimes answered without the
tool call its pack requires. Neither changes the orchestration finding.

## Determinism

`test_the_recorded_plan_replays_without_divergence` replays the committed
`tests/fixtures/planned_run_history.json` with Temporal's `Replayer` and asserts
`replay_failure is None`. The first version of the test recorded the history in
the same process that replayed it, which proves nothing: the recording follows
whatever the code now schedules, so a reordered gather still passes. The fixture
is committed for that reason (#477), and
`test_the_plan_runs_the_same_commands_in_the_same_order_as_the_recorded_run`
pins the command order — the replayer tolerates the two concurrent nodes
swapping places, though it does catch a changed child workflow id. `asyncio.gather`
is the deterministic choice; the sandbox rejects `asyncio.wait`, `as_completed`
and `TaskGroup` for exactly this reason.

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
