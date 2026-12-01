# #248 — the edge imports a contract, not the worker stack

## What was measured

In a fresh interpreter, counting `citadel.*` entries in `sys.modules` after one
import:

| Import | Before | After |
|---|---|---|
| `citadel.api.app` | 61 | 28 |
| `citadel.ui.app` | 20 | 20 |
| `citadel.worker` | 61 | 61 |

The API's 61 included `citadel.workflows.activities`, `citadel.workflows.model_step`,
`citadel.model.loop`, `citadel.evals.online`, `citadel.research.*`, `citadel.cache`
and `citadel.retrieval.activities` — the activity modules' import graph, reached
because `citadel/api/app.py` imported two workflow classes and three dataclasses.
The worker still loads all 61: it is the process that runs them.

The console already imported nothing from `citadel.workflows` (§19: the TTL moved
into the run input in #245), so its number does not change; its remaining coupling
is the ledger reads described in step 4 of the issue, which this change does not
touch.

## What moved

| Module | Holds | Why it is safe for the edge |
|---|---|---|
| `citadel/contracts.py` | `ToolCall`, `RunInput`, `RunEnd`, `ApprovalDecision`, `PolicyOutcome`, `ToolResult`, `EvalSample`, the workflow/signal names, the task queues, `UNTRUSTED` | stdlib only |
| `citadel/workflows/payloads.py` | `ModelStepRequest`, `ModelStepResult`, `assistant_turn`, `tool_turn` | stdlib + `contracts` |
| `citadel/accounting.py` | `Usage`, `Budget`, `CostSource` | stdlib only |

`citadel/workflows/types.py`, `citadel/model/types.py`, `citadel/model/__init__.py`
and `citadel/research/labels.py` re-export from those modules, so the durable
layer's imports are unchanged. `citadel/workflows/__init__.py` now imports nothing
at all; `workflows_for` / `activities_for` / `temporal_address` / `namespace` live
in `citadel.worker`, the only caller.

The names are pinned on both sides: `@workflow.defn(name=RUN_WORKFLOW)` and
`@workflow.signal(name=APPROVE_SIGNAL)`, so a class rename cannot silently break a
start or a signal. `test_the_names_the_edge_uses_are_the_names_the_workers_register`
compares the registered names with the contract.

## The activity names are strings, and why

Making the package import-free exposed a real coupling rather than removing an
accident. `specialist.py` and `orchestrator.py` imported the activity modules, and
the Temporal sandbox **reloads** a workflow module: the old package `__init__`
imported `activities` under `workflow.unsafe.imports_passed_through()`, so the
workflow module found the attribute already bound on the package and never
triggered the import. With the package empty, the workflow module's own import ran
inside the sandbox:

```text
temporalio.worker.workflow_sandbox._restrictions.RestrictedWorkflowAccessError:
Cannot access http.server.BaseHTTPRequestHandler.__mro_entries__ from inside a workflow
```

`citadel.workflows.activities` imports `citadel.dlp` → `citadel.metrics`, and
`metrics` subclasses `http.server.BaseHTTPRequestHandler`. A guard in the workflow
module does not help — the flag is read by the importer, not by the sandboxed
module. Both workflows now call their activities by name (`execute_activity(
"authorize_tool", call, result_type=PolicyOutcome, ...)`), which is the pattern
`evals.py` already documented, and the model step's two payloads moved to
`sandbox`-safe `payloads.py` so the orchestrator can still build a request and read
a result. `test_every_activity_the_specialist_calls_is_registered_by_its_worker`
now parses the string names and still fails when a name has no registration — it
caught `expire_approval` being dropped from the worker's list during this change.

## The API's Temporal use

- One client per app, on `app.state.temporal`, created on first use under a lock
  and closed by the FastAPI lifespan. It is lazy, not opened at start-up, so
  ingress still boots when Temporal is down and a submit still fails the way it
  did (503, `workflow_not_started`).
- `/approvals` is `async` now: the blocking half — psycopg reads, the detector
  calls, the audit append — runs through `run_in_threadpool`, and the one signal is
  awaited. `asyncio.run` and its event loop per request are gone.
- `start_run(app, item)` and `signal_decision(app, workflow_id, decision)` are
  module functions so tests can patch them, and they pass workflow and signal
  names rather than classes.

## How it is held

- `tests/test_import_boundary.py` imports each edge module in a **fresh
  interpreter** (the test process's `sys.modules` is already polluted) and asserts
  no durable module and no client library behind `citadel.contracts`.
- `test_the_api_holds_one_connection_and_uses_the_registered_names` drives
  `start_run` and `signal_decision` twice against a fake client and asserts the
  connection is reused and the names are `RunWorkflow` / `approve`.
- `make check`: ruff, mypy strict (209 files), **1284 passed / 53 skipped**,
  smellcheck 0 new, hadolint clean.

The smell baseline gained three entries and nothing else (21 lines): `_record_decision`
(SC201, SC210) is the old `approve` body, renamed when the route was split, and
`accounting.py`'s `Usage.add` (SC505) moved out of `model/types.py`. Both findings
already existed on `master` under the old names; the gate still fails for anything
new, and the new code added here (`temporal_client`, `activities_for`,
`_orchestrator_activities`) is clean without baseline help.

## Not done here

Step 4 of the issue: the console still reads `runs`, `audit_events`, `tool_calls`
and `approval_requests` with the DB DSN, and re-implements the approval checks. The
read endpoints it needs (`GET /runs/{id}/events`, `GET /approvals?status=pending`,
`GET /audit`) and removing `db_dsn` from the `approval-ui` service are a separate
change, so #248 stays open for it. Its import half is finished: neither edge
process loads a worker module, and a new one fails CI.
