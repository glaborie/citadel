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

## Step 4: the console renders API reads

Every console view is an API read made with the approver's own access token, and
the `approval-ui` service no longer mounts `db_dsn`:

| View | Console call | API route |
|---|---|---|
| `/runs` | `GET /runs?<filters>&sort=&dir=` | `list_runs`: filters, whitelisted sort, 100 rows |
| `/runs/{id}` | `GET /runs/{id}/events` | `run_events`: the ledger events and the tool calls |
| `/approvals` | `GET /approvals?status=pending` | `pending_approvals`: not past the deadline |
| `/approvals/{id}` | `GET /approvals/{id}` | `approval_detail`: arguments, diff, derived status |
| `/audit` | `GET /audit?<filters>&sort=&dir=` | `audit_log` |
| decide | the read above, then `POST /approvals` | `approve`, unchanged |

Nothing was re-implemented to make that possible:

- **The role gate** is `current_reader` on the API, one `READ_ROLES` set. The
  console keeps its own session check (it must, to have a token at all) and
  renders the API's 403 as a 403.
- **The sort whitelist and the page cap** moved to `citadel/reads.py`, together
  with `RunQuery` / `AuditQuery`, the models both processes parse. The console
  builds its header links from the same maps, and
  `test_every_sort_the_console_offers_is_one_the_api_accepts` fails if a link
  names a key the API would ignore.
- **The deadline** is read once, in the API: `status=pending` also means "not past
  `expires_at`", and the detail's `expired` is derived there. The workflow still
  closes the row when its timer fires (#245), so a GET decides nothing.

Measured: `import citadel.ui.app` no longer loads `citadel.db` or `psycopg` at
all, and `tests/test_import_boundary.py` asserts both. The console's own module
count is unchanged (20) because the read models arrive as the data layer leaves.

Tests: `tests/test_api_reads.py` covers the five routes - the role refusal
happens before any read, the sort whitelist, bound filter parameters, tenant
scoping, 404 for another tenant's run and for a non-uuid, pending-only, the
derived status, and the audit filters. `tests/test_ui.py` was rewritten around a
`FakeAPI` transport: the same escaping, CSRF, refresh and framing coverage, plus
the sort-key drift test, with each SQL assertion replaced by an assertion on the
query the console sent.

## Live check

The stack was rebuilt from `dea4de3` and every service was healthy, then:

1. `POST /runs` as alice (`docker`, tier T1) created run
   `7394bfe2-c865-4330-9482-94517eb4e285`.
2. The agent inspected the stack, then proposed `restart_service` with
   `{"service": "citadel-worker-evals-1"}`; row
   `57702e73-2f09-4997-99b8-82099f173ab4` went `pending`.
3. `POST /approvals` as carol (a different approver in the same tenant) answered
   `200 {"audit_id": "a5275597-…", "approved": true}`.
4. The run **completed**. The ledger reads `run.start → retrieval.query →
   retrieval.result → model.call → policy.decision → dlp.event ×3 → tool.call →
   model.call → policy.decision → approval.decision → dlp.event ×3 → tool.call →
   model.call → run.end`, `tool_calls` holds `inspect_containers:executed` and
   `restart_service:executed`, and the row is `approved` with carol's subject in
   `decided_by` and the reason recorded. The parked child resumed and ran the
   T1 tool.
5. The console, run from this branch against that live API with a real approver
   token, returned 200 for `/runs`, `/runs/{id}`, `/approvals`,
   `/approvals/{id}` and `/audit`, each showing the run, the ledger event and the
   approval's arguments.

Two environment drifts surfaced, neither caused by this change:

- The database was behind `migrations/0013` (no `diff` column), which
  `make migrate` fixed. The old console selected those columns too, so the
  approval detail view was already broken against that database.
- `make rebuild` fails on this host because `deb.debian.org` served `.deb` files
  whose hash did not match (`Hash Sum mismatch`), twice, for different packages.
  The stack was rebuilt with the build cache (`docker compose build` without
  `--no-cache`) instead.
