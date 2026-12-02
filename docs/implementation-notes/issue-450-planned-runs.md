# #450 / #454 — planned runs, live drill

## What shipped

`RunWorkflow._task_run` now takes the planned branch when the API minted two or
more candidate tokens (ADR-032). It keeps the one retrieval, calls `plan_task`
with the original task, and on a rejected plan falls back to the existing
single-pack loop. A valid plan runs its nodes in order:

- a node with no `when` runs after its dependencies;
- a node with `when` goes through `gate_node` (planner pack), which records
  `plan.gate` with a bounded, record-DLP-gated reason and returns `run`/`skip`;
- a node whose dependency did not finish is recorded `blocked` and never runs;
- each node runs the existing model loop with its own `agent`, pack and token;
- every node ends in `record_plan_step` (`completed`/`denied`/`failed`/
  `skipped`/`blocked`);
- `synthesise` (planner pack, output-DLP-gated) writes `run.end.answer` from the
  node answers, gate reasons and artefacts; a failed synthesis falls back to the
  nodes' own text.

Outcomes: `completed` when an answer exists and every gate-run node finished;
`partial` when one was denied, failed or blocked; `denied`/`failed` keep meaning
no answer. A single candidate takes the old path with no planner call and no
`plan.*` event (`tests/test_planned_run.py` pins it).

`tests/test_plan_task.py` covers the gate and synthesis activities; the
`worker-orchestrator` registration is pinned by `tests/test_workflows.py`.

## Budget: 10 was too small, measured live

The first live drill of the two-node scenario with `max_steps=10` spent plan 1 +
Docker 7 + gate 1, leaving one step for the GitHub node and its tool call. The
run ended `failed` ("no answer within 10 steps"); another sample ended
`budget_exceeded`. A diagnosis that calls tools is not a two-step node.

ADR-032 decision 9 is amended: the default is **12** (plan 1 + diagnosis ≤ 7 +
gate 1 + write 2 + synthesis 1). It remains a ceiling, not spend; the token and
cost ceilings are unchanged.

## Live drill

### Skip branch (exact #450 query, run `8cb1e276-135a-4016-8b01-f3ba51265a12`)

Query:

> look at what is wrong with container checkout-api, then log an issue in github if needed

Stack rebuilt from this branch (`citadel-app:0.1.0`, `citadel-operator:0.1.0`);
one local container `citadel-checkout-api-1` was created as a crash loop for the
drill. Two runs are representative.

- `routing.decision`: `decision=planned`, `candidates=["docker","github"]`,
  `matched_rule_ids=["docker.inspect","github.issue","github.repository"]`.
- `plan.created`: `planner-1.1.0`, two nodes (`diagnose` docker, `file-issue`
  github, `depends_on=["diagnose"]`), `plan_digest=sha256:81316c…`.
- `plan.step` docker `diagnose` = `completed`.
- `plan.gate` `file-issue` = `skip`, reason: "checkout-api does not exist on the
  host, so there is no fault, log or config to cite, and the diagnosis says it
  cannot yet tell why it is missing."
- `plan.step` github `file-issue` = `skipped`.
- `run.end` = `completed`, no GitHub call, and the answer says nothing was filed.

This is the acceptance skip branch: readable reason, `completed`, not `partial`.

### Run branch (run `dcfcf9a2-3a03-431d-860a-5d6c4dc96447`)

Query, with the repo named because `create_issue` takes one:

> check the status of container checkout-api, then log an issue in github in repo
> glaborie/citadel if it is restarting

Same pipeline, with the condition shown to hold:

- `routing.decision`: `candidates=["docker","github"]`, `decision=planned`.
- `plan.created`: `check-api` (docker) → `log-issue` (github), `depends_on` set.
- `plan.step` docker = `completed`; the answer named `Restarting (1) 14 seconds
  ago`, 25+ restarts, exit code 1, image `alpine`.
- `plan.gate` `log-issue` = `run`, reason: "checkout-api shows `Restarting (1)`
  with exit code 1 and a uptime that reset between samples, so it is genuinely
  restart-looping and the issue is warranted."
- The GitHub specialist requested `create_issue`; the approval row carried this
  exact text:

  > **checkout-api container is in a crash loop (Restarting, exit code 1)**
  >
  > Container `citadel-checkout-api-1` is in a crash loop on the host. Observed
  > status `Restarting (1) 14 seconds ago`, container age 13 minutes, exit code
  > `1`. [...] The image is bare `alpine` [...] The fix is to correct or replace
  > that service definition, not to restart the container.

- Approved by `carol` with reason "drill: the finding warrants filing"
  (`approval.decision`, `decision=approved`).
- The execution then failed because the **running operator image predated #451**:
  `tool 'create_issue' is not in the catalog`. The node ended `failed` and
  `run.end` did not name a URL.

After rebuilding `citadel-operator:0.1.0` from this branch, `create_issue` was
proven end to end on a direct single-pack run (`20f7faf4-cee1-4c42-942d-73da6a9d743e`,
approved by carol): `tool.call create_issue executed as gh.issue.create`, and
`run.end` named **https://github.com/glaborie/citadel/issues/467**. The issue was
closed after the drill.

**Gap, stated plainly:** no single planned run after the operator rebuild both
reached the gate's `run` branch and produced the URL. The model refused the
Docker node's first tool turn (`model.no_tool_call`) or the gate skipped on an
inconclusive diagnosis in the attempts that followed; the orchestration itself
worked in every one. The planned run above is the complete linked-and-conditional
shape up to execution, and the same tool is proven separately.

## Findings from the drill (not fixed here)

- **`read_logs` is unusable live.** The Docker CLI resolves a container name to
  its ID before calling `/containers/<id>/logs`; `docker/haproxy.cfg.template`
  allows name paths only, so every log read returns 403. The proxy comment's
  "callers must use the name" cannot be satisfied by the CLI.
- **`inspect_container` does not map a service name.** It takes `container`, not
  `service`, so a model that passes `checkout-api` gets a proxy 403 instead of
  `citadel-checkout-api-1`.
- **`inspect_containers` output exceeds the model's window.** `docker ps` was
  12,679 bytes; the tool result reaches the model truncated to 2,000 characters,
  so a container late in the list is invisible.
- **`compose_config` passes `--no-interpolate`**, which the installed Docker CLI
  does not support (`unknown flag`).
- **`search_code` has no allowlisted command**, so the GitHub pack's search tool
  always refuses.
- **Deployment drift:** the running operator and OpenFGA tuples predated #451;
  `make policy-bootstrap` added the four missing tuples and a rebuild added the
  catalog entry.
- **Planner reliability:** across the live attempts the planner returned valid
  JSON about half the time; `plan.rejected` records only the bounded rule id
  (`plan.invalid`), not the validation message, so the failure mode is not
  debuggable from the ledger alone.
- **Expired `gh_write_token`** in the stack's `.env`; replaced temporarily for
  the drill and restored afterwards.

## Verification

`make check` green: 1478 collected, 1425 passed, 53 skipped; ruff, mypy,
docs-check and the smell gate. The new findings were reviewed before the gate
went green: the long activity body and its parameter count are baselined, and
the four SC703 false positives (their call chain invents socket I/O through
local helpers) carry a targeted suppression or a baseline entry.
