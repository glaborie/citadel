# The model in the loop

One client, one bounded loop, and a rule about cost. Everything else in Citadel
assumed a model that answers; this is the piece that makes the assumption
testable.

```
prompt ──▶ DLP (input) ──▶ OmniRoute ──▶ reply
                                        │
                              ┌─────────┴─────────┐
                        no tool call          tool call
                              │                   │
                           answer          authorize() ──▶ deny / approval / allow
                                                              │
                                                          execute()
                                                              │
                                                     DLP (output) ──▶ context
```

## Why no SDK

The gateway speaks OpenAI-shaped JSON over HTTP. A client library for it would
add a dependency, a version floor and a supply-chain surface to a component
whose entire job is `POST` and parse. `urllib` with an explicit timeout and an
injectable opener is smaller, and the injectable opener is what makes "the
prompt never left the process" an assertion rather than a claim.

The same reasoning that rejected LiteLLM applies here: a transport is not worth
a dependency when the protocol is one request.

## Cost is reported or unknown, never zero

OmniRoute returns `usage.cost` with `usage_evidence` naming where each token
count came from. That number is the cost; arithmetic on it is not.

* `Usage.cost_source` is `reported` or `unreported`.
* A gateway that returns no `cost` yields `cost_usd=None`, and `Usage.add`
  propagates that: a total containing one unreported call is `unreported`, not a
  partial sum that looks complete.
* A budget with `max_cost_usd` cannot be checked against an unreported cost, and
  does not pretend otherwise — the token ceiling still applies.

The report prints `unreported` in that case. A run that cannot state its cost is
a finding, not a zero.

## The loop is where an injection stops being an opinion

A model that obeys a malicious instruction still cannot act:

1. every requested tool goes through `authorize()` — the chokepoint, not a copy
   of it, so the four identity rules and the tier rules apply unchanged;
2. `requires_approval` is a refusal here: no approval reference is issued, nothing
   executes;
3. tool output is gated on the `output` surface before it becomes context, so an
   instruction inside a log line or a PR body never reaches a second turn.

Step 3 is why the injection cases are executable without a live model: the
interesting question is what the runtime does with a compliant model, not what a
particular provider chooses to say. `tests/redteam/harness.py` scripts the
compliance and asserts the outcome.

## Budget

`Budget(max_steps, max_tokens, max_cost_usd)`. The loop checks after every model
call and aborts with `run.end` and a `budget.exceeded` step carrying the running
totals. Steps are counted, tokens and cost are measured — the difference matters
because a model that never answers is a cost problem even when every individual
call is cheap.

## Planned runs

When the router matched two or more candidates, `RunWorkflow` runs the same loop
once per planned node instead of once for the run (ADR-032). One retrieval feeds
every node; the planner sees only the request. A node with `when` waits for a gate
step that reads its dependencies' answers, and a node whose dependency did not
complete is recorded `blocked` and never runs. Every node runs under its own
candidate's token, and every tool still passes `authorize()`. The shared `Budget`
covers the plan, the gates, the node loops and the one synthesis that writes the
answer; the default ceiling is twelve steps, raised from ten by the live
measurement in ADR-032. A single-candidate run takes the old path unchanged: no
planner call and no `plan.*` events.

## Who starts a run

`POST /runs` submits `RunWorkflow` when the request carries a `task`, with the run
id as the workflow id, so a duplicate submit is a duplicate rather than a second
execution. The task text stays out of the ledger - `run.start` records its SHA-256
and length - and a submit that fails is answered 503 and closed with
`workflow_not_started` rather than reported as created.

The submit names the workflow, and `/approvals` signals the parked child by the
`approve` signal name: the API imports `citadel.contracts` and no workflow
definition, and it holds one Temporal connection per app rather than one per
request (#248). `tests/test_import_boundary.py` fails if a worker module creeps
back onto the edge's import path.

## In the workflow

`run_agent` is the loop as a library. The workflow uses the same pieces through
one activity and one child workflow, so replay stays deterministic:

```
RunWorkflow.run(RunInput)
  │  task empty  → delegate the named tool to a specialist, exactly as before
  │  task present
  ├─ ModelActivities.next_step   ── one completion: pack text + tool manifest,
  │                                  DLP on the task before it leaves the process,
  │                                  DLP on the reply before it enters context
  ├─ status=tool_requested  → child workflow: authorise → approval → execute
  │                          → the result is appended to history and the loop runs again
  └─ status=answered        → finished; status=budget.exceeded → failed
```

A reply whose `content` carries a provider's native tool-call markup, with no
`tool_calls` alongside it, is refused with `model.tool_markup`: the request
never reached a policy decision, so accepting it would report a task done
without doing it. A DLP refusal raised inside `complete` (the re-gated
conversation includes earlier tool output) is returned as `dlp_blocked` like
every other refusal, not raised out of the activity. If an activity still fails
unexpectedly, the orchestrator writes `run.end` with outcome `failed` before the
workflow failure surfaces, so a run never stays at `created`.

## An answer with no observation is a plan

A pack whose job is to act declares `requires_tool: true` in its manifest
(`docker`, `github`, `researcher`). For such a run, a reply with no tool call and
no tool result in its history is refused with `model.no_tool_call`: the run
recorded a plan, so it cannot record `completed`. The decision comes from the
manifest, never from guessing whether a sentence sounds like a plan.

Two consequences are deliberate. The gate only applies to a step with no tool
observation behind it, so the answer that follows a tool result is still a
result. And such a pack gets no answer-cache key at all: only a first-step answer
is cacheable, and that answer has no tool behind it - including rows written
before this rule existed.

When an acting pack's first reply is refused as `model.no_tool_call` or
`model.tool_markup`, the orchestrator may spend one bounded repair step (#480):
the next `next_step` carries `repair_rule`, and the activity appends the refusal
and the offered tool manifest as a user turn before calling the model again. The
repair turn still has `requires_tool` active, still charges the shared budget,
and still goes through the same policy and approval path for any tool it names.
A second prose reply is not repaired again; it ends the run as refused.

A pack without the flag keeps the chat behaviour: a reply with no tool call is the
answer. `skills/docs` (`docs-1.0.0`) is the one shipped pack that declares it: its
first reply is the answer, which makes a documentation run the only first step the
answer cache may store (#343). A tool request from that pack is denied as
`delegation.unknown_agent` - the agent has no worker to delegate to.

Each acting pack's index also states the answer shape - the first sentence names
the thing that was asked for, and naming what you are about to do is not an
answer (#212). That half is advisory: the pack text is a system message, so a
pack that is edited without the version bump is refused, and the refusal above
is what actually holds the line.

The flag can only tighten a run; it grants nothing, so the pack stays
documentation.

Three properties are worth naming, because each one is a place the design could
have gone wrong:

**The activity asks, it does not act.** `next_step` returns the tool the model
wanted and the arguments it supplied. It cannot run anything: authorisation lives
in the specialist, so a step that obeys an injected instruction still produces a
denied tool result rather than a side effect.

**Provenance is checked, not assumed.** A run names `prompt_pack_version`; if the
pack on disk disagrees, the step is refused with `pack.version_mismatch` instead
of quietly using a newer prompt. The reply's `prompt_digest` is what a trajectory
cites, so "which prompt produced this answer" has an answer.

**Cost accumulates across steps, and doubt accumulates with it.** Each step adds
its usage; one unreported call makes the run's total unreported, and the budget
check sees `None` rather than a zero that would look free.

The workflow decides sequencing only - how many steps, and whether to delegate.
Everything that touches the world is an activity or a child workflow.

## What is deliberately not here

* **No retries.** A retry hides a failure behind spend, and the caller (a
  Temporal activity) already owns retry semantics.
* **No prompt caching.** The gateway reports `cached_tokens`; exploiting it is a
  v0.3 problem, and measuring it first is the honest order.
* **No judge.** Evaluation quality is `docs/evals/judge-calibration.md`; putting
  a second model inside the loop would make the loop the thing under test.

## Smoke test

`scripts/model_smoke.py` is the only code path that spends money. It runs inside
the compose network where both OmniRoute and Presidio are reachable, gives the
model the real catalog manifest (description included), and runs a two-turn
loop - a tool request, then a prose answer - because a smoke that stops after
the first turn cannot see a model that never selects a tool (#502) or one that
echoes the transcript instead of answering (#499). It prints the trajectory
summary plus the answer:

```bash
docker compose run --rm --no-deps \
  -v $(pwd):/repo:ro -e PYTHONPATH=/repo/src \
  worker-orchestrator python /repo/scripts/model_smoke.py
```

It runs in `worker-orchestrator`, the one service that already holds the model
seam - `OMNIROUTE_URL`, the key as a mounted secret (`OMNIROUTE_API_KEY_FILE`)
and `CITADEL_DLP_URL` - so the smoke needs no gateway config of its own and no
plaintext key in any container environment (#497).

It caught two things the unit tests could not: the stack's `OMNIROUTE_URL`
pointed at another gateway's port, and the API image carries a stale install, so
the smoke needs the worktree on `PYTHONPATH` until the image is rebuilt.
