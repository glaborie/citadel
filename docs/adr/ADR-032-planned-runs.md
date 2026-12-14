# ADR-032: Planned runs - one request, several specialists, one answer

**Status:** Accepted
**Date:** 2026-12-02
**Last modified:** 2026-12-02 (budget amendment, #454)
**Amends:** ADR-031 (decisions 1-6)
**Issue:** #450

## Context

The orchestrator exists to take a request like

> "look at what is wrong with container checkout-api, then log an issue in github if needed"

and do three things a single specialist cannot: hand the diagnosis to the Docker
pack, decide from that result whether an issue is warranted, and only then
instruct the GitHub pack - or, if nothing is wrong, summarise the finding to the
operator without touching GitHub. The second step is linked to the first and
conditional on its result.

The code cannot express that. A run is one pack end to end: `agent_id` becomes
the token's `agent` claim (`src/citadel/identity/run_token.py:98`), the pack the
model loop assembles (`src/citadel/workflows/model_step.py:317`) and the only
tool namespace the model sees (`tool_manifest(agent)`, `src/citadel/prompts.py:60`);
`RunWorkflow._task_run` delegates to `TASK_QUEUES[item.agent_id]`
(`src/citadel/workflows/orchestrator.py:282`) and `authorize()` refuses a tool
another agent owns (`src/citadel/policy/authorize.py:119`). Run
`7394bfe2-c865-4330-9482-94517eb4e285` diagnosed a container as `agent=docker`;
filing the issue that reports it is a second run, with a hand-written task, a
fresh budget, a fresh retrieval and no shared answer or taint.

ADR-031 fixed selection at submit and treated a multi-match as ambiguity →
`docs`. That was right for one enquiry and wrong for two: "log an issue in
github" and "what is wrong with container checkout-api" are two intents, and the
deterministic table cannot tell them from a single task that merely mentions
both words. A table can bound the candidates; only a model can decompose.

### The two constraints this ADR cannot relax

1. **Only the API signs.** A worker that could name its own agent at runtime
   would let one compromised orchestrator act as every specialist - the
   impersonation ADR-027 and ADR-031 exist to stop. Any plan must execute inside
   authority that was minted before the plan existed.
2. **The run is the evaluation unit.** Budget, approval context, accumulated
   taint (ADR-028) and the trajectory all key on one run. Splitting a request
   into N runs loses all four, and the operator would see N rows for one intent.

### Alternatives rejected

- **One token carrying an agent set.** Same authority as this ADR, but it
  changes the token shape every verifier checks (ADR-027) for no gain over one
  token per candidate.
- **Decompose at submit, in the API.** Needs a hosted model call at ingress,
  which needs a DLP gate there and widens the API's credentials; and a plan fixed
  before any evidence cannot make the "if needed" decision.
- **A plan of linked runs.** Keeps today's invariants but loses the single
  trajectory, shared budget and shared taint, and multiplies rows per request.
- **Re-plan after every node.** Doubles model calls and makes the trajectory
  hard to grade. One plan with gate steps is enough for the linked-and-conditional
  shape, and re-planning can be added later without changing authority.
- **A keyword splitter instead of a planner.** It cannot tell "restart the
  container and open a PR documenting it" (two nodes) from "open a PR documenting
  the restart" (one node).

## Decision

1. **A run may contain a plan of nodes, one per specialist.** `RunWorkflow`
   gains three phases: plan, execute nodes, synthesise. Each node runs its own
   pack's model loop; tool calls go to that node's specialist as the existing
   child workflow. `runs.agent_id` and `run.start.agent_id` remain the request's
   **primary** intent (ADR-031's selection); the plan is the truth about which
   packs ran, and only plan runs can differ from the primary.

2. **The API mints one token per routed candidate.** The router's output becomes
   a candidate set - every agent whose rule matched - plus the primary. The API
   mints one run token per candidate (same shape, `agent` exact), and
   `RunInput.run_tokens` carries them by agent, replacing the single
   `run_token` (a single-candidate run is a one-entry map, so `ToolCall.run_token`
   stays a string). The candidate set is the key set of that map, so there is no
   second source of truth to keep in step. A node may only run with a candidate's
   token; a different agent is refused as `plan.agent_not_authorised`. No re-mint,
   one signer, and the specialist's verification (ADR-027) is unchanged. A
   candidate the planner never uses grants nothing: the plan is data, every tool
   still passes `authorize()`.

   The token TTL has to cover the plan's worst case, not one approval:
   `max(300, max_nodes x approval_ttl + execution_margin)` is minted at submit,
   because a run can now spend two approval waits where it used to spend one. It
   still expires with the run, and a node that starts with an expired token is
   refused.

3. **One candidate means today's path.** With a single candidate the orchestrator
   runs the existing single-pack loop, no planner call, no new events. Planning
   starts only when the router matched two or more packs, so the blast radius is
   the compound request, not every run.

4. **The planner is a tool-less, versioned pack.** `skills/planner` (a new
   `planner-*` pack, `requires_tool: false`) is used by a `plan_task` activity on
   the orchestrator queue, under the same DLP input gate and audit as `next_step`.
   Its input is the request and the candidate list; it is not a routing candidate,
   and the routing table may not name it. The pack is documentation - it describes
   the plan JSON; the code validates it: at most 4 nodes, depth at most 2, no
   cycles, `agent` in the candidate set, no unknown keys, each node
   `{id, agent, task, depends_on, when}`. The plan's provenance (pack name, prompt
   digest, plan digest) goes to the ledger.

5. **An unusable plan degrades, it does not fail.** A reply that is not valid plan
   JSON, or names a non-candidate, is recorded as `plan.rejected` with a bounded
   reason and the run continues as a single-pack run on the primary. That is
   today's behaviour and grants nothing; a failed plan must not cost the operator
   the answer.

6. **Conditional nodes are gate steps.** A node with `when` runs only after its
   dependencies. A gate step (planner pack) reads the dependency answers and
   decides `run` or `skip` with a bounded, DLP-redacted reason, recorded as
   `plan.gate`. This is what makes "there was no issue because the container was
   healthy" auditable rather than a missing step. No re-planning in v1.

7. **The specialist composes its own artefact.** The orchestrator hands a node a
   task built from the request, the node's instruction and its dependencies'
   answers. The GitHub pack composes the issue title and body and calls
   `create_issue` (#451); the orchestrator never writes a GitHub body. The
   approver sees the exact text, so the choice is quality and pack ownership,
   not safety. Tainting is unchanged: a dependency answer's flags join the run's
   flags and ride the next node's tool call (ADR-028).

8. **One retrieval at the root, after the plan.** The corpus query uses the
   original task and its evidence joins every node's context. The planner never
   sees that evidence, so a fetched page cannot shape the plan. Per-node retrieval
   is deferred: it multiplies calls and cache partitions for a shared tenant
   corpus.

9. **One budget, and planning spends it.** `Budget(max_steps)` covers every model
   call in the run - plan, gates, node steps, synthesis. The default ceiling rises
   from 6 to 12 to fit a two-node plan with a gate and a synthesis; it is a
   ceiling, not spend, and a plan that spends it without answering still ends
   `budget.exceeded`. Plan, gate and synthesis steps are not answer-cached: a
   semantically similar task can deserve a different plan, and a gate depends on
   fresh evidence.

   **Amendment 2026-12-02 (#454)**: the first live drill measured the ceiling
   at 10 and failed it. The two-node scenario spent plan 1 + Docker 7 + gate 1,
   leaving 1 step for the GitHub node and its tool call, so the node ended
   `failed` ("no answer within 10 steps") or the run `budget_exceeded`. A
   diagnosis that calls tools is not a two-step node. The default is 12: the
   same run needs plan 1 + diagnosis up to 7 + gate 1 + write 2 + synthesis 1.
   Raising it is a ceiling, not spend; the cost and token ceilings still bound
   the money.

10. **The answer is synthesised once.** After the nodes, a `synthesise` step
    (planner pack) writes the operator-facing answer from the node answers, gate
    reasons and artefacts such as the issue URL; it is output-DLP-gated, and
    `run.end.citation_ids` is the union of the nodes' citations. With every node
    skipped it says so; that is the "summarise instead of filing" branch.

11. **Outcomes name what happened.** `completed` - an answer exists and every
    planned node that the gates ran finished; `partial` - an answer exists but a
    node was denied, failed or blocked by a failed dependency, and the answer
    names the gap; `denied` and `failed` keep their meaning - no answer. A gate
    `skip` is a normal outcome, not `partial`. `safety_flags` carries node denials
    and content labels.

12. **Independent nodes run together, linked nodes wait.** Their activities are
    gathered concurrently in the workflow (deterministic under Temporal replay);
    each node's tool calls remain child workflows of its specialist. A node's
    denial does not cancel its siblings, and its dependants are marked `blocked`.
    The terminal state of every node is a `plan.step` event.

### Ledger and trajectory

- `routing.decision` now carries `candidates` (list); `agent_id` stays the
  primary, and `decision` is `selected` (one), `planned` (two or more) or
  `fallback` (none → `docs`). `matched_agents` disappears: `candidates` is the
  same set, and it is the set the API minted for.
- `plan.created` - `run_id`, `planner_pack`, `prompt_digest`, `plan_digest`,
  `nodes` (`id`, `agent`, `depends_on`, `task_sha256`), `candidates`, `audit_id`.
  No node task text, for the same reason `run.start` keeps only the hash.
- `plan.gate` - `run_id`, `node_id`, `decision` (`run`/`skip`), bounded redacted
  `reason`, `audit_id`.
- `plan.rejected` - `run_id`, `planner_pack`, `prompt_digest`, bounded `reason`,
  `audit_id`; the run continues as a single-pack run.
- `plan.step` - `run_id`, `node_id`, `agent`, `outcome`
  (`completed`/`denied`/`failed`/`skipped`/`blocked`), `inputs_from`,
  `task_sha256`, child `audit_id`. `skipped` is a gate decision; `blocked` is a
  failed dependency.
- `run.end.outcome` gains `partial`.

## Consequences

- **Pros**: the request the orchestrator was designed for works in one run and one
  trajectory - linked and conditional, with the decision to skip GitHub recorded.
  Authority stays minted before the plan and bounded by what the request
  evidenced, and a single-candidate request behaves exactly as today at no extra
  model cost. The added calls (plan, gates, synthesis) are counted in the budget.
- **Cons**: three new model calls on compound requests, a new pack to version, a
  new event family, a new `partial` outcome every consumer must handle, and a
  router that under-matches silently costs the capability for that run (recorded
  as the candidate set; fixable in the table). The plan is fixed once, so a task
  that reveals a new specialist mid-run cannot use it. `runs.agent_id` names the
  primary intent, which may not be the first node the plan runs; the detail view,
  not the column, is the truth.
- **Explicitly not claimed**: planning does not make routing an authority
  boundary. The caller could always name a pack through the ADR-031 override, so
  the candidate set bounds a compromised orchestrator, not a malicious user; every
  tool still passes `authorize()` with its node's agent.

### Verification items

1. **Planner validity on the configured alias.** Measure the share of
   schema-valid plans for a labelled set of compound requests (the 30
   `docs/evals/calibration-sheet-v1.md` prompts plus the #450 scenario), and
   record the rejection reasons. An unusable rate that keeps the planner unusable
   in practice is a finding, not a footnote.
2. **Cost and latency** of plan + gate + synthesis on the local stack, against
   the raised `max_steps` ceiling.
3. **Resolved.** Temporal determinism of gathered node activities and child
   workflows under replay:
   `tests/test_planned_run.py::test_the_recorded_plan_replays_without_divergence`
   replays the committed `tests/fixtures/planned_run_history.json` through
   `temporalio.worker.Replayer`, and
   `test_the_plan_runs_the_same_commands_in_the_same_order_as_the_recorded_run`
   pins the scheduled command order, because the replayer tolerates the two
   concurrent nodes swapping places while it does catch a changed child
   workflow id. A history recorded and replayed in one process proves nothing —
   the recording follows whatever the code now schedules — so the fixture is
   committed; `uv run python scripts/record-plan-history.py` re-records it after
   an intended change (#477).
4. **No cache leak across nodes**: each node's cache key names its own pack, and a
   plan/gate/synthesis call never consults the answer cache.

Milestone unset; #450 records why.
