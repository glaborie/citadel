# #480 — planned runs: one bounded repair turn for a first prose/markup reply

## Decision

Chosen scope option 1: one bounded repair turn when an acting pack's first reply
is prose (`model.no_tool_call`) or native tool markup (`model.tool_markup`). No
change to `authorize()`, `requires_tool`, DLP or approval handling.

## What shipped

- `ModelStepRequest.repair_rule` marks the one re-ask.
- The orchestrator's `_model_loop` retries once only when the first step (empty
  history) is refused with one of those two rules, and sets `repair_rule` to the
  refusal. A second refusal is final.
- `next_step` appends a platform user turn naming the refusal and every offered
  tool from the prompt's reviewed manifest. The repair turn still has
  `requires_tool` active, so prose is refused again and only a real tool call
  proceeds.
- The repair call is a normal model step: it is audited as its own `model.call`,
  charged to the shared step/token/cost budget, and any tool call it requests
  goes through the existing specialist workflow for policy and T1 approval.

Tests: `tests/test_run_loop.py` covers the repair success, the one-repair bound
and the updated refusal trace; `tests/test_model_step.py` pins the repair prompt
contents and that prose is still refused on the repair turn.

## Live verification, 2027-01-01

After renewing the OpenRouter credential and rebuilding the stack from
`origin/master`, run `8f721de3-40b0-41d3-b073-b3479bd436b4` completed the #450
scenario end to end:

- `routing.decision`: `decision=planned`, `candidates=["docker", "github"]`,
  `matched_rule_ids=["docker.inspect", "github.issue", "github.repository"]`.
- `plan.created`: `planner-1.1.0`, two nodes (`check-status` docker →
  `file-issue` github, `depends_on=["check-status"]`).
- `plan.step` `check-status` docker = `completed`; its evidence reported
  `citadel-checkout-api-1 status=restarting restarts=49 image=alpine:3.20` and
  the repeating `checkout-api fatal: simulated crash` log lines.
- `plan.gate` `file-issue` = `run`, reason: the diagnosis confirms the container
  is restarting with 49 restarts and a fatal crash loop.
- `create_issue` (T1) was approved by `carol` with reason
  "drill: the finding warrants filing"; the first call was refused for a
  missing `repo` argument, the retried call passed approval again and executed
  as `gh.issue.create`.
- `plan.step` `file-issue` github = `completed`, and `tool.call create_issue`
  returned `https://github.com/glaborie/citadel/issues/557`.
- `run.end` outcome = `completed`; the answer named
  https://github.com/glaborie/citadel/issues/557. The drill issue was closed
  after verification.

An earlier attempt (`703b228f-d976-4743-9d4c-bbefa7548f41`) failed the same
scenario when a delayed second approval outlived the planned-run token TTL and
the GitHub node ended failed; that was a timing artefact of the manual drill,
fixed by approving promptly, not a policy or approval-handling change.
