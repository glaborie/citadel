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

## Live verification status

The live planned run of the #450 query could not be re-run on 2027-01-01: the
deployment's OpenRouter credential expired, so OmniRoute returns 401
(`All 1 connection(s) authentication expired`) for the pinned alias and the
planner/acting calls never reach a model. The offline workflow tests pass; rerun
the planned #450 scenario after renewing the provider key to record the live
`plan.step` + issue URL outcome this issue's acceptance asks for.
