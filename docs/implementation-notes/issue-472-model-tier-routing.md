# Issue #472 — model-tier routing

**Date:** 2026-12-02
**Scope:** ADR-018 decision 4 (amended to model tiers only), `docs/milestones.md`
v0.4 "semantic routing" row, issue #472.
**Not in scope:** specialist selection (ADR-031, already shipped) and any
authorization decision. Routing hosts no tool, grants no scope and changes no
claim.

## What was built

`citadel.model_routing` is the whole three-stage decision. Its table is
`src/citadel/policy/model_tiers.json`, packaged beside `routing.json` and hashed
like it. Tiers are ordered cheapest first, the last one is `safe`, and a rule may
only name a tier in the file.

| Stage | Signal | Result |
|---|---|---|
| sensitive (short-circuit) | `dlp.inspect` on the task; any finding | safe tier, `stage=sensitive`, categories in the reason |
| `intent` | the reviewed rules match exactly one tier | that tier, `matched_rule_ids` recorded |
| `embedding` | cosine of the task against each tier's exemplars, one embed call | the leading tier when `score >= threshold` and `lead >= margin` |
| `complexity` | the third stage: rules naming two tiers, a weak or close embedding call, or a task over the character/complexity limit | safe tier, a bounded reason |

Every failure is a decision, not an exception. An unreadable table falls back to
`CITADEL_MODEL` (the same default the model step uses) and records
`stage=unavailable`; a dead detector, a dead embedder and an invalid similarity
answer take the safe tier and keep the failure text in the event.

The run carries the tier table's model name (`model_alias` in the event), so the
model step's own `pinned_model` lookup still resolves it: a pinned name sends the
concrete `request` id and the cache partition keys on the concrete `reports`
name (ADR-030 decision 3) — never on the alias or a tier label. The event records
all three: `model_alias`, the concrete `model` and the `reports` name.

## Where it runs, and why

`ModelActivities.route_model` in the orchestrator worker, called once by
`RunWorkflow._task_run` when the run names no `model_alias`, before retrieval and
the first model step.

- The embedding call carries task text to OmniRoute, so it must follow the DLP
  gate (ADR-025). The worker already holds the detector, the embedder and the
  gateway key; the API holds none of them.
- The model is not a run-token claim, so it does not need to precede the mint.
  ADR-031 decision 5 records that a hosted stage cannot run before the mint.
- One decision per run keeps one `routing.model_decision`, one embedding call,
  and one cache partition for the run's steps.

The API now accepts `POST /runs` without `model_alias`. An explicit alias is an
override, like `agent_id`: `item.model_alias` is already set, so the orchestrator
skips the activity and `run.start` keeps the requested alias. `run.start` records
an empty alias for a routed run; `routing.model_decision` names the model that
answered, and `citadel.workflows.eval_activities._sample_meta` reads it as the
eval key's fallback, so a routed run's sample stays comparable.

## What the shipped table does, plainly

Both tiers name the same concrete id:
`openrouter/deepseek/deepseek-v4.1-flash-1017`, the one model this deployment has
measured and the value `CITADEL_MODEL` defaults to. That is not an oversight: the
repository has no second verified id, and inventing one would route production
text to an unvetted model. The result is fail-safe and inert on cost until an
operator:

1. sets a genuinely cheaper, verified id on the `fast` tier, and
2. adds it to `src/citadel/policy/model_aliases.json` with `request` and
   `reports`, accepting that failover for that id is theirs (ADR-030, #338).

Until then the cache stays off for a routed run exactly as it does today
(`uncacheable_alias`), and the tier decision still records the right stage, tier
and model.

The 0.9 threshold and 0.05 margin are conservative placeholders, in the same
spirit as `CITADEL_CACHE_SIMILARITY`. There is no labelled tier set to calibrate
against; `citadel.cache.calibrate_threshold` is the shape of that follow-up, and
the table records the current values so a change is reviewed.

## One reading to state rather than imply

The model step's input DLP gate already blocks a task containing PII or a
credential (`surface=input` never redacts). So today a "sensitive" task reaches
no model at all: the tier router sends it to the safe tier, then the gate refuses
the call. The tier rule is still the right one — it refuses to *choose* a cheap
model for it, and survives a future decision to redact rather than block — but the
red-team test that proves it exercises the decision, not a served answer.

## Evidence

- `tests/test_model_routing.py`: all three stages, the sensitive short-circuit,
  the dead detector, the embedding failure, the unreadable table, the pin
  resolution to a concrete id, the shipped table's pinned digest and each
  validation fault.
- `tests/test_model_step.py`: the activity records a stage-1 match with the table
  digest and a task hash, and a table read failure keeps the default model.
- `tests/test_run_lifecycle.py`: a run without a model alias is accepted, records
  an empty alias, and submits the task for the worker to route.
- `tests/redteam/cases.json` `RT-ROUTE-01`–`03`: sensitive never cheap, ambiguous
  escalates, and a stage-1 match is explainable from the event alone.
