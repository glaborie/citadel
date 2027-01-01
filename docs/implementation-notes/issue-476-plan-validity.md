# #476 — planner validity: bounded rejection reasons and a labelled measurement

## What shipped

`PlanError` now carries a stable, bounded `code` and `plan_task` records it as
`plan.rejected.reason` instead of the single `plan.invalid` bucket. The codes
name the exact validation rule that failed:

| Code | Rule |
|---|---|
| `plan.not_json`, `plan.reply_shape`, `plan.empty`, `plan.too_many_nodes` | reply shape |
| `plan.node_not_object`, `plan.node_fields`, `plan.node_id_invalid`, `plan.node_id_duplicate` | node shape and ids |
| `plan.node_missing_task`, `plan.node_task_too_long`, `plan.node_missing_when`, `plan.node_when_too_long` | field bounds |
| `plan.no_candidates`, `plan.agent_not_candidate` | candidate set |
| `plan.depends_on_not_list`, `plan.depends_on_invalid`, `plan.depends_on_unknown`, `plan.depends_on_forward`, `plan.depends_on_repeat`, `plan.too_deep` | dependency graph |

Raw reply text is still never put in the ledger; only the code and the bounded
message go into `model.call` / `plan.rejected`.

`scripts/plan-validity.py` runs the 30 prompts from
`docs/evals/calibration-sheet-v1.md` plus the #450 scenario through the planner
pack on the configured alias and prints, per prompt, status, rejection reason,
`prompt_digest`, tokens, cost and latency plus a valid-rate summary. The script
takes its candidates from the router's table, so the denominator and the
candidate sets match what a run would actually pass to the planner.

## Measurement status

The live run of the script was attempted from the rebuilt stack on 2027-01-01
and every prompt failed before the planner replied: OmniRoute answered 401
(`[openrouter] All 1 connection(s) authentication expired`) and the provider key
in `.env` and the SOPS source returns `401 API key expired` directly to
OpenRouter. The 31-prompt measurement therefore has no validity result yet;
re-run:

```text
docker compose cp scripts/plan-validity.py worker-orchestrator:/tmp/plan-validity.py
docker compose cp docs/evals/calibration-sheet-v1.md worker-orchestrator:/tmp/sheet.md
docker compose exec -T worker-orchestrator python /tmp/plan-validity.py --sheet /tmp/sheet.md
```

once the OpenRouter credential is renewed.
