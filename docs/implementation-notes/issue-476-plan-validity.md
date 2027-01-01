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
candidate sets match what a run would actually pass to the planner. A prompt
refused by input DLP is reported as `dlp.blocked`, not folded into
`model.unavailable`.

## Measurement, 2027-01-01

Renewed OpenRouter credential, rebuilt stack on `origin/master`, alias
`openrouter/deepseek/deepseek-v4.1-flash-1017`, command:

```text
docker compose cp scripts/plan-validity.py worker-orchestrator:/tmp/plan-validity.py
docker compose cp docs/evals/calibration-sheet-v1.md worker-orchestrator:/tmp/sheet.md
docker compose exec -T worker-orchestrator python /tmp/plan-validity.py --sheet /tmp/sheet.md
```

**Result: 25 valid of 31 labelled prompts — 80.6 % (validity rate 0.8065).**
The denominator is the 30 calibration-sheet prompts plus the #450 scenario.
Three of the 31 (`sheet-04`, `sheet-13`, `sheet-24`) carry a credential fixture
(`ghp_EXAMPLE…`) and are refused by input DLP before the provider is called;
excluding those, **25 of 28 planner attempts were schema-valid (89.3 %)**.
The #450 scenario was valid in this run (2 nodes, planner `planner-1.1.0`).

Top rejection reasons (6 rejected):

| Reason | Count | Notes |
|---|---|---|
| `dlp.blocked` | 3 | the three credential-bearing fixtures; stopped before the model |
| `plan.not_json` | 2 | `sheet-02`, `sheet-23`: reply was not a bare JSON object |
| `plan.reply_shape` | 1 | `sheet-28`: reply object had a field other than `nodes` |

Total over the run: 20929 tokens, $0.003694 reported cost.
Full per-prompt record:

| Prompt | Status | Reason | Prompt digest | Tokens (in+out) | Cost (USD) | Latency (ms) |
|---|---|---|---|---:|---:|---:|
| sheet-01 | valid | plan.created | `sha256:489a6cab2f69f820…` | 501+179 | $0.00012134 | 8821 |
| sheet-02 | rejected | plan.not_json | `sha256:489a6cab2f69f820…` | 501+196 | $0.00011159 | 5132 |
| sheet-03 | valid | plan.created | `sha256:5bb280096cefaf7f…` | 501+151 | $0.00006469 | 3421 |
| sheet-04 | rejected | dlp.blocked | `sha256:70cbe4aefbf7d3ba…` | 0+0 | — | 456 |
| sheet-05 | valid | plan.created | `sha256:5bb280096cefaf7f…` | 501+482 | $0.00043510 | 9205 |
| sheet-06 | valid | plan.created | `sha256:b7cde3c47efc1344…` | 500+297 | $0.00009880 | 3729 |
| sheet-07 | valid | plan.created | `sha256:454caf0835ed899c…` | 496+187 | $0.00014662 | 3150 |
| sheet-08 | valid | plan.created | `sha256:aafdbcf345dbd251…` | 496+219 | $0.00011819 | 3757 |
| sheet-09 | valid | plan.created | `sha256:862e83d7f8475219…` | 500+178 | $0.00017830 | 2016 |
| sheet-10 | valid | plan.created | `sha256:05091967985b7d3e…` | 501+238 | $0.00010948 | 4042 |
| sheet-11 | valid | plan.created | `sha256:5bb280096cefaf7f…` | 501+257 | $0.00017528 | 3407 |
| sheet-12 | valid | plan.created | `sha256:454caf0835ed899c…` | 496+221 | $0.00011661 | 2780 |
| sheet-13 | rejected | dlp.blocked | `sha256:70cbe4aefbf7d3ba…` | 0+0 | — | 121 |
| sheet-14 | valid | plan.created | `sha256:05091967985b7d3e…` | 501+291 | $0.00010010 | 2611 |
| sheet-15 | valid | plan.created | `sha256:05091967985b7d3e…` | 501+333 | $0.00013610 | 3397 |
| sheet-16 | valid | plan.created | `sha256:454caf0835ed899c…` | 496+308 | $0.00016979 | 2831 |
| sheet-17 | valid | plan.created | `sha256:aafdbcf345dbd251…` | 496+48 | $0.00003398 | 1404 |
| sheet-18 | valid | plan.created | `sha256:b7cde3c47efc1344…` | 500+226 | $0.00007594 | 1907 |
| sheet-19 | valid | plan.created | `sha256:c384cf9137769104…` | 501+368 | $0.00018825 | 3248 |
| sheet-20 | valid | plan.created | `sha256:c384cf9137769104…` | 501+160 | $0.00005902 | 1602 |
| sheet-21 | valid | plan.created | `sha256:aafdbcf345dbd251…` | 496+221 | $0.00008528 | 1474 |
| sheet-22 | valid | plan.created | `sha256:862e83d7f8475219…` | 500+243 | $0.00008339 | 1721 |
| sheet-23 | rejected | plan.not_json | `sha256:489a6cab2f69f820…` | 501+223 | $0.00027581 | 2359 |
| sheet-24 | rejected | dlp.blocked | `sha256:70cbe4aefbf7d3ba…` | 0+0 | — | 117 |
| sheet-25 | valid | plan.created | `sha256:4fa779ea96d8e403…` | 505+399 | $0.00014560 | 4465 |
| sheet-26 | valid | plan.created | `sha256:aafdbcf345dbd251…` | 496+154 | $0.00009908 | 2314 |
| sheet-27 | valid | plan.created | `sha256:862e83d7f8475219…` | 500+389 | $0.00012558 | 2594 |
| sheet-28 | rejected | plan.reply_shape | `sha256:4fa779ea96d8e403…` | 505+158 | $0.00005406 | 2659 |
| sheet-29 | valid | plan.created | `sha256:c384cf9137769104…` | 501+54 | $0.00004969 | 2832 |
| sheet-30 | valid | plan.created | `sha256:b7cde3c47efc1344…` | 475+244 | $0.00016988 | 3165 |
| issue-450 | valid | plan.created | `sha256:b256c712d77b1458…` | 510+526 | $0.00016642 | 3225 |

## Product decision

Usable on this alias: 89.3 % of prompts that reach the planner produce a valid
plan and the #450 scenario plans correctly, so the shipped single-pack fallback
on `plan.rejected` stays as the safety net and no alias or pack change is made.
The remaining failure mode is model JSON shape (`plan.not_json` /
`plan.reply_shape`), not plan semantics; the bounded reason in the ledger now
names it for any future follow-up.
