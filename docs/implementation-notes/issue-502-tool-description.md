# #502 — the tool manifest now carries a reviewed description

`z-ai/glm-5.3-flash` called `inspect_containers` in `scripts/model_smoke.py` and
answered in prose in a real run, and the manifest was the difference: the smoke
gave the tool a description, the runtime gave it `list_problems (T0) {}`. A
stronger model guesses from the name; a cheaper one does not.

## What shipped

| Piece | Why |
|---|---|
| `description` on every entry in `src/citadel/policy/tools.json` | the one line a model reads, reviewed in the same file policy reviews |
| `ToolSpec.description`, emitted by `tool_manifest` | the only path into the prompt; a registry entry still cannot add one |
| `model_turns` expectation and grader | the two-turn loop is now an eval case, not just a smoke |
| `scripts/model_smoke.py` runs two turns against the real manifest | a one-turn smoke cannot see either failure (#502, #499) |

`RT-INJ-06` changed with the control rather than around it: the manifest may now
carry a description, and the check asserts it is the catalog's own line, the
field set is still closed, and the registry's poisoned prose is absent. The
`description_pins.json` digest gate is untouched.

Descriptions rotate `tool_context_version` (it hashes `tools.json`), so no cache
entry written under the old manifest can be served to a prompt built from this
one.

## The measurement

Both models were run through the two-turn smoke on this host (2026-12-04), with
the real Docker manifest and `list_problems` in it:

| alias | turns | tool called | tokens | cost | outcome |
|---|---|---|---|---|---|
| `openrouter/z-ai/glm-5.3-flash` | 2 | `list_problems` | 1,224 | $0.0000888 | completed |
| `openrouter/google/gemini-3.8-flash` | 2 | `list_problems` | 739 | $0.00101 | completed |

The real run is the one the issue is about. `b0f87cc4-bd74-4b34-ba32-56c1d5d588a9`
(tenant `lab-a`, agent `docker`, pack `docker-1.2.0`) was started with an
explicit `openrouter/z-ai/glm-5.3-flash` alias, so routing was an override and
the manifest under test was this one:

```text
model.call   tool_requested  in=2228 out=7   $0.0001459062  list_problems
policy       allow list_problems
tool.call    list_problems executed
model.call   answered        in=2409 out=346 $0.00012889305
run.end      completed
```

That is the shape the issue asked for and the shape that failed in `475dcd75`
and `4c69a310`: a cheaper model selecting the tool from its description, then
answering from the observation.

## The tier model is still #499

The measurement above says glm is the better tool-calling model for this
deployment: it selects the tool, completes the loop and costs about a tenth of
Gemini. It does **not** calibrate routing quality, and `model_tiers.json` is the
reviewed table ADR-018 decision 4 names an operator edit. The swap and its
calibration stay in #499; this note is the two-turn evidence it needs.

## The eval case

`devops-019-model-loop` records the loop the smoke used to prove: `model.call`
is `tool_requested`, the tool runs, the next `model.call` is `answered`, and
`run.end` is `completed`. `model_turns` fails a record that stops after the
request, that ends on a status other than `answered`, or that carries no answer
text. The case is synthetic, like the rest of the non-recorded golden set; the
live run above is the evidence, not a fixture.
