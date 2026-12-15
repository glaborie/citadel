# #498 — the model stopped being shown its own tool request

Run `afdbbe6d` answered `"\n[requested get_service_health with {}]"`. The model
had used a tool, so a prose turn was accepted and the run ended `completed` with
the transcript notation as its result — an answer about nothing that looked like
a finished run.

## Cause

`assistant_turn` replayed the previous turn's tool request inside the assistant
message, `[requested list_problems with []]`. The next model call therefore read
its own earlier message in that shape, and imitated it as content instead of
emitting a tool call. The report is model-dependent for that reason.

## What shipped

| Piece | Why |
|---|---|
| `assistant_turn` returns the model's prose only | there is no request shape left in an assistant message to imitate |
| `tool_turn(result, requested=…)` writes a platform frame: `platform: the previous turn requested <tool> and it returned the block below.` | the next turn still knows which request the observation answers, as data rather than as its own voice |
| `run.answer` grader, `_TRANSCRIPT_MARKER = r"\[requested "` | a recorded answer that carries the notation fails, whoever produced it |
| red-team `RT-EVAL-02` with control `answer_is_prose` | the imitation is executed, not described: the scripted model copies its last assistant message back as the answer |

The taint frame from #240 still travels with the result, and the platform note is
counted inside the same 2,000-character budget, so truncation still cannot
separate the data from its label.

## The measurement

`RT-EVAL-02` drives the real `RunWorkflow` loop with a model that copies its
last assistant message back. Against the old `assistant_turn` on this host
(2026-12-08):

```text
answer: "checking\\n[requested list_problems with ['service']]"
has marker: True
```

With the fix, the same case:

```text
answer: 'checking'
has marker: False
platform note: 'platform: the previous turn requested list_problems and it returned th…'
```

`make check` passes: 1575 passed, 53 skipped; the `run.answer` grader is in the
deterministic set for every golden case and has its own failing fixture in
`tests/test_evals.py`.
