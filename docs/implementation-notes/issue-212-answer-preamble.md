# #212 — the acting packs state the answer shape

## What the run showed

`tr-37821f59` completed properly: `model.call → policy.decision (allowed) → 3
dlp.event → tool.call (executed) → model.call → run.end`, a grounded answer, one
running container. The container name sat at character 95 of a 935-character
answer, behind a paragraph about what the agent had just done. Every surface that
shortens an answer shows the preamble and cuts before the result, which reads
exactly like an agent that did nothing.

The deterministic half is `model.no_tool_call` (#209, closed): an acting pack's
first reply with no tool observation behind it is refused rather than recorded as
`completed`. This note covers the advisory half — the pack text that tells the
model what a result looks like before it writes one.

## What changed

| Pack | Before | After | Answer rule |
|---|---|---|---|
| `docker` | `docker-1.1.0` | `docker-1.1.0` | already stated in `13489ad` |
| `github` | `github-1.0.0` | `github-1.1.0` | added |
| `researcher` | `researcher-1.0.0` | `researcher-1.1.0` | added |
| `docs` | `docs-1.0.0` | `docs-1.0.0` | unchanged |

Each acting index gained a `## How to answer` section with the two rules the
docker pack already carried: the first sentence names the thing that was asked
for, and naming what you are about to do is not an answer.

`skills/docs` is deliberately untouched. It is the one non-acting pack, its first
reply *is* the answer, and `references/answering.md` already puts the answer
first — a second copy in its index would be prose that disagrees with itself the
next time one of them is edited.

The wording is per agent, not generic, because a rule that says "call the tool"
inside the researcher pack would contradict its boundary that no infrastructure
tool exists: that pack fetches a source, it does not act.

## Measured

`citadel.prompts.assemble()` is the only path that turns a pack into a system
message, so the check is on its output, not on the file:

```text
docker     docker-1.1.0       lead-with-result: True  plan-is-not-an-answer: True
github     github-1.1.0       lead-with-result: True  plan-is-not-an-answer: True
researcher researcher-1.1.0   lead-with-result: True  plan-is-not-an-answer: True
```

`make skills-lock` rehashed `github` and `researcher`; `docker` and `docs`
rehashed byte-identical, which is the check that the lock did not drift the packs
it was not asked to touch.

## How it is held

`tests/test_skills.py::test_every_acting_pack_leads_with_the_result` is
parametrised over the three acting packs and requires both sentences in the
index. `PACK_VERSIONS` names `github-1.1.0` and `researcher-1.1.0`, so the bump is
a reviewable edit rather than something a test reads back from disk.

The rule is advisory and the note says so: a pack is a system message, and the
guard that binds is `requires_tool` → `model.no_tool_call`. Documentation still
grants nothing (ADR-011).

## Residual

`tests/test_tenancy_live.py::_new_run` still builds `f"{agent}-1.0.0"`, so the
live suite would post `docker-1.0.0` and be refused with 400 now that the docker
pack is 1.1.0. That staleness predates this change (the docker bump in `13489ad`
did not update it) and is out of scope here; it is recorded rather than fixed in
a prompt-pack PR.
