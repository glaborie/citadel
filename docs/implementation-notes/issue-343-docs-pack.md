# Issue #343 — a pack that may answer directly, so the cache has a caller

Option 1 of #343, chosen at implementation time: ship a documentation specialist
with `requires_tool: false` rather than restate the v0.3 cache criterion as
"implemented, off in the stock deployment". No settled decision changed: ADR-030
decision 3 (only a concrete pinned id is cacheable) and #209's acting rule are
untouched, and ADR-030 carries a phase 4 amendment recording this.

## What shipped

- `skills/docs/` — the documentation specialist, `docs-1.0.0`,
  `requires_tool: false`, with two references: answering from retained evidence,
  and what to do when the evidence does not cover the question. It names no
  catalog tool, because it has none.
- No worker and no Compose service. The model loop already runs model steps on
  the orchestrator queue, so a tool-less agent needs no specialist process. A
  tool request from it is denied by the orchestrator as
  `delegation.unknown_agent`: fail-closed, and the same rule that refuses an
  agent the deployment does not have.
- The API needs no change: `POST /runs` already validates `prompt_pack_version`
  against the pack on disk, so `agent_id: "docs"` with `docs-1.0.0` is accepted
  once the pack exists, and rejected if the version is not the deployed one.

## Evidence

Unit-level, in the gate:

- `tests/test_model_step.py::test_the_shipped_documentation_pack_caches_its_first_answer`
  — a `docs` run with alias `fast` pinned to a concrete id records
  `cache.lookup` `miss` then `exact`, and the second step spends no model call.
  It uses the pack on disk, not a monkeypatched one.
- `tests/test_model_step.py::test_a_shipped_acting_pack_never_builds_a_cache_key`
  — the `docker` pack's first prose reply is still refused as
  `model.no_tool_call`, and no `cache.lookup` is attempted.
- `tests/test_run_loop.py::test_a_tool_request_from_the_documentation_agent_denies_without_a_worker`
  — a tool request from `docs` ends the run `denied` with
  `delegation.unknown_agent` and reaches no specialist.
- `tests/test_skills.py` — four packs load and match their pinned manifests,
  exactly one (`docs`) is non-acting, and the docs pack names no catalog tool.

Measured on the running stack before this change (2026-11-30):
`b90a4adc-e058-4957-8c9f-fa9cdb200e1c`, stock `docker-1.1.0`, alias `fast`
pinned to `openrouter/anthropic/claude-haiku-5.5`, zero `cache.lookup` events;
a temporary non-acting copy of the pack outside the repository produced `miss`
then `exact`. The pack is now in the repository, so that probe is a shipped path
rather than a scratch copy.

## Live drill (2026-11-30, branch image on the running stack)

Method: built `citadel-app:0.1.0` from this branch, recreated only `api` and
`worker-orchestrator`, and mounted a temporary pin from outside the repository
(`CITADEL_MODEL_ALIASES` -> `/run/pin/model_aliases.json`, via a compose
override) mapping `fast` to `openrouter/anthropic/claude-haiku-5.5` with
`reports: anthropic/claude-haiku-5.5`. The shipped alias map was not changed.
Two identical `docs` task runs were then submitted through `POST /runs` with
`prompt_pack_version=docs-1.0.0` and alias `fast`.

| Run | `cache.lookup` | Partition | `model.call` | Cost | `run.end` |
|---|---|---|---|---|---|
| `352479d1-ffc8-4d9d-b48e-a921fb62d107` | `miss` | `sha256:c41729c4…` | `answered anthropic/claude-haiku-5.5` | $0.00025245 | completed |
| `5648f54a-1b97-4d42-b954-d8b165086f86` | `exact`, score 1.0 | `sha256:c41729c4…` | none | — | completed |

Both `run.end` answers are 798 characters and byte-identical; the second run
spent no model call. Retrieval answered 0 chunks for the question, so the cached
text is the pack's documented "no evidence" answer: the row is a DLP-passed
first-step answer that names a gap instead of inventing a source. That is what
the cache stores - the pack's reply, not a curated fact - and the second run
proves it is served with the gateway untouched.

After the drill the temporary pin was removed and `api` / `worker-orchestrator`
were recreated from an `origin/master` build, so the host carries no uncommitted
pin and no branch-only image.

## What this does not claim

- The stock deployment still caches nothing: since `b54b52b` `CITADEL_MODEL`
  defaults to the concrete `openrouter/deepseek/deepseek-v4.1-flash-1017`, but
  it is not in the reviewed pin map, so the answer is uncacheable (#338). A combo
  alias could not be pinned even if added, because it reports `model: "auto"`.
  Caching is opt-in through `CITADEL_MODEL_ALIASES`, and the operator owns
  failover once they pin.
- The live drill above is one run pair on a local stack with a temporary pin. It
  proves the path, not the cache's hit rate or a calibrated threshold; the
  similarity default is still uncalibrated against a labelled paraphrase set.
- The red-team pack is unchanged. RT-CACHE cases still exercise the cache with a
  non-acting pack; `docs` simply makes that shape a thing the deployment ships.
