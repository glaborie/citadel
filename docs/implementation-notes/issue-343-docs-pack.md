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

## What this does not claim

- The stock deployment still caches nothing: `CITADEL_MODEL` defaults to a combo
  (`auto/best-fast`), which reports `model: "auto"` and is uncacheable (#338).
  Caching is opt-in through `CITADEL_MODEL_ALIASES`, and the operator owns
  failover once they pin.
- No live run through the stack is recorded here. The cache path is proven by the
  unit tests above; a live `docs` run with a pinned alias is the natural live
  drill when the v0.3 exit review runs one.
- The red-team pack is unchanged. RT-CACHE cases still exercise the cache with a
  non-acting pack; `docs` simply makes that shape a thing the deployment ships.
