# ADR-030: Cache partitions key on resolved provenance

**Status:** Accepted
**Date:** 2026-11-30
**Last modified:** 2026-11-30
**Amends:** ADR-018 (decisions 1 and 2)
**Issue:** #246

## Context

ADR-018 decision 1 fixes the partition key as `(tenant, entitlement_hash, agent,
prompt_pack_version, model, tool_context_version)` and decision 2 requires
tenant/permission invalidation. `docs/milestones.md` repeats the same key and
makes "cache hit never crosses tenant or entitlement boundary" a v0.3 exit
criterion. The implementation in `src/citadel/cache.py` builds that key, but
two of its components are proxies rather than the facts they stand for:

1. **`entitlement_hash` is the submitter's Keycloak roles.** `POST /runs` passes
   `entitlements=sorted(principal.roles)` (`src/citadel/api/app.py`), while
   retrieval filters on ACL tags (`src/citadel/workflows/orchestrator.py`,
   `entitlements=[f"tenant:{tenant_id}"]`). The two sets are unrelated. Because
   every chunk is currently tenant-wide the divergence is invisible, but ingest
   already writes `doc:<source_uri>` on every chunk
   (`src/citadel/retrieval/ingest.py`), and `Entitlements.for_tenant` already
   accepts a document list (`src/citadel/retrieval/query.py`). The moment a
   document is granted per user, two users with equal roles but different
   documents share a semantic partition, and one can be served an answer
   grounded in text the other may not read.

2. **`model` is the OmniRoute alias.** `CacheKey(model=alias)` and the stored row
   keeps `answer_model`, but lookup never compares it to what the alias resolves
   to now. It also weakens the v0.3 exit criterion "model alias change produces
   a comparable eval diff": a hit reports the alias, not the version that wrote
   the text.

`policy_version` — the OpenFGA *model file* hash — stays in the key. Tuples
decide access, but a cached first-step answer is text: it contains the prompt
pack, the retrieved evidence and the model. A tuple that grants a tool or an
approval does not change any of those, so rotating the partition on it would
only cost hits. The permission that can change the evidence set is a document
grant, and that changes the ACL tag set itself, which `entitlement_hash` already
covers. Schema changes are covered by the authorization model id, not a tuple
counter.

### Measured on the running stack (2026-11-30)

The alias half of this ADR rests on what the gateway actually reports, so it was
measured rather than assumed. No admin or A2A surface was called.

| Probe | Result |
|---|---|
| `GET /v1/models` | 1026 ids; 37 `owned_by: combo`, including all `auto/*` |
| combo id (`auto/best-fast`, `openrouter/auto`) | `body.model = "auto"`, `x-omniroute-model: auto` |
| concrete id (`openrouter/inclusionai/lingsante-3.1-air-vl`) | `body.model = "inclusionai/lingsante-3.1-air-vl"` |
| a pinned concrete id (`openrouter/anthropic/claude-sonnet-4`) | 404 `model_not_found`, "no longer available on OpenRouter" |

A combo exposes no members and no `parent`, so nothing on the client side can
resolve one to a model. `docs/implementation-notes/v0.1-verification.md` had
already recorded this ("the concrete upstream model is not exposed"); the key
design has to live with it instead of assuming around it.

## Decision

1. **One entitlement value per run, and it is the ACL tag set.** A single seam
   resolves `Entitlements` (the existing value in `retrieval/query.py`: tags plus
   `filter_set_hash`) for the subject and carries it in `RunInput.entitlements`.
   Retrieval filters on those tags and `CacheKey.entitlement_hash` is
   `filter_set_hash` — one value, two consumers, so the two can no longer
   diverge. The roles-based path is deleted. The seam is resolved at
   `POST /runs`, not in the workflow: the API already holds the `RelationChecker`
   and the sandbox cannot call OpenFGA. Resolution failure refuses the run
   (503), never a default or empty set.

   Entitlements freeze at submit, which matches the existing contract on
   `RunInput.entitlements` and means an approval wait cannot widen what a parked
   run may read.

2. **Per-document grants become OpenFGA relations before they may partition
   anything.** The seam resolves `doc:<uri>` tags from a `document` type with a
   `can_read` relation (ADR-004), not from a second table. Until that model
   lands, the seam returns the tenant tag only — exactly today's retrieval
   semantics — so step 1 is a consistency fix with no new grant surface. Phase 4
   below adds the relation and a migration that derives existing tags from the
   corpus.

3. **Only a concrete model id is cacheable, and the request carries it.** A
   pinned map (`policy/model-aliases.json`, hashed like `tools.json`) records,
   per configured alias, either one concrete `provider/model` id or no target.
   The model call sends the concrete id from the map, not the alias, because a
   call that sends `auto/best-fast` returns `model: "auto"` and no stored row
   could ever prove which model wrote it.

   An alias with no concrete target — a combo, an unknown name, a wildcard — is
   **uncacheable, not an error**: the run proceeds through OmniRoute exactly as
   today, `cache.lookup` records `decision="uncacheable_alias"`, and nothing is
   stored. After the call, `reply.model` must equal the pinned id; a disagreement
   is recorded and the answer is not stored. The pin is authority, the gateway is
   evidence, and neither is allowed to manufacture provenance the other cannot
   confirm.

   This keeps ADR-006 intact: OmniRoute still owns aliases and tier routing. What
   Citadel pins is the id it will call once it has opted into caching, and it
   opts in only where the endpoint can confirm the answer's origin. The cost for
   combo-only deployments — no cache until a concrete id is pinned — is tracked
   in #338 for the v0.3 exit review, where pinning was measured to opt out of
   combo routing: the default stays uncached and caching is an explicit
   deployment choice.

4. **The policy component is the authorization model, not a tuple counter.** The
   key keeps `policy_version` as it is today (the `policy/model.json` digest),
   and adds the OpenFGA authorization model id when the worker can read it, so a
   schema rewrite that leaves the file unchanged still rotates. No epoch table,
   no bump on tuple writes. The reasoning is in Context: no tuple that leaves the
   ACL tag set alone can change a cached answer's content, and the tuple that
   does — a document grant — changes `filter_set_hash`.

   Consequence to state plainly: a revoked *tool* permission does not invalidate
   cached text, and does not need to. The tool call it would authorise is
   re-checked at execution time by `authorize()`, which is the control that
   decision already rests on.

5. **Invalidation is rotation first, deletion second.** A changed tag set or
   policy revision makes existing rows unreachable immediately; `delete_tenant`
   reclaims space when an operator runs `make cache-invalidate TENANT=`, which
   finally gives it a caller. Rotation stays per tenant and deliberately coarse:
   a single `doc:` revoke rotates every partition in the tenant rather than
   computing a per-user revision. The cost is extra misses after a permission
   change; the alternative is a stale answer, which is the failure this ADR
   exists to remove.

6. **A hit must re-prove its provenance.** Serving requires
   `answer_model == resolved model_version` and the row's partition to carry the
   current `policy_version`. `CacheKey.partition()` moves to `"v": 2`, so no
   pre-change row can match a post-change key even where components coincide.
   Old rows become unreachable and expire by TTL; no backfill is needed.

### Amendment 2026-11-30 (phase 2) — the pin records the name the endpoint reports

Decision 3 said `reply.model` must equal the pinned id. Measured on the running
stack during implementation, that is only true of the *reported* name: a request
for `openrouter/inclusionai/lingsante-3.1-air-vl` answers
`body.model: inclusionai/lingsante-3.1-air-vl` with `strategy=single`. Comparing
the reply to the request id would therefore make every pinned call uncacheable.
The pin now records both strings per alias — `request` (what Citadel sends) and
`reports` (what must come back) — and the post-call check compares `reply.model`
to `reports`. A pin whose `reports` is `auto` is refused, because that is the
combo marker and names no member.

Decision 6's partition bump is taken again for this phase (`v: 3`): phase 1 keyed
the model component on the alias, phase 2 keys it on the resolved id, so no `v: 2`
row may match a key built now. A hit also re-proves
`answer_model == model_version` inside its own partition, for exact and semantic
lookups alike.

### Amendment 2026-11-30 (phase 3) — the enforcing model id, read or a miss

Decision 4's model-id component lands here. The worker reads the enforcing id
from the same authenticated surface `citadel.policy.drift` uses (`GET /stores`,
then `/stores/{id}/authorization-models?page_size=1`) and holds it for
`AUTHZ_MODEL_TTL_SECONDS = 60`. A schema swap therefore rotates partitions
within a minute; until then a key may name the model that was enforcing when it
was built. That window exists for staleness, not cost: on the local stack
(2026-11-30) the store list took 4-8 ms warm (78 ms on the first call) and the
model read 5-8 ms, against a 2 s timeout, so the read fits the run budget. The
reader itself, run inside `worker-docker` against the live store, took 28.6 ms
for the first read and 0.01 ms inside the window.

`CacheKey.authorization_model_id` is required and `partition()` moves to
`v: 4`; no `v: 3` row can match a key built now. Every read on the key path -
`policy_version`, `tool_context_version`, `authorization_model_id`, the run's
`Entitlements` and any `CacheUnavailable` - maps to a miss, recorded as
`cache.lookup decision=key_unavailable` with a bounded reason. An unavailable
key path never fails the activity: the model call proceeds with the cache off.

### Amendment 2026-12-01 (phase 5) — the document relation ships

Decision 2's seam now reads the policy store. `policy/model.fga` adds
`type document` with `tenant`, `reader` and `can_read: reader or member from
tenant`; `make policy-bootstrap` derives one `document:<uri>` object per corpus
file from the same walk `retrieval/ingest.py` uses, so the object name and the
`doc:` tag on every chunk are the same string by construction. `POST /runs`
calls `ListObjects(user, can_read, document)` before it writes anything, and the
URIs come back as `doc:` tags beside the tenant tag in the run's frozen set. A
read that fails refuses the run with 503 and leaves no row (#358).

Two limits, stated rather than implied:

- `document_tuples()` walks the **filesystem** corpus only. A deployment that
  ingests `CITADEL_INGEST_REPOS` GitHub sources has no tuple for those URIs, so
  those chunks are outside every subject's set until an operator grants them.
  That narrows a partition, never widens one.
- Every set keeps the tenant tag, so retrieval behaviour is unchanged: every
  chunk in a tenant's collection carries it. What the document tags add is the
  rotation — two people with equal roles and different grants now key different
  cache rows (RT-CACHE-03).

Measured on the running stack (2026-12-01): `ListObjects` answers in 4.3-6.4 ms
warm (18.4 ms on the first call), and a whole `_entitlements` call — checker
construction included — is 26-29 ms steady state (700 ms on the first call in a
fresh process, which is SDK client warm-up). No per-user tag cache is needed.

Two validation facts came from the store rather than from the edge-case table:

- Object ids may not contain `:` or `@`. `document:fs:runbooks/x.md` is refused
  with `invalid 'object' field format`, so the id is the URI base64url-encoded
  (`citadel.policy.documents`) and the tag stays `doc:<uri>`.
- `ListObjects.user` must be an object (`user:<sub>`), not a bare subject; the
  bare form is refused with `invalid 'user' value`.

Also resolved: verification item 4 below, measured on the running stack.

### Amendment 2026-11-30 (phase 4) — a tool-less pack gives the cache a caller

Phases 1-3 were implemented and tested but unreachable in a shipped deployment:
every pack the repository shipped set `requires_tool: true`, so
`_cache_key_for_call` refused a first-step answer and no run ever built a key
(measured 2026-11-30 on run `b90a4adc-e058-4957-8c9f-fa9cdb200e1c`, #343).

`skills/docs` (`docs-1.0.0`) is now the deployment's documentation specialist: it
answers from the evidence the orchestrator retrieves and declares
`requires_tool: false`. Its first reply is an answer, so the cache has a live
caller as soon as an operator pins a concrete model id (decision 3).

What did not change:

- The acting rule stands. `docker`, `github` and `researcher` still declare
  `requires_tool: true`, so a first-step plan is still refused as
  `model.no_tool_call` and still builds no key.
- The pack grants nothing. It carries no tool manifest and names no catalog
  tool, and a tool request from it is denied by the orchestrator as
  `delegation.unknown_agent`: the docs agent has no specialist worker, so there
  is nowhere to delegate to. Fail-closed, as before.
- The combo default still caches nothing (#338); pinning a concrete id remains
  the operator's choice, with failover moving to them.

Consequence to state plainly: the cache's live caller is the documentation
specialist, not every run. That is the v0.3 exit-review reading, not a claim that
the stock deployment caches answers.

### Amendment 2026-12-02 — the default names a concrete model, the cache is still off

`b54b52b` set the default `CITADEL_MODEL` to the concrete id
`openrouter/deepseek/deepseek-v4.1-flash-1017` (and the eval judge and the eval
aliases with it), so the "combo default" above describes the state before it. No
decision changes: `src/citadel/policy/model_aliases.json` pins neither that id
nor any other, so `pinned_model()` returns `None`, the run records
`cache.lookup decision=uncacheable_alias` and nothing is stored. Pinning the
default in that map is the one-line opt-in; #338 stays open for the combo case
that cannot be pinned at all.

## Consequences

- **Pros**: the cache partition and the retrieval filter are the same fact, so a
  per-document grant cannot produce a shared partition; every cached answer names
  a model the endpoint confirmed; no cross-system counter to keep atomic with
  OpenFGA; one fewer table, credential and failure window; `delete_tenant` has a
  caller; the v0.3 exit criteria become testable rather than aspirational.
- **Cons**: **the default deployment caches nothing.** `CITADEL_MODEL` is
  `auto/best-fast`, a combo, so until an operator pins a concrete id (accepting
  that failover moves to them) the cache is off. That is the honest reading of a
  gateway that reports `model: "auto"`, and it must appear in the v0.3 exit
  review (#338) rather than being discovered as a missing optimisation. A second,
  independent reason survived pinning: every shipped pack set
  `requires_tool: true`, so a first-step answer was never cacheable even with a
  concrete id (measured 2026-11-30, #343). Phase 4 ships one pack that answers
  without a tool call, so the cache has a caller where an operator pins an id.
  Also: one
  OpenFGA resolution per submitted run; the pin needs a liveness check because a
  pinned id can be withdrawn upstream; tenant-wide rotation after a grant change
  trades hit rate for safety.

## Implementation plan

1. **Entitlement consistency** — `RunInput`/`ModelStepRequest` carry the ACL tag
   set; `CacheKey` takes `entitlement_hash=Entitlements.filter_set_hash`;
   retrieval keeps consuming the same list. Key bumps to `v: 2`.
2. **Alias resolution** — `policy/model-aliases.json` plus a fails-closed
   resolver in `citadel.policy.version`; `CacheKey.model_version`; the model call
   sends the pinned concrete id; audit `uncacheable_alias` and the pin/gateway
   mismatch; store `model_alias` and `answer_model` separately.
3. **Cache-key I/O is a miss, never an exception** — anything the key path reads
   (policy file, authorization model id) must map to `None`, including
   `CacheUnavailable`. Today `_cache_key` catches `(OSError, ValueError,
   VersionUnavailable)` only.
4. **Deletion caller** — `make cache-invalidate TENANT=` calls `invalidate_tenant`
   under the tenant's RLS context.
5. **Document relation** — `document` type with `can_read` in `policy/model.json`,
   bootstrap tuples derived from the corpus, then `doc:` tags resolved per
   subject. Only this phase makes document-level partitioning real.

## Evidence to add

- `RT-CACHE-03`: revoke a per-user document grant, then prove the pre-revoke
  partition misses (the red-team case the issue names).
- `RT-CACHE-04`: change the pinned concrete id and prove the old partition
  misses while the old key still would have hit.
- `RT-CACHE-05`: a combo alias is never stored (`uncacheable_alias`), and a
  gateway-reported model that differs from the pin is never stored.
- Unit tests: partition `v: 2` completeness, uncacheable alias proceeds without
  a store, mismatch is not stored, a key-path read failure is a miss,
  `delete_tenant` has a caller.

## Verification items (record in an implementation note when resolved)

1. **Resolved.** No alias→model mapping endpoint exists for the client: `/v1/models`
   lists combos as ids with no members, and a combo call reports `model: "auto"`.
   The pin is therefore authority, and only concrete ids may be pinned.
2. **Resolved (#338): pinning a concrete id does lose combo routing.** The
   gateway reports `x-omniroute-decision: strategy=auto` with an
   `x-omniroute-combo-trace` for `auto/best-fast`, and `strategy=single` with no
   combo trace for `openrouter/inclusionai/lingsante-3.1-air-vl`. A failed
   concrete id surfaces the provider's own error to the caller (`401`
   `provider_not_configured`, earlier `404 model_not_found` for a withdrawn
   model) with no `x-omniroute-decision` at all, so the operator owns
   availability once they pin. Consequence: v0.3 ships with the combo default
   uncached; caching is opt-in and documented as owning failover. The
   `x-omniroute-fallback-attempts` header named in
   `docs/implementation-notes/v0.1-verification.md` is absent in 3.8.54, so the
   attempt count is not observable either.
3. **Resolved (phase 3).** The worker reads the enforcing model id over the
   authenticated HTTP surface in 5-8 ms (store list 4-8 ms warm, 78 ms cold)
   and holds it for 60 s, so the staleness window is stated rather than hidden.
   See the phase 3 amendment.
4. **Resolved (phase 5).** Yes: 4.3-6.4 ms warm for `ListObjects`, 26-29 ms for
   the whole resolution including the checker, so the set is resolved per run
   with no per-user cache. See the phase 5 amendment.
5. **Resolved (phase 2).** The pin has to record the name the endpoint reports,
   not the id it was asked for: `openrouter/inclusionai/lingsante-3.1-air-vl`
   answers `inclusionai/lingsante-3.1-air-vl` with `strategy=single` (measured
   2026-11-30). See the amendment above for the two-string pin and the `v: 3`
   partition.
