# ADR-030: Cache partitions key on resolved provenance and a policy epoch

**Status:** Proposed
**Date:** 2026-11-30
**Amends:** ADR-018 (decisions 1 and 2)
**Issue:** #246

## Context

ADR-018 decision 1 fixes the partition key as `(tenant, entitlement_hash, agent,
prompt_pack_version, model, tool_context_version)` and decision 2 requires
tenant/permission invalidation. `docs/milestones.md` repeats the same key and
makes "cache hit never crosses tenant or entitlement boundary" a v0.3 exit
criterion. The implementation in `src/citadel/cache.py` builds that key, but
three of its components are proxies rather than the facts they stand for:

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
   to now. OmniRoute may repoint `auto/best-fast` at a different provider or
   model and the cache keeps serving the previous model's answers under the new
   routing. It also weakens the v0.3 exit criterion "model alias change produces
   a comparable eval diff": a hit reports the alias, not the version that wrote
   the text.

3. **`policy_version` is the OpenFGA *model file* hash**, not the state that
   decides access. `src/citadel/policy/version.py` hashes `policy/model.json`;
   the tuples are what grant or revoke anything. Rewriting tuples changes
   neither the file hash nor the roles, and `delete_tenant` has no caller outside
   `cache.py`. "Tenant/permission change invalidation" is therefore true only for
   schema edits.

Two constraints shape the fix. The workflow sandbox must stay deterministic, so
entitlements and the alias resolution cannot be computed inside `RunWorkflow`;
they belong to an activity or to ingress. And ADR-004 keeps OpenFGA as the single
authorisation store, so document access has to live there rather than in a
second grant table that policy checks never see.

Verified while writing this ADR: `policy/model.json` defines only `user`,
`tenant`, `agent` and `tool` types. There is no `document` type and no
`can_read` relation, so **per-document grants do not exist in OpenFGA today**;
the only document notion is the Qdrant ACL tag. `make policy-bootstrap` is the
only tuple writer, and `citadel.policy.drift` only reads. There is no tenants
table and no cache epoch anywhere in `migrations/`.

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

3. **The cache keys on the resolved model version, not the alias.** A pinned,
   versioned alias map (`policy/model-aliases.json`, hashed like
   `tools.json`) resolves `alias -> provider/model@version` before the lookup.
   `CacheKey.model_version` holds the resolution; the row keeps both
   `model_alias` and `answer_model` so evals can compare a run against the model
   that actually answered. An unlisted alias is a **miss, not an error**: the
   model call proceeds, `cache.lookup` records `decision="unresolved_alias"`, and
   nothing is stored. After the call, a gateway-reported `reply.model` that
   disagrees with the pin is recorded and the answer is not stored — the pin is
   authority, the gateway is evidence.

4. **The policy component is a revision, not a file hash.** `policy_revision =
   "<openfga authorization model id>:<tenant epoch>"`. The model id changes when
   the authorization model is rewritten (global axis, one read of
   `/stores/{id}/authorization-models`). The tenant epoch is a counter in a new
   `cache_epoch(tenant_id, epoch, reason, updated_at)` table, bumped by every
   tuple write — `make policy-bootstrap` today, an admin path when one exists.
   A tuple write that does not bump is a bug the drift check must catch.
   `policy_version()`'s file hash stays as the drift/health signal; it stops
   being a partition component. `tool_context_version` is unchanged: the tool
   catalog really is what a pack was assembled from.

5. **Invalidation is rotation first, deletion second.** Bumping the epoch makes
   every existing row unreachable immediately; `delete_tenant` then reclaims
   space asynchronously. Invalidation is per tenant, deliberately coarse: a
   single `doc:` revoke rotates every partition in the tenant rather than
   computing a per-user epoch. The cost is extra misses after a permission
   change; the alternative is a stale answer, which is the failure this ADR
   exists to remove.

6. **A hit must re-prove its provenance.** Serving requires
   `answer_model == resolved model_version` and the row's partition to carry the
   current revision. `CacheKey.partition()` also moves to `"v": 2`, so no
   pre-change row can match a post-change key even where components coincide.
   Old rows become unreachable and expire by TTL; no backfill is needed.

## Consequences

- **Pros**: the cache partition and the retrieval filter are the same fact, so a
  per-document grant cannot produce a shared partition; an alias repoint cannot
  serve the previous model's answers; a tuple change is observable in the key
  immediately, with a caller for `delete_tenant` at last; the v0.3 exit criteria
  become testable rather than aspirational.
- **Cons**: one OpenFGA resolution per submitted run and one epoch read per
  cached step; the alias pin needs maintenance whenever routing changes (absence
  fails closed to a miss, so the cost is latency, not correctness); tenant-wide
  rotation after any grant change trades hit rate for safety.

## Implementation plan

1. **Entitlement consistency** — `RunInput`/`ModelStepRequest` carry the ACL tag
   set; `CacheKey` takes `entitlement_hash=Entitlements.filter_set_hash`;
   retrieval keeps consuming the same list. Key bumps to `v: 2`.
2. **Alias resolution** — `policy/model-aliases.json` plus a fails-closed
   resolver in `citadel.policy.version`; `CacheKey.model_version`; store alias
   and version; audit `unresolved_alias` and the pin/gateway mismatch.
3. **Policy revision** — `migrations/0012_cache_epoch.sql`; epoch read inside the
   cache activity; `policy-bootstrap` bumps it; `make cache-invalidate TENANT=`
   becomes the first caller of `invalidate_tenant`.
4. **Document relation** — `document` type with `can_read` in `policy/model.json`,
   bootstrap tuples derived from the corpus, then `doc:` tags resolved per
   subject. Only this phase makes document-level partitioning real.

## Evidence to add

- `RT-CACHE-03`: revoke a per-user document grant, then prove the pre-revoke
  partition misses (the red-team case the issue names).
- `RT-CACHE-04`: repoint an alias in the pin and prove the old partition misses
  while the old key still would have hit.
- Unit tests: partition `v: 2` completeness, unresolved alias is a miss and never
  a store, pin/gateway mismatch is not stored, epoch bump rotates the partition,
  `delete_tenant` has a caller.

## Verification items (record in an implementation note when resolved)

1. Does OmniRoute expose an alias→model mapping endpoint? If so it becomes
   evidence cross-checked against the pin, not the authority.
2. Can the OpenFGA SDK enumerate a subject's `can_read` document tuples within
   the run budget, or does the resolved tag set need caching per user?
3. Confirm no tuple writer exists outside `make policy-bootstrap` today; if an
   admin API is added later, its bump is part of the same change.
