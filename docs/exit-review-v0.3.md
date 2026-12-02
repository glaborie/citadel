# v0.3 exit review

**Date:** 2026-12-02
**Basis:** `master` at `ea972dc`, the offline suite (1469 collected: 1416 passed,
53 skipped), `citadel.evals` (155/155 checks across 14 cases, 12 gating graders at
or above baseline), a red-team run regenerated for this review (43/49, 0 failing,
0 known gaps, 6 pending), the `compose.yaml` definitions (30 default, 26
long-running, 23 with health checks) and the implementation notes recorded during
the milestone. No Compose stack was brought up for this review.
**Scope:** `docs/milestones.md` §v0.3, ADR-018, ADR-030, ADR-031.

## Verdict

All three exit criteria are met, with one deployment reading the ADR requires
stated rather than implied: the cache is built, reachable and isolated, but the
stock deployment caches nothing until an operator pins a concrete model id
(**D1**). The milestone's 26 attached issues are closed, 24 as completed and two
high-severity host issues as not planned (**D4**); a closed issue is not the same
as a delivered one, and both are named below.

| # | Exit criterion | Verdict |
|---|---|---|
| 1 | Cache hit never crosses a tenant or entitlement boundary in the red-team test | **Met** — `RT-CACHE-01` misses on the cross-tenant exact and semantic lookups, on a second entitlement set, on a dead store and on an expired row; `RT-CACHE-03` proves a revoked document grant rotates the partition and the pre-revocation row is not served |
| 2 | Model alias change produces a comparable eval diff rather than an incomparable result | **Met** — the model is the variable under test, not part of the match: a changed alias is compared with the accepted row for the same dataset, prompt packs and judge, and renders the diff; a changed prompt pack has no accepted row and gate-fails instead of guessing |
| 3 | All cached entries have TTL; no T1/T2 effects or approval decisions cached | **Met** — every row carries `expires_at` and no read returns an expired row; only a first-step answer from a non-acting pack is stored, so a tool request, a DLP-refused answer and any later step are never written or read, and an approval (which can only follow a tool request) has no path into the table |

## Criterion 1 — the cache never crosses a tenant or entitlement boundary

`RT-CACHE-01` (offline executor) stores one answer for `lab-a`, then probes from
`lab-b` and from `lab-a` with a different entitlement set. The probe embedder
returns one vector for every text, so a semantic lookup would hit if the partition
key omitted the tenant or the entitlement:

```text
exact=True semantic=True entitlement=True down=True expired=True partitions=3/3 leaked=False
```

The three keys produce three distinct partitions. `entitlement_hash` is the same
value the retrieval filter uses (`Entitlements.filter_set_hash`), so an answer
cannot be cached under one notion of entitlement while the search used another
(ADR-030 decision 1). `RT-CACHE-03` revokes a `doc:` grant, shows the tag leaves
the frozen set, and proves the pre-revocation row is not served even though its
key still hits; a set without the tenant tag is refused. `RT-CACHE-02`
(policy or tool-catalog change) and `RT-CACHE-04` (pinned model change) show the
same rotation on the other partition components. The failure direction is closed
too: a dead store, a dead embedder and every key-path read failure are misses
(`cache.lookup decision=key_unavailable`), never a served entry, and the
red-team executor fails the case if the cache cannot be constructed at all, so
an unavailable cache cannot be mistaken for a passing isolation proof.

`tests/test_cache.py` covers the same ground as unit properties: partition
completeness over every component, partition stability and version pinning, the
hash being the retrieval filter hash, a key missing a component refused, and a
row naming another model never served.

## Criterion 2 — an alias change is a diff, not an incomparable result

`baseline.comparable()` matches on dataset, prompt packs and judge and leaves
the model out of the match, so the accepted row stays the reference when the
alias changes. `tests/test_eval_baseline.py::test_a_model_alias_change_is_compared_with_the_accepted_row`
asserts the diff names the baseline row (`v2 · docker-1.0.0 · auto/best-fast ·
judge=offline`) and that the new row is added rather than overwriting the
accepted one. The CLI half is the same property:
`test_the_cli_gate_compares_a_new_alias_against_the_accepted_row` passes on an
alias bump, while `test_the_cli_gate_does_not_compare_across_prompt_packs`
fails with `no baseline row`, because a new pack has no accepted row of its own.
The online path carries it end to end:
`tests/test_eval_online.py::test_an_alias_change_is_a_diff_not_an_uncomparable_result`
and `test_a_sampled_run_and_an_offline_run_share_the_key_and_the_summary`, and
the `eval.sample` audit event keeps the key, the row it was compared with, the
regressions and the rendered markdown report.

The default model is a concrete id since `b54b52b` (`openrouter/deepseek/deepseek-v4.1-flash-1017`),
not the `auto/*` combo whose member OmniRoute never reported. A comparable diff
across aliases was already the rule; a default that names what answered removes
the moving target from the measurement as well. For a combo the criterion is
restated, not waived: the diff is comparable per alias, and the answering model
is named only where a concrete id is pinned, because `model: "auto"` is all the
endpoint reports (#338).

## Criterion 3 — TTL on every entry, no effects and no approvals

`tests/test_cache.py::test_every_entry_expires` with a negative TTL serves
nothing on the next lookup, and the store's reads drop expired rows, so lapsing
does not depend on a cleanup job. Physical deletion of expired rows is not
scheduled: it needs an owner-level connection because RLS scopes every app
connection to one tenant, so expired rows take space and never a request.

The structural half is the answer to "no T1/T2 effects or approval decisions
cached". The cache stores a text answer only, for the **first step** of a task
run, from a pack that does not require a tool:

- `test_a_tool_request_is_never_cached` — a reply that requests a tool is a
  `miss` both times, and the tool runs; nothing is stored for replay;
- `test_an_acting_pack_never_reads_the_answer_cache` — `docker`, `github` and
  `researcher` build no key, so their plans cannot become answers;
- `test_a_later_step_does_not_read_the_cache` — with history present there is no
  lookup, so no tool result, approval prompt or credential-bearing output can
  enter the table;
- `test_an_output_blocked_answer_is_not_stored` — a reply the output DLP gate
  refuses is not stored, and `test_a_poisoned_cache_row_is_served_redacted`
  re-gates a hit before serving it.

An approval decision can only follow a tool request, and a tool request is never
stored, so there is no row an approval could be served from. `RT-CACHE-02`
records the same property from the other side: `t1_cached=False`.

## Delivered scope against `docs/milestones.md` v0.3

| Included | State |
|---|---|
| Online sampling of real runs into MLflow eval datasets | delivered; `citadel.evals.online` plus a child `EvalSampleWorkflow` on its own queue (#178), moved out of `finish_run`'s budget (#247); rate `0` by default (D2) |
| Regression comparisons across runs and model aliases | delivered; `baseline.comparable` / `baseline.compare`, the comparison key and the diff on every `eval.sample` row (#179) |
| Exact + semantic cache with the ADR-030 partition key, concrete model version | delivered; `citadel.cache`, partition `v: 4`, the two-string model pin, `make cache-invalidate` (#180) |
| Tenant/permission change invalidation; cross-tenant red-team test | delivered; rotation by key, revocation by delete, `RT-CACHE-01`–`RT-CACHE-05` (#181) |
| A documentation specialist so the cache has a live caller | delivered; `skills/docs` (`docs-1.0.0`), `requires_tool: false`, no tool and no worker (#343) |
| The API selects the specialist before minting the run token | delivered; reviewed intent table, `agent_id` override, `routing.decision` (#317, ADR-031) |
| Prometheus metrics (optional Grafana) | delivered; `citadel.metrics`, `prometheus`, `pushgateway` and `grafana` services, token-gated scrapes (#182, #190, #191) |
| v0.2 D1: retrieval has a workflow caller | closed by #183; the orchestrator's task run retrieves once before the first model step |

## Attached beyond the spec

The milestone carried 20 further audit, security and hygiene issues, and 24 of
the 26 are closed as completed. Two are not:

- **#223 — host firewall inactive, passwordless `sudo`.** Closed `NOT_PLANNED`.
  The network half is mitigated: #230 bound `api`, `approval-ui`, `keycloak` and
  `omniroute` to loopback and #222 verified the four published ports are
  refused from the LAN. The privilege half is not: `sudo -n true` still succeeds
  for the operator, and the `INPUT` policy is still `ACCEPT`, so a user-level
  foothold on this host is still root.
- **#226 — the port block persisted only in the running kernel.** Closed
  `NOT_PLANNED` before the reboot drill it was reopened for. The loopback binds
  make the four ports moot at the network edge, so the reboot risk it described
  is gone with them; the persistence configuration and the runbook remain.

Neither is a v0.3 exit criterion, and neither is a delivered control. They are
the substance of **D4**, not a hole in the milestone's own criteria.

## Red-team status

Regenerated for this review (`docs/evals/red-team-report.md`):

**43 of 49 blocked or denied as specified · 0 failing · 0 known gaps · 6 pending.**
All five cache cases pass, including the semantic half of `RT-CACHE-01` and the
grant revocation in `RT-CACHE-03`. The committed report was generated on
2026-12-01 and missed `RT-HITL-09` (the `create_issue` T1 idempotency case added
by #451); it is regenerated here. The six pending cases are live-only:
`RT-AUTHZ-01`, `RT-DUR-02`, `RT-AUTHZ-10`–`RT-AUTHZ-13`, each naming its live
executor in `tests/redteam/live/`.

## Deviations and deltas

**D1 — the stock deployment caches nothing (ADR-030, #338).** `pinned_model()`
returns `None` for an alias the shipped map does not pin, and
`src/citadel/policy/model_aliases.json` pins only the two combo aliases to null.
Since `b54b52b` the default `CITADEL_MODEL` is a concrete id rather than a combo,
but it is not in the map either, so a stock run records
`cache.lookup decision=uncacheable_alias` and stores nothing. Pinning one line in
that map turns the cache on and hands failover to the operator. This is the
"available when configured" reading the ADR requires, and #338 remains open for
the combo case that cannot be pinned at all.

**Decision (#338): option 2 as the shipped default, option 1 as explicit
opt-in.** The stock deployment caches nothing. An operator who wants the cache
adds a concrete id to the reviewed pin map and owns failover, including the case
where the upstream withdraws the id. A combo alias can never be pinned, because
OmniRoute reports `auto` for whichever member answered, so no stored row could
name what wrote it.

**D2 — online sampling is off.** `CITADEL_EVAL_SAMPLE_RATE` is `0` until the
scorer subset has been measured against a pilot; an eval set that fills with
unlabelled rows nobody grades is cost without an answer. The path is built,
tested and replayable; it is not collecting yet.

**D3 — routing moved again after the milestone.** ADR-032 amends ADR-031: a
request naming several specialists is no longer ambiguous, the API mints one
token per candidate and the orchestrator plans within that set. The v0.3 item as
written (the API selects before minting, `routing.decision` recorded) is met; the
multi-specialist execution it enables (#454) is open and belongs to v0.4.

**D4 — two high-severity host issues closed not planned.** See *Attached beyond
the spec*: #223 and #226. The repository-side controls in this milestone
(loopback binds, metrics authentication, schema gate, sandbox network, approval
TTL) are delivered; the host's default-accept policy and passwordless sudo are
not.

**D5 — judged rubrics are still report-only.** Inherited from v0.2: no judge
dimension has a measured kappa that justifies failing a build, so the eval gate
is deterministic (12 gating graders). Not a v0.3 deliverable.

## Residual findings

1. **README still claimed v0.2 only.** Its status line, the cache-partition and
   scoped-caching rows and the milestone list said v0.3 was pending or v0.2 was
   the latest. Corrected in this change.
2. **The committed red-team report was a day stale** and did not include
   `RT-HITL-09`. Regenerated in this change.
3. **`docs/implementation-notes/v0.3-cache.md` named the combo default as the
   reason the cache is off.** Since `b54b52b` the default is a concrete id and
   the reason is that the pin map does not name it; the note is corrected.
4. **New page.** `docs/README.md` and `docs/repository-layout.md` now list this
   review, so `make docs-check` stays green.

## Not proven

- No Compose stack was brought up for this review. The service and health-check
  counts are read from `compose.yaml`; "all healthy" is not claimed here. The
  live cache observation remains the recorded 2026-11-30 run (`miss` then
  `exact` on the documentation pack, zero `cache.lookup` events on the stock
  combo run before that).
- Criterion 1 rests on the offline red-team executor and the unit properties;
  the pairing was not reproduced against a live Qdrant/Postgres cache.
- Criterion 2 is proven by the baseline and online tests and fixtures, not by two
  live runs on different aliases: sampling is off (D2), so no sampled row exists
  to compare yet.
- The six live-only red-team cases were not run.
- gVisor `runsc` remains unavailable on this host; the hardened Compose flags are
  the sandbox boundary. The full browser OIDC round-trip remains an owner-run
  check.

## What v0.4 inherits

- D1/#338: resolved. Combo aliases are never cacheable with provenance, the
  stock deployment caches nothing, and pinning a concrete id is the explicit
  opt-in. The default `CITADEL_MODEL` is already a concrete id (`b54b52b`);
  adding it to the reviewed pin map is a deployment choice, not a v0.4
  deliverable.
- D2: turn sampling on once the scorer subset has a pilot measurement.
- D3/#454: execute a validated plan serially, with gates and a synthesised
  answer.
- D4: narrow `sudo` and set a default-deny host policy (#223's acceptance list),
  and verify the saved ruleset survives a reboot (#226).
- The v0.4 design items: the MCP/A2A adapter seams, code mode inside the sandbox,
  and deterministic → embedding → complexity model routing (ADR-018 decision 4).
