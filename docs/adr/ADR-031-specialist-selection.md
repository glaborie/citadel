# ADR-031: The API selects the specialist before it mints the run token

**Status:** Accepted
**Date:** 2026-12-02
**Last modified:** 2026-12-02
**Amends:** ADR-018 (scope of decision 4)
**Issue:** #317

> **Amended by ADR-032.** A request that names two specialists is not ambiguous:
> the router now yields a candidate set, the API mints one token per candidate,
> and the orchestrator plans within that set. Decisions 1-6 of this ADR are
> superseded where ADR-032 says so; the single-signer rule stands.

## Context

`docs/architecture.md` §5 says the orchestrator "owns conversation, planning,
delegation and final response", and the §4 lifecycle shows it starting a
specialist child workflow. The code does something narrower: `RunRequest.agent_id`
is required at `POST /runs` (`src/citadel/api/app.py:265`), `RunWorkflow._task_run`
runs the loop with that `agent_id` (`src/citadel/workflows/orchestrator.py:201`),
and `next_step` turns it into the one pack the run is allowed to read. The caller
picks the specialist before the task is seen; `scripts/start-run.py` defaults to
`--agent docker`, so an unlabelled task lands on the Docker pack.

The cost is not theoretical. Run `152a4e26` was a GitHub question sent to the
Docker pack: it retrieved Docker runbooks, the acting pack refused a first reply
with no tool behind it, and the run ended `denied` with `model.no_tool_call`. A
run that fails closed for the wrong reason is still a broken run, and nothing in
the ledger records who chose the pack or why.

### Why selection cannot live in the orchestrator

The obvious reading of §5 is to let the orchestrator choose. It cannot, without
weakening a settled control:

- `agent` is a claim in the Ed25519 run token, bound to the specialist's payload
  (ADR-027). The specialist refuses `identity.token_mismatch`, and `authorize()`
  refuses `tool.agent_mismatch`, so the claim has to name the pack before the
  specialist is called.
- Only `api` holds the signing key (`compose.yaml:713`); every worker verifies.
  An orchestrator that selected after submit would need a second mint, either
  through a new internal route or by carrying a token with no `agent` claim.

The second option is rejected on the threat model, not on effort: today a
compromised Docker worker holds a Docker-scoped token and cannot act as GitHub.
A token it could re-point at any pack turns one compromised worker into every
specialist. Minting later has the same shape: if the worker selects and asks the
API for the matching token, the API has to trust the worker's choice, which is
the impersonation ADR-027 exists to stop; if the API selects again inside the
route, the task text has to travel back out of the workflow to a second decision
point that the ledger never saw first.

So the decision is not "where would it be tidiest", but "before the token exists".
The API is the signer, therefore the API is the natural place.

### Not the same routing as ADR-018

ADR-018 decision 4, and the v0.4 milestone, describe **model-tier routing**:
deterministic intent, then an embedding route, then complexity escalation,
because "routing must not send sensitive requests to a cheaper model by
accident". Choosing a *specialist pack* is a different question with a different
failure. This ADR covers only the second, and records that ADR-018 §4 keeps
meaning model tiers only.

### Measured: a deterministic table on the labelled set

The v0.3 calibration sheet (`docs/evals/calibration-sheet-v1.md`) holds 30
recorded tasks with the `agent_id` a caller chose for each. Evaluated against
those labels, a seven-rule prototype routes **27/30**; against corrected labels
**30/30** (0 fallback, 0 ambiguous). The three differences are the same prompt,
"What does the runbook say about checkout-api probes?", which the sheet sent to
`researcher`. A tenant runbook is the corpus `docs` answers from; `researcher`
holds `search_web` and `fetch_page` only, so `docs` is the right pack for that
question. "Summarise the runbook page at `sources/untrusted.html`" stays
`researcher`, because a URL is an instruction to fetch, not a topic.

The prototype's rules are the ones the implementation issue pins: a `github`
action rule for pull requests, a `github` topic rule for repository/branch
words, a `researcher` action rule for a URL or explicitly fetching/summarising a
page, a `researcher` topic rule for web/website, a `docker` action rule for
restart/stop/start/drill, a `docker` topic rule for container/log/service words,
and a `docs` topic rule for runbook/docs/guide/policy words. Action signals
decide before topic signals; a tie at the deciding tier is ambiguous.

Stated plainly: 30 prompts, the same sheet used to calibrate the judge, and
skewed to the recorded drills. It shows the table is not arbitrary; it does not
measure accuracy on open free text. That is what the fallback counter is for.

## Decision

1. **The API selects, at submit, before the run token is minted.** The router is
   a pure function over the task, the installed packs and a reviewed table. Its
   result names the pack in `RunInput.agent_id`, the run row and the single mint,
   so `agent` stays authoritative for the whole run and there is no second
   signer. `RunInput`, `RunWorkflow`, the specialists and `runs.agent_id NOT
   NULL` are unchanged. Architecture §5 is corrected to read: the orchestrator
   owns planning, tool delegation and the final response **inside the selected
   pack**; the API owns specialist selection because the identity it mints has
   to name one.

2. **`agent_id` is an explicit override, not the only way in.** Absent → route.
   Present → use it, still validated (unknown pack 400, `prompt_pack_version`
   mismatch 400), because tests, the red-team harness and `make run-github`
   must be able to force a pack. `prompt_pack_version` cannot outrun the router:
   the two fields must be sent together or neither, since before selection a
   caller cannot name the pack that will run. A request with no task must still
   name an agent — there is nothing to route. `POST /runs` returns the selected
   `agent_id`, so a client that omitted it is told what ran instead of guessing.

3. **The table is reviewed policy, not pack content.** `policy/routing.json`,
   loaded and hashed like `policy/tools.json`, one rule per entry with `agent`,
   `kind` (`action` | `topic`) and a pattern. Action rules decide first, then
   topic rules; exactly one agent at the deciding tier selects that agent, two or
   more is ambiguous, none is no-match. The table may only name packs the
   deployment has: a rule for an unknown agent refuses the table at startup (a
   deployment fault, 503), not the request. It lives in `policy/`, never in a
   `skills/*/manifest.json`, because a pack that could add its own triggers would
   widen its own eligibility — authority ADR-011 keeps out of documentation.

4. **Ambiguous or no match routes to `docs`.** `docs` is `requires_tool: false`
   and has no worker: it answers from the tenant's retrieved corpus with
   citations or reports that the evidence does not cover the question, and a
   tool request from it still denies as `delegation.unknown_agent`. That is the
   least authority available for a task the table could not place, and it is what
   ADR-018's "ambiguous or sensitive requests fail to the safer path" means at
   this layer. A
   blanket deny is rejected: it reproduces #317's failure, refusing a task a
   tool-less answer could have served. The cost, stated: on a tenant with an
   empty corpus the fallback spends one model call to say "no evidence". The
   ledger records the fallback, so that count is the signal for fixing the table
   rather than a silent tax.

5. **The router runs before DLP.** It is local string matching; the task never
   leaves the process, so there is no surface for the detector to gate. The
   ledger records `task_sha256`, never the text, exactly as `run.start` does.
   The constraint this creates is recorded rather than deferred: when the v0.4
   model-assisted stage lands, an embedding or completion call that carries the
   task must run *after* the DLP gate (ADR-025), and still before the mint. A
   hosted stage that needs a token to call the gateway cannot go here.

6. **Selection gets its own audit event, and no claim changes after it.**
   `routing.decision` carries `run_id`, `source` (`override` | `intent`),
   `decision` (`selected` | `ambiguous` | `fallback`), `agent_id`, every matched
   rule id and every agent those rules name (so a decision that also matched a
   competing pack is visible, not hidden by the winner), `table_sha256` and
   `task_sha256`; the trace gets the span with that audit id. Because selection
   precedes the only mint, `agent` is the selected pack and `scopes` (the
   caller's verified roles) and `risk_tier` (the request's) are untouched: there
   is no claim to re-mint.

7. **Routing is not an authorization control.** The caller could always name the
   pack through the override, so a router cannot grant authority it did not
   have; every tool still passes `authorize()`, and the impersonation rules in
   ADR-027 still decide. The decision is recorded so a misroute is visible and
   calibratable, not so it can be trusted.

## Consequences

- **Pros**: the caller no longer has to know the specialist topology; the
  choice is recorded and gradable; `docs` becomes reachable by a task instead of
  only by an operator naming it; a run no longer fails with `model.no_tool_call`
  for a routing mistake. The security model is unchanged: one signer, one
  `agent` claim, and the override keeps every existing harness working.
- **Cons**: the table is a new reviewed artefact that has to move when packs or
  tools do, and its accuracy is only as good as the reviewed patterns. A
  misroute to an acting pack can propose a T1 call (still an approval, never an
  effect) and burn steps before it fails. A fallback on an empty corpus costs a
  model call for nothing.
- **Not claimed**: the 30-prompt measurement is not a calibration of free text,
  and the model-assisted stage from ADR-018 stays v0.4 work. This ADR fixes the
  seam and the ordering constraint so that stage can be added without a second
  signer or a pre-DLP call.
