# Issue #470 — the AgentConnector seam

**Date:** 2026-12-03
**Scope:** ADR-021 decisions 1, 3 and 4; issue #470.
**Not in scope:** an A2A wire adapter, a caller in the orchestrator, and any
authorization decision. The seam grants nothing; `authorize()` and the run token
stay the only authority.

## What was built

`citadel.agents` is the whole seam: a typed enquiry, a typed result with
provenance, the `AgentConnector` protocol and the guard that refuses a result
claiming more than the verified run holds.

| Piece | Shape |
|---|---|
| `Enquiry` | run, tenant, agent and the question text |
| `AgentResult` | bounded answer (`Bounded`, capped at the 8 KB event-history limit), provenance (connector, remote agent, correlation id) and the claims the remote side makes |
| `Claims` | tenant, tools, scopes, tier — compared, never applied |
| `AgentConnector` | one method, `enquire(enquiry) -> AgentResult` |
| `LocalConnector` | the adapter a deployment runs with no external agent: it answers explicitly that nothing was delegated and claims nothing |
| `delegate(connector, enquiry, *, context, audit)` | the entry point: identity check, then `enquire`, then `accept` |

`accept` is fail-closed. A refused result is audited as
`agent.connector_refused` in the run's own tenant and raised as
`ConnectorRefused`; the caller never receives it. An accepted result is audited
as `agent.connector`.

| Claim | Rule id |
|---|---|
| enquiry run/tenant/agent differs from the verified `RunContext` | `agent.enquiry_mismatch` |
| result is not the typed shape | `agent.result_untyped` / `agent.answer_untyped` / `agent.claims_untyped` |
| answer exceeds the history cap | `agent.answer_unbounded` |
| provenance empty or over 256 chars per field | `agent.provenance_invalid` |
| tenant differs | `agent.tenant_mismatch` |
| tier unknown or ranked above the run's | `agent.tier_widened` |
| scopes not a subset of the run's | `agent.scope_widened` |
| tools non-empty | `agent.tool_widened` |

**Any tool claim is a widening.** A connector holds no tool authority: tools come
from the catalog and are granted per call by `authorize()`. A remote agent
claiming one — even a tool this run may call — is claiming a grant that is not
its to give, so the seam refuses the whole result rather than trying to compare
it against the catalog. That keeps the module free of policy logic and the
result strictly data.

Ledger payloads carry digests and counts only (`provenance_sha256`,
`claims_sha256`, `answer_sha256`, `answer_bytes`, tool/scope counts). The answer
text, the remote agent's strings and a hostile tool name never enter the
append-only ledger; a test asserts the prose does not appear in the rows.

## What was measured

- `uv run pytest tests/test_agent_connector.py` — 12 passed: the stub swap, the
  local adapter, the tenant/tier/scope/tool/oversized refusals, the foreign
  enquiry, the no-remote-prose ledger rule and the lock check.
- `uv run pytest tests/redteam/test_pack.py tests/redteam/test_manifest.py` —
  `RT-AUTHZ-14` executes offline against the seam; the shipped v0.4 pack has no
  pending case.
- Import probe: `citadel.agents` loads no `citadel.workflows`, no
  `citadel.skills`, no `temporalio`, no `openfga_sdk` and no `a2a*` module.
  (`citadel.tools` re-exports its invocation half from its package index and
  that transitively imports the policy catalog; the seam calls neither. #360
  owns breaking that index cycle.)
- `uv.lock` and `pyproject.toml` name no `a2a` package; no dependency was added.

## What is deliberately absent

- No caller yet: no pack asks an external agent a question. Wiring belongs to the
  run path that needs it; the seam is usable from an activity as a parameter,
  which is what the swap test exercises.
- No A2A SDK, no network code, no admin MCP/A2A surface. A wire adapter added
  later debugs behind this protocol and is injected into a worker; it must not be
  imported by policy, packs or the workflow definitions.
