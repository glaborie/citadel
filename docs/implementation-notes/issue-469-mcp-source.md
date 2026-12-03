# Issue #469: the tool-source seam and the MCP consume adapter

ADR-021 decision 1 asked for a tool-source interface with adapters behind it;
decision 2 asked for MCP to be consumed with namespaced assembly and never
through OmniRoute's admin MCP/A2A surfaces. This note records what was built and
what was measured.

## What landed

- `src/citadel/tools/source.py` — `ToolSource` (discovery plus invocation),
  `ToolOffer` and `assemble()`. An offer is `<source>/<catalog tool>`: the
  namespace keeps two servers from shadowing each other, and `tool` is the only
  name policy authorises. `assemble()` drops a source that raises
  `SourceUnavailable` and raises on a name advertised twice.
- `src/citadel/tools/mcp.py` — `McpSource`, the adapter for one server. It speaks
  JSON-RPC `initialize`, `tools/list` and `tools/call` through `citadel.net`
  (http(s) only), reads a plain or SSE body under a 1 MiB cap, and sends every
  `tools/list` entry through `citadel.tools.registration` before advertising it.
  Invocation audits the tool name and the arguments digest, never the arguments.
- `CITADEL_MCP_SOURCE_NAME` / `CITADEL_MCP_SOURCE_URL` — at most one server,
  empty by default. Compose passes them to `worker-orchestrator`; `.env.example`
  carries placeholders.
- `citadel doctor` gains an `mcp-source` probe: absent is `skip`, configured but
  unreachable is `down`, and the hint says policy is unaffected.

## Decisions

- **The catalog stays the authority.** An entry whose name the catalog does not
  define is refused by `registration`, not turned into a new tool. The adapter
  cannot widen the tool set.
- **No OmniRoute route.** `check_endpoint()` refuses a URL sharing OmniRoute's
  origin, a path segment `admin` or `a2a`, or `.well-known/agent*`, and any
  non-http(s) scheme. This is a configuration error at construction, so a
  misconfiguration is loud rather than a silent source with zero offers.
- **Unreachable is source-local.** `discover()` audits `tool.source_unavailable`
  and raises `SourceUnavailable`; `assemble()` drops that source. Nothing in the
  catalog or policy changes, and the other sources still answer.
- **Nothing is trusted by default.** `description_pins.json` is still empty, so a
  configured server offers zero tools until a human pins a reviewed digest.

## What the tests prove

`tests/test_mcp_source.py` covers namespacing, an unpinned entry, an unknown
tool, a widened entry, a changed description, a poisoned description kept out of
the ledger, an SSE answer, an unreachable source dropped by `assemble()`, a
bounded JSON-RPC error, invocation auditing (digest only), an unadvertised offer
refused before any call, two sources colliding, a stub `ToolSource` under
`assemble()`, the worker not importing the adapter, the URL guard, the env
factory and the doctor probe.

`tests/test_tool_registration.py` adds the four-entry `tools/list` case: one
pinned entry is advertised, and the unknown tool, the widened entry and the
changed description each leave a refusal row with a digest.

RT-INJ-06 is unchanged and still passes: the manifest has no description field,
so a pinned description is never rendered.

## Not in this issue

Dispatch is not wired into `execute_tool`: the catalog defines no
`transport: mcp` tool yet, and routing one there without the full DLP, approval,
idempotency and audit pipeline would be a hole, not a seam. The adapter and the
`ToolSource` protocol are what that follow-up consumes.
