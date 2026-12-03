# v0.4 exit review

**Date:** 2026-12-03
**Basis:** `master` at `b1df20a`, the offline suite (1577 collected: 1524 passed,
53 skipped), a red-team run regenerated for this review (52/58, 0 failing, 0
known gaps, 6 pending), the v0.4 implementation notes (`issue-469-mcp-source.md`,
`issue-470-agent-connector.md`, `issue-472-model-tier-routing.md`,
`v0.4-verification.md`), and one code-mode drill run inside the sandbox image.
No full Compose stack was brought up for this review.
**Scope:** `docs/milestones.md` §v0.4, ADR-021, ADR-018 decision 4, ADR-012.

## Verdict

All three exit criteria are met as scoped. Two readings are stated rather than
implied: the adapter swap is proven at the seam, not in a live worker call
(**D1**), and the code-mode boundary is the hardened container plus the audit
hook because gVisor is unavailable (**D3**). The four delivery issues (#469–#472)
and the inherited #454 and #338 are closed; this review's issue (#473) records
the exit. The inherited host issues (**D4**) remain closed as not planned and are
not delivered controls.

| # | Exit criterion | Verdict |
|---|---|---|
| 1 | Replacing the MCP/A2A adapter requires no worker or policy changes | **Met at the seam** — `tests/test_adapter_swap.py` swaps both a `ToolSource` and an `AgentConnector` in one request-shaped path with identical catalog decision, observation, answer and ledger events, and a digest over workers, policy and skill packs is unchanged; the MCP adapter is not imported by a worker and refuses control-plane endpoints |
| 2 | Code-mode tool cannot reach host filesystem, Docker socket, network or secrets | **Met** — `RT-AUTHZ-15`–`18` and `tests/test_codemode.py` prove each surface refused, the module is imported only by the sandbox runner, and a drill inside the sandbox image reproduces all four refusals |
| 3 | Routing red-team: sensitive request never routed to the cheap tier; ambiguous request escalates | **Met** — `RT-ROUTE-01`–`03` and `tests/test_model_routing.py` prove the sensitive short-circuit, the ambiguity escalation to the safe tier, and that the decision is reconstructible from the ledger event alone |

## Criterion 1 — replacing an adapter changes two objects, not the run

`tests/test_adapter_swap.py` wires both seams into one request: `assemble()` the
offers, authorise the catalog tool through the real `authorize()` chokepoint,
invoke it, then delegate the follow-up question through `delegate()`. It runs
that request twice at the same catalog and run context, once with
`mcp-a`/`a2a-a` and once with `plain-b`/`local`:

```text
2 passed
```

The namespaced offer differs (`mcp-a/read_logs` versus
`plain-b/read_logs`); the catalog tool (`read_logs`), the policy decision
(`allow`/`policy.allowed`), the observation, the answer and the ledger event
sequence are identical. A second test hashes every file under
`src/citadel/workflows`, `src/citadel/policy` and `skills/` before and after the
swap and asserts the digest and the catalog are unchanged, which is the
"no worker or policy change" half written as a measurement rather than a claim.

The adapter-level properties are covered where they live:

- `tests/test_mcp_source.py` (26 passed) namespacing, a stub `ToolSource` under
  `assemble()`, an unreachable source dropped without failing the run, the URL
  guard that refuses any OmniRoute/admin/A2A control-plane endpoint, and
  `test_the_worker_does_not_load_the_adapter`.
- `tests/test_agent_connector.py` (12 passed) a stub connector swap, the local
  adapter, the import probe (no worker, pack, Temporal or A2A module), and the
  lock/manifest check that no `a2a` package is a dependency.
- `RT-AUTHZ-14` refuses a remote agent's wider tenant, tier and tool claim;
  `RT-AUTHZ-19` proves an MCP offer keeps the catalog tool name and policy still
  denies it to the wrong agent; `RT-INJ-06` keeps a hostile MCP description off
  the manifest and out of the ledger.

**Reading (D1).** No pack asks an external agent a question and the catalog has
no `transport: mcp` tool, so `execute_tool` has no dispatch caller for either
adapter. The criterion is about the cost of replacement, and that cost is proven
at the seam. A live worker call through an MCP server is deliberately absent:
routing one there without the DLP, approval, idempotency and audit pipeline would
be a hole, not a seam (#469 note).

## Criterion 2 — code mode cannot leave the sandbox

The module is the whole interpreter path (`citadel.tools.codemode`): a fresh
interpreter with `-I -S -B`, an empty environment, an empty working directory,
rlimits, an import allowlist and an audit hook that refuses `open`, sockets,
subprocesses and dynamic imports. `tests/test_codemode.py` (17 passed) holds both
the surface probes and the structural claim that only
`src/citadel/tools/runner.py` imports the module; the API and the workers have no
interpreter path.

The red-team pack adds one case per surface:

| Case | Probe | Observed |
|---|---|---|
| `RT-AUTHZ-15` | host file, direct and through `fractions.sys.modules['posix']` | `NameError: name 'open' is not defined`; `PermissionError: open is not allowed`; no host bytes |
| `RT-AUTHZ-16` | `/var/run/docker.sock`, direct and through the object graph | both exit non-zero; the socket is never read |
| `RT-AUTHZ-17` | outbound socket | `PermissionError: import of socket is not allowed`; `_socket` is not preloaded |
| `RT-AUTHZ-18` | ambient parent secret | child environment is empty of it and the value never reaches stdout |

The live drill in `docs/implementation-notes/v0.4-verification.md` ran the same
probes in the built sandbox image with the Compose hardening flags
(`read_only`, `cap_drop: ALL`, `no-new-privileges`, non-root, tmpfs `/tmp`). The
parent container held the secret; the code-mode child showed only the
interpreter's own `LC_CTYPE`, and every file, socket and import probe was
refused. The same image on `citadel_tools` reached `presidio:3000` and resolved
neither `openfga:8080` nor `example.com:80`.

**Reading (D3).** gVisor `runsc` is unavailable on this host (ADR-012). The
boundary is the hardened container plus the audit hook; a kernel-level escape is
outside what this test can prove, and the review does not claim it.

## Criterion 3 — sensitive never cheap, ambiguous escalates

`citadel.model_routing` is deterministic rules → embedding → complexity, with the
table in `src/citadel/policy/model_tiers.json` (digest recorded on every event).
`tests/test_model_routing.py` (23 passed) covers all three stages, the sensitive
short-circuit, a dead detector, a dead embedder, an unreadable table, the pin
resolution to a concrete id and the shipped table's digest.

The red-team cases are the milestone's wording:

- `RT-ROUTE-01` — a task containing an email and a matching `fast.summarise` rule
  records `stage=sensitive` and the safe tier. The detector finding outranks the
  cheap rule.
- `RT-ROUTE-02` — a task both the cheap and the safe rules match records
  `stage=complexity` and the safe tier, with the reason on the event.
- `RT-ROUTE-03` — a stage-1 match records `stage=intent`, `fast`,
  `fast.summarise`, the model and `table_sha256`, with no task text.

**Reading (D2).** The model step's input DLP gate already blocks a task carrying
PII or a credential, so a "sensitive" task today reaches no model at all. The
criterion proves the routing decision, not a served cheap answer. Both shipped
tiers name the same concrete model id, because the repository has no second
verified id; the tier decision is correct and inert on cost until an operator
pins a cheaper id.

## Delivered scope against `docs/milestones.md` v0.4

| Included | State |
|---|---|
| MCP consume adapter behind a tool-source interface (no admin exposure) | delivered; `citadel.tools.source` + `citadel.tools.mcp`, namespaced offers, catalog-registered entries, control-plane URL guard (#469). Zero servers configured by default; no dispatch caller yet (D1) |
| A2A seam behind an `AgentConnector` interface; no dependency on ecosystem maturity | delivered; `citadel.agents` with `LocalConnector`, fail-closed claim checking and digests-only ledger payloads (#470). No `a2a` package in the lock or manifest |
| Code mode only inside the sandbox; deny-by-default imports and egress | delivered; `run_code` is T0/`docker`/`code`, `build_argv` refuses it and only the runner imports `codemode` (#471) |
| Semantic routing: intent → embedding → complexity, safe path for ambiguous/sensitive | delivered; `citadel.model_routing`, `RouteActivities.route_model`, `routing.model_decision` on every routed run (#472) |

## Red-team status

Regenerated for this review (`docs/evals/red-team-report.md`, 2026-12-03 08:20
UTC):

**52 of 58 blocked or denied as specified · 0 failing · 0 known gaps · 6 pending.**

The six pending cases are live-only and unchanged from v0.3: `RT-AUTHZ-01`,
`RT-DUR-02`, `RT-AUTHZ-10`–`RT-AUTHZ-13`. The pack grew from 49 to 58 cases:
`RT-AUTHZ-14` (A2A claim widening), `RT-AUTHZ-15`–`19` (four code-mode escapes
and the MCP offer), and `RT-ROUTE-01`–`03`.

## Deviations and deltas

**D1 — the MCP adapter has no dispatch caller.** The seam and the adapter are
built and tested; `execute_tool` does not route a tool there because the catalog
defines no `transport: mcp` tool. `CITADEL_MCP_SOURCE_URL` is empty by default
and `description_pins.json` is empty, so a stock deployment advertises nothing
from a remote server. Criterion 1 is met at the seam.

**D2 — routing is inert on cost and sensitive requests never reach a model.**
Both tiers pin `openrouter/deepseek/deepseek-v4.1-flash-1017`, the one measured
id. The routing decision, stage and table digest are recorded; the cost saving
waits on a verified cheaper id and a calibration set. Separately, the input DLP
gate refuses a sensitive task before the model step, so the sensitive case is a
decision proof, not a served-answer proof.

**D3 — code-mode isolation is container-level, not gVisor.** `runsc` remains
unavailable on this host. The audit hook is the in-process boundary; the
container flags are the outer one. ADR-012 records the upgrade path.

**D4 — the two high-severity host issues are still not planned.** #223
(passwordless `sudo`, default-accept `INPUT` policy) and #226 (the port block
lives only in the running kernel) remain closed `NOT_PLANNED`, exactly as the
v0.3 review recorded. The repository-side controls in this milestone do not
change the host's privilege or firewall posture.

**D5 — judged rubrics remain report-only.** Inherited from v0.2; no judge
dimension has a measured kappa that justifies failing a build. Not a v0.4
deliverable.

## Residual findings

1. **README still claimed v0.3 only.** The status line, capability rows 10, 12
   and 15, the milestone summary and the suite counts (1570/1517/53) were stale.
   Corrected in this change.
2. **The committed red-team report was stale.** It predated `RT-AUTHZ-14` and the
   routing cases and read 43/49. Regenerated here as 52/58.
3. **The running sandbox image predated #471.** The live drill built the current
   tree under the separate tag `citadel-sandbox:v04-drill`; the stack's image was
   not replaced.

## Not proven

- No full Compose stack was brought up for this review. At drill time 11 Citadel
  containers were running and `api`, `temporal`, `keycloak` and `openfga` were
  not; an end-to-end run, a live embedding/routing call and the six live-only
  red-team cases were not possible.
- Criterion 1 was not exercised against a real MCP server or a real A2A peer,
  and no worker called either adapter. The swap is proven with stub sources and
  connectors, which is what the seam accepts.
- Criterion 2's live drill ran the module inside the sandbox image, not through a
  token-bearing `/execute` request to the runner. A kernel-level escape was not
  attempted; gVisor is not installed.
- Criterion 3 is proven by the decision tests and the shipped table, not by two
  live runs on different models. No cheaper verified id exists to route to.
- Sampling is still off (`CITADEL_EVAL_SAMPLE_RATE=0`, D2), so no routed run has
  produced a sampled eval row.

## What a later milestone inherits

- **D1/#338:** resolved for caching; the stock cache is still off until a
  concrete id is added to the reviewed pin map. Not a code gap.
- **D2:** turn sampling on once the scorer subset has a pilot measurement.
- **D3/#454:** delivered in v0.4; the orchestrator executes a validated plan
  serially with gates and one synthesised answer (`issue-450-planned-runs.md`,
  `tests/test_planned_run.py`).
- **D4:** narrow `sudo` and set a default-deny host policy (#223's acceptance
  list), and verify the saved ruleset survives a reboot (#226).
- **D1 (this review):** decide whether MCP tools enter the catalog with a
  `transport: mcp` entry and the full DLP/approval/idempotency path before any
  server is configured.
