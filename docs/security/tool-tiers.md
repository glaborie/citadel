# Tool Safety Tiers

Every tool is classified before it can be registered. Unclassified tools are denied. Classification is part of the tool manifest and is enforced by OpenFGA at the single `authorize()` chokepoint, not by prompts or skills.

## T0 — Read-only

**Default: allowed without HITL.**

Registered in v0.1: `inspect_containers`, `inspect_container`, `read_logs`, `get_service_health`, `compose_config`, `search_code`, `get_pr_status`, `pr_diff`, `search_repos`. Registered in v0.2: `search_web`, `fetch_page` (Researcher only). Registered in v0.4: `run_code` (Docker agent, sandbox code mode). Registered for the host sweep (#494): `list_problems` (Docker agent, `docker ps` pinned to non-running statuses). Design placeholders, not yet registered: `read_file` (allowlisted paths), `search_docs`.

Controls: tenant-scoped token, OpenFGA allow, DLP on input and output, source citation for retrieval, cache permitted with full partition key, audit event still emitted, sandbox still applies.

Every component on the execution path requires the caller's signed run token and takes identity from the verified claims, never from the request or the workflow payload: the worker verifies the token in `authorize_tool` and `execute_tool` before any policy decision, idempotency row or audit event is written and refuses a payload whose tenant, user, run or agent fields disagree with the claims (ADR-027); the sandbox additionally binds the body's `agent`, `tenant_id` and `run_id` to the token; the operator requires the token on every call and takes the tenant only from its claims. A workload on the `internal` or `sandbox` network therefore cannot run a command, reach the policy decision or write a ledger event as a tenant, user or agent whose token it does not hold.

### Pinned arguments

A tool may point at a command that discloses secrets by design — `docker inspect`
prints `.Config.Env`, `docker compose config` prints values resolved from `.env`.
It may do so only if its catalog entry pins the arguments that decide how much is
printed:

| Tool | Command | Pinned | Effect |
|---|---|---|---|
| `inspect_container` | `docker inspect` | `--format` with a template that selects name, status, restart count and image | the environment is not reachable from the call |
| `compose_config` | `docker compose config` | `--no-interpolate --quiet` | variable references instead of resolved values |

Pinned arguments are placed before any caller-supplied one and are not declared as
parameters, so a call that tries to supply `format` is refused as an unknown
argument rather than accepted with a different template. The rule is enforced both
ways: a test asserts every tool wired to a `content_risk: definitive` command pins
at least one argument, and `RT-AUTHZ-07` proves three widened calls are refused.

Output still passes DLP before it is served, and for credentials the action is a
**refusal**, not a redaction: a diff or a config file with a token in it is not the
artifact a reviewer asked for, so it is not served at all.

The approval console's diff is read by the operator, not by the console and
never by the caller: `gh api` against
`repos/{owner}/{repo}/compare/{base}...{head}` with
`Accept: application/vnd.github.diff`, built from the branch names the pending
approval row carries (matched to the run token by `workflow_id`, run, tool,
requester and agent). The allowlist entry (`gh.api.compare`, T0) fixes one
positional to that compare shape; the `..` in `BASE...HEAD` is the one range
separator `_check_tokens` permits, and only for a `gh api` argv. No catalog tool
points at the entry, so no agent can build it, and the result passes the same
DLP gate as `pr_diff` (ADR-009 amendment, issue #90).

### Content origin

DLP looks for secrets, not for orders, so an origin that third parties can write
needs a second control. Each catalog entry carries `content_origin`:
`internal` output is the tenant's own infrastructure answering - container state,
compose files, a write's receipt - and `external` output carries text outside
parties chose. `read_logs`, `get_pr_status`, `search_repos`, `search_code`,
`pr_diff`, `search_web` and `fetch_page` are external: a log line is written by
whoever the service talks to, and a PR title, body, diff or code snippet is
written by whoever authored it (#240).

External output is handled exactly like fetched web content, on both execution
paths: the sandbox result labels the text `untrusted_external` in place (before
the event cap, so truncation cannot strip the label) and scans it, adding
`prompt_injection` when the text instructs the reader; the loop applies the same
catalog decision. The flags reach `tool.call`, `run.end` and the approval
request, and the orchestrator's tool turn names the taint in its frame inside
the 2,000 characters it keeps. An instruction in a log line therefore passes DLP
and still arrives flagged, and the write it orders stops at `requires_approval`
(`RT-INJ-07`). `untrusted_external` alone refuses nothing: the run continues
read-only.

### Web research

`search_web` and `fetch_page` belong to the Researcher and to no other agent. They
are T0, and they run in the worker rather than the sandbox: the fetcher is the
only component with an egress route, so the model-influenced sandbox never gains
one (ADR-020).

- The fetcher resolves a URL, refuses any answer that is not global unicast, then
  pins the connection to the checked address. Only ports 80 and 443 are allowed;
  every redirect is checked again.
- A page is fetched with no cookies, no credentials, a 10-second timeout, a MIME
  allowlist and a 2 MB cap. A page over the cap is truncated and marked, not
  served in full.
- The query and the fetched text pass the same input/output DLP gates as any CLI
  tool. A credential blocks; PII is redacted.
- The text is prefixed `untrusted_external` before it reaches a model. A lexical
  detector adds `prompt_injection` when the page instructs the reader; the run
  continues read-only and both labels reach `tool.call` and `run.end`.
- The labels accumulate on the run and ride on every tool call the orchestrator
  delegates afterwards (`ToolCall.content_flags`), so a T1 request made after a
  flagged observation carries the taint to the approval.
- A T1 call suggested by a page still needs a human approval, and the Researcher
  has no T1 tool to call in the first place.

### Third-party text from a CLI tool

`search_repos` is a GitHub-agent tool that runs `gh search repos` in the sandbox,
but it answers with repository descriptions other people wrote. Its catalog entry
marks `content_origin: external`, so the same labels apply: the text is prefixed
`untrusted_external` before it enters context, a lexical hit adds
`prompt_injection` to the trajectory, and the flags ride on `tool.call` and
`run.end`. Its pinned `--json` fields and `--limit` fix the result shape and page
size; the caller supplies the query and an optional numeric star filter.

`search_code` is the same shape: `gh search code` in the sandbox, pinned `--json`
fields and `--limit`, caller-supplied query and optional repository. The match
snippets are code other people wrote, so the output carries the same
`untrusted_external` label and injection scan, and goes through the same DLP gate
because a snippet may contain a secret committed by mistake.

### Code mode

`run_code` is T0 and belongs to the Docker specialist, but it is not a command:
its catalog entry has `transport: code` and no allowlisted argv, so `build_argv`
refuses it and the operator never sees it. The source goes only to the sandbox
runner's `/execute`, where `citadel.tools.codemode` starts a fresh interpreter
with:

- an empty environment and an empty working directory, so no run token, provider
  key or `DOCKER_HOST` is in scope;
- `RLIMIT_CPU`, `RLIMIT_AS`, `RLIMIT_FSIZE`, `RLIMIT_NOFILE` and `RLIMIT_NPROC`
  plus a wall-clock kill of the whole process group;
- a deny-by-default audit hook: `open`, `os.*`, `socket.*`, `subprocess.*`,
  `ctypes.*` and `importlib.*` events raise, so an object-graph route to
  `FileIO` or `posix` still cannot read `/etc/passwd`, open the Docker socket or
  start a connection;
- a preloaded stdlib subset (`math`, `json`, `re`, `collections`, `itertools`,
  `functools`, `string`, `textwrap`, `decimal`, `fractions`, `datetime`); every
  other import, including `os`, `subprocess`, `socket`, `ctypes` and
  `importlib`, is refused. Modules that reach `os` transitively (for example
  `statistics` through `random`, `dataclasses` through `inspect`) are not in the
  list.

The input arguments pass the same input DLP gate as any tool call, and both
output streams pass the output gate and the bound before the worker records or a
model reads them. The worker's normal `execute_tool` path supplies the
idempotency key and audit event, so code mode has no separate cache or replay
route. `tests/test_codemode.py` is the red-team evidence: host file, Docker
socket, outbound socket, secret environment, denied import, time bound, output
bound and the import-boundary test that only `citadel.tools.runner` can reach
the module. The interpreter controls are defence in depth inside ADR-012's
container boundary; gVisor remains the isolation upgrade.

## T1 — Reversible write

**Default: requires HITL approval.**

v0.1 shipped two T1 tools; `create_issue` was added for the finding flow (#450, #451):

| Tool | Specialist | Effect | Rollback |
|---|---|---|---|
| `restart_service` | Docker | Restarts one named container/service | Service returns to previous running state |
| `open_remediation_pr` | GitHub | Opens a draft PR with proposed change | PR can be closed without merge |
| `create_issue` | GitHub | Opens one issue with the approved title and body | Issue can be closed without action |

Controls: T0 controls plus — full argument preview with a rendered diff where the tool has one, policy rule that triggered the gate, retrieved evidence/citations, `content_flags_on_approval_requests` (the run's accumulated labels persist on the pending row and the console renders them, with a refusal-styled warning for `prompt_injection`), single approver, configurable TTL (default 5 minutes, `CITADEL_APPROVAL_TTL_SECONDS`) with **auto-deny**, mandatory reason, durable idempotency key, audit event written before Temporal resume. User cannot approve a run they requested. An agent approver is opt-in per tenant/tool through the `can_approve` relation and may approve only a run another agent proposed (ADR-022); `agent_approval_refused_on_prompt_injection` — a call the run proposed after reading content flagged `prompt_injection` is refused to an agent approver and waits for a human (ADR-028).

## T2 — Destructive / irreversible

**Default: denied outright in v0.1.**

Examples (design placeholders, not registered tools): delete volume, prune images, host reboot, firewall change, secret rotation, force-push, merge PR to production.

If enabled in a later milestone: two distinct approvers, hardware/second-channel confirmation for the highest impact, explicit per-call allowlist, no caching, no automatic retry, short-lived elevation scoped to one call.

## Approval workflow

1. Specialist requests tool execution; policy returns `requires_approval` with tier and rule ID.
2. The specialist records a pending approval row (arguments DLP-checked first, content flags persisted) and the workflow waits.
3. Approver authenticates via Keycloak; UI shows tool, canonical args, diff, evidence, risk, content flags and TTL.
4. Approve/deny with reason is authorised server-side; event is hash-chained into audit **before** the workflow resumes.
5. On approve, tool executes once with idempotency key. On deny/expiry, run records denial and stops that branch.

## Deny-by-default rules

- Unknown tool name → deny and alert.
- Missing tenant, run ID or delegated token → deny.
- Policy service unreachable → deny (fail closed).
- DLP detector unavailable → deny (fail closed).
- Skill file asks for a new tool or scope → deny and flag for review; skills never grant authority.
- Any write tool called without idempotency key → hard error.

## Test obligations

Each tier requires unit tests for allow/deny, an integration test through the worker, and a red-team test attempting to cross tiers (e.g. Researcher calling `restart_service`, cached T0 result replayed into a T1 call, expired approval reused).
