# Issue #233 — schema endpoints closed on every FastAPI app

`#220` closed `/docs` and `/openapi.json` on the API behind
`CITADEL_EXPOSE_API_DOCS`. The console, fetcher, operator and tool runner kept
FastAPI's defaults, so each answered `/docs`, `/redoc` and `/openapi.json`
before any authentication ran. For the operator and tool runner the readers are
containers on `internal` / `tools`; for the console it was every local process
that could reach the loopback bind.

## What changed

- `citadel.env.schema_endpoints(opt_in=...)` is the one builder for the three
  paths. It lives in `env.py` because it is an environment-driven exposure
  decision, and because the API already depends on that module - a new module
  put `api/app` at 16 outgoing dependencies and failed the smell gate (SC803).
- API and approval console: `opt_in=True`, so `CITADEL_EXPOSE_API_DOCS` opens
  `/docs` and `/openapi.json` and nothing else. `/redoc` is never served.
- Fetcher, operator, tool runner: `opt_in=False`. The flag cannot open them
  whatever it says, because a service whose callers are containers has no
  developer reading its schema.
- `compose.yaml` passes the flag to `approval-ui` as well as `api`;
  `.env.example` and `docs/architecture.md` say so.
- `tests/test_schema_gate.py`: per-app deny tests, console allow/deny tests for
  truthy and non-truthy values, and a structural scan that fails on any
  `FastAPI(...)` construction in `src/` that does not go through
  `schema_endpoints`. A second test proves the scan finds the five apps, so a
  broken scanner cannot pass by finding nothing.

## Measured on the running stack (2026-11-30)

Before, on the master image:

```text
console (host, 127.0.0.1:18001)   /docs 200   /redoc 200   /openapi.json 200
from worker-docker                operator /docs 200  operator /openapi.json 200
                                  tool-runner /docs 200
```

After rebuilding the branch images and recreating `api`, `approval-ui`,
`operator`, `tool-runner` and `fetcher`:

| Reader | Target | `/docs` | `/redoc` | `/openapi.json` | `/healthz` |
|---|---|---|---|---|---|
| host | console `127.0.0.1:18001` | 404 | 404 | 404 | 200 |
| `worker-docker` (internal) | `operator:8030` | 404 | 404 | 404 | 200 |
| `worker-docker` (tools) | `tool-runner:8020` | 404 | 404 | 404 | 200 |
| `worker-researcher` (research) | `fetcher:8040` | 404 | 404 | 404 | 200 |

In the operator container,
`app.openapi_url=None docs_url=None redoc_url=None`; the schema paths are absent
from the app rather than merely unauthenticated. The API stayed closed at
`/docs` 404 on `127.0.0.1:18000`, as it was after `#220`.

## A rebuild trap worth recording

`operator`, `tool-runner` and `fetcher` build from their own Dockerfile stages
(`citadel-operator:0.1.0`, `citadel-sandbox:0.1.0`, `citadel-fetcher:0.1.0`), not
from `citadel-app:0.1.0`. Rebuilding only `api` left those three images stale,
and the first "after" measurement read 200 from all three - a stale image looks
exactly like a fix that did not work. `docker compose build operator tool-runner
fetcher` (or `make rebuild`) is what actually replaces them.

## What this does not do

- No TLS or network change: the console is still loopback-only and the internal
  three still publish nothing. The schema was the leak, not the bind.
- The flag still publishes an unauthenticated schema where it is set. It is a
  developer opt-in, not an authenticated docs portal; the console behind it
  keeps its Keycloak login for every real view.

After the drill the five services were recreated from an `origin/master` build,
so the host carries no branch image.
