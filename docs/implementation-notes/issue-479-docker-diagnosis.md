# #479 — Docker diagnosis path: one service-name contract, live logs, bounded list

## What shipped

| Defect | Fix |
|---|---|
| `read_logs` 403: the CLI resolves a name to an id, and the proxy refuses id paths | The sandbox runner reads `/containers/<name>/logs` directly from the socket proxy, by container name, and demuxes the Docker stream. The proxy rules are unchanged; `/archive`, `/export` and id paths are still denied. |
| `inspect_container` took `container` and was not mapped | All Docker tools that name a container now take the Compose service name and map it once in `invoke._resolve` (`service` -> `citadel-<service>-1`). `inspect_container` uses that same rule as `read_logs` and `restart_service`. |
| `inspect_containers` output hid containers past 2,000 chars | `inspect_containers` and `get_service_health` pin a compact one-line format, and `tool_turn` appends an explicit `tool result truncated: showing N of M characters` marker when the 2,000-character frame cuts a result. |
| `compose_config` could not run | Removed from the catalog and allowlist: the sandbox has neither a Compose CLI plugin nor the compose file. The four stale OpenFGA tuples were deleted deliberately; `make policy-drift` is clean. |
| `search_code` refused "no allowlisted command yet" | Rebuilt the sandbox image; `gh.search.code` now builds and executes (GitHub answered 401 for the expired local read token, not a code refusal). |

`skills/docker` is bumped to `docker-1.3.0`: it documents the service-name rule,
the truncation marker and the removed tool.

## Live drill (stack rebuilt from this branch)

A disposable `citadel-checkout-api-1` container was read through the real
`sandbox` runner and `docker-socket-proxy`:

| Call | Result |
|---|---|
| `inspect_container {"service":"checkout-api"}` | `docker.inspect`, exit 0: `/citadel-checkout-api-1 status=running restarts=0 image=alpine:3.20` |
| `read_logs {"service":"checkout-api"}` | `docker.logs`, exit 0: `checkout-diagnostic-line` |
| `inspect_containers {}` | `docker.ps`, exit 0, compact `Names State Status Image` rows |
| proxy `/containers/<id>/json` and `/containers/<id>/logs` | 403 |
| proxy `/containers/citadel-checkout-api-1/archive` and `/export` | 403 |

`make check` gates: ruff, mypy, pytest, docs-check (including the updated
collected count) passed; the red-team pack passes with the pinned-argument case
updated for the removed `compose_config`.
