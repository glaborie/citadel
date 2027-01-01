# Repository layout

The [README](../README.md) lists the entry points and [`docs/README.md`](README.md)
is the index of every page in this directory. This page maps everything else,
so the README stays a landing page instead of growing a line per file.

One rule keeps it short: a new top-level directory, or a new package under
`src/citadel/`, gets a row here. A new file inside one does not. `ls` is still
the answer for "what exactly is in there".

## Top level

| Path | What it holds |
|---|---|
| `compose.yaml` | The 32 Compose definitions; `make up` starts the 30 without a profile. Every image pinned by digest |
| `Dockerfile` | One pinned base, four targets: api, operator, sandbox, fetcher |
| `docker/` | Service config for Keycloak, Postgres, Prometheus, Grafana and SearXNG, plus `reranker.Dockerfile` |
| `Makefile` | The operator commands and the gates CI runs (`make check`, `make up`, `make run`, `make redteam`, `make fuzz`) |
| `pyproject.toml`, `uv.lock` | Packaging, dependency groups, and the hashed lock every install uses |
| `deploy/` | systemd units and the runner install for a host deployment |
| `migrations/` | SQL applied by `postgres-migrate`: RLS, tool ledger, audit chain, approvals, cache |
| `policy/` | The OpenFGA `model.fga` and the generated `model.json` the container loads |
| `scripts/` | Operator and one-shot scripts; most `make` targets call one |
| `secrets/citadel.env` | SOPS+age ciphertext. Plaintext is never tracked |
| `.sops.yaml` | The age recipient that file is encrypted to |
| `skills/` | The five hash-pinned packs (`docker`, `docs`, `github`, `planner`, `researcher`) and their manifest |
| `squid/github-egress.conf` | The sandbox's only egress allowlist |
| `knowledge/` | The operator corpus mounted into ingest; only `.gitkeep` is tracked |
| `evals/` | Golden trajectories, calibration data and `baseline.json` |
| `fuzz/` | The Atheris harness `make fuzz` runs: allowlist matcher, argv builder, DLP rules |
| `tests/` | The suite; see below |
| `src/citadel/` | The code; see below |
| `analysis/` | The code-analysis component map and layer config (`analysis/README.md`) |
| `docs/` | The documentation tree; see below |
| `.github/` | Workflows (the gates `make check` mirrors, security scans, Scorecard, Renovate), the GitHub-facing security policy, and the smell-gate pins |
| `codecov.yml`, `renovate.json` | Coverage upload and dependency-update configuration |

`README.md`, `AGENTS.md`, `CONTRIBUTING.md`, `SECURITY.md` and `LICENSE` are the
entry points and are described in the README rather than repeated here.

## `docs/`

| Path | What it holds |
|---|---|
| `README.md` | The index of this directory: one row per page, and the question it answers |
| `architecture.md` | Components, request lifecycle, threat model, Compose topology, open verification items |
| `milestones.md` | Scope and exit criteria per milestone |
| `exit-review-v0.1.md`, `exit-review-v0.2.md`, `exit-review-v0.3.md`, `exit-review-v0.4.md` | What each milestone proved, with the measurements behind it |
| `architecture/` | Metrics, the model loop, tool-output retention |
| `security/` | Tool tiers, the threat model, OWASP LLM Top 10 mapping, secrets, static analysis, the red-team pack |
| `operations/` | Runbooks: start a run, CLI, host firewall, policy drift |
| `evals/` | Trajectory schema, baseline, judge calibration, online sampling, red-team report |
| `adr/` | Numbered decisions and `ADR-Index.md`; read before changing a settled decision |
| `implementation-notes/` | Recorded drills and the evidence behind an issue |
| `standards/` | `production-ready.md`, the bar a change is held to |
| `observability-mlflow-assistant.md` | MLflow UI and gateway notes |

## `src/citadel/`

| Path | What it holds |
|---|---|
| `api/` | FastAPI app: `POST /runs`, approvals, policy endpoints |
| `ui/` | Server-rendered approval console |
| `identity/` | Keycloak verification, Ed25519 run tokens, tenant claims |
| `policy/` | Tool catalog (`tools.json`), routing table (`routing.json`), OpenFGA checker, the single `authorize()` chokepoint |
| `tools/` | Command allowlist (`commands.json`), argv builder, sandbox client, operator |
| `workflows/` | Temporal orchestrator and specialist workflows, and their activities |
| `retrieval/` | Ingest, permission-aware Qdrant query, rerank, citations |
| `research/` | SearXNG client, bounded fetcher, injection labels |
| `evals/` | Trajectory schema, deterministic graders, recorder, CLI |
| `cli/` | The `citadel` entry point (`citadel doctor`) |

The top-level modules carry the cross-cutting runtime: `dlp.py` (fail-closed
DLP), `skills.py` (hash-verified pack loader), `routing.py` (deterministic
specialist selection), `audit.py` (hash-chained ledger), `telemetry.py` (one
MLflow trace per run), `worker.py` (role-scoped Temporal workers), and the
shared plumbing in `db.py`, `runs.py`, `approvals.py`, `cache.py`, `metrics.py`,
`limits.py` and `contracts.py`.

## `tests/`

| Path | What it holds |
|---|---|
| `tests/` | The hermetic suite, one file per control or component; live cases skip unless `CITADEL_LIVE_TESTS=1` |
| `tests/redteam/` | Case manifest (`cases.json`), harness, fixtures and the report hook |
| `tests/redteam/live/` | The opt-in cases that need the running stack |
| `tests/conftest.py` | Shared fixtures and the red-team report generation |
