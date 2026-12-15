# Starting a run

There is no run button in the MLflow UI, and there is not meant to be. A run starts on the
Citadel API and MLflow only records what the run produces:

```
keycloak (identity)  ->  POST /runs  ->  Temporal workflow  ->  model, policy, tools
                                              |
                                              +-> OTLP spans -> MLflow trace
                                              +-> audit_events ledger
```

```bash
cd ~/projects/citadel
set -a; . ./.env; set +a

scripts/start-run.py --task "Call inspect_containers, then name one running container." --wait
# run 4f61bb68-7044-4f24-ae22-0c6389690880 created for alice (agent docker)
# run 4f61bb68-7044-4f24-ae22-0c6389690880: completed
```

`make run TASK="…"` is the same thing, and `make token` prints a bearer token when you want
`curl` instead. Neither names an agent: the API reads the task and selects the specialist
(ADR-031), and the response says which one it picked. `--agent github`, or
`make run RUN_AGENT=github TASK="…"` (`make run-github` is the same shorthand), is the
explicit override for the cases the routing table gets wrong.

## What the request carries

| field | why it is there |
| --- | --- |
| `agent_id` | optional override: forces that specialist's skill pack; an unknown one is a 400, not a fallback. Omitted, the API routes on the task and the response returns the `agent_id` it selected plus the `candidates` it authorised |
| `prompt_pack_version` | must be the pack's real name, or provenance lies. Only with `agent_id`: before selection a caller cannot name the pack that will run, so one without the other is a 400 |
| `model_alias` | what OmniRoute is asked for; the trajectory records the alias, not a vendor model. Omitted, the deployment's tier routing chooses (`model_tiers.json`); an `auto/*` combo costs whatever member answers (#338) |
| `risk_tier` | decides the approval path for side-effecting tools |
| `task` | the work. **Empty means no workflow starts** — the API only records the run, which is what the tenancy and policy tests need, and it still needs an `agent_id` because there is nothing to route |

The tenant and the user are **not** body fields. They come from the Keycloak token, so a
caller cannot submit a run as somebody else.

## Where the credentials come from

Four requests deep, which is why this is scripted: an admin token on the `master` realm, the
`citadel-api` client secret read from Keycloak's admin API, a password grant for the dev
user, then the run. Nothing in the repo holds the client secret — only
`secrets/keycloak_admin_password` exists, and it lets the script read the other one.

| setting | source |
| --- | --- |
| `KEYCLOAK_PUBLIC_URL` | default `http://localhost:18081` |
| `KEYCLOAK_REALM` / `KEYCLOAK_CLIENT_ID` | default `citadel` / `citadel-api` |
| `KEYCLOAK_ADMIN_USER`, `KEYCLOAK_ADMIN_PASSWORD` | `.env`, else `secrets/keycloak_admin_password` |
| `CITADEL_DEV_PASSWORD` | `.env`, else `secrets/citadel_dev_password` |
| `CITADEL_API_URL` | default `http://127.0.0.1:18000` |

## Watching it

- **MLflow** — `citadel-trajectories` experiment, `Traces` tab: the run's spans, newest first.
  The trace id begins with the run id, so the two are easy to pair.
- **Temporal** — `http://localhost:18080`, workflow id = run id.
- **Ledger** — `make audit-verify` walks the hash chain for a tenant.

When a run answers something wrong, `.claude/skills/debug-a-run/SKILL.md` is the method:
ledger timeline, the task from the workflow input, and each cited revision against the
collection.

A task runs a model, so a run costs a fraction of a cent of OmniRoute traffic.
