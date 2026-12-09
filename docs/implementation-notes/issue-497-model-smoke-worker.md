# #497 — `make model-smoke` runs in the worker that holds the model seam

The target ran the smoke in `api`, the one long-running service that never calls
the gateway, so `OMNIROUTE_URL` raised `KeyError` before the first request. The
script had already moved to `citadel.env.secret("OMNIROUTE_API_KEY")`, which
reads the mounted `OMNIROUTE_API_KEY_FILE` and only falls back to the bare
variable for a developer shell; the remaining half of the issue was the target
and the hardcoded `cd $HOME/projects/citadel`, which mixed a worktree's script
with the main checkout's services.

## What shipped

| Piece | Why |
|---|---|
| `Makefile` `model-smoke` runs in `worker-orchestrator` | it already has `OMNIROUTE_URL`, the key as a compose secret, `CITADEL_DLP_URL` and the skill packs |
| the hardcoded `cd` is gone | `docker compose` resolves the compose file from the checkout the target runs in, so the mount and the services match |
| `docs/architecture/model-loop.md` smoke snippet | it named `api` and a home path |

No compose change: the worker's environment was already the one the smoke needs,
and the key stays a file mount. No plaintext key in any container environment.

## The measurement

`make up` on this host (2026-12-08), then the target run from a worktree at
`/home/glaborie/projects/citadel-497` rather than the main checkout:

```text
docker compose run --rm --no-deps \
  -v /home/glaborie/projects/citadel-497:/repo:ro -e PYTHONPATH=/repo/src \
  worker-orchestrator python /repo/scripts/model_smoke.py
...
{
  "alias": "openrouter/deepseek/deepseek-v4.1-flash-1017",
  "outcome": "completed",
  "steps": 7,
  "tokens": 1708,
  "cost_usd": 0.0001397088,
  "cost_source": "reported",
  "events": ["model.call", "policy.decision", "tool.call", "dlp.scanned",
             "tool.result", "model.call", "run.end"],
  "tools_executed": ["list_problems"],
  "model_calls": 2
}
```

That is the real path the acceptance asks for: the prompt reached the DLP gate,
policy allowed the T0 read, `list_problems` executed, the second call answered
from the observation and the gateway reported cost. The container that ran it
carries `OMNIROUTE_URL` and `OMNIROUTE_API_KEY_FILE` and no `OMNIROUTE_API_KEY`:

```text
$ docker inspect citadel-worker-orchestrator-1 \
    --format '{{range .Config.Env}}{{println .}}{{end}}' | grep OMNIROUTE
OMNIROUTE_URL=http://omniroute:20128/v1
OMNIROUTE_API_KEY_FILE=/run/secrets/omniroute_api_key
```

`make up`'s post-deploy gate reported unrelated policy drift on this host (six
`tenant document:` tuples the versioned set does not make), so that check is
still failing here; it is a store-state question and not this target.
