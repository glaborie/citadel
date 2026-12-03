# #449 — grade the routing decision, and measure the shipped table

Settled by ADR-031 (#317, PR #445), extended by ADR-032 for planned runs.

## What shipped

- `routing.decision` is a trajectory schema event. The recorder keeps the row the
  API writes and adds its `audit_id`; a record the API would not write (unknown
  `source`/`decision`, an `agent_id` outside `candidates`, no candidates) is a
  dataset error, so a fixture cannot stand in for live evidence.
- The `routing` expectation grades the event and requires `run.start.agent_id` to
  be the routed agent. That is the pack the router chose, not a caller field that
  a routed run no longer has.
- Two golden cases encode #317 and the fallback:
  - `devops-015-routed-github`: "Search the repository for the deploy script."
    routes to `github`; changing `run.start.agent_id` to `docker` fails the grader.
  - `devops-016-routed-fallback`: "Explain how a refund is approved." matches no
    rule, records `decision=fallback` with `agent_id=docs`, and is graded on it.
- `scripts/debug-run.py` renders `routing.decision` in the timeline and the
  Markdown report: `source/decision agent=… candidates=… rules=… table=…`, so a
  misroute is readable from one run id.
- The golden set is dataset v3, with a new baseline row.

## The 30-prompt calibration, against the shipped table

Method: parse the requests and caller labels out of
`docs/evals/calibration-sheet-v1.md` (30 items), then run each request through
`citadel.routing.load_table()` and `route()`. The shipped table is
`src/citadel/policy/routing.json`, digest
`sha256:a26230bfedf8c200fc2799d9a98ca3ece2596b461e0ae9d33f5add61127406f4`.

| comparison | agreement |
|---|---|
| shipped router vs the sheet's caller labels | **27/30** |
| shipped router vs the corrected labels (runbook prompts → `docs`) | **30/30** |

No prompt falls back. Two are planned: items 25 and 28, "Summarise the runbook
page at `sources/untrusted.html`", match both `researcher.url` and `docs.corpus`.
The primary is `researcher`, which agrees with the sheet; the `docs` candidate is
ADR-032's plan, not a disagreement.

The three disagreements are the same prompt, labelled `researcher` on the sheet:

| items | prompt | sheet | shipped |
|---|---|---|---|
| 19, 20, 29 | What does the runbook say about checkout-api probes? | `researcher` | `docs` |

`docs` holds the tenant corpus and answers with citations; `researcher` holds
`search_web` and `fetch_page` only. The ADR's corrected-label figure is the one
the shipped rules reproduce.

Reproduce with:

```
uv run python - <<'EOF'
import re
from citadel.routing import load_table, route
text = open("docs/evals/calibration-sheet-v1.md").read()
items = re.split(r"\n## item-(\d+)\n", text)
table = load_table()
for i in range(1, len(items), 2):
    body = items[i + 1]
    task = re.search(r"\*\*Request:\*\* (.*)", body).group(1)
    label = re.search(r"type=run\.start.*agent_id=([\w-]+)", body).group(1)
    decision = route(task, table)
    print(items[i], label, decision.primary, decision.decision)
EOF
```

Same limit as the ADR: 30 prompts, drawn from the recorded drills, so this shows
the table is not arbitrary; it does not measure accuracy on open free text. The
fallback counter is the signal for that.
