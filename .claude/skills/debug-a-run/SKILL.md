---
name: debug-a-run
description: Investigate one Citadel run from its run id - rebuild the ledger timeline, recover the task, test each retrieved source against the real stack, and name the layer that has to change. Use when someone sends a /runs/<id> link, an answer is wrong or ungrounded, or a claim in an answer does not match the host.
---

# Debugging a run

A run id is a join key, not an explanation. Three stores answer three different
questions, and the run's own prose is none of them:

| store | the question it answers | how |
| --- | --- | --- |
| `audit_events` ledger | what did the control path do, in order? | `psql`, below |
| Temporal `run-<run-id>` | what was it asked? | workflow input |
| Qdrant `citadel_<tenant>` | what did it retrieve, and was that true? | collection scroll |
| MLflow `tr-<run-id without dashes>` | what did the model see and say? | trace |

The answer is a claim about the model. It is never evidence about the host.

## 1. Read the ledger first

`make debug-run RUN=<run-id>` prints the run row, the task and one line per
event, with every credential already removed. `RUN=<run-id> JSON=1` prints the
same facts as one document on stdout, for a report or a diff between two runs;
the errors still go to stderr, so a failed run yields no partial JSON.
`make debug-report RUN=<run-id>` renders that document as Markdown - header,
question, outcome, timeline, evidence, tool calls and the answer - which is the
shape an issue wants; `make debug-issue RUN=<run-id> ISSUE=<n> DRY_RUN=1` shows
that body and the plan, and the same command without `DRY_RUN` posts it as a
comment through your `gh`. Posting is a write to an external system and each run
adds a comment, so read it first. Start there; drop to SQL when one payload's
detail is the question:

`http://localhost:18001/runs/<run-id>` gives the shape of the run - events in
`seq` order plus the tool calls - and truncates the payloads. Read them whole:

```bash
cd ~/projects/citadel
docker compose exec -T postgres sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"' <<'SQL'
SELECT id, status, agent_id, risk_tier, created_at FROM runs WHERE id = '<run-id>';
SELECT seq, event_type, payload::text FROM audit_events
 WHERE payload->>'run_id' = '<run-id>' ORDER BY seq;
SQL
```

Three facts that waste time every time they are rediscovered:

- `psql` as `POSTGRES_USER` is a superuser and **bypasses RLS**. That is right
  for a forensic read and wrong as evidence about tenancy; use the app role when
  the question is whether one tenant can see another's row.
- `run.end` carries the answer text and `citation_ids`; `retrieval.result`
  carries the evidence. Read both before forming a theory.
- The ledger is append-only and hash-chained, so a step missing from it did not
  happen, whatever a trace shows. `make audit-verify TENANT=<tenant>` checks the
  chain and reports tool calls that were never audited.

## 2. Recover the task

The task text is deliberately absent from the ledger (`task_sha256`, `task_chars`
only), and traces default to `CITADEL_TRACE_CONTENT=summary`, which does the
same. It survives in the workflow input, which `make debug-run` decodes for you;
by hand:

```bash
docker compose exec -T temporal sh -c 'temporal workflow show --address temporal:7233 --namespace default --workflow-id run-<run-id> --output json' | python3 -c 'import base64,json,sys; s=json.load(sys.stdin)["events"][0]["workflowExecutionStartedEventAttributes"]; print(base64.b64decode(s["input"]["payloads"][0]["data"]).decode())'
```

**That payload contains `run_token`.** It is a signed, short-TTL credential:
never paste it into an issue, PR, report, eval fixture or the approval UI. Quote
`task`, `agent_id`, `entitlements` and `prompt_pack_version` only.

No workflow with that id at all is a finding, not a defect in the query: the API
records the run, then fails closed with status `failed` and
`run.end.safety_flags = ["workflow_not_started"]`.

## 3. Test the evidence against the world

For every entry in `retrieval.result`:

**Revisions.** Do two revisions of one source both exist? A changed document
ingested without a prune keeps its old chunk set, and the reranker can prefer the
stale one. One revision per `source_uri` is the invariant:

```bash
docker compose exec -T api python - <<'PY'
from collections import Counter
from qdrant_client import QdrantClient

c = QdrantClient(url="http://qdrant:6333")
print("points:", c.get_collection("citadel_<tenant>").points_count)
rows = c.scroll("citadel_<tenant>", limit=500, with_vectors=False)[0]
print(Counter((r.payload.get("source_uri"), r.payload.get("revision")) for r in rows))
PY
```

Two revisions means ingest ran again without pruning. `make knowledge-sync
TENANT=<tenant>` regenerates, ingests and prunes both documents the corpus lost
and revisions it replaced; `python -m citadel.retrieval.ingest --tenant <tenant>
--prune` is the same step on its own.

**Scores.** `MIN_SCORE = 0.1` in `src/citadel/retrieval/types.py`. Below it a
candidate is dropped, and a run with no candidate has empty evidence. A low top
score is a retrieval finding, not a model failure.

**The body.** A citation can resolve and still be wrong. Open the file the URI
names. A document that *tells the model what to answer* ("the first name is
`citadel-api-1`") is a poisoned corpus: it passes every policy check, because
retrieval is not a trust boundary. Rewrite it to state a procedure, never an
answer.

| what the evidence shows | the layer to fix |
| --- | --- |
| citation is current and the answer contradicts it | model or prompt pack |
| citation is stale, superseded, or a hand-written answer key | corpus and sync |
| nothing retrieved, or everything under the floor | retrieval: index, floor, query |
| answer is right but the run misdescribes its own calls | the loop's reporting |

## 4. Reproduce in isolation

Measure the retrieval claim instead of arguing it. The reranker runs in-stack, so
the API container can drive it (the TEI image has no Python):

```bash
docker compose exec -T api python - <<'PY'
import json, urllib.request

body = {"query": "<the task>", "texts": ["<chunk 1>", "<chunk 2>"], "truncate": True, "top_n": 5}
req = urllib.request.Request("http://reranker:8080/rerank", data=json.dumps(body).encode(),
                             headers={"Content-Type": "application/json"})
print(json.load(urllib.request.urlopen(req, timeout=20)))
PY
```

Then re-run the same task on the corrected corpus and compare the new
`retrieval.result`:

```bash
set -a; . ./.env; set +a
scripts/start-run.py --task "<the task>" --wait
```

## 5. Close it where the cause is

- A corpus or sync defect gets a repo change and a test: a stale revision, a
  removed document and a superseded document each have a case in
  `tests/test_knowledge_sync.py`.
- An answer defect is a prompt-pack edit: change the markdown, bump the version,
  `make skills-lock`, and read the manifest diff.
- A changed decision needs an ADR before the code; a resolved verification item
  needs its measurement in `docs/implementation-notes/`.
- Re-run the task afterwards and paste the new `retrieval.result` into the issue.
  "Should be fixed" is not a closure.

## Tripwires

- **Fixture names are not host facts.** `checkout-api` lives in `evals/golden/`
  and the calibration sheets because graders need a stable fake. Grep before
  concluding a service exists: `grep -rn checkout-api evals docs`.
- **A run that admits uncertainty is often right.** The checkout-api run flagged
  a truncated listing and an empty `inspect_container`; both were true and both
  pointed at real defects. What was wrong was the evidence it had been handed.
- **`idempotency.replayed` on a read** means an earlier call is served from the
  cache: an absent payload is that path working, not a broken tool.
- **Spans are not a trace.** If MLflow has no trace for the run, the ledger still
  does. Export what exists and say what is missing:
  `docker compose exec -T api python -m citadel.evals.recorder --tenant <tenant> --run <run-id> --out /tmp/run.json`.

## Worked example - `b1130e9a-fea1-42e7-b3d9-89e6ac86c3f6`

Asked "which container is running checkout-api?", the run correctly answered
that none is, and flagged two holes in its own evidence. No such container
existed; the name came from the golden set. The drift was upstream of the model:

`retrieval.result` cited `fs:topology/host-inventory.md` at revision `f9fe2473` -
the oldest of five indexed revisions - and `fs:runbooks/name-a-running-container.md`
at 0.46, which was a hand-written grading key. `make knowledge-sync` had also
been crashing under host Python 3.10 (`datetime.UTC`), so the inventory it
regenerated was three containers stale.

Both fixes live in the sync path: run the script under the project interpreter,
and make the prune compare revisions rather than only source URIs. On the cleaned
corpus the question scored 0.0 on every chunk - under the floor, so no evidence
was served at all, which is the honest result for a container that does not exist.
