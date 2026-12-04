# #494 — sweep P0: the sensor, the runbook rule and the fixed task

P0 of the self-initiated host sweep. It proves the payload — the judgement and
the gate — before anything new is allowed to start itself. There is no schedule
and no service identity yet; those are P1.

## What shipped

| Piece | Why |
|---|---|
| `list_problems` (T0, Docker agent) | the sweep's sensor: this deployment's containers that are not running |
| `deploy/sweep/task.md` | the fixed task text, so P1's schedule submits the same reviewed bytes `make sweep` does |
| `deploy/sweep/host-triage.md` | the operator rule the sweep must cite: scope, expected states, required evidence |
| `make sweep` | posts the task from the file, with `SWEEP_REPO` for the issue target |

## The sensor is a measurement, not a preference

The obvious tool, `inspect_containers`, calls `docker ps` with no arguments. On
this host that is 12 KB against the 2,000-character window the model keeps, so a
sweep would triage the first few rows and report "nothing wrong" about a
container it never saw (#479).

The first attempt at a bounded sensor used `--format '{{json .}}'`. That made it
**worse**: 102 KB, because every row carries the container's full `Labels` —
compose config hashes, bind-mount sources, image metadata and host paths. A
bounded list must remove fields, not add structure.

Measured on the host with the shipped pinned arguments:

```text
docker ps --all --format '{{.Names}} {{.State}} {{.Status}} {{.Image}}' \
  --filter label=com.docker.compose.project=citadel \
  --filter status=exited --filter status=restarting \
  --filter status=dead --filter status=created
310 bytes, 4 rows (all Exited (0), the four one-shot jobs)
```

`docker ps --all` without the status filters returns 49 non-running containers
across six compose projects on this daemon; with them, 4 rows for `citadel`.
That is the healthy-host case, and it fits one model turn with room to spare.

The compose-project label is pinned in the catalog for the same reason
`container_name()` pins `citadel-` (`src/citadel/tools/invoke.py`): the daemon is
shared, and another project's stopped container is not this tenant's incident.
Scoping in the sensor is a control; asking the model to ignore it would be a
prompt. The runbook still states the rule, because the rule is what explains a
result nobody expected.

## Routing is pinned as a test

`deploy/sweep/task.md` must route to exactly `("docker", "github", "docs")` with
`docker` as the primary. It does, because no action rule matches: the request
asks for a triage, and filing is conditional on what the triage finds. Written
the other way ("log an issue"), `github.issue` matches as an action and the
primary becomes `github`, which would describe the sweep as a filing job with a
side of diagnosis.

`tests/test_routing.py::test_the_sweep_task_is_a_docker_docs_and_github_plan`
holds that. A candidate-set change is now a test failure rather than a quiet
behaviour change.

## Verified offline

`make check` green: 1622 collected, 1569 passed, 53 skipped; ruff, mypy,
docs-check and the smell gate at `info`.

- `build_argv("list_problems", {})` produces the pinned argv above and
  `match()` accepts it (`docker.ps`, T0).
- A caller cannot supply a `format`, so the template cannot be widened
  (`test_list_problems_takes_no_arguments`).
- The tool manifest the Docker pack sees contains `list_problems` with no
  parameters, which is what the model is offered.

## Live drill — four findings, one still open

The first rebuild after the merge failed its post-deploy gate:

```text
store <store-id> (enforcing model <model-id>)
model: matches policy/model.json
tuples: 81 of 85 present, 0 unexpected
  missing     agent:lab-a/docker agent tool:lab-a/list_problems
```

Adding a tool adds OpenFGA tuples derived from the catalog, and nothing seeds
the store on deploy. `make policy-bootstrap` wrote the four; drift went 87 of 87
with the runbook's document tuples included. The gate was right.

Then the drill itself, on a rebuilt stack:

1. **Tier routing was unreachable.** `start-run.py` always sent
   `model_alias: auto/best-fast`, and the orchestrator routes only when the field
   is absent. The combo routed the planner to a premium member: 3,952 tokens for
   **$0.0606**, six times the whole `max_cost_usd` of $0.01, so the run ended
   `budget_exceeded` after planning. With the field omitted the same plan cost
   **$0.00086** and the nodes executed. Fixed here.
2. **The pack never named the tool.** The Docker pack listed three read-only
   tools and not `list_problems`, and the retrieved host inventory reads like an
   answer while being a snapshot. The node replied in prose, `requires_tool`
   refused it (`model.no_tool_call`), its dependency failed and the GitHub node
   was blocked. The pack now says what is stale and which tool settles it;
   `docker-1.1.0` → `1.2.0`. Fixed here.
3. **A role password was never rotated.** `provision-secrets.sh` generates a role
   password per checkout and keeps it, and `03-service-roles.sh` only *created*
   a role. A second checkout therefore presented a password the volume was never
   created with: `pq: password authentication failed for user "temporal"`, and
   `postgres-roles` exited 0 saying `ALTER ROLE` because CREATEDB was the only
   ALTER it ran. Fixed here: the script now sets the password on every run, and a
   text gate pins it. Until it runs, two checkouts on one volume cannot both
   authenticate.
4. **Open: the shipped tier model cannot call tools through the gateway.** With
   routing restored, the Docker node emitted DeepSeek's native tool-call markup
   (`｜DSML｜`), which `contains_tool_markup` refuses as `model.tool_markup`; the
   run ended `denied`. `auto/best-fast` is the only alias observed producing
   real `tool_calls` in this deployment, and its planner call is the one that
   breaks the cost ceiling. Naming a tool-calling model, or a gateway adapter for
   the markup, is a reviewed policy decision (`model_tiers.json`, ADR-018
   decision 4) and is not made here.

What the drill did prove, independently of the model: the router returned
`candidates=docker,github,docs` with `docker` primary; retrieval returned
`fs:runbooks/host-triage.md` for the task; the planner produced a three-node plan
(`runbook:docs`, `containers:docker`, `escalate:github`) under the 12-step
budget; and when a node was refused the synthesis said so plainly — "nothing was
triaged, nothing was escalated ... not because the host is clean" — instead of
inventing a result.

### The healthy path, completed (2026-12-04)

`openrouter/google/gemini-3.8-flash` is the only alias measured that calls a
tool through this gateway. With the task saying that retrieved evidence is a
snapshot, run `2183ce00-322d-4d7f-a5f6-3f9f5f3529fb` completed:

```text
model.call docker-1.2.0 gemini status=tool_requested  $0.0019
tool.call  list_problems executed
model.call docker-1.2.0 gemini status=answered        $0.0026
run.end    completed
answer     "No defects ... all four containers flagged by list_problems are
            one-off migration and bootstrap tasks ... Exited (0)"
```

No issue was escalated, which is the healthy-host outcome. Two things keep it
from being the full showcase: the planner rejected Gemini's reply as
`plan.invalid` (it is strict JSON, and Gemini wraps it), so the run fell back to
the single-pack path and the gate never ran; and the same model answered a
previous run with the transcript notation `[requested get_service_health with
{}]` instead of prose (#498). The model finding is #499.

Accepted outcomes for the planned path, once the planner accepts a wrapped
reply or a model returns bare JSON:

1. healthy host: `run.end=completed`, no `create_issue` call, the answer cites
   the one-shot rule and names the four `Exited (0)` jobs;
2. a crash-looping `citadel-*` container: `plan.gate=run`, one pending approval
   whose body carries name, project, status, exit code, image and the rule;
   denying it leaves no GitHub call and ends `partial`;
3. a `bastion-*` container that is down cannot appear in the evidence at all.

## Deliberately not here

- No schedule, no service principal: those are P1, and a demo that claims
  autonomy before the identity exists would be a costume.
- No `read_logs` repair (#479). Classification uses status, exit code and image,
  which is what the runbook rule needs.
- No researcher node. The egress proxy allows `api.github.com` only, so an
  advisory sweep has no feed to read yet; a flaky source would weaken the demo,
  not strengthen it.
