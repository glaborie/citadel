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

`make check` green: 1621 collected, 1568 passed, 53 skipped; ruff, mypy,
docs-check and the smell gate at `info`.

- `build_argv("list_problems", {})` produces the pinned argv above and
  `match()` accepts it (`docker.ps`, T0).
- A caller cannot supply a `format`, so the template cannot be widened
  (`test_list_problems_takes_no_arguments`).
- The tool manifest the Docker pack sees contains `list_problems` with no
  parameters, which is what the model is offered.

## Live drill — pending a rebuild

The running stack still serves the previous image, so a live run would refuse
`list_problems` as an unknown tool; the drill is deferred rather than faked.

When the stack carries this commit:

```bash
cp deploy/sweep/host-triage.md knowledge/runbooks/
make knowledge-sync                 # the runbook must be retrievable
make sweep                          # healthy host: expect no escalation
```

Accepted when:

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
