# Host triage runbook

What counts as a defect on this host, and what does not. The sweep reads this
document as evidence and must cite the rule it applies; a finding without a rule
is a guess.

Install once per tenant: copy this file to `knowledge/runbooks/` and run
`make knowledge-sync`. The file lives in `deploy/` because `knowledge/` is
operator data and is not tracked.

## Scope

One Docker daemon is shared by several compose projects. This tenant owns
`citadel`; the others belong to other people. The sensor is already scoped to the
`citadel` compose project, so a stopped container from another project should
never appear in the evidence. If one does, it is out of scope: mention it at
most, never escalate it as an issue.

"Scope" here means *this deployment*, not "every container on the host". A sweep
that reported the host's other projects would be noise, and noise is how an
autonomous agent gets switched off.

## Expected states

The sensor returns containers that are not running: `Exited`, `Restarting` or
`Created`. A container that is running but unhealthy is not a stopped container
and is out of this runbook's scope until the sensor covers health.

| Observed | Verdict | Why |
|---|---|---|
| `Exited (0)` | not a defect | one-shot jobs finish by design: `postgres-migrate`, `postgres-roles`, `openfga-migrate`, `mlflow-bootstrap` |
| `Exited (non-zero)` | defect | the job ran and failed |
| `Restarting` | defect | the service cannot stay up |
| `Created` and never started | defect | the deployment never completed |

An empty list of problems is a valid, reportable result: it means every
container in this project is running or exited successfully.

## What an escalation must carry

1. The container name and its project.
2. The observed status exactly as the daemon reported it.
3. The exit code when the status carries one.
4. The image.
5. The rule above that made it a defect.

Without all five it is not a finding. One issue per triage: if several
containers are defects, escalate the worst and name the others in the same
issue rather than opening one per container.

## What this runbook does not authorise

Nothing here grants access or permission. Restarting, redeploying and editing
compose files are outside a triage. A triage reports; the approval console is
where anything else is decided.
