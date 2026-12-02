# Plan shape

The runtime parses your reply as JSON. Nothing else is accepted - a fenced block
or a sentence before the object is a rejection, because the parser cannot tell a
formatting accident from an instruction.

## One node

The usual case: one pack does the whole job.

```json
{"nodes": [{"id": "diagnose", "agent": "docker", "task": "Inspect checkout-api and read its logs. Establish why it is unhealthy.", "depends_on": [], "when": null}]}
```

## Two nodes, linked and conditional

"Checkout-api is unhealthy; find out why and log a GitHub issue if needed":

```json
{"nodes": [
  {"id": "diagnose", "agent": "docker", "task": "Inspect checkout-api and read its logs. Establish why it is unhealthy.", "depends_on": [], "when": null},
  {"id": "file", "agent": "github", "task": "Open an issue reporting the finding; include what is wrong and what would fix it.", "depends_on": ["diagnose"], "when": "the finding is a real problem worth filing"}
]}
```

The second node's `task` describes the job, not the issue text. The GitHub
specialist composes the title and body from the finding, and a human approves
the exact text before anything is posted.

## Two nodes, independent

Two enquiries that do not depend on each other run together:

```json
{"nodes": [
  {"id": "runtime", "agent": "docker", "task": "Check whether checkout-api is restarting and why.", "depends_on": [], "when": null},
  {"id": "deploy", "agent": "github", "task": "Check whether the workflow that deploys checkout-api sets a memory limit.", "depends_on": [], "when": null}
]}
```

## Rules that reject the plan

- `agent` not in the candidate list;
- a `depends_on` id that is missing, later, or repeated;
- more than 4 nodes, or a chain longer than 2;
- a task over 2,000 characters, or a `when` over 200;
- an unknown field;
- anything that is not a single JSON object.
