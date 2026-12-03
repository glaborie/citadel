#!/usr/bin/env python3
"""Print one run's ledger timeline and the task it was asked.

    make debug-run RUN=<run-id>
    make debug-run RUN=<run-id> JSON=1
    make debug-report RUN=<run-id>
    make debug-issue RUN=<run-id> ISSUE=<number> [DRY_RUN=1]
    uv run python scripts/debug-run.py --run <run-id> [--json | --markdown | --issue N]

A run id joins several stores. The two that answer "what happened" and "what was
it asked" are the audit ledger and the Temporal workflow input, and neither is
readable in one place: the ledger keeps the task as `task_sha256`/`task_chars`,
and traces default to `CITADEL_TRACE_CONTENT=summary`, which does the same. The
workflow input holds the only copy of the text - and also `run_token`, a signed
short-TTL credential.

So every payload is passed through `redacted()` before anything is printed: a
known secret key becomes `<redacted>`, and so does any value shaped like a JWT or
a bearer token, whatever field it is in. The output is meant to be pasted into an
issue; a credential must not be able to ride along.

The ledger read runs as the database owner, which bypasses RLS on purpose: this
is a forensic view of one run id, not evidence about tenant isolation.

`--json` prints the same run, task and events as one document on stdout and
nothing else, so a report or a comparison between two runs can read it without
parsing prose (ADR-026). The events keep the trajectory schema's `type` and
payload vocabulary, so they line up with a recorded trajectory; this is not a
replacement for `citadel.evals.recorder`, which reads through the app role, adds
`audit_id`s and refuses an incomplete trajectory.

`--markdown` renders that document - the exact dictionary `--json` serialises -
as a report: header table, question, outcome, timeline, evidence and tool calls.
It is the shape an issue or a PR wants, and it goes through `redacted()` again so
a document saved from elsewhere cannot smuggle a credential back in.

`--issue N` posts that report as a comment through the operator's own `gh`.
That is a write to an external system: each run adds a new comment rather than
editing one, and the body carries the task, the answer and the tenant to
everyone who can read the issue. `--dry-run` prints the body and the plan and
posts nothing, so a public tracker can be checked first.

Exit codes: 0 found, 1 no such run in either store, 2 bad usage, 4 the stack did
not answer.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import subprocess
import sys
import uuid
from typing import Any

COMPOSE = ("docker", "compose")
REDACTED = "<redacted>"
SECRET_KEYS = frozenset(
    {
        "authorization",
        "client_secret",
        "password",
        "run_token",
        "secret",
        "token",
        "api_key",
    }
)
# A JWT or a bearer header in a field nobody expected to hold one - or embedded
# in a sentence: the report prints the answer, which is model prose, and a
# credential that reached it must not survive because it shares a string with
# words. The bearer match needs a token-shaped tail so "bearer token" in prose
# is left alone.
CREDENTIAL_PATTERNS = (
    re.compile(r"ey[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}"),
    re.compile(r"bearer\s+[A-Za-z0-9._~+/=-]{16,}", re.IGNORECASE),
)

LEDGER_SQL = """
SELECT coalesce(
  (SELECT row_to_json(r)::text FROM (
     SELECT id, tenant_id, user_id, agent_id, risk_tier, status, created_at
       FROM runs WHERE id = '{run}') r), 'null');
SELECT coalesce(json_agg(json_build_object(
     'seq', seq, 'type', event_type, 'actor_type', actor_type,
     'actor_id', actor_id, 'at', created_at, 'payload', payload) ORDER BY seq)::text, '[]')
  FROM audit_events WHERE payload->>'run_id' = '{run}';
"""


class Unavailable(RuntimeError):
    """The container or the command inside it did not answer."""


def redacted(value: Any) -> Any:  # noqa: ANN401 - recurses over arbitrary JSON
    """The same payload with every credential replaced, at any depth."""
    if isinstance(value, dict):
        return {
            key: (REDACTED if str(key).lower() in SECRET_KEYS else redacted(item))
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redacted(item) for item in value]
    if isinstance(value, str):
        for pattern in CREDENTIAL_PATTERNS:
            value = pattern.sub(REDACTED, value)
        return value
    return value


def _short(value: Any, limit: int = 24) -> str:  # noqa: ANN401 - a JSON scalar
    text = "" if value is None else str(value).replace("\n", " ")
    if not text:
        return "-"
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _prefix(value: Any, length: int = 8) -> str:  # noqa: ANN401 - a JSON scalar
    """The head of an id or a digest: enough to join on, with no ellipsis noise."""
    text = "" if value is None else str(value)
    return text[:length] if text else "-"


def compose(service: str, *argv: str, stdin: str = "", missing: str = "") -> str:
    """Run one command in a stack container. `missing` names a benign failure."""
    try:
        done = subprocess.run(  # noqa: S603 - fixed argv, no shell, no caller input
            [*COMPOSE, "exec", "-T", service, *argv],
            input=stdin,
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError as exc:
        raise Unavailable("docker is not on PATH") from exc
    if done.returncode != 0:
        if missing and missing in done.stderr:
            return ""
        detail = done.stderr.strip().splitlines()
        raise Unavailable(detail[-1] if detail else f"{service} exited {done.returncode}")
    return done.stdout


def ledger(run_id: str) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    """The run row and every audited event, in `seq` order."""
    out = compose(
        "postgres",
        "sh",
        "-c",
        'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -At -X -v ON_ERROR_STOP=1',
        stdin=LEDGER_SQL.format(run=run_id),
    )
    lines = out.splitlines()
    row = json.loads(lines[0]) if lines else None
    events = json.loads(lines[1]) if len(lines) > 1 and lines[1].strip() else []
    for event in events:
        event["payload"] = redacted(event.get("payload") or {})
    return row, events


def workflow_input(run_id: str) -> dict[str, Any] | None:
    """The task the orchestrator was handed, or None when its workflow is gone."""
    namespace = os.environ.get("TEMPORAL_NAMESPACE", "default")
    raw = compose(
        "temporal",
        "temporal",
        "workflow",
        "show",
        "--address",
        "temporal:7233",
        "--namespace",
        namespace,
        "--workflow-id",
        f"run-{run_id}",
        "--output",
        "json",
        missing="workflow not found",
    )
    if not raw.strip():
        return None
    events = json.loads(raw).get("events") or []
    started = events[0].get("workflowExecutionStartedEventAttributes") if events else None
    payloads = (started or {}).get("input", {}).get("payloads") or []
    if not payloads:
        return None
    body = json.loads(base64.b64decode(payloads[0]["data"]).decode("utf-8"))
    clean: dict[str, Any] = redacted(body)
    return clean


def summarise(kind: str, payload: dict[str, Any]) -> str:
    """One line per event: what it means for a reader, not a field dump."""
    if kind == "run.start":
        return (
            f"{payload.get('agent_id', '?')} pack={payload.get('prompt_pack_version', '?')}"
            f" alias={payload.get('model_alias', '?')} tier={payload.get('risk_tier', '?')}"
        )
    if kind == "routing.decision":
        candidates = ",".join(payload.get("candidates") or []) or "-"
        rules = ",".join(payload.get("matched_rule_ids") or []) or "-"
        return (
            f"{payload.get('source')}/{payload.get('decision')}"
            f" agent={payload.get('agent_id')} candidates={candidates}"
            f" rules={rules} table={_prefix(payload.get('table_sha256'), 16)}"
        )
    if kind == "retrieval.query":
        return (
            f"{payload.get('collection', '?')} top_k={payload.get('top_k')}"
            f" candidates={payload.get('candidate_k')}"
            f" filter={_prefix(payload.get('filter_set_hash'), 20)}"
        )
    if kind == "retrieval.result":
        sources = payload.get("source_uris") or []
        cited = ", ".join(
            f"{_short(uri, 44)}@{_prefix(rev, 8)} {float(score):.3f}"
            for uri, rev, score in zip(
                sources,
                payload.get("revisions") or [],
                payload.get("scores") or [],
                strict=False,
            )
        )
        return f"{payload.get('status', '?')} {len(sources)} chunk(s): {cited or '-'}"
    if kind == "model.call":
        return (
            f"{payload.get('status')} {payload.get('alias')}/{payload.get('model')}"
            f" in={payload.get('prompt_tokens')} out={payload.get('completion_tokens')}"
            f" ${payload.get('cost_usd')} {payload.get('latency')}ms"
            f" tool={payload.get('requested_tool') or '-'}"
        )
    if kind == "policy.decision":
        return f"{payload.get('decision')} {payload.get('tool')} rule={payload.get('rule_id')}"
    if kind == "dlp.event":
        categories = ",".join(payload.get("categories") or []) or "-"
        return (
            f"{payload.get('surface')}/{payload.get('tool') or '?'}"
            f" {payload.get('action')} {categories}"
        )
    if kind == "approval.decision":
        return f"{payload.get('decision')} {payload.get('tool')} by={payload.get('approver')}"
    if kind == "tool.call":
        return (
            f"{payload.get('tool')} {payload.get('status')} {payload.get('duration')}ms"
            f" args={_prefix(payload.get('args_hash'))}"
            f"{' replayed' if payload.get('replayed') else ''}"
        )
    if kind == "cache.lookup":
        return f"{payload.get('decision')} score={payload.get('score')}"
    if kind == "plan.created":
        nodes = ", ".join(
            f"{node.get('id')}:{node.get('agent')}"
            for node in payload.get("nodes") or []
            if isinstance(node, dict)
        )
        candidates = ",".join(payload.get("candidates") or []) or "-"
        return (
            f"{payload.get('planner_pack')} candidates={candidates}"
            f" nodes={nodes or '-'} plan={_prefix(payload.get('plan_digest'), 16)}"
        )
    if kind == "plan.rejected":
        return (
            f"{payload.get('planner_pack')} reason={_short(payload.get('reason'), 80)}"
            f" prompt={_prefix(payload.get('prompt_digest'), 16)}"
        )
    if kind == "plan.gate":
        return (
            f"{payload.get('node_id')} {payload.get('decision')}"
            f" reason={_short(payload.get('reason'), 80)}"
        )
    if kind == "plan.step":
        inputs = ",".join(payload.get("inputs_from") or []) or "-"
        return (
            f"{payload.get('node_id')} {payload.get('agent')} {payload.get('outcome')}"
            f" inputs={inputs} task={_prefix(payload.get('task_sha256'))}"
        )
    if kind == "run.end":
        flags = ",".join(payload.get("safety_flags") or []) or "-"
        return (
            f"{payload.get('outcome')} citations={len(payload.get('citation_ids') or [])}"
            f" flags={flags}"
        )
    if kind == "recovery":
        return f"{payload.get('failed_step')} -> {payload.get('strategy')}"
    return ""


def _asked(task: dict[str, Any] | None, started: dict[str, Any]) -> str:
    """The question, or where it went when the workflow is no longer readable."""
    if task is not None:
        return (
            f"asked: {task.get('task', '')}\n"
            f"  tenant={task.get('tenant_id')} pack={task.get('prompt_pack_version')}"
            f" alias={task.get('model_alias')}"
            f" entitlements={','.join(task.get('entitlements') or []) or '-'}"
        )
    return (
        "asked: (workflow gone; run.start kept"
        f" task_sha256={_prefix(started.get('task_sha256'))}"
        f" task_chars={started.get('task_chars')})"
    )


def document(
    run_id: str,
    run: dict[str, Any] | None,
    events: list[dict[str, Any]],
    task: dict[str, Any] | None,
) -> dict[str, Any]:
    """The same facts as `render`, for a reader that is not a person."""
    return {"run_id": run_id, "run": run, "task": task, "events": events}


def _cell(value: Any, limit: int = 200) -> str:  # noqa: ANN401 - a JSON scalar
    """One table cell: a pipe or a newline would end the row early."""
    text = "" if value is None else str(value).replace("\r", " ").replace("\n", " ")
    text = text.replace("|", "\\|")
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _code(value: Any) -> str:  # noqa: ANN401 - a JSON scalar
    text = _cell(value)
    return f"`{text}`" if text else "-"


def post_issue(issue: int, body: str) -> str:
    """Post one comment through the authenticated `gh`, returning its URL."""
    try:
        done = subprocess.run(  # noqa: S603 - fixed argv, no shell, no caller input
            ["gh", "issue", "comment", str(issue), "--body-file", "-"],
            input=body,
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError as exc:
        raise Unavailable("gh is not on PATH") from exc
    if done.returncode != 0:
        detail = done.stderr.strip().splitlines()
        raise Unavailable(detail[-1] if detail else f"gh exited {done.returncode}")
    return done.stdout.strip() or f"commented on issue {issue}"


def report(doc: dict[str, Any]) -> str:
    """The document as Markdown, for an issue, a PR or a post-mortem."""
    doc = redacted(doc)
    run = doc.get("run") or {}
    events = doc.get("events") or []
    task = doc.get("task")
    started = next((event["payload"] for event in events if event.get("type") == "run.start"), {})
    ended = next((event["payload"] for event in events if event.get("type") == "run.end"), {})
    run_id = doc.get("run_id") or run.get("id") or started.get("run_id") or "?"
    tenant = run.get("tenant_id") or (task or {}).get("tenant_id") or started.get("tenant_id")

    lines = [
        f"# Run `{_cell(run_id)}`",
        "",
        "| status | agent | tier | tenant | events |",
        "| --- | --- | --- | --- | --- |",
        f"| {_cell(run.get('status') or '-')}"
        f" | {_cell(run.get('agent_id') or started.get('agent_id') or '-')}"
        f" | {_cell(run.get('risk_tier') or started.get('risk_tier') or '-')}"
        f" | {_cell(tenant or '-')} | {len(events)} |",
        "",
    ]
    if task is not None:
        lines += [
            f"**Asked:** {_cell(task.get('task'), 400)}",
            "",
            f"pack {_code(task.get('prompt_pack_version'))}"
            f" · alias {_code(task.get('model_alias'))}"
            f" · entitlements {_code(','.join(task.get('entitlements') or []) or '-')}",
        ]
    else:
        lines += [
            "**Asked:** workflow gone; the ledger kept"
            f" `task_sha256={_prefix(started.get('task_sha256'), 16)}`"
            f" and `task_chars={started.get('task_chars')}`",
        ]

    if ended:
        flags = ", ".join(f"`{_cell(flag)}`" for flag in ended.get("safety_flags") or [])
        lines += [
            "",
            "## Outcome",
            "",
            f"{_cell(ended.get('outcome') or '-')}"
            f" · {len(ended.get('citation_ids') or [])} citation(s)"
            f" · flags: {flags or 'none'}",
        ]
        answer = str(ended.get("answer") or "").strip()
        if answer:
            lines += ["", answer]

    lines += ["", "## Timeline", "", "| # | event | actor | detail |", "|---:|---|---|---|"]
    for event in events:
        summary = summarise(str(event.get("type")), event.get("payload") or {})
        lines.append(
            f"| {event.get('seq')} | {_code(event.get('type'))}"
            f" | {_cell(event.get('actor_type'))}/{_prefix(event.get('actor_id'))}"
            f" | {_cell(summary) or '-'} |"
        )

    evidence: list[tuple[Any, Any, Any]] = []
    for event in events:
        if event.get("type") != "retrieval.result":
            continue
        payload = event.get("payload") or {}
        evidence.extend(
            zip(
                payload.get("source_uris") or [],
                payload.get("revisions") or [],
                payload.get("scores") or [],
                strict=False,
            )
        )
    if evidence:
        lines += ["", "## Evidence", "", "| source | revision | score |", "| --- | --- | --- |"]
        for uri, revision, score in evidence:
            lines.append(f"| {_code(uri)} | {_code(_prefix(revision))} | {_cell(score)} |")

    calls = [event for event in events if event.get("type") == "tool.call"]
    if calls:
        lines += [
            "",
            "## Tool calls",
            "",
            "| # | tool | status | ms | args |",
            "|---:|---|---|---:|---|",
        ]
        for event in calls:
            payload = event.get("payload") or {}
            lines.append(
                f"| {event.get('seq')} | {_code(payload.get('tool'))}"
                f" | {_cell(payload.get('status'))} | {_cell(payload.get('duration'))}"
                f" | {_code(_prefix(payload.get('args_hash')))} |"
            )
    return "\n".join(lines) + "\n"


def render(
    run: dict[str, Any] | None,
    events: list[dict[str, Any]],
    task: dict[str, Any] | None,
) -> str:
    """The whole report: the run, the question, then one line per event."""
    started = next((event["payload"] for event in events if event["type"] == "run.start"), {})
    run_id = (run or {}).get("id") or started.get("run_id", "")
    lines = [f"run {run_id}"]
    if run is not None:
        lines.append(
            f"  status={run.get('status')} agent={run.get('agent_id')}"
            f" tier={run.get('risk_tier')} user={_prefix(run.get('user_id'))}"
            f" created={run.get('created_at')}"
        )
    lines += ["", _asked(task, started), "", f"timeline: {len(events)} events"]
    for event in events:
        summary = summarise(event["type"], event.get("payload") or {})
        lines.append(
            f"  #{event.get('seq'):<5} {event['type']:<17}"
            f" {event.get('actor_type')}/{_prefix(event.get('actor_id')):<10} {summary}".rstrip()
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Print a run's ledger timeline and its task")
    parser.add_argument("--run", required=True, help="the run id (a uuid)")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", help="one document, nothing else")
    output.add_argument("--markdown", action="store_true", help="a report, as Markdown")
    output.add_argument("--issue", type=int, help="post the Markdown report on this issue")
    parser.add_argument(
        "--dry-run", action="store_true", help="with --issue: print the body, post nothing"
    )
    args = parser.parse_args(argv)

    try:
        run_id = str(uuid.UUID(args.run))
    except ValueError:
        print(f"debug-run: {args.run!r} is not a run id", file=sys.stderr)
        return 2
    if args.dry_run and args.issue is None:
        print("debug-run: --dry-run only applies with --issue", file=sys.stderr)
        return 2
    if args.issue is not None and args.issue < 1:
        print(f"debug-run: {args.issue} is not an issue number", file=sys.stderr)
        return 2

    try:
        run, events = ledger(run_id)
        task = workflow_input(run_id)
    except Unavailable as exc:
        print(f"debug-run: {exc}", file=sys.stderr)
        return 4
    if run is None and not events:
        print(f"debug-run: no run {run_id} in the ledger", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(document(run_id, run, events, task), indent=2, sort_keys=True))
    elif args.markdown:
        print(report(document(run_id, run, events, task)), end="")
    elif args.issue is not None:
        body = report(document(run_id, run, events, task))
        if args.dry_run:
            print(body, end="")
            print(f"debug-run: dry run, would comment on issue {args.issue}", file=sys.stderr)
            return 0
        try:
            posted = post_issue(args.issue, body)
        except Unavailable as exc:
            print(f"debug-run: {exc} (hint: gh auth status)", file=sys.stderr)
            return 4
        print(posted)
    else:
        print(render(run, events, task), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
