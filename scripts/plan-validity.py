#!/usr/bin/env python3
"""Measure planner validity on the labelled calibration set (ADR-032 verification 1).

Runs each prompt in docs/evals/calibration-sheet-v1.md plus the #450 scenario
through the planner pack on the configured alias, and prints the valid/rejected
status, bounded rejection reason, prompt digest, tokens, cost and latency.
No raw reply is printed or stored.

Run inside the compose network (worker-orchestrator holds the model and DLP
seams):

    docker compose exec -T worker-orchestrator python /tmp/plan-validity.py
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any

from citadel import dlp
from citadel.env import secret
from citadel.model import OmniRouteClient
from citadel.plans import PlanError, parse_plan
from citadel.prompts import assemble
from citadel.routing import load_table, route

SCENARIO_450 = (
    "look at what is wrong with container checkout-api, then log an issue in github if needed"
)
DEFAULT_ALIAS = "openrouter/deepseek/deepseek-v4.1-flash-1017"
REQUEST = re.compile(r"^\*\*Request:\*\*\s*(.+)$", re.MULTILINE)


def prompts(sheet: Path) -> list[dict[str, Any]]:
    text = sheet.read_text(encoding="utf-8")
    items = [
        {"id": f"sheet-{index:02d}", "task": value.strip()}
        for index, value in enumerate(REQUEST.findall(text), start=1)
    ]
    items.append({"id": "issue-450", "task": SCENARIO_450})
    return items


def digest(messages: list[dict[str, str]]) -> str:
    canonical = json.dumps(messages, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def measure(client: OmniRouteClient, task: str, candidates: list[str]) -> dict[str, Any]:
    prompt = assemble("planner", task)
    listing = ", ".join(sorted(candidates))
    messages = [
        {"role": "system", "content": prompt.system},
        {"role": "user", "content": f"Candidates: {listing}\n\nTask:\n{task}"},
    ]
    started = time.monotonic()
    try:
        reply = client.complete(messages=messages, tools=prompt.tools)
    except dlp.DlpBlocked:
        return {
            "status": "rejected",
            "reason": "dlp.blocked",
            "detail": "the prompt was refused at the input DLP surface",
            "prompt_digest": digest(messages),
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "cost_usd": None,
            "latency_ms": int((time.monotonic() - started) * 1000),
        }
    except Exception as exc:  # noqa: BLE001 - one unavailable prompt is a result, not a crash
        return {
            "status": "rejected",
            "reason": "model.unavailable",
            "detail": str(exc)[:200],
            "prompt_digest": digest(messages),
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "cost_usd": None,
            "latency_ms": int((time.monotonic() - started) * 1000),
        }
    result: dict[str, Any] = {
        "prompt_digest": digest(messages),
        "prompt_tokens": reply.usage.prompt_tokens,
        "completion_tokens": reply.usage.completion_tokens,
        "cost_usd": reply.usage.cost_usd,
        "cost_source": reply.usage.cost_source,
        "latency_ms": reply.latency_ms,
    }
    if reply.tools:
        result.update(
            status="rejected",
            reason="model.tool_markup",
            detail="the planner has no tools; a tool call is not a plan",
        )
        return result
    try:
        plan = parse_plan(reply.content, candidates=frozenset(candidates))
    except PlanError as exc:
        result.update(status="rejected", reason=exc.code, detail=str(exc)[:200])
        return result
    result.update(
        status="valid",
        reason="plan.created",
        detail=f"{len(plan.nodes)} node(s)",
        plan_digest=plan.digest,
    )
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sheet", type=Path, default=Path("docs/evals/calibration-sheet-v1.md"))
    parser.add_argument("--alias", default=os.environ.get("MODEL_ALIAS_STRONG", DEFAULT_ALIAS))
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()

    client = OmniRouteClient(
        base_url=os.environ.get("OMNIROUTE_URL", "http://omniroute:20128/v1"),
        api_key=secret("OMNIROUTE_API_KEY"),
        analyzer_url=os.environ.get("CITADEL_DLP_URL", "http://presidio:3000"),
        alias=args.alias,
    )
    table = load_table()
    results: list[dict[str, Any]] = []
    for item in prompts(args.sheet):
        routed = route(item["task"], table)
        candidates = list(routed.candidates) or [routed.primary]
        outcome = measure(client, item["task"], candidates)
        results.append(
            {
                "id": item["id"],
                "task": item["task"],
                "candidates": candidates,
                "primary": routed.primary,
                **outcome,
            }
        )
        print(
            f"{item['id']}: {outcome['status']} {outcome['reason']} "
            f"tokens={outcome['prompt_tokens'] + outcome['completion_tokens']} "
            f"cost={outcome['cost_usd']} latency_ms={outcome['latency_ms']}",
            file=sys.stderr,
        )
    reasons: dict[str, int] = {}
    for row in results:
        if row["status"] == "rejected":
            reasons[row["reason"]] = reasons.get(row["reason"], 0) + 1
    valid = sum(1 for row in results if row["status"] == "valid")
    payload = {
        "alias": args.alias,
        "denominator": len(results),
        "valid": valid,
        "rejected": len(results) - valid,
        "valid_rate": round(valid / len(results), 4) if results else 0.0,
        "by_rejection_reason": dict(sorted(reasons.items())),
        "results": results,
    }
    text = json.dumps(payload, indent=2, ensure_ascii=False)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
