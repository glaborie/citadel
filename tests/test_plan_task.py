"""The planner as an activity: a validated plan or a recorded rejection, never a tool."""

from __future__ import annotations

import json
from typing import Any

from citadel.audit import AuditLedger
from citadel.cache import AnswerCache, InMemoryCacheStore
from citadel.model import Reply, RequestedTool, ScriptedClient, Usage
from citadel.workflows.model_step import ModelActivities
from citadel.workflows.payloads import PlanRequest

TASK = "look at what is wrong with container checkout-api, then log an issue in github if needed"
CANDIDATES = ["docker", "github"]
PLAN: dict[str, list[dict[str, Any]]] = {
    "nodes": [
        {
            "id": "diagnose",
            "agent": "docker",
            "task": "Inspect checkout-api and read its logs.",
            "depends_on": [],
            "when": None,
        },
        {
            "id": "file",
            "agent": "github",
            "task": "Open an issue reporting the finding.",
            "depends_on": ["diagnose"],
            "when": "an issue is warranted",
        },
    ]
}


class FakeAudit(AuditLedger):
    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []

    def append(self, **kwargs: Any) -> Any:  # noqa: ANN401 - test double
        self.events.append(kwargs)
        from types import SimpleNamespace

        return SimpleNamespace(audit_id=f"audit-{len(self.events)}")

    def types(self) -> list[str]:
        return [event["event_type"] for event in self.events]


class Open:
    """Stub Presidio: no findings unless told otherwise."""

    def __call__(self, request: Any, timeout: Any = None) -> Open:  # noqa: ANN401
        self._body = b"[]"
        return self

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> Open:
        return self

    def __exit__(self, *_: object) -> None:
        return None


def answer(content: str, *, tools: tuple[RequestedTool, ...] = ()) -> Reply:
    return Reply(
        content=content,
        tools=tools,
        usage=Usage(
            prompt_tokens=120, completion_tokens=40, cost_usd=0.002, cost_source="reported"
        ),
        model="auto/best-fast",
        latency_ms=14,
    )


def build(
    replies: list[Reply], *, cache: AnswerCache | None = None
) -> tuple[ModelActivities, FakeAudit, list[str]]:
    audit = FakeAudit()
    aliases: list[str] = []

    def factory(alias: str) -> ScriptedClient:
        aliases.append(alias)
        return ScriptedClient(replies)

    activities = ModelActivities(
        dsn="postgres://unused",
        audit=audit,
        client_factory=factory,
        analyzer=Open(),
        cache=cache,
    )
    return activities, audit, aliases


def request(**overrides: Any) -> PlanRequest:
    base: dict[str, Any] = {
        "run_id": "11111111-1111-1111-1111-111111111111",
        "tenant_id": "lab-a",
        "user_id": "user-alice",
        "task": TASK,
        "candidates": CANDIDATES,
    }
    base.update(overrides)
    return PlanRequest(**base)


def test_a_plan_is_validated_and_recorded_as_data() -> None:
    activities, audit, _ = build([answer(json.dumps(PLAN))])

    result = activities.plan_task(request())

    assert result.status == "planned"
    assert result.rule_id == "plan.created"
    assert [node["agent"] for node in result.nodes] == ["docker", "github"]
    assert result.plan_digest.startswith("sha256:")
    assert result.prompt_pack.startswith("planner-")
    assert audit.types() == ["model.call", "plan.created"]
    created = audit.events[1]["payload"]
    assert created["plan_digest"] == result.plan_digest
    assert [node["agent"] for node in created["nodes"]] == ["docker", "github"]
    assert created["nodes"][0]["task_sha256"].startswith("sha256:")
    assert "Inspect checkout-api" not in str(created), "the ledger keeps the hash, not the task"
    assert created["candidates"] == ["docker", "github"]


def test_an_invalid_plan_is_a_recorded_rejection() -> None:
    activities, audit, _ = build([answer("not a plan")])

    result = activities.plan_task(request())

    assert (result.status, result.rule_id) == ("rejected", "plan.invalid")
    assert audit.types() == ["model.call", "plan.rejected"]
    assert audit.events[1]["payload"]["reason"] == "plan.invalid"
    assert audit.events[0]["payload"]["status"] == "rejected"
    assert result.plan_digest == ""


def test_a_node_outside_the_candidates_is_rejected() -> None:
    plan = {"nodes": [{**PLAN["nodes"][0], "agent": "researcher"}]}
    activities, audit, _ = build([answer(json.dumps(plan))])

    result = activities.plan_task(request())

    assert result.status == "rejected"
    assert "not a candidate" in result.detail
    assert audit.types() == ["model.call", "plan.rejected"]


def test_a_tool_call_is_not_a_plan() -> None:
    activities, audit, _ = build(
        [answer("checking", tools=(RequestedTool(name="read_logs", arguments={}),))]
    )

    result = activities.plan_task(request())

    assert (result.status, result.rule_id) == ("refused", "model.tool_markup")
    assert audit.types() == ["model.call", "plan.rejected"]


def test_a_credential_in_the_task_never_reaches_the_gateway() -> None:
    activities, audit, aliases = build([answer(json.dumps(PLAN))])

    result = activities.plan_task(request(task="use token ghp_" + "A" * 36))

    assert result.status == "dlp_blocked"
    assert aliases == [], "the prompt left the process"
    assert audit.events[-1]["event_type"] == "plan.rejected"
    assert audit.events[-1]["payload"]["reason"] == "dlp.blocked"


def test_a_credential_in_the_reply_is_not_a_plan() -> None:
    activities, audit, _ = build([answer("token ghp_" + "A" * 36)])

    result = activities.plan_task(request())

    assert result.status == "dlp_blocked"
    assert "plan.created" not in audit.types()


def test_the_planner_never_consults_the_answer_cache() -> None:
    cache = AnswerCache(backend=InMemoryCacheStore())
    activities, audit, _ = build([answer(json.dumps(PLAN))], cache=cache)

    activities.plan_task(request())

    assert "cache.lookup" not in audit.types(), (
        "a similar task can deserve a different plan; planning is not cacheable"
    )
