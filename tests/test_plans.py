"""A plan is validated data: every fault refuses the whole reply (ADR-032)."""

from __future__ import annotations

import json
from typing import Any

import pytest

from citadel.plans import PlanError, parse_plan

CANDIDATES = frozenset({"docker", "github", "docs"})


def node(
    node_id: str = "diagnose",
    agent: str = "docker",
    *,
    task: str = "Inspect checkout-api.",
    depends_on: list[str] | None = None,
    when: str | None = None,
) -> dict[str, Any]:
    return {
        **{"id": node_id, "agent": agent, "task": task, "when": when},
        "depends_on": depends_on or [],
    }


def reply(*nodes: dict[str, Any]) -> str:
    return json.dumps({"nodes": list(nodes)})


def test_one_node_is_a_plan_with_a_stable_digest() -> None:
    plan = parse_plan(reply(node()), candidates=CANDIDATES)

    assert [item.agent for item in plan.nodes] == ["docker"]
    assert plan.digest == parse_plan(reply(node()), candidates=CANDIDATES).digest
    assert plan.digest.startswith("sha256:")


def test_a_linked_conditional_pair_is_accepted() -> None:
    plan = parse_plan(
        reply(
            node("diagnose", "docker"),
            node("file", "github", depends_on=["diagnose"], when="an issue is warranted"),
        ),
        candidates=CANDIDATES,
    )

    assert [item.id for item in plan.nodes] == ["diagnose", "file"]
    assert plan.nodes[1].depends_on == ("diagnose",)
    assert plan.nodes[1].when == "an issue is warranted"


def test_two_independent_nodes_are_accepted() -> None:
    plan = parse_plan(
        reply(node("runtime", "docker"), node("deploy", "github")), candidates=CANDIDATES
    )

    assert [item.depends_on for item in plan.nodes] == [(), ()]


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("not json", "not JSON"),
        ("```json\n{}\n```", "not JSON"),
        ('I think: {"nodes": []}', "not JSON"),
        ('{"plan": []}', "only a nodes field"),
        ('{"nodes": []}', "no nodes"),
        (json.dumps({"nodes": [node()], "extra": 1}), "only a nodes field"),
    ],
)
def test_a_reply_that_is_not_a_plan_object_is_refused(text: str, reason: str) -> None:
    with pytest.raises(PlanError, match=reason):
        parse_plan(text, candidates=CANDIDATES)


def test_an_unknown_node_field_is_refused() -> None:
    bad = node() | {"weight": 2}
    with pytest.raises(PlanError, match="fields"):
        parse_plan(reply(bad), candidates=CANDIDATES)


@pytest.mark.parametrize("node_id", ["Upper", "has space", "x" * 25, ""])
def test_a_bad_node_id_is_refused(node_id: str) -> None:
    with pytest.raises(PlanError, match="slug"):
        parse_plan(reply(node(node_id)), candidates=CANDIDATES)


def test_a_repeated_node_id_is_refused() -> None:
    with pytest.raises(PlanError, match="repeats an earlier node"):
        parse_plan(reply(node(), node()), candidates=CANDIDATES)


def test_an_agent_outside_the_candidates_is_refused() -> None:
    with pytest.raises(PlanError, match="not a candidate"):
        parse_plan(reply(node(agent="researcher")), candidates=CANDIDATES)


def test_a_forward_dependency_is_refused() -> None:
    with pytest.raises(PlanError, match="not an earlier node") as caught:
        parse_plan(
            reply(node("file", "github", depends_on=["diagnose"]), node("diagnose", "docker")),
            candidates=CANDIDATES,
        )
    assert caught.value.code == "plan.depends_on_forward"


@pytest.mark.parametrize(
    ("text", "code"),
    [
        ("not json", "plan.not_json"),
        ('{"nodes": []}', "plan.empty"),
        (json.dumps({"nodes": [node(agent="researcher")]}), "plan.agent_not_candidate"),
        (
            json.dumps({"nodes": [node("file", "github", depends_on=["missing"])]}),
            "plan.depends_on_unknown",
        ),
        (json.dumps({"nodes": [{"id": "x"}]}), "plan.node_fields"),
    ],
)
def test_plan_errors_carry_a_bounded_reason_code(text: str, code: str) -> None:
    with pytest.raises(PlanError) as caught:
        parse_plan(text, candidates=CANDIDATES)
    assert caught.value.code == code


def test_a_repeated_dependency_is_refused() -> None:
    with pytest.raises(PlanError, match="repeats a dependency"):
        parse_plan(
            reply(
                node("diagnose", "docker"),
                node("file", "github", depends_on=["diagnose", "diagnose"]),
            ),
            candidates=CANDIDATES,
        )


def test_a_plan_deeper_than_two_levels_is_refused() -> None:
    with pytest.raises(PlanError, match="deeper than 2"):
        parse_plan(
            reply(
                node("diagnose", "docker"),
                node("file", "github", depends_on=["diagnose"]),
                node("summary", "docs", depends_on=["file"]),
            ),
            candidates=CANDIDATES,
        )


def test_more_than_four_nodes_is_refused() -> None:
    with pytest.raises(PlanError, match="limit is 4"):
        parse_plan(
            reply(
                node("a", "docker"),
                node("b", "docker"),
                node("c", "docker"),
                node("d", "docker"),
                node("e", "docker"),
            ),
            candidates=CANDIDATES,
        )


def test_an_empty_task_or_a_long_one_is_refused() -> None:
    with pytest.raises(PlanError, match="task"):
        parse_plan(reply(node(task="   ")), candidates=CANDIDATES)
    with pytest.raises(PlanError, match="longer than"):
        parse_plan(reply(node(task="x" * 2001)), candidates=CANDIDATES)


def test_a_long_when_is_refused() -> None:
    with pytest.raises(PlanError, match="longer than"):
        parse_plan(reply(node(when="x" * 201)), candidates=CANDIDATES)


def test_a_plan_with_no_candidates_is_refused() -> None:
    with pytest.raises(PlanError, match="no candidate"):
        parse_plan(reply(node()), candidates=frozenset())
