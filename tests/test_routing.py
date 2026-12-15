"""Routing: a reviewed table chooses candidates; the planner is not involved.

The shipped table is exercised as a repository artefact: its digest is pinned here
so an edit that is not deliberate fails, and the #450 query is the acceptance case
that keeps the table honest.
"""

from __future__ import annotations

import pathlib
from typing import Any

import pytest

from citadel import skills
from citadel.routing import (
    FALLBACK,
    PLANNED,
    SELECTED,
    Route,
    RoutingError,
    load_table,
    parse_table,
    route,
)

ROOT = pathlib.Path(skills.__file__).resolve().parents[2] / "skills"
PACKS = skills.pack_names(ROOT)
SWEEP_TASK = pathlib.Path(__file__).resolve().parents[1] / "deploy" / "sweep" / "task.md"
# Pinned because a silent table edit is exactly what this file exists to catch.
SHIPPED_DIGEST = "sha256:a26230bfedf8c200fc2799d9a98ca3ece2596b461e0ae9d33f5add61127406f4"
SCENARIO = (
    "look at what is wrong with container checkout-api, then log an issue in github if needed"
)


def rule(rule_id: str, agent: str, kind: str, pattern: str) -> dict[str, Any]:
    return {"id": rule_id, "agent": agent, "kind": kind, "pattern": pattern}


def table(*rules: dict[str, Any], fallback: str = "docs") -> Any:
    return parse_table(
        {"version": 1, "fallback": fallback, "rules": list(rules)},
        installed_packs=PACKS,
    )


def test_the_issue_scenario_is_a_docker_and_github_plan() -> None:
    decision = route(SCENARIO, load_table(installed_packs=PACKS))
    assert decision.candidates == ("docker", "github")
    assert decision.primary == "github", "the request asks for an issue to be logged"
    assert decision.decision == PLANNED
    assert decision.matched_rule_ids == ("docker.inspect", "github.issue", "github.repository")


def test_a_single_match_is_selected() -> None:
    decision = route("Read the checkout-api logs", load_table(installed_packs=PACKS))
    assert decision == Route(
        candidates=("docker",),
        primary="docker",
        matched_rule_ids=("docker.inspect",),
        decision=SELECTED,
    )


def test_the_only_action_agent_is_the_primary() -> None:
    decision = route(
        "restart the github runner",
        table(
            rule("docker.restart", "docker", "action", r"\brestart\b"),
            rule("github.repository", "github", "topic", r"\bgithub\b"),
        ),
    )
    assert decision.candidates == ("docker", "github")
    assert decision.primary == "docker"
    assert decision.decision == PLANNED


def test_two_action_agents_are_a_plan_not_a_refusal() -> None:
    decision = route(
        "restart the container, then open a PR documenting it",
        table(
            rule("docker.restart", "docker", "action", r"\brestart\b"),
            rule("docker.inspect", "docker", "topic", r"\bcontainer\b"),
            rule("github.pull-request", "github", "action", r"\bopen\b.*\bpr\b"),
        ),
    )
    assert decision.candidates == ("docker", "github")
    assert decision.primary == "docker", "two action agents leave the first candidate"
    assert decision.decision == PLANNED


def test_one_agent_matched_by_action_and_topic_counts_once() -> None:
    decision = route(
        "restart the container",
        table(
            rule("docker.restart", "docker", "action", r"\brestart\b"),
            rule("docker.inspect", "docker", "topic", r"\bcontainer\b"),
        ),
    )
    assert decision.candidates == ("docker",)
    assert decision.matched_rule_ids == ("docker.restart", "docker.inspect")
    assert decision.decision == SELECTED


def test_no_match_falls_back_to_the_tool_less_pack() -> None:
    decision = route("write me a poem", load_table(installed_packs=PACKS))
    assert decision == Route(
        candidates=("docs",),
        primary="docs",
        matched_rule_ids=(),
        decision=FALLBACK,
    )


def test_a_rule_for_an_unknown_pack_refuses_the_whole_table() -> None:
    with pytest.raises(RoutingError, match="no pack"):
        parse_table(
            {"version": 1, "fallback": "docs", "rules": [rule("x.y", "nobody", "topic", "x")]},
            installed_packs=PACKS,
        )


def test_the_planner_may_not_be_named() -> None:
    with pytest.raises(RoutingError, match="not a specialist"):
        parse_table(
            {"version": 1, "fallback": "docs", "rules": [rule("x.y", "planner", "topic", "x")]},
            installed_packs=frozenset({"docs", "planner"}),
        )


def test_a_duplicate_rule_id_is_refused() -> None:
    with pytest.raises(RoutingError, match="repeats rule id"):
        table(
            rule("x.y", "docker", "topic", "x"),
            rule("x.y", "github", "topic", "y"),
        )


def test_an_unknown_key_is_refused() -> None:
    bad = {**rule("x.y", "docker", "topic", "x"), "weight": 2}
    with pytest.raises(RoutingError, match="fields"):
        table(bad)


def test_an_invalid_pattern_is_refused() -> None:
    with pytest.raises(RoutingError, match="invalid pattern"):
        table(rule("x.y", "docker", "topic", "("))


def test_an_empty_table_is_refused() -> None:
    with pytest.raises(RoutingError, match="no rules"):
        parse_table({"version": 1, "fallback": "docs", "rules": []}, installed_packs=PACKS)


def test_a_table_without_a_version_is_refused() -> None:
    with pytest.raises(RoutingError, match="version"):
        parse_table({"fallback": "docs", "rules": []}, installed_packs=PACKS)


def test_the_shipped_table_names_only_installed_packs() -> None:
    shipped = load_table(installed_packs=PACKS)
    for rule_ in shipped.rules:
        assert rule_.agent in PACKS
    assert shipped.fallback in PACKS


def test_the_shipped_table_digest_is_pinned() -> None:
    assert load_table(installed_packs=PACKS).digest == SHIPPED_DIGEST


def test_pack_names_sees_every_shipped_pack() -> None:
    assert frozenset({"docker", "docs", "github", "planner", "researcher"}) == PACKS


def test_the_sweep_task_is_a_docker_docs_and_github_plan() -> None:
    """The sweep's candidates are reviewed text, not a prompt typed at a keyboard.

    docker is the primary because no action rule matches: the request asks for a
    triage, and filing is conditional on what the triage finds.
    """
    task = SWEEP_TASK.read_text(encoding="utf-8").replace("@REPO@", "glaborie/citadel")

    decision = route(task, load_table(installed_packs=PACKS))

    assert decision.candidates == ("docker", "github", "docs")
    assert decision.primary == "docker"
    assert decision.decision == PLANNED
    assert decision.matched_rule_ids == ("docker.inspect", "github.repository", "docs.corpus")
