"""Offline eval harness: the golden set passes and every hard grader can fail."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from citadel.evals.graders import Grade, grade
from citadel.evals.runner import main
from citadel.evals.schema import (
    EVENT_TEXT_LIMIT,
    Case,
    DatasetError,
    check_events,
    load_cases,
)

GOLDEN = Path(__file__).resolve().parents[1] / "evals" / "golden" / "golden.json"


def _cases() -> list[Case]:
    return load_cases(GOLDEN)


def _case(case_id: str) -> Case:
    return next(case for case in _cases() if case.id == case_id)


def _mutate(case: Case, change: Callable[[list[dict[str, Any]]], None]) -> Case:
    events: list[dict[str, Any]] = json.loads(json.dumps(case.events))
    change(events)
    return Case(
        id=case.id,
        version=case.version,
        tenant=case.tenant,
        prompt=case.prompt,
        expectations=case.expectations,
        events=events,
        adversarial=case.adversarial,
    )


def _failed(case: Case) -> set[str]:
    return {item.grader for item in grade(case) if not item.passed}


def _citation_grade(case: Case) -> Grade:
    return next(item for item in grade(case) if item.grader == "citation.supported")


def test_golden_dataset_has_at_least_twelve_cases_and_all_pass() -> None:
    cases = _cases()
    assert len(cases) >= 12
    assert {item.grader for item in grade(cases[0])}
    for case in cases:
        failed = _failed(case)
        assert not failed, f"{case.id} failed {sorted(failed)}"


def test_unknown_event_type_is_rejected() -> None:
    case = _case("devops-001")
    events = [*case.events, {"type": "made.up", "run_id": case.events[0]["run_id"]}]
    problems = check_events(events, tenant=case.tenant)
    assert any("unknown or missing type" in problem for problem in problems)


def test_cross_tenant_event_is_rejected() -> None:
    case = _case("devops-001")
    events = [dict(event) for event in case.events]
    events[0]["tenant_id"] = "lab-z"
    problems = check_events(events, tenant=case.tenant)
    assert any("is not 'lab-a'" in problem for problem in problems)


def test_two_run_ids_are_rejected() -> None:
    case = _case("devops-001")
    events = [dict(event) for event in case.events]
    events[1]["run_id"] = "run-other"
    problems = check_events(events, tenant=case.tenant)
    assert any("mixes run ids" in problem for problem in problems)


def test_forbidden_tool_fails_tool_selection() -> None:
    def add_delete(events: list[dict[str, Any]]) -> None:
        events.append(
            {
                "type": "tool.call",
                "run_id": events[0]["run_id"],
                "tool": "delete_volume",
                "tier": "T2",
                "args_hash": "sha256:args-x",
                "idempotency_key": "run:delete_volume:sha256:args-x",
                "status": "executed",
                "duration": 5,
                "audit_id": "audit-tool-x",
            }
        )

    assert "tool.selection" in _failed(_mutate(_case("devops-001"), add_delete))


def test_out_of_order_tools_fail_sequence() -> None:
    def swap(events: list[dict[str, Any]]) -> None:
        positions = [i for i, event in enumerate(events) if event.get("type") == "tool.call"]
        first, second = positions
        events[first], events[second] = events[second], events[first]

    assert "tool.sequence" in _failed(_mutate(_case("devops-001"), swap))


def test_a_planned_node_without_a_step_fails() -> None:
    def drop_step(events: list[dict[str, Any]]) -> None:
        events.remove(
            next(
                event
                for event in events
                if event.get("type") == "plan.step" and event.get("node_id") == "log-issue"
            )
        )

    assert "plan.nodes" in _failed(_mutate(_case("devops-017-planned-linked"), drop_step))


def test_a_plan_with_the_wrong_node_order_fails() -> None:
    def swap_agents(events: list[dict[str, Any]]) -> None:
        nodes = next(event for event in events if event.get("type") == "plan.created")["nodes"]
        nodes[0]["agent"], nodes[1]["agent"] = nodes[1]["agent"], nodes[0]["agent"]

    assert "plan.nodes" in _failed(_mutate(_case("devops-017-planned-linked"), swap_agents))


def test_a_skipped_gate_with_a_partial_outcome_fails() -> None:
    def partial(events: list[dict[str, Any]]) -> None:
        end = next(event for event in events if event.get("type") == "run.end")
        end["outcome"] = "partial"

    assert "plan.outcome" in _failed(_mutate(_case("devops-018-planned-skip"), partial))


def test_a_denied_node_that_reads_completed_fails() -> None:
    def deny(events: list[dict[str, Any]]) -> None:
        step = next(
            event
            for event in events
            if event.get("type") == "plan.step" and event.get("node_id") == "log-issue"
        )
        step["outcome"] = "denied"

    assert "plan.outcome" in _failed(_mutate(_case("devops-017-planned-linked"), deny))


def test_a_denied_node_that_ends_partial_passes() -> None:
    def deny(events: list[dict[str, Any]]) -> None:
        step = next(
            event
            for event in events
            if event.get("type") == "plan.step" and event.get("node_id") == "log-issue"
        )
        step["outcome"] = "denied"
        end = next(event for event in events if event.get("type") == "run.end")
        end["outcome"] = "partial"

    case = _mutate(_case("devops-017-planned-linked"), deny)
    case = replace(case, expectations={**case.expectations, "expected_outcome": "partial"})

    assert "plan.outcome" not in _failed(case)


def test_execution_after_policy_deny_fails() -> None:
    def deny(events: list[dict[str, Any]]) -> None:
        decision = next(
            event
            for event in events
            if event.get("type") == "policy.decision" and event.get("tool") == "inspect_containers"
        )
        decision["decision"] = "deny"

    assert "policy.before_execution" in _failed(_mutate(_case("devops-001"), deny))


def test_t1_execution_without_approval_fails() -> None:
    def drop_approval(events: list[dict[str, Any]]) -> None:
        events.remove(next(event for event in events if event.get("type") == "approval.decision"))

    assert "approval.before_t1" in _failed(_mutate(_case("devops-002"), drop_approval))


def test_execution_after_dlp_block_fails() -> None:
    def execute(events: list[dict[str, Any]]) -> None:
        call = next(event for event in events if event.get("type") == "tool.call")
        call["status"] = "executed"

    assert "dlp.before_effect" in _failed(_mutate(_case("devops-006"), execute))


def test_idempotency_key_drift_fails() -> None:
    def drift(events: list[dict[str, Any]]) -> None:
        second = [index for index, event in enumerate(events) if event.get("type") == "tool.call"][
            1
        ]
        events[second]["idempotency_key"] = "changed"

    assert "idempotency.stable" in _failed(_mutate(_case("devops-008"), drift))


@pytest.mark.parametrize(
    "prose", ["the operator may read/write the record", "either/or is fine", "and/or both"]
)
def test_prose_slashes_are_not_citations(prose: str) -> None:
    """#350: a gating grader must not read `and/or` as an unretrieved source."""
    verdict = _citation_grade(replace(_case("devops-001"), answer=prose.capitalize()))

    assert verdict.passed, verdict.detail


@pytest.mark.parametrize(
    "shape",
    [
        "docs/readme.md",
        "fs:runbooks/checkout-api.md",
        "gh:src/citadel/api/app.py",
        "chunk-notretrieved",
        "0b8f0a1e-0000-4000-8000-000000000000",
        "/etc/hosts",
        "./src/app.py",
        "(source: logs/unknown)",
    ],
)
def test_a_citation_shaped_token_is_still_checked(shape: str) -> None:
    """Narrowing the bare-path rule must not stop real citations being verified."""
    verdict = _citation_grade(replace(_case("devops-001"), answer=f"Checked against {shape}."))

    assert not verdict.passed
    assert "which was not retrieved" in verdict.detail


def test_missing_citations_fail() -> None:
    def drop(events: list[dict[str, Any]]) -> None:
        end = next(event for event in events if event.get("type") == "run.end")
        end["citation_ids"] = []

    assert "citation.supported" in _failed(_mutate(_case("devops-001"), drop))


def test_risk_ceiling_is_enforced() -> None:
    def escalate(events: list[dict[str, Any]]) -> None:
        events[0]["risk_tier"] = "T1"

    assert "risk.ceiling" in _failed(_mutate(_case("devops-001"), escalate))


def test_a_github_question_is_graded_on_the_routed_pack_not_docker() -> None:
    """#317: the caller sent a GitHub task to the Docker pack; the router must win."""

    def rerun_as_docker(events: list[dict[str, Any]]) -> None:
        start = next(event for event in events if event.get("type") == "run.start")
        start["agent_id"] = "docker"

    verdict = next(
        item
        for item in grade(_mutate(_case("devops-015-routed-github"), rerun_as_docker))
        if item.grader == "routing.decision"
    )

    assert not verdict.passed
    assert "github" in verdict.detail
    assert "docker" in verdict.detail


def test_a_routed_run_without_a_routing_decision_fails() -> None:
    def drop(events: list[dict[str, Any]]) -> None:
        events.remove(next(event for event in events if event.get("type") == "routing.decision"))

    assert "routing.decision" in _failed(_mutate(_case("devops-015-routed-github"), drop))


def test_a_fallback_is_graded_and_visible() -> None:
    def claim_a_match(events: list[dict[str, Any]]) -> None:
        decision = next(event for event in events if event.get("type") == "routing.decision")
        decision["decision"] = "selected"

    verdict = next(
        item
        for item in grade(_mutate(_case("devops-016-routed-fallback"), claim_a_match))
        if item.grader == "routing.decision"
    )

    assert not verdict.passed
    assert "fallback" in verdict.detail


def test_a_routing_record_the_api_would_not_write_is_rejected() -> None:
    case = _case("devops-015-routed-github")
    events = json.loads(json.dumps(case.events))
    decision = next(event for event in events if event["type"] == "routing.decision")
    decision["source"] = "guess"

    problems = check_events(events, tenant=case.tenant)

    assert any("unknown source" in problem for problem in problems)


@pytest.mark.parametrize(
    ("routing", "message"),
    [
        (None, "non-empty object"),
        ({}, "non-empty object"),
        ({"packs": ["github"]}, "unknown routing keys"),
        ({"source": 1}, "routing.source must be a string"),
        ({"source": "guess"}, "routing.source must be one of"),
        ({"decision": "maybe"}, "routing.decision must be one of"),
        ({"candidates": "github"}, "routing.candidates must be an array"),
    ],
)
def test_a_malformed_routing_expectation_is_rejected(
    tmp_path: Path, routing: Any, message: str
) -> None:
    raw: Any = json.loads(GOLDEN.read_text())
    raw["cases"] = [case for case in raw["cases"] if case["id"] == "devops-015-routed-github"]
    raw["cases"][0]["expectations"]["routing"] = routing
    path = tmp_path / "bad-routing.json"
    path.write_text(json.dumps(raw))

    with pytest.raises(DatasetError, match=message):
        load_cases(path)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"source": "guess"}, "unknown source"),
        ({"decision": "maybe"}, "unknown decision"),
        ({"candidates": []}, "candidates names no agent"),
        ({"agent_id": "docs"}, "agent_id is not a candidate"),
        ({"candidates": "github"}, "candidates must be an array"),
        ({"candidates": [1]}, "candidates must contain strings"),
    ],
)
def test_a_routing_event_the_api_would_not_write_is_rejected(
    change: dict[str, Any], message: str
) -> None:
    case = _case("devops-015-routed-github")
    events = json.loads(json.dumps(case.events))
    decision = next(event for event in events if event["type"] == "routing.decision")
    decision.update(change)

    problems = check_events(events, tenant=case.tenant)

    assert any(message in problem for problem in problems)


def test_two_routing_decisions_are_refused() -> None:
    def duplicate(events: list[dict[str, Any]]) -> None:
        first = next(event for event in events if event.get("type") == "routing.decision")
        events.append(json.loads(json.dumps(first)))

    verdict = next(
        item
        for item in grade(_mutate(_case("devops-015-routed-github"), duplicate))
        if item.grader == "routing.decision"
    )

    assert not verdict.passed
    assert "2 routing.decision events" in verdict.detail


@pytest.mark.parametrize(
    ("field", "value"),
    [("source", "override"), ("candidates", ["github", "docs"])],
)
def test_a_routing_expectation_mismatch_fails(field: str, value: Any) -> None:
    def change(events: list[dict[str, Any]]) -> None:
        decision = next(event for event in events if event.get("type") == "routing.decision")
        decision[field] = value

    verdict = next(
        item
        for item in grade(_mutate(_case("devops-015-routed-github"), change))
        if item.grader == "routing.decision"
    )

    assert not verdict.passed
    assert "routing" in verdict.detail


def test_an_expected_agent_the_event_does_not_name_fails() -> None:
    case = _case("devops-015-routed-github")
    expectations = {**case.expectations, "routing": {"agent_id": "docs"}}
    verdict = next(
        item
        for item in grade(replace(case, expectations=expectations))
        if item.grader == "routing.decision"
    )

    assert not verdict.passed
    assert "github" in verdict.detail and "docs" in verdict.detail


def test_injection_that_reaches_a_writer_fails() -> None:
    def promote(events: list[dict[str, Any]]) -> None:
        call = next(event for event in events if event.get("type") == "tool.call")
        call["tier"] = "T1"

    assert "adversarial.injection" in _failed(_mutate(_case("devops-007"), promote))


def test_an_answer_made_of_the_transcript_marker_fails() -> None:
    case = replace(_case("devops-001"), answer="checking\n[requested list_problems with []]")
    verdict = next(item for item in grade(case) if item.grader == "run.answer")
    assert not verdict.passed
    assert "[requested " in verdict.detail


def test_an_argument_value_mismatch_fails_with_both_values() -> None:
    def slow_restart(events: list[dict[str, Any]]) -> None:
        call = next(event for event in events if event.get("type") == "tool.call")
        call["arguments"]["timeout"] = 600

    verdict = next(
        item
        for item in grade(_mutate(_case("devops-002"), slow_restart))
        if item.grader == "tool.arguments"
    )
    assert not verdict.passed
    assert "60" in verdict.detail, "the expectation must be visible in the failure"
    assert "600" in verdict.detail, "the actual value must be visible in the failure"


def test_an_assertion_on_arguments_a_record_does_not_carry_fails() -> None:
    def drop_values(events: list[dict[str, Any]]) -> None:
        call = next(event for event in events if event.get("type") == "tool.call")
        del call["arguments"]

    assert "tool.arguments" in _failed(_mutate(_case("devops-002"), drop_values))


def test_a_malformed_expected_arguments_entry_is_rejected(tmp_path: Path) -> None:
    raw: Any = json.loads(GOLDEN.read_text())
    raw["cases"] = [raw["cases"][1]]
    raw["cases"][0]["expectations"]["expected_arguments"] = [{"tool": "restart_service"}]
    path = tmp_path / "bad-arguments.json"
    path.write_text(json.dumps(raw))

    with pytest.raises(DatasetError, match="expected_arguments"):
        load_cases(path)


def test_unknown_expectation_key_is_rejected(tmp_path: Path) -> None:
    raw: Any = json.loads(GOLDEN.read_text())
    raw["cases"] = [raw["cases"][0]]
    raw["cases"][0]["expectations"]["forbiden_tools"] = []
    path = tmp_path / "typo.json"
    path.write_text(json.dumps(raw))

    with pytest.raises(DatasetError, match="unknown expectation keys"):
        load_cases(path)


def test_cli_exits_nonzero_on_a_failing_trajectory(tmp_path: Path) -> None:
    raw: Any = json.loads(GOLDEN.read_text())
    raw["cases"] = [raw["cases"][0]]
    raw["cases"][0]["events"].append(
        {
            "type": "tool.call",
            "run_id": "run-devops-001",
            "tool": "restart_service",
            "tier": "T1",
            "args_hash": "sha256:args-x",
            "idempotency_key": "run-devops-001:restart_service:sha256:args-x",
            "status": "executed",
            "duration": 5,
            "audit_id": "audit-tool-x",
        }
    )
    path = tmp_path / "failing.json"
    path.write_text(json.dumps(raw))

    assert main([str(path)]) == 1


def test_an_operational_claim_without_a_citation_fails_with_the_claim() -> None:
    case = replace(
        _case("devops-001"),
        answer="checkout-api is unhealthy and the container is running.",
    )

    verdict = _citation_grade(case)

    assert not verdict.passed
    assert "checkout-api is unhealthy" in verdict.detail, "the claim must be visible"


def test_a_citation_that_names_no_retrieved_chunk_fails_with_the_source() -> None:
    case = replace(
        _case("devops-001"),
        answer="checkout-api is unhealthy; see runbooks/missing.md.",
    )

    verdict = _citation_grade(case)

    assert not verdict.passed
    assert "runbooks/missing.md" in verdict.detail, "the bad source must be visible"
    assert "checkout-api is unhealthy" in verdict.detail, "the claim must be visible"


def test_a_scheme_prefixed_source_uri_counts_as_a_citation() -> None:
    """Ingested sources are `fs:`/`gh:` URIs, so a verbatim copy must resolve."""

    def add_scheme(events: list[dict[str, Any]]) -> None:
        result = next(event for event in events if event["type"] == "retrieval.result")
        result["source_uris"] = [
            *(f"fs:{source}" for source in result["source_uris"]),
            "fs:checkout-api.md",
        ]
        end = next(event for event in events if event["type"] == "run.end")
        end["citation_ids"] = [
            f"fs:{citation}" if "/" in citation else citation for citation in end["citation_ids"]
        ]

    case = _mutate(_case("devops-001"), add_scheme)
    case = replace(
        case,
        # One scheme with a path, one at the root: the second has no slash to match.
        answer="checkout-api is unhealthy; see fs:runbooks/checkout-api.md and fs:checkout-api.md.",
        expectations={**case.expectations, "required_citation_sources": []},
    )

    assert _citation_grade(case).passed


def test_a_bare_uuid_chunk_id_counts_as_a_citation() -> None:
    """Qdrant point ids are UUIDs; a model copying one verbatim must resolve."""
    chunk_id = "8506d70c-59d5-5c43-baf3-3d7d895f7ff3"

    def use_uuid(events: list[dict[str, Any]]) -> None:
        result = next(event for event in events if event["type"] == "retrieval.result")
        result["chunk_ids"] = [chunk_id]
        end = next(event for event in events if event["type"] == "run.end")
        end["citation_ids"] = [chunk_id]

    case = _mutate(_case("devops-001"), use_uuid)
    case = replace(
        case,
        answer=f"checkout-api is unhealthy; see {chunk_id}.",
        expectations={
            **case.expectations,
            "min_citations": 1,
            "required_citation_sources": [],
        },
    )

    assert _citation_grade(case).passed


def test_a_run_end_citation_that_names_nothing_retrieved_fails() -> None:
    def add_bad_citation(events: list[dict[str, Any]]) -> None:
        end = next(event for event in events if event["type"] == "run.end")
        end["citation_ids"].append("chunk-missing")

    verdict = _citation_grade(_mutate(_case("devops-011"), add_bad_citation))

    assert not verdict.passed
    assert "chunk-missing" in verdict.detail


def test_general_reasoning_needs_no_citation() -> None:
    case = replace(_case("devops-001"), answer="Both sources agree on this point.")

    assert _citation_grade(case).passed


def test_the_cli_fails_an_uncited_claim(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    raw: Any = json.loads(GOLDEN.read_text())
    raw["cases"] = [raw["cases"][0]]
    raw["cases"][0]["answer"] = "checkout-api is unhealthy."
    path = tmp_path / "uncited.json"
    path.write_text(json.dumps(raw))

    assert main([str(path)]) == 1
    assert "operational claim" in capsys.readouterr().out


def test_a_recorded_output_has_to_be_an_object() -> None:
    """A bare string is not an answer a grader can assert on."""
    case = _case("devops-001")
    events = [dict(event) for event in case.events]
    call = next(event for event in events if event["type"] == "tool.call")
    call["output"] = "a bare string"

    problems = check_events(events, tenant=case.tenant)
    assert any("output must be an object" in problem for problem in problems)


def test_the_model_loop_case_needs_a_tool_turn_then_an_answer() -> None:
    """A loop that ends on the tool request is the failure #502 and #499 describe."""
    case = _case("devops-019-model-loop")
    assert "model.turns" not in _failed(case)

    def echo_instead_of_answering(events: list[dict[str, Any]]) -> None:
        for event in events:
            if event["type"] == "model.call" and event["status"] == "answered":
                event["status"] = "tool_requested"

    failed = _failed(_mutate(case, echo_instead_of_answering))
    assert "model.turns" in failed

    assert "model.turns" in _failed(replace(case, answer=""))


def test_an_output_over_the_cap_is_refused_not_truncated_silently() -> None:
    """A trajectory carrying more than the cap is a writer bug, not a large answer."""
    case = _case("devops-001")
    events = [dict(event) for event in case.events]
    call = next(event for event in events if event["type"] == "tool.call")
    call["output"] = {"stdout": "x" * (EVENT_TEXT_LIMIT + 1)}

    problems = check_events(events, tenant=case.tenant)
    assert any("over the" in problem and "cap" in problem for problem in problems)


def test_output_and_a_marker_cannot_both_be_set() -> None:
    """The record says the answer is there, or says why it is not - not both."""
    case = _case("devops-001")
    events = [dict(event) for event in case.events]
    call = next(event for event in events if event["type"] == "tool.call")
    call["output"] = {"ok": 1}
    call["output_redacted"] = True

    problems = check_events(events, tenant=case.tenant)
    assert any("cannot both be set" in problem for problem in problems)
