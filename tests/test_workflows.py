"""Workflow behaviour: approval gating, TTL auto-deny, retries, idempotency.

Uses Temporal's time-skipping test environment, so the 15-minute approval TTL
elapses instantly. Activities are stubbed by name; no database or OpenFGA is
needed.
"""

from __future__ import annotations

import asyncio
import inspect
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import timedelta
from typing import Any, cast

from temporalio import activity
from temporalio.testing import WorkflowEnvironment
from temporalio.worker import Worker

from citadel.policy import RelationChecker, RunStore
from citadel.worker import ToolSeams, activities_for
from citadel.workflows import orchestrator, specialist
from citadel.workflows.activities import idempotency_key
from citadel.workflows.specialist import SpecialistWorkflow
from citadel.workflows.types import (
    ApprovalDecision,
    PolicyOutcome,
    RunInput,
    ToolCall,
    ToolResult,
)

QUEUE = "docker"


def call() -> ToolCall:
    return ToolCall(
        run_id="11111111-1111-1111-1111-111111111111",
        tenant_id="lab-a",
        user_id="user-alice",
        agent_id="docker",
        tool="read_logs",
        arguments={"container": "checkout-api"},
    )


def outcome(name: str, tier: str = "T0") -> PolicyOutcome:
    return PolicyOutcome(outcome=name, rule_id=f"policy.{name}", reason="scripted", tier=tier)


async def run_workflow(
    *,
    policy: PolicyOutcome,
    approve: ApprovalDecision | None = None,
    execute_failures: int = 0,
    start: ToolCall | None = None,
) -> tuple[ToolResult, list[ToolCall], Any]:
    executed: list[ToolCall] = []
    remaining = {"failures": execute_failures}

    @activity.defn(name="authorize_tool")
    def stub_authorize(_call: ToolCall) -> PolicyOutcome:
        return policy

    @activity.defn(name="expire_approval")
    def stub_expire(_call: ToolCall) -> None:
        return None

    @activity.defn(name="execute_tool")
    def stub_execute(item: ToolCall) -> ToolResult:
        if remaining["failures"] > 0:
            remaining["failures"] -= 1
            raise RuntimeError("transient tool failure")
        executed.append(item)
        return ToolResult(
            status="executed", tool=item.tool, rule_id="tool.executed", detail="stub ran"
        )

    # Sync activities need an executor; the same requirement applies in worker.py.
    env = await WorkflowEnvironment.start_time_skipping()
    executor = ThreadPoolExecutor(max_workers=4)
    try:
        async with Worker(
            env.client,
            task_queue=QUEUE,
            workflows=[SpecialistWorkflow],
            activities=[stub_authorize, stub_execute, stub_expire],
            activity_executor=executor,
        ):
            handle = await env.client.start_workflow(
                SpecialistWorkflow.run, start or call(), id="wf-1", task_queue=QUEUE
            )
            if approve is not None:
                await handle.signal(SpecialistWorkflow.approve, approve)
            result: ToolResult = await handle.result()
            return result, executed, await handle.fetch_history()
    finally:
        executor.shutdown(wait=False)
        await env.shutdown()


def test_denied_by_policy_never_executes() -> None:
    result, executed, _ = asyncio.run(run_workflow(policy=outcome("deny")))
    assert result.status == "denied"
    assert executed == []


def test_t0_executes_immediately() -> None:
    result, executed, _ = asyncio.run(run_workflow(policy=outcome("allow")))
    assert result.status == "executed"
    assert len(executed) == 1


def test_t1_waits_for_approval_then_executes() -> None:
    approved = ApprovalDecision(approved=True, approver="user-carol", reason="looks fine")
    result, executed, _ = asyncio.run(
        run_workflow(policy=outcome("requires_approval", "T1"), approve=approved)
    )
    assert result.status == "executed"
    assert len(executed) == 1


def test_t1_denied_by_approver_does_not_execute() -> None:
    refused = ApprovalDecision(approved=False, approver="user-carol", reason="not now")
    result, executed, _ = asyncio.run(
        run_workflow(policy=outcome("requires_approval", "T1"), approve=refused)
    )
    assert result.status == "denied"
    assert result.rule_id == "approval.denied"
    assert executed == []


def test_an_approved_call_keeps_its_content_flags() -> None:
    """The approved rebuild must not launder the taint out of the call (ADR-028)."""
    tainted = replace(call(), content_flags=["untrusted_external", "prompt_injection"])
    approved = ApprovalDecision(approved=True, approver="user-carol", reason="seen the flags")
    result, executed, _ = asyncio.run(
        run_workflow(policy=outcome("requires_approval", "T1"), approve=approved, start=tainted)
    )
    assert result.status == "executed"
    assert len(executed) == 1
    assert executed[0].content_flags == ["untrusted_external", "prompt_injection"]


def test_t1_without_a_decision_expires_to_deny() -> None:
    """TTL expiry must auto-deny, never auto-approve."""
    result, executed, _ = asyncio.run(run_workflow(policy=outcome("requires_approval", "T1")))
    assert result.status == "denied"
    assert result.rule_id == "approval.expired"
    assert executed == []


def test_every_activity_the_specialist_calls_is_registered_by_its_worker() -> None:
    """A workflow that schedules an activity no worker registers hangs (#245).

    `SpecialistWorkflow` names its activities as strings: the workflow cannot
    import the activity module without dragging the detector and psycopg into the
    Temporal sandbox (#248). The name is the only link left, and the worker's
    list is hand-written, so the two are pinned together here rather than at the
    first T1 call that expires in a deployment.
    """
    registered = {
        activity.__name__
        for activity in activities_for(
            "docker",
            dsn="postgres://fake",
            # Only the registered list is under test; neither seam is called.
            seams=ToolSeams(
                checker=cast(RelationChecker, object()),
                run_store=cast(RunStore, object()),
            ),
        )
    }
    called = set(
        re.findall(r'workflow\.execute_activity\(\s*"([a-z_]+)"', inspect.getsource(specialist))
    )
    assert called, "the workflow no longer names an activity; this test is asleep"
    assert called <= registered, called - registered


def test_every_activity_the_orchestrator_calls_is_registered_by_its_worker() -> None:
    """ADR-032 adds three activities by name; a missing registration hangs the run."""
    registered = {
        activity.__name__ for activity in activities_for("orchestrator", dsn="postgres://fake")
    }
    called = set(
        re.findall(r'workflow\.execute_activity\(\s*"([a-z_]+)"', inspect.getsource(orchestrator))
    )
    assert called, "the workflow no longer names an activity; this test is asleep"
    assert called <= registered, called - registered


def test_the_names_the_edge_uses_are_the_names_the_workers_register() -> None:
    """#248: the API starts and signals by name, so the two sides must agree.

    The edge no longer imports the definitions to reach `.run` or `.approve`; a
    renamed class or signal would fail at the first run instead of at import, so
    the registered names are compared with the contract here.
    """
    from citadel.contracts import APPROVE_SIGNAL, RUN_WORKFLOW, SPECIALIST_WORKFLOW
    from citadel.workflows.orchestrator import RunWorkflow

    run_definition = getattr(RunWorkflow, "__temporal_workflow_definition")
    specialist_definition = getattr(SpecialistWorkflow, "__temporal_workflow_definition")

    assert run_definition.name == RUN_WORKFLOW
    assert specialist_definition.name == SPECIALIST_WORKFLOW
    assert APPROVE_SIGNAL in specialist_definition.signals


def test_the_approval_timer_is_the_calls_own_ttl() -> None:
    """#245: the deadline is workflow input, not a worker environment global.

    Temporal records the timer the workflow armed, so this reads the real
    duration rather than trusting the source. A worker restarted with another
    `CITADEL_APPROVAL_TTL_SECONDS` replays the recorded 42 s, and the row is
    closed by the expiry activity instead of by a console read.
    """
    start = replace(call(), approval_ttl_seconds=42)
    result, executed, history = asyncio.run(
        run_workflow(policy=outcome("requires_approval", "T1"), start=start)
    )

    assert result.status == "denied"
    assert result.rule_id == "approval.expired"
    assert executed == []
    timers = [
        event.timer_started_event_attributes.start_to_fire_timeout.ToTimedelta()
        for event in history.events
        if event.HasField("timer_started_event_attributes")
    ]
    assert timers == [timedelta(seconds=42)]
    scheduled = [
        event.activity_task_scheduled_event_attributes.activity_type.name
        for event in history.events
        if event.HasField("activity_task_scheduled_event_attributes")
    ]
    assert "expire_approval" in scheduled


def test_transient_tool_failure_is_retried() -> None:
    result, executed, _ = asyncio.run(run_workflow(policy=outcome("allow"), execute_failures=2))
    assert result.status == "executed"
    assert len(executed) == 1, "the side effect must happen once despite two retries"


def test_idempotency_key_is_stable_and_argument_order_independent() -> None:
    a = ToolCall("run-1", "lab-a", "u", "docker", "read_logs", {"b": 2, "a": 1})
    b = ToolCall("run-1", "lab-a", "u", "docker", "read_logs", {"a": 1, "b": 2})
    assert idempotency_key(a) == idempotency_key(b)


def test_idempotency_key_differs_per_tool_and_run() -> None:
    base: dict[str, Any] = {"container": "x"}
    keys = {
        idempotency_key(ToolCall("run-1", "lab-a", "u", "docker", "read_logs", base)),
        idempotency_key(ToolCall("run-1", "lab-a", "u", "docker", "restart_service", base)),
        idempotency_key(ToolCall("run-2", "lab-a", "u", "docker", "read_logs", base)),
    }
    assert len(keys) == 3


def test_a_fetched_page_label_survives_into_run_end_flags() -> None:
    result = ToolResult(
        status="executed",
        tool="fetch_page",
        rule_id="research.fetch",
        detail="stub",
        content_flags=["untrusted_external", "prompt_injection"],
    )
    assert orchestrator._safety_flags(result) == ["prompt_injection", "untrusted_external"]


def test_a_task_run_gets_the_documented_step_ceiling() -> None:
    """#274 and ADR-032: the default is the ceiling a submitted task actually gets.

    A two-node plan with a gate and a synthesis spends four calls before the
    nodes answer, so the single-pack default of six no longer covers it.
    """
    run = RunInput(run_id="run-1", tenant_id="lab-a", user_id="u", agent_id="docker", tool="")
    assert run.max_steps == 12, (
        "three steps let a model call three tools and never a fourth to answer;"
        " a planned run needs twelve (ADR-032 amendment)"
    )


def test_a_dlp_refusal_still_adds_its_own_flag() -> None:
    result = ToolResult(
        status="denied",
        tool="fetch_page",
        rule_id="dlp.blocked",
        detail="stub",
        content_flags=["untrusted_external"],
    )
    assert orchestrator._safety_flags(result) == ["dlp_blocked", "untrusted_external"]
