"""A planned run: one request, two specialists, one answer and one trajectory.

Runs the real workflow in Temporal's time-skipping environment with the model
step, the planner, the gate and the synthesis stubbed by name. The child
specialist workflows are real; their policy and tool activities are stubbed.
"""

from __future__ import annotations

import asyncio
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Any

from temporalio import activity
from temporalio.api.enums.v1 import EventType
from temporalio.client import WorkflowHistory
from temporalio.converter import DataConverter
from temporalio.testing import WorkflowEnvironment
from temporalio.worker import Replayer, Worker

from citadel.contracts import TASK_QUEUES
from citadel.retrieval.types import RetrievalOutcome
from citadel.workflows.orchestrator import RunWorkflow, _outcome
from citadel.workflows.payloads import (
    GateRequest,
    GateResult,
    ModelRouteResult,
    ModelStepRequest,
    ModelStepResult,
    PlanRequest,
    PlanResult,
    PlanStep,
    SynthesisRequest,
    SynthesisResult,
)
from citadel.workflows.specialist import SpecialistWorkflow
from citadel.workflows.types import (
    EVAL_QUEUE,
    PolicyOutcome,
    RunEnd,
    RunInput,
    ToolCall,
    ToolResult,
)
from tests.eval_sample_stub import StubEvalSampleWorkflow

QUEUE = "orchestrator"
# Recorded by scripts/record-plan-history.py; replayed by the tests at the bottom.
FIXTURE = Path(__file__).parent / "fixtures" / "planned_run_history.json"
TASK = "look at what is wrong with container checkout-api, then log an issue in github if needed"
ISSUE = "https://github.com/acme/infra/issues/12"
PLAN: list[dict[str, Any]] = [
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

# The #455 scenario: two enquiries with no path between them.
INDEPENDENT: list[dict[str, Any]] = [
    {
        "id": "diagnose",
        "agent": "docker",
        "task": "Inspect checkout-api and read its logs.",
        "depends_on": [],
        "when": None,
    },
    {
        "id": "deploy",
        "agent": "github",
        "task": "Does the deploy workflow set a memory limit?",
        "depends_on": [],
        "when": None,
    },
]

# One root is denied; its dependant must block, the sibling must still finish.
SIBLINGS: list[dict[str, Any]] = [
    *INDEPENDENT,
    {
        "id": "document",
        "agent": "researcher",
        "task": "Write up the diagnosis.",
        "depends_on": ["diagnose"],
        "when": None,
    },
]

# One gate reading two roots: it may only run once both answers exist.
GATED: list[dict[str, Any]] = [
    *INDEPENDENT,
    {
        "id": "report",
        "agent": "researcher",
        "task": "Report on both enquiries.",
        "depends_on": ["diagnose", "deploy"],
        "when": "both enquiries concluded",
    },
]


def answered(content: str) -> ModelStepResult:
    return ModelStepResult(
        status="answered",
        rule_id="model.answered",
        detail="answered",
        content=content,
        prompt_pack="stub",
        prompt_tokens=10,
        completion_tokens=5,
        cost_usd=0.001,
        cost_source="reported",
    )


def requested(tool: str, **arguments: Any) -> ModelStepResult:
    return ModelStepResult(
        status="tool_requested",
        rule_id="model.tool_requested",
        detail="requested",
        tool=tool,
        arguments=arguments,
        prompt_pack="stub",
        prompt_tokens=10,
        completion_tokens=5,
        cost_usd=0.001,
        cost_source="reported",
    )


class Script:
    def __init__(
        self,
        *,
        gate: str = "run",
        synthesis: str = "answered",
        plan: str = "planned",
        refuse: str | None = None,
        nodes: list[dict[str, Any]] | None = None,
        barrier: threading.Barrier | None = None,
    ) -> None:
        self.gate = gate
        self.synthesis = synthesis
        self.plan_status = plan
        self.refuse = refuse
        self.nodes = nodes or PLAN
        self.barrier = barrier
        self.history: WorkflowHistory | None = None
        self.plan_calls: list[PlanRequest] = []
        self.gates: list[tuple[GateRequest, GateResult]] = []
        self.steps: list[PlanStep] = []
        self.requests: list[ModelStepRequest] = []
        self.ends: list[RunEnd] = []
        self.executed: list[ToolCall] = []
        self.synthesis_calls: list[SynthesisRequest] = []
        self.previous: dict[str, int] = {}

    def plan_task(self, request: PlanRequest) -> PlanResult:
        self.plan_calls.append(request)
        if self.plan_status != "planned":
            return PlanResult(
                status=self.plan_status,
                rule_id="plan.invalid",
                detail="node 'x' names 'researcher', which is not a candidate",
                prompt_pack="planner-1.1.0",
            )
        return PlanResult(
            status="planned",
            rule_id="plan.created",
            detail=f"{len(self.nodes)} nodes",
            plan_digest="sha256:plan",
            nodes=self.nodes,
            prompt_pack="planner-1.1.0",
            prompt_tokens=10,
            completion_tokens=5,
            cost_usd=0.001,
            cost_source="reported",
        )

    def gate_node(self, request: GateRequest) -> GateResult:
        result = GateResult(
            status=self.gate,
            rule_id=f"plan.gate.{self.gate}",
            detail="the container is OOMKilled, so the finding is worth filing"
            if self.gate == "run"
            else "the container is healthy, so nothing needs filing",
            prompt_pack="planner-1.1.0",
            prompt_tokens=10,
            completion_tokens=5,
            cost_usd=0.001,
            cost_source="reported",
        )
        self.gates.append((request, result))
        return result

    def synthesise(self, request: SynthesisRequest) -> SynthesisResult:
        self.synthesis_calls.append(request)
        if self.synthesis != "answered":
            return SynthesisResult(status=self.synthesis, rule_id="model.unavailable", detail="x")
        answer = f"checkout-api is OOMKilled. Filed {ISSUE}"
        if any(node["outcome"] in {"denied", "failed", "blocked"} for node in request.nodes):
            answer += " The issue was not filed because that node did not finish."
        return SynthesisResult(
            status="answered",
            rule_id="model.answered",
            detail="answered",
            answer=answer,
            prompt_pack="planner-1.1.0",
            prompt_tokens=10,
            completion_tokens=5,
            cost_usd=0.001,
            cost_source="reported",
        )

    def next_step(self, request: ModelStepRequest) -> ModelStepResult:
        self.requests.append(request)
        self.previous[request.agent_id] = self.previous.get(request.agent_id, 0) + 1
        if self.barrier is not None and self.previous[request.agent_id] == 1:
            # Both root nodes must be in flight at once or this raises: a serial
            # orchestrator can never fill the barrier.
            self.barrier.wait(timeout=10)
        if request.agent_id == self.refuse:
            return ModelStepResult(
                status="refused", rule_id="model.no_tool_call", detail="no tool call"
            )
        if request.agent_id == "docker":
            if self.previous["docker"] == 1:
                return requested("read_logs", service="checkout-api")
            return answered("checkout-api is OOMKilled on every start; raise its memory limit.")
        if request.agent_id == "researcher":
            return answered("the deploy workflow sets no memory limit")
        if self.previous["github"] == 1:
            return requested(
                "create_issue",
                repo="acme/infra",
                title="checkout-api OOMKilled on start",
                body="Raise the memory limit.",
            )
        return answered(f"Filed the finding as {ISSUE}")


def build(script: Script) -> list[Any]:
    @activity.defn(name="retrieve")
    def retrieve(_request: Any) -> RetrievalOutcome:
        return RetrievalOutcome(
            status="answered",
            rule_id="retrieval.answered",
            detail="one chunk",
            chunks=[
                {
                    "chunk_id": "chunk-1",
                    "source_uri": "runbooks/checkout-api.md",
                    "revision": "abc123",
                    "score": 0.9,
                    "text": "checkout-api runs with a 256Mi limit.",
                }
            ],
            flags=["untrusted_external"],
        )

    @activity.defn(name="plan_task")
    def plan_task(request: PlanRequest) -> PlanResult:
        return script.plan_task(request)

    @activity.defn(name="gate_node")
    def gate_node(request: GateRequest) -> GateResult:
        return script.gate_node(request)

    @activity.defn(name="synthesise")
    def synthesise(request: SynthesisRequest) -> SynthesisResult:
        return script.synthesise(request)

    @activity.defn(name="next_step")
    def next_step(request: ModelStepRequest) -> ModelStepResult:
        return script.next_step(request)

    @activity.defn(name="record_plan_step")
    def record_plan_step(step: PlanStep) -> None:
        script.steps.append(step)

    @activity.defn(name="route_model")
    def route_model(_request: Any) -> ModelRouteResult:
        return ModelRouteResult(alias="stub-model", stage="intent", tier="fast", reason="stub")

    @activity.defn(name="finish_run")
    def finish_run(end: RunEnd) -> None:
        script.ends.append(end)

    @activity.defn(name="authorize_tool")
    def authorize(_call: ToolCall) -> PolicyOutcome:
        return PolicyOutcome(outcome="allow", rule_id="policy.allow", reason="stub", tier="T0")

    @activity.defn(name="expire_approval")
    def expire(_call: ToolCall) -> None:
        return None

    @activity.defn(name="execute_tool")
    def execute(call: ToolCall) -> ToolResult:
        script.executed.append(call)
        stdout = "OOMKilled restart=6" if call.tool == "read_logs" else ISSUE
        return ToolResult(
            status="executed",
            tool=call.tool,
            rule_id="tool.executed",
            detail="stub ran",
            output={"stdout": stdout},
        )

    return [
        route_model,
        retrieve,
        plan_task,
        gate_node,
        synthesise,
        next_step,
        record_plan_step,
        finish_run,
    ]


async def run(
    *,
    tokens: dict[str, str] | None = None,
    gate: str = "run",
    synthesis: str = "answered",
    plan: str = "planned",
    refuse: str | None = None,
    nodes: list[dict[str, Any]] | None = None,
    barrier: threading.Barrier | None = None,
) -> tuple[ToolResult, Script]:
    script = Script(
        gate=gate,
        synthesis=synthesis,
        plan=plan,
        refuse=refuse,
        nodes=nodes,
        barrier=barrier,
    )

    @activity.defn(name="authorize_tool")
    def authorize(_call: ToolCall) -> PolicyOutcome:
        return PolicyOutcome(outcome="allow", rule_id="policy.allow", reason="stub", tier="T0")

    @activity.defn(name="expire_approval")
    def expire(_call: ToolCall) -> None:
        return None

    @activity.defn(name="execute_tool")
    def execute(call: ToolCall) -> ToolResult:
        script.executed.append(call)
        stdout = "OOMKilled restart=6" if call.tool == "read_logs" else ISSUE
        return ToolResult(
            status="executed",
            tool=call.tool,
            rule_id="tool.executed",
            detail="stub ran",
            output={"stdout": stdout},
            # Both roots read external sources, so the same label arrives twice.
            content_flags=["untrusted_external"],
        )

    env = await WorkflowEnvironment.start_time_skipping()
    executor = ThreadPoolExecutor(max_workers=8)
    try:
        async with AsyncExitStack() as stack:
            await stack.enter_async_context(
                Worker(
                    env.client,
                    task_queue=QUEUE,
                    workflows=[RunWorkflow],
                    activities=build(script),
                    activity_executor=executor,
                )
            )
            for queue in sorted(set(TASK_QUEUES.values()) - {QUEUE}):
                await stack.enter_async_context(
                    Worker(
                        env.client,
                        task_queue=queue,
                        workflows=[SpecialistWorkflow],
                        activities=[authorize, execute, expire],
                        activity_executor=executor,
                    )
                )
            await stack.enter_async_context(
                Worker(
                    env.client,
                    task_queue=EVAL_QUEUE,
                    workflows=[StubEvalSampleWorkflow],
                    activity_executor=executor,
                )
            )
            handle = await env.client.start_workflow(
                RunWorkflow.run,
                RunInput(
                    run_id="11111111-1111-1111-1111-111111111111",
                    tenant_id="lab-a",
                    user_id="user-alice",
                    agent_id="docker",
                    tool="",
                    task=TASK,
                    prompt_pack_version="docker-1.0.0",
                    run_tokens=tokens or {"docker": "token-docker", "github": "token-github"},
                ),
                id="run-planned",
                task_queue=QUEUE,
            )
            result = await handle.result()
            script.history = await handle.fetch_history()
            return result, script
    finally:
        executor.shutdown(wait=False)
        await env.shutdown()


def test_two_candidates_plan_two_nodes_and_answer_once() -> None:
    result, script = asyncio.run(run())

    assert _outcome(result) == "completed", result.detail
    assert result.output["answer"].startswith("checkout-api is OOMKilled")
    assert ISSUE in result.output["answer"], "the answer names the artefact"
    assert [step.outcome for step in script.steps] == ["completed", "completed"]
    assert script.gates[0][0].node_id == "file"
    assert script.synthesis_calls, "one synthesis writes the answer"
    assert [call.agent_id for call in script.executed] == ["docker", "github"]
    assert script.executed[1].tool == "create_issue"
    assert script.ends[0].outcome == "completed"
    assert result.output["citation_ids"] == ["chunk-1"]
    assert "untrusted_external" in script.ends[0].safety_flags


def test_a_skipped_node_is_a_normal_outcome_with_its_reason() -> None:
    result, script = asyncio.run(run(gate="skip"))

    assert _outcome(result) == "completed"
    assert [step.outcome for step in script.steps] == ["completed", "skipped"]
    assert "healthy" in script.gates[0][1].detail
    assert [call.agent_id for call in script.executed] == ["docker"], "github never ran"
    assert script.ends[0].outcome == "completed"
    assert any(
        node["outcome"] == "skipped" and "healthy" in node["reason"]
        for node in script.synthesis_calls[0].nodes
    )


def test_a_denied_node_ends_partial_and_the_answer_names_the_gap() -> None:
    result, script = asyncio.run(run(refuse="github"))

    assert _outcome(result) == "partial"
    assert [step.outcome for step in script.steps] == ["completed", "denied"]
    assert result.output["answer"].startswith("checkout-api is OOMKilled")
    assert "not filed" in result.output["answer"], "the answer names the gap"
    assert script.ends[0].outcome == "partial"
    assert "plan_partial" in script.ends[0].safety_flags


def test_a_rejected_plan_falls_back_to_the_primary_and_records_no_step() -> None:
    result, script = asyncio.run(run(plan="rejected"))

    assert _outcome(result) == "completed", "a failed plan must not cost the answer"
    assert len(script.plan_calls) == 1
    assert script.steps == [], "no node is recorded when the plan was refused"
    assert {request.agent_id for request in script.requests} == {"docker"}, (
        "a node naming a non-candidate never reaches its specialist"
    )


def test_a_single_candidate_run_spends_no_planner_call() -> None:
    result, script = asyncio.run(run(tokens={"docker": "token-docker"}))

    assert _outcome(result) == "completed"
    assert script.plan_calls == []
    assert script.steps == []
    assert script.gates == []
    assert script.synthesis_calls == []
    assert [request.agent_id for request in script.requests] == ["docker", "docker"]


def test_independent_nodes_run_together() -> None:
    barrier = threading.Barrier(2)
    result, script = asyncio.run(run(nodes=INDEPENDENT, barrier=barrier))

    assert _outcome(result) == "completed", result.detail
    assert {step.node_id: step.outcome for step in script.steps} == {
        "diagnose": "completed",
        "deploy": "completed",
    }
    assert sorted(call.agent_id for call in script.executed) == ["docker", "github"]
    assert len(script.synthesis_calls) == 1
    assert script.ends[0].safety_flags.count("untrusted_external") == 1, (
        "a flag earned by two nodes is recorded once"
    )


def test_a_denied_sibling_does_not_cancel_the_other_and_blocks_dependants() -> None:
    result, script = asyncio.run(
        run(
            nodes=SIBLINGS,
            refuse="docker",
            tokens={"docker": "token-docker", "github": "token-github", "researcher": "token-r"},
        )
    )

    assert _outcome(result) == "partial"
    assert {step.node_id: step.outcome for step in script.steps} == {
        "diagnose": "denied",
        "deploy": "completed",
        "document": "blocked",
    }
    assert "researcher" not in {request.agent_id for request in script.requests}, (
        "a blocked node never reaches its specialist"
    )
    assert ISSUE in result.output["answer"], "the sibling's artefact is reported"
    assert "did not finish" in result.output["answer"], "the answer names the gap"
    assert script.ends[0].outcome == "partial"


def test_a_gate_reads_every_dependency_answer() -> None:
    result, script = asyncio.run(run(nodes=GATED))

    assert _outcome(result) == "completed", result.detail
    request, _ = script.gates[0]
    assert request.node_id == "report"
    assert [answer["id"] for answer in request.answers] == ["diagnose", "deploy"]
    assert {answer["answer"] for answer in request.answers} == {
        "checkout-api is OOMKilled on every start; raise its memory limit.",
        f"Filed the finding as {ISSUE}",
    }


def _frozen_history() -> WorkflowHistory:
    return WorkflowHistory.from_json("planned-run-replay", FIXTURE.read_text(encoding="utf-8"))


def _commands(history: WorkflowHistory) -> list[str]:
    """Every command the workflow scheduled, in the order its history recorded it."""
    commands: list[str] = []
    for event in history.events:
        if event.event_type == EventType.EVENT_TYPE_ACTIVITY_TASK_SCHEDULED:
            commands.append(event.activity_task_scheduled_event_attributes.activity_type.name)
        elif event.event_type == EventType.EVENT_TYPE_START_CHILD_WORKFLOW_EXECUTION_INITIATED:
            commands.append(
                event.start_child_workflow_execution_initiated_event_attributes.workflow_id
            )
    return commands


def _answer(history: WorkflowHistory) -> str:
    """The answer the recorded run ended with, read back from its completion event."""
    completed = next(
        event
        for event in history.events
        if event.event_type == EventType.EVENT_TYPE_WORKFLOW_EXECUTION_COMPLETED
    )
    result = DataConverter.default.payload_converter.from_payloads(
        completed.workflow_execution_completed_event_attributes.result.payloads
    )
    return str(result[0]["output"]["answer"])


def test_the_recorded_plan_replays_without_divergence() -> None:
    """A frozen history, replayed by today's workflow (ADR-032 verification item 3).

    Replaying a history this process just recorded proves nothing: the recording
    follows whatever the code now schedules. The fixture is committed for that reason,
    and `Replayer` refuses a schedule that diverges from it.
    """
    history = _frozen_history()

    replayed = asyncio.run(
        Replayer(workflows=[RunWorkflow]).replay_workflow(history, raise_on_replay_failure=False)
    )

    assert replayed.replay_failure is None, replayed.replay_failure
    # The fixture is the successful two-node run, not a partial one re-recorded in place.
    assert (
        _answer(history)
        == "checkout-api is OOMKilled. Filed https://github.com/acme/infra/issues/12"
    )


def test_the_plan_runs_the_same_commands_in_the_same_order_as_the_recorded_run() -> None:
    """Order is pinned here as well as in the replay.

    `Replayer` catches a changed child workflow id but tolerates the two concurrent
    nodes swapping places, which is exactly the change an unthinking edit to the gather
    makes.
    """
    _, script = asyncio.run(run(nodes=INDEPENDENT))
    assert script.history is not None

    # Concurrent nodes finish in either order, so their record_plan_step calls
    # interleave with each other non-deterministically; pin the model/tool and
    # synthesis command sequence here, and node outcomes elsewhere.
    def core(history: WorkflowHistory) -> list[str]:
        return [name for name in _commands(history) if name != "record_plan_step"]

    assert core(script.history) == core(_frozen_history())
