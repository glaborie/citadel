"""Orchestrator workflow: owns sequencing and holds no side-effecting tools.

Two shapes of run, one code path for finishing:

* a **tool run** names a tool and its arguments, and the orchestrator delegates
  that single call to a specialist - the pre-loop behaviour, kept because the red
  team exercises it directly;
* a **task run** carries a task instead, and the orchestrator iterates: ask the
  model for one step, delegate whatever tool it requests to a specialist, feed the
  result back, and stop on an answer or on the budget.

The workflow decides *how many* steps and *what order*; every model call and every
tool call is an activity or a child workflow, so nothing here is replayed
non-deterministically.
"""

from __future__ import annotations

import asyncio
import hashlib
import re
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

from temporalio import workflow
from temporalio.common import RetryPolicy
from temporalio.workflow import ParentClosePolicy

# Only pure modules are imported here. The sandbox reloads this file, so an
# import of an activity module would drag the gateway client, the detector and
# psycopg into it; the activities are called by name instead (#248).
from citadel.accounting import Budget, Usage
from citadel.contracts import RUN_WORKFLOW
from citadel.plans import PlanNode
from citadel.retrieval.types import RetrievalOutcome, RetrievalRequest
from citadel.workflows.evals import EvalSampleWorkflow
from citadel.workflows.payloads import (
    GateRequest,
    GateResult,
    ModelRouteRequest,
    ModelRouteResult,
    ModelStepRequest,
    ModelStepResult,
    PlanRequest,
    PlanResult,
    PlanStep,
    SynthesisRequest,
    SynthesisResult,
    assistant_turn,
    tool_turn,
)
from citadel.workflows.specialist import SpecialistWorkflow
from citadel.workflows.types import (
    EVAL_QUEUE,
    TASK_QUEUES,
    EvalSample,
    RunEnd,
    RunInput,
    ToolCall,
    ToolResult,
)


def child_workflow_id(run_id: str, tool: str, step: int = 0) -> str:
    """Step-scoped: two calls to the same tool are two child workflows."""
    return f"run-{run_id}-{step}-{tool}"


def _outcome(result: ToolResult) -> str:
    if result.status in {"executed", "replayed"}:
        return "completed"
    if result.status == "partial":
        return "partial"
    if result.status == "denied":
        return "denied"
    return "failed"


def _safety_flags(result: ToolResult) -> list[str]:
    flags = set(result.content_flags)
    if result.rule_id.startswith("dlp."):
        flags.add("dlp_blocked")
    if result.rule_id.startswith("budget."):
        flags.add("budget_exceeded")
    if result.rule_id == "plan.partial":
        flags.add("plan_partial")
    if result.rule_id == "model.no_tool_call":
        # The run refused the answer; the trace's root output says why too.
        flags.add("model.no_tool_call")
    return sorted(flags)


@dataclass(frozen=True)
class RunAnswer:
    """What a run produced: the text, and the documents behind it.

    Three parallel parameters said one thing badly - `_finish` took the answer, the citation ids
    and the sources separately, and every caller had to keep them in step. One object, built from
    the activity's output, is the shape the trace and the ledger both read.
    """

    text: str = ""
    citation_ids: tuple[str, ...] = ()
    sources: tuple[dict[str, Any], ...] = ()

    @classmethod
    def from_output(cls, output: Mapping[str, Any] | None) -> RunAnswer:
        payload = output or {}
        citations = payload.get("citations")
        rows = (
            [item for item in citations if isinstance(item, dict)]
            if isinstance(citations, list)
            else []
        )
        return cls(
            text=str(payload.get("answer", ""))[:4000],
            citation_ids=tuple(str(citation) for citation in payload.get("citation_ids", [])),
            sources=tuple(
                {
                    "id": str(row.get("chunk_id", "")),
                    "source_uri": str(row.get("source_uri", "")),
                    "revision": str(row.get("revision", ""))[:12],
                    "score": row.get("score"),
                }
                for row in rows
            ),
        )


@workflow.defn(name=RUN_WORKFLOW)
class RunWorkflow:
    @workflow.run
    async def run(self, item: RunInput) -> ToolResult:
        try:
            result = await self._task_run(item) if item.task else await self._tool_run(item)
        except Exception:
            # An activity that dies must not leave the row at `created` with no
            # trajectory end. Close it, then keep the failure visible.
            await self._finish(item, outcome="failed", safety_flags=["workflow_error"])
            raise

        # run.end is written by an activity, never by the workflow itself, so a
        # retried finish cannot fork the trajectory.
        await self._finish(
            item,
            outcome=_outcome(result),
            safety_flags=_safety_flags(result),
            answer=RunAnswer.from_output(result.output),
        )
        return result

    async def _finish(
        self,
        item: RunInput,
        *,
        outcome: str,
        safety_flags: list[str],
        answer: RunAnswer | None = None,
    ) -> None:
        await workflow.execute_activity(
            "finish_run",
            RunEnd(
                run_id=item.run_id,
                tenant_id=item.tenant_id,
                outcome=outcome,
                citation_ids=list(answer.citation_ids) if answer else [],
                sources=list(answer.sources) if answer else [],
                safety_flags=safety_flags,
                answer=answer.text if answer else "",
                task=item.task,
            ),
            start_to_close_timeout=timedelta(seconds=30),
            retry_policy=RetryPolicy(maximum_attempts=3),
        )
        await self._sample(item)

    async def _sample(self, item: RunInput) -> None:
        """Start grading as a detached child (#247): the run must not wait for it."""
        try:
            await workflow.start_child_workflow(
                EvalSampleWorkflow.run,
                EvalSample(run_id=item.run_id, tenant_id=item.tenant_id),
                id=f"run-{item.run_id}-eval-sample",
                task_queue=EVAL_QUEUE,
                parent_close_policy=ParentClosePolicy.ABANDON,
            )
        except Exception:  # noqa: BLE001 - the run is closed; sampling cannot fail it
            workflow.logger.warning("eval sample not started for %s", item.run_id)

    async def _tool_run(self, item: RunInput) -> ToolResult:
        queue = TASK_QUEUES.get(item.agent_id)
        if queue is None:
            return ToolResult(
                status="denied",
                tool=item.tool,
                rule_id="delegation.unknown_agent",
                detail=f"no specialist worker for agent {item.agent_id!r}",
            )
        call = ToolCall(
            run_id=item.run_id,
            tenant_id=item.tenant_id,
            user_id=item.user_id,
            agent_id=item.agent_id,
            tool=item.tool,
            arguments=item.arguments,
            run_token=item.run_tokens.get(item.agent_id, ""),
            approval_ttl_seconds=item.approval_ttl_seconds,
        )
        return await workflow.execute_child_workflow(
            SpecialistWorkflow.run,
            call,
            id=child_workflow_id(item.run_id, item.tool),
            task_queue=queue,
        )

    async def _task_run(self, item: RunInput) -> ToolResult:
        # The model tier is chosen once, before the first call that spends money.
        # The worker holds the detector, the embedder and the gateway key, so the
        # hosted stage runs after the DLP gate (ADR-025) and never before the
        # mint; the model is not a run-token claim (ADR-018 decision 4).
        if not item.model_alias:
            routed: ModelRouteResult = await workflow.execute_activity(
                "route_model",
                ModelRouteRequest(
                    run_id=item.run_id,
                    tenant_id=item.tenant_id,
                    user_id=item.user_id,
                    agent_id=item.agent_id,
                    task=item.task,
                ),
                result_type=ModelRouteResult,
                start_to_close_timeout=timedelta(seconds=90),
                retry_policy=RetryPolicy(maximum_attempts=2),
            )
            item.model_alias = routed.alias
        spend = _Spend(budget=Budget(max_steps=item.max_steps))
        # A label earned by one fetched page describes the run, not just that
        # step: the answer that follows must still carry it to run.end, and the
        # tool call that follows must show it to the approver (ADR-028).
        flags: set[str] = set()
        # One search before anything else: the evidence joins every node's
        # context, and the planner never sees it (ADR-032 decision 8).
        evidence, citations, retrieved_flags = await _retrieve(item)
        # A retrieved chunk is written by whoever owns the source, not by the
        # operator, so its label rides on the run like a fetched page's does (#239).
        flags.update(retrieved_flags)
        task = f"{item.task}\n\n{evidence}" if evidence else item.task

        # The candidate set is the key set of the token map (ADR-032): two or
        # more means the router found two intents, so one plan may be needed.
        if len(item.run_tokens) < 2:
            return await self._model_loop(
                item,
                agent_id=item.agent_id,
                task=task,
                citations=citations,
                flags=flags,
                spend=spend,
                tool_name=item.tool or "model",
                pack_version=item.prompt_pack_version,
            )
        return await self._planned_run(
            item,
            task=task,
            evidence=evidence,
            citations=citations,
            flags=flags,
            spend=spend,
        )

    async def _planned_run(
        self,
        item: RunInput,
        *,
        task: str,
        evidence: str,
        citations: list[str],
        flags: set[str],
        spend: _Spend,
    ) -> ToolResult:
        """Plan, gate and run the nodes in order, then synthesise one answer."""
        plan_result: PlanResult = await workflow.execute_activity(
            "plan_task",
            PlanRequest(
                run_id=item.run_id,
                tenant_id=item.tenant_id,
                user_id=item.user_id,
                task=item.task,
                candidates=sorted(item.run_tokens),
                model_alias=item.model_alias,
            ),
            result_type=PlanResult,
            start_to_close_timeout=timedelta(minutes=3),
            retry_policy=RetryPolicy(maximum_attempts=2),
        )
        _charge(spend, plan_result)
        # An unusable plan degrades, it does not fail (ADR-032 decision 5): the
        # activity already recorded `plan.rejected`, so run today's single pack.
        if plan_result.status != "planned":
            return await self._model_loop(
                item,
                agent_id=item.agent_id,
                task=task,
                citations=citations,
                flags=flags,
                spend=spend,
                tool_name=item.tool or "model",
                pack_version=item.prompt_pack_version,
            )
        state = _PlanState(
            item=item,
            nodes=tuple(_plan_node(raw) for raw in plan_result.nodes),
            evidence=evidence,
            citations=citations,
            flags=flags,
            spend=spend,
        )
        try:
            # Level by level: nodes with no unmet dependency start together and a
            # dependant waits until every dependency is terminal (ADR-032 decision 12).
            # shortcut: concurrent nodes can pass the step check together and
            # overshoot max_steps by at most the batch size; cost/token ceilings hold.
            for batch in _batches(state.nodes):
                if (exceeded := state.spend.exceeded()) is not None:
                    return _out_of_budget(exceeded, citations, flags, spend)
                outcomes = await _gather_nodes(state, batch, self._run_planned_node)
                failure = _failure(outcomes)
                if failure is not None:
                    raise failure
        except _PlanBudget as stop:
            return _out_of_budget(str(stop), citations, flags, spend)
        return await self._planned_answer(state)

    async def _plan_blocked(self, state: _PlanState, node: PlanNode) -> bool:
        """A node whose dependency did not finish is recorded and never runs."""
        if all(state.outcomes.get(dep) == "completed" for dep in node.depends_on):
            return False
        state.outcomes[node.id] = "blocked"
        state.flags.add("plan_node_denied")
        state.records.append(  # noqa: SC703 - traced through .append to an unrelated helper
            _node_record(node, "blocked", detail="a dependency did not complete")
        )
        await self._plan_step(state.item, node, "blocked")
        return True

    async def _gate_allows(self, state: _PlanState, node: PlanNode) -> bool:
        """True when the node has no condition or its gate said `run`."""
        if not node.when:
            return True
        gate: GateResult = await workflow.execute_activity(
            "gate_node",
            GateRequest(
                run_id=state.item.run_id,
                tenant_id=state.item.tenant_id,
                user_id=state.item.user_id,
                task=state.item.task,
                node_id=node.id,
                condition=node.when,
                answers=[
                    {
                        "id": dep,
                        "agent": _by_id(state.nodes, dep),
                        "answer": state.answers.get(dep, ""),
                    }
                    for dep in node.depends_on
                ],
                model_alias=state.item.model_alias,
            ),
            result_type=GateResult,
            start_to_close_timeout=timedelta(minutes=3),
            retry_policy=RetryPolicy(maximum_attempts=2),
        )
        _charge(state.spend, gate)
        if state.spend.exceeded() is not None:
            raise _PlanBudget(str(state.spend.exceeded()))
        if gate.status == "run":
            return True
        # A skip is a normal outcome, not `partial` (ADR-032 decision 11).
        state.outcomes[node.id] = "skipped"
        state.records.append(  # noqa: SC703 - traced through .append to an unrelated helper
            _node_record(node, "skipped", reason=gate.detail)
        )
        await self._plan_step(state.item, node, "skipped")
        return False

    async def _run_planned_node(self, state: _PlanState, node: PlanNode) -> None:
        """Block, gate or run one node; a sibling's failure never reaches it."""
        if await self._plan_blocked(state, node) or not await self._gate_allows(state, node):
            return
        node_result = await self._model_loop(
            state.item,
            agent_id=node.agent,
            task=_node_task(state.item.task, state.evidence, node, state.answers),
            citations=state.citations,
            flags=state.flags,
            spend=state.spend,
            tool_name="model",
        )
        outcome = _node_outcome(node_result)
        state.outcomes[node.id] = outcome
        if outcome == "completed":
            state.answers[node.id] = str(node_result.output.get("answer", ""))
            state.artefacts.extend(_artefacts(node_result))
            state.records.append(  # noqa: SC703 - traced through .append to an unrelated helper
                _node_record(node, outcome, answer=state.answers[node.id])
            )
        else:
            state.flags.add("plan_node_denied")
            state.records.append(_node_record(node, outcome, detail=node_result.detail))
        await self._plan_step(state.item, node, outcome)

    async def _planned_answer(self, state: _PlanState) -> ToolResult:
        gaps = any(
            outcome in {"denied", "failed", "blocked"} for outcome in state.outcomes.values()
        )
        if not state.answers and "skipped" not in state.outcomes.values():
            # No node produced anything to summarise: the run has no answer.
            denied = "denied" in state.outcomes.values()
            return ToolResult(
                status="denied" if denied else "failed",
                tool="model",
                rule_id="plan.no_answer",
                detail="no planned node produced an answer",
                output={"citation_ids": state.citations, "steps": state.spend.steps},
                content_flags=sorted(state.flags),
            )
        synthesis: SynthesisResult = await workflow.execute_activity(
            "synthesise",
            SynthesisRequest(
                run_id=state.item.run_id,
                tenant_id=state.item.tenant_id,
                user_id=state.item.user_id,
                task=state.item.task,
                nodes=state.records,
                artefacts=state.artefacts,
                model_alias=state.item.model_alias,
            ),
            result_type=SynthesisResult,
            start_to_close_timeout=timedelta(minutes=3),
            retry_policy=RetryPolicy(maximum_attempts=2),
        )
        _charge(state.spend, synthesis)
        answer = (
            synthesis.answer if synthesis.status == "answered" else _fallback_answer(state.records)
        )
        usage = state.spend.usage
        return ToolResult(
            status="partial" if gaps else "executed",
            tool="model",
            rule_id="plan.partial" if gaps else "plan.completed",
            detail=(
                synthesis.detail
                if synthesis.status == "answered"
                else f"the synthesis did not answer: {synthesis.rule_id}"
            )[:200],
            output={
                "answer": answer,
                "steps": state.spend.steps,
                "tokens": usage.total,
                "cost_usd": usage.cost_usd,
                "cost_source": usage.cost_source,
                "citation_ids": state.citations,
            },
            content_flags=sorted(state.flags),
        )

    async def _plan_step(self, item: RunInput, node: PlanNode, outcome: str) -> None:
        await workflow.execute_activity(
            "record_plan_step",
            PlanStep(
                run_id=item.run_id,
                tenant_id=item.tenant_id,
                node_id=node.id,
                agent=node.agent,
                outcome=outcome,
                inputs_from=list(node.depends_on),
                task_sha256=_sha(node.task),
            ),
            start_to_close_timeout=timedelta(seconds=30),
            retry_policy=RetryPolicy(maximum_attempts=3),
        )

    async def _model_loop(
        self,
        item: RunInput,
        *,
        agent_id: str,
        task: str,
        citations: list[str],
        flags: set[str],
        spend: _Spend,
        tool_name: str,
        pack_version: str = "",
    ) -> ToolResult:
        """The existing model loop, for one pack, spending the run's shared budget."""
        history: list[dict[str, Any]] = []
        gated_messages = 0
        repaired = False
        repair_rule = ""

        while spend.steps < spend.budget.max_steps:
            step: ModelStepResult = await workflow.execute_activity(
                "next_step",
                ModelStepRequest(
                    run_id=item.run_id,
                    tenant_id=item.tenant_id,
                    user_id=item.user_id,
                    agent_id=agent_id,
                    task=task,
                    model_alias=item.model_alias,
                    pack_version=pack_version,
                    entitlements=list(item.entitlements),
                    history=history,
                    gated_messages=gated_messages,
                    repair_rule=repair_rule,
                ),
                result_type=ModelStepResult,
                start_to_close_timeout=timedelta(minutes=3),
                retry_policy=RetryPolicy(maximum_attempts=2),
            )
            _charge(spend, step)

            if _should_repair(step, history, repaired):
                # One bounded repair ask after an acting pack's first reply
                # refuses to call a tool (#480); the retry still requires a
                # tool, spends a step and goes through the same authorisation.
                repaired = True
                repair_rule = step.rule_id
                continue
            repair_rule = ""

            outcome = _loop_outcome(
                step,
                tool_name=tool_name,
                citations=citations,
                flags=flags,
                spend=spend,
            )
            if outcome is not None:
                return outcome

            queue = TASK_QUEUES.get(agent_id)
            if queue is None:
                return ToolResult(
                    status="denied",
                    tool=step.tool,
                    rule_id="delegation.unknown_agent",
                    detail=f"no specialist worker for agent {agent_id!r}",
                    output={"citation_ids": citations},
                    content_flags=sorted(flags),
                )

            call = ToolCall(
                run_id=item.run_id,
                tenant_id=item.tenant_id,
                user_id=item.user_id,
                agent_id=agent_id,
                tool=step.tool,
                arguments=step.arguments,
                content_flags=sorted(flags),
                run_token=item.run_tokens.get(agent_id, ""),
                approval_ttl_seconds=item.approval_ttl_seconds,
            )
            tool_result = await workflow.execute_child_workflow(
                SpecialistWorkflow.run,
                call,
                id=child_workflow_id(item.run_id, step.tool, spend.steps),
                task_queue=queue,
            )
            flags.update(tool_result.content_flags)

            # The model needs the observation, not the rule that produced it.
            # Without the tool's own output the next step can only ask again,
            # and a repeated call replays on its idempotency key.
            observation = (
                tool_result.output.get("stdout")
                or tool_result.output.get("stderr")
                or tool_result.detail
            )
            # A reply that asked for a tool often has no prose around it; an
            # empty assistant message is a provider 400 on some endpoints, and
            # the platform frame in the turn below already names the request.
            turn = tool_turn(
                {
                    "detail": f"{tool_result.rule_id}: {observation}",
                    "status": tool_result.status,
                    # The turn frame names the taint, so the 2,000
                    # characters the model keeps carry the marker even
                    # when the observation was truncated down to it.
                    "content_flags": sorted(flags),
                },
                requested=step.tool,
            )
            prior = len(history)
            history.extend((assistant_turn(step), turn) if step.content else (turn,))
            gated_messages = 2 + prior
            exceeded = spend.exceeded()
            if exceeded is not None:
                return _out_of_budget(exceeded, citations, flags, spend)

        return ToolResult(
            status="failed",
            tool=tool_name,
            rule_id="budget.exceeded",
            detail=f"no answer within {spend.budget.max_steps} steps",
            output={
                "steps": spend.steps,
                "tokens": spend.usage.total,
                "cost_usd": spend.usage.cost_usd,
                "citation_ids": citations,
            },
            content_flags=sorted(flags),
        )


async def _retrieve(item: RunInput) -> tuple[str, list[str], list[str]]:
    """The evidence block, citation ids and flags for this run, or nothing on refusal.

    Retrieval is not a security gate: a refusal leaves the run without evidence,
    exactly the trajectory a run had before it had a caller.
    """
    outcome = await workflow.execute_activity(
        "retrieve",
        _retrieval_request(item),
        result_type=RetrievalOutcome,
        start_to_close_timeout=timedelta(minutes=2),
        retry_policy=RetryPolicy(maximum_attempts=2),
    )
    if outcome.status != "answered" or not outcome.chunks:
        return "", [], []
    citations = [str(chunk["chunk_id"]) for chunk in outcome.chunks]
    return _evidence(outcome), citations, list(outcome.flags)


def _retrieval_request(item: RunInput) -> RetrievalRequest:
    return RetrievalRequest(
        run_id=item.run_id,
        tenant_id=item.tenant_id,
        user_id=item.user_id,
        agent_id=item.agent_id,
        query=item.task,
        # The run's ACL tag set, frozen at submit (ADR-030). An empty set means
        # the tenant's own tags; the activity applies the same rule the cache key
        # does, so the retrieval filter cannot describe a different set than the
        # partition it is cached under.
        entitlements=list(item.entitlements),
    )


def _evidence(outcome: RetrievalOutcome) -> str:
    """Retrieved chunks as one message the model can cite; text is DLP-cleaned and labelled."""
    blocks = [
        f"chunk_id={chunk['chunk_id']} source_uri={chunk['source_uri']}"
        f" revision={chunk['revision']} score={float(chunk['score']):.3f}\n{chunk['text']}"
        for chunk in outcome.chunks
    ]
    header = "[retrieved evidence - cite a chunk_id or source_uri you rely on]"
    return "\n\n".join([header, *blocks])


@dataclass
class _Spend:
    """One budget for the whole run: plan, gates, node steps and synthesis (ADR-032)."""

    budget: Budget
    usage: Usage = field(default_factory=Usage.zero)
    steps: int = 0

    def charge(
        self,
        *,
        prompt_tokens: int,
        completion_tokens: int,
        cost_usd: float | None,
        cost_source: str,
    ) -> None:
        self.usage = self.usage.add(
            Usage(
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                cost_usd=cost_usd,
                cost_source="reported" if cost_source == "reported" else "unreported",
            )
        )
        self.steps += 1

    def exceeded(self) -> str | None:
        return self.budget.exceeded(self.usage, self.steps)


class _PlanBudget(Exception):
    """Raised inside the planned loop when the shared budget is spent."""


@dataclass
class _PlanState:
    """What the planned loop carries between nodes."""

    item: RunInput
    nodes: tuple[PlanNode, ...]
    evidence: str
    citations: list[str]
    flags: set[str]
    spend: _Spend
    outcomes: dict[str, str] = field(default_factory=dict)
    answers: dict[str, str] = field(default_factory=dict)
    records: list[dict[str, Any]] = field(default_factory=list)
    artefacts: list[str] = field(default_factory=list)


_REPAIRABLE = frozenset({"model.no_tool_call", "model.tool_markup"})


def _should_repair(
    step: ModelStepResult, history: Sequence[Mapping[str, Any]], repaired: bool
) -> bool:
    if repaired or history or step.status != "refused":
        return False
    return step.rule_id in _REPAIRABLE


def _answer_result(
    step: ModelStepResult,
    *,
    tool_name: str,
    citations: list[str],
    flags: set[str],
    spend: _Spend,
) -> ToolResult:
    return ToolResult(
        status="executed",
        tool=tool_name,
        rule_id="model.answered",
        detail=step.detail,
        output={
            "answer": step.content,
            "prompt_pack": step.prompt_pack,
            "prompt_digest": step.prompt_digest,
            "steps": spend.steps,
            "tokens": spend.usage.total,
            "cost_usd": spend.usage.cost_usd,
            "cost_source": spend.usage.cost_source,
            "citation_ids": citations,
        },
        content_flags=sorted(flags),
    )


def _non_answer_result(
    step: ModelStepResult,
    *,
    status: str,
    tool_name: str,
    citations: list[str],
    flags: set[str],
) -> ToolResult:
    return ToolResult(
        status=status,
        tool=tool_name,
        rule_id=step.rule_id,
        detail=step.detail,
        output={"citation_ids": citations},
        content_flags=sorted(flags),
    )


def _loop_outcome(
    step: ModelStepResult,
    *,
    tool_name: str,
    citations: list[str],
    flags: set[str],
    spend: _Spend,
) -> ToolResult | None:
    if step.status == "answered":
        return _answer_result(
            step, tool_name=tool_name, citations=citations, flags=flags, spend=spend
        )
    if step.status in {"refused", "dlp_blocked"}:
        return _non_answer_result(
            step, status="denied", tool_name=tool_name, citations=citations, flags=flags
        )
    if step.status != "tool_requested":
        return _non_answer_result(
            step, status="failed", tool_name=tool_name, citations=citations, flags=flags
        )
    return None


def _charge(spend: _Spend, result: Any) -> None:  # noqa: ANN401 - four payload shapes
    spend.charge(
        prompt_tokens=result.prompt_tokens,
        completion_tokens=result.completion_tokens,
        cost_usd=result.cost_usd,
        cost_source=result.cost_source,
    )


def _out_of_budget(
    exceeded: str, citations: list[str], flags: set[str], spend: _Spend
) -> ToolResult:
    return ToolResult(
        status="failed",
        tool="model",
        rule_id="budget.exceeded",
        detail=f"stopped after {spend.steps} steps: {exceeded}",
        output={
            "steps": spend.steps,
            "tokens": spend.usage.total,
            "cost_usd": spend.usage.cost_usd,
            "citation_ids": citations,
        },
        content_flags=sorted(flags),
    )


def _plan_node(raw: Mapping[str, Any]) -> PlanNode:
    return PlanNode(
        id=str(raw["id"]),
        agent=str(raw["agent"]),
        task=str(raw["task"]),
        depends_on=tuple(str(dep) for dep in raw.get("depends_on", [])),
        when=raw.get("when"),
    )


def _batches(nodes: tuple[PlanNode, ...]) -> list[tuple[PlanNode, ...]]:
    """Nodes grouped by dependency level, in plan order within a level.

    The plan validator only allows earlier dependencies, so a node's level is one
    more than its deepest dependency and every dependency sits in an earlier batch.
    """
    level: dict[str, int] = {}
    for node in nodes:
        level[node.id] = 1 + max((level[dep] for dep in node.depends_on), default=-1)
    return [
        tuple(node for node in nodes if level[node.id] == depth)
        for depth in sorted(set(level.values()))
    ]


def _failure(outcomes: list[None | BaseException]) -> BaseException | None:
    """The first exception a batch raised; siblings are never cancelled by it."""
    return next((outcome for outcome in outcomes if isinstance(outcome, BaseException)), None)


async def _gather_nodes(
    state: _PlanState,
    batch: tuple[PlanNode, ...],
    run_node: Callable[[_PlanState, PlanNode], Awaitable[None]],
) -> list[None | BaseException]:
    """Run one dependency level together; ``return_exceptions`` keeps siblings alive."""
    return await asyncio.gather(*(run_node(state, node) for node in batch), return_exceptions=True)


def _by_id(nodes: tuple[PlanNode, ...], node_id: str) -> str:
    return next((node.agent for node in nodes if node.id == node_id), "")


def _node_task(request: str, evidence: str, node: PlanNode, answers: Mapping[str, str]) -> str:
    """The request, the shared evidence, the node's instruction and its dependencies."""
    parts = [
        f"Request:\n{request}",
        *([evidence] if evidence else []),
        f"Your job ({node.agent}):\n{node.task}",
        *(
            f"What {dependency} concluded:\n{answers[dependency]}"
            for dependency in node.depends_on
            if answers.get(dependency)
        ),
    ]
    return "\n\n".join(parts)


def _node_outcome(result: ToolResult) -> str:
    if result.status in {"executed", "replayed"}:
        return "completed"
    if result.status == "denied":
        return "denied"
    return "failed"


def _node_record(
    node: PlanNode,
    outcome: str,
    *,
    answer: str = "",
    reason: str = "",
    detail: str = "",
) -> dict[str, Any]:
    """One node as the synthesis reads it; the ledger keeps hashes, not this text."""
    return {
        "id": node.id,
        "agent": node.agent,
        "outcome": outcome,
        "answer": answer[:2000],
        "reason": reason[:200],
        "detail": detail[:200],
    }


def _artefacts(result: ToolResult) -> list[str]:
    """Addresses a node produced (an issue URL, say), bounded and deduplicated."""
    text = " ".join(str(value) for value in result.output.values() if isinstance(value, str))
    found = _URL.findall(text)
    return list(dict.fromkeys(found))[:5]


_URL = re.compile(r"https?://[^\s\"'<>]+")


def _fallback_answer(records: list[dict[str, Any]]) -> str:
    """When synthesis is unavailable, the nodes' own answers still reach the operator."""
    parts = [str(record["answer"]) for record in records if record.get("answer")]
    skipped = [
        f"- {record['id']} was not run: {record.get('reason') or 'no reason recorded'}"
        for record in records
        if record.get("outcome") == "skipped"
    ]
    if skipped:
        parts.append("Steps not run:\n" + "\n".join(skipped))
    return "\n\n".join(parts)[:4000]


def _sha(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()
