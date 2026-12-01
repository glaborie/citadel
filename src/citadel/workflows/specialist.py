"""Specialist child workflows: authorise, gate T1, then execute exactly once."""

from __future__ import annotations

from dataclasses import replace
from datetime import timedelta

from temporalio import workflow
from temporalio.common import RetryPolicy
from temporalio.exceptions import ActivityError

from citadel.contracts import APPROVE_SIGNAL, SPECIALIST_WORKFLOW
from citadel.workflows.types import (
    MAX_ATTEMPTS,
    ApprovalDecision,
    PolicyOutcome,
    ToolCall,
    ToolResult,
)


@workflow.defn(name=SPECIALIST_WORKFLOW)
class SpecialistWorkflow:
    def __init__(self) -> None:
        self._approval: ApprovalDecision | None = None

    @workflow.signal(name=APPROVE_SIGNAL)
    def approve(self, decision: ApprovalDecision) -> None:
        self._approval = decision

    @workflow.run
    async def run(self, call: ToolCall) -> ToolResult:
        # Its own runtime id is the one the approval row must record: the
        # orchestrator's step-scoped id never has to be reconstructed by hand.
        call = replace(call, workflow_id=workflow.info().workflow_id)
        outcome: PolicyOutcome = await workflow.execute_activity(
            "authorize_tool",
            call,
            result_type=PolicyOutcome,
            start_to_close_timeout=timedelta(seconds=30),
            retry_policy=RetryPolicy(maximum_attempts=2),
        )

        if outcome.outcome == "deny":
            return ToolResult(
                status="denied",
                tool=call.tool,
                rule_id=outcome.rule_id,
                detail=outcome.reason,
            )

        if outcome.outcome == "requires_approval":
            try:
                # The deadline is this call's input, recorded in the history, so
                # a worker restart cannot replay the wait with another number (#245).
                await workflow.wait_condition(
                    lambda: self._approval is not None,
                    timeout=timedelta(seconds=call.approval_ttl_seconds),
                )
            except TimeoutError:
                # Whoever reads the console may be nobody, so the row is closed
                # here rather than by a GET that happens to run (#245).
                await workflow.execute_activity(
                    "expire_approval",
                    call,
                    start_to_close_timeout=timedelta(seconds=30),
                    retry_policy=RetryPolicy(maximum_attempts=MAX_ATTEMPTS),
                )
                # TTL expiry is an automatic deny, never an implicit approval.
                return ToolResult(
                    status="denied",
                    tool=call.tool,
                    rule_id="approval.expired",
                    detail="no decision before the approval TTL elapsed",
                )
            assert self._approval is not None
            if not self._approval.approved:
                return ToolResult(
                    status="denied",
                    tool=call.tool,
                    rule_id="approval.denied",
                    detail=self._approval.reason,
                )
            # Only a signed approval may reach a writer.
            call = ToolCall(
                run_id=call.run_id,
                tenant_id=call.tenant_id,
                user_id=call.user_id,
                agent_id=call.agent_id,
                tool=call.tool,
                arguments=call.arguments,
                content_flags=call.content_flags,
                approval_ref=self._approval.approval_ref,
                run_token=call.run_token,
                approval_ttl_seconds=call.approval_ttl_seconds,
            )

        # Retries exhausted: report a structured failure rather than letting the
        # child workflow die without a result the run can record.
        try:
            result: ToolResult = await workflow.execute_activity(
                "execute_tool",
                call,
                result_type=ToolResult,
                start_to_close_timeout=timedelta(minutes=2),
                retry_policy=RetryPolicy(maximum_attempts=MAX_ATTEMPTS),
            )
            return result
        except ActivityError as exc:
            return ToolResult(
                status="failed",
                tool=call.tool,
                rule_id="tool.no_result",
                detail=f"{call.tool} produced no result after {MAX_ATTEMPTS} attempts: {exc}",
            )
