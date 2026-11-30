"""A sandbox-safe stand-in for the detached sampler, used by workflow tests.

Temporal imports the module a workflow class is defined in *inside* its sandbox, so
a stub defined in a test module would drag that module's imports (pytest, the DLP
stack, the activities module) into a context that forbids them. This module imports
only Temporal and the workflow types, and records what it was given.
"""

from __future__ import annotations

from temporalio import workflow

from citadel.workflows.types import EvalSample


@workflow.defn(name="EvalSampleWorkflow")
class StubEvalSampleWorkflow:
    @workflow.run
    async def run(self, sample: EvalSample) -> str:
        return "stubbed"
