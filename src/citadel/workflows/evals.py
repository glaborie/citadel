# smellcheck: disable-file SC306 -- a workflow definition is one run method by
# construction; inlining it into the orchestrator would hide the queue boundary.
"""Detached online sampling: a finished run's trajectory into the eval dataset.

ADR-017 decision 3 samples real runs; #247 moved that work off `finish_run`. The
orchestrator starts this child with `ParentClosePolicy.ABANDON`, so the run never
waits for the detector or MLflow and a slow sample cannot spend the run's 30 s
completion budget. It polls the `evals` queue, so it cannot occupy a
specialist's activity slots either.
"""

from __future__ import annotations

from datetime import timedelta

from temporalio import workflow
from temporalio.common import RetryPolicy

from citadel.contracts import EVAL_WORKFLOW
from citadel.workflows.types import MAX_ATTEMPTS, EvalSample


@workflow.defn(name=EVAL_WORKFLOW)
class EvalSampleWorkflow:
    @workflow.run
    async def run(self, sample: EvalSample) -> str:
        # By name: importing the activities module here would pull the detector
        # and Prometheus into the workflow sandbox (see `_retrieve`).
        outcome: str = await workflow.execute_activity(
            "sample_run",
            sample,
            result_type=str,
            start_to_close_timeout=timedelta(minutes=3),
            retry_policy=RetryPolicy(maximum_attempts=MAX_ATTEMPTS),
        )
        return outcome
