"""Online sampling (ADR-017 decision 3), on its own queue.

`finish_run` closes the run; this module is where a real run is sampled into the
MLflow dataset, so a slow detector or MLflow spends the sampler's timeout instead
of the run's completion budget (#247). Every loss is visible: a drawn run that
cannot be exported leaves `eval.sample status=skipped` with a bounded reason.
"""

from __future__ import annotations

import json
import os
from typing import Any, Final

from temporalio import activity

from citadel import dlp, metrics
from citadel.audit import AuditLedger
from citadel.db import tenant_connection
from citadel.evals import baseline
from citadel.evals import online as eval_online
from citadel.evals.recorder import export_run
from citadel.workflows.types import MAX_ATTEMPTS, EvalSample

DLP_URL: Final = os.environ.get("CITADEL_DLP_URL", "http://presidio:3000")
DETAIL_LIMIT: Final = 300


def _record_gate(text: str) -> tuple[str, dict[str, Any]]:
    """The `record` DLP surface, as the eval export uses it."""
    return dlp.gate(text, surface="record", analyzer_url=DLP_URL)


def _sample_counts(*, dsn: str, tenant_id: str, day: str) -> tuple[int, list[tuple[Any, ...]]]:
    """How many rows this tenant already has today, and enough history to compare.

    The dataset id and the accepted row both live on `eval.sample` events. A bounded
    history is enough: the comparison only reads rows with this dataset, pack and judge.
    """
    with tenant_connection(dsn, tenant_id) as conn:
        taken = conn.execute(
            "SELECT count(*) FROM audit_events WHERE tenant_id = %s"
            " AND event_type = 'eval.sample' AND payload->>'day' = %s",
            (tenant_id, day),
        ).fetchone()
        rows = conn.execute(
            "SELECT seq, payload FROM audit_events WHERE tenant_id = %s"
            " AND event_type = 'eval.sample' ORDER BY seq DESC LIMIT 100",
            (tenant_id,),
        ).fetchall()
    return (int(taken[0]) if taken else 0), list(rows)


def _previous_rows(rows: list[tuple[Any, ...]]) -> list[baseline.Row]:
    """The sampled runs this tenant already has, as rows the same gate can compare."""
    bodies = [
        payload if isinstance(payload, dict) else json.loads(str(payload)) for _, payload in rows
    ]
    return [
        baseline.row_from(body["key"], body["scores"], recorded=str(body.get("day", "unknown")))
        for body in bodies
        if isinstance(body, dict)
        and isinstance(body.get("key"), dict)
        and isinstance(body.get("scores"), dict)
    ]


def _score_payload(current: baseline.Row) -> dict[str, dict[str, object]]:
    return {
        name: {"passed": score.passed, "total": score.total, "gating": score.gating}
        for name, score in current.scores.items()
    }


def _sample_payload(
    *,
    sample: EvalSample,
    day: str,
    outcome: tuple[dict[str, Any], eval_online.Endpoint],
    grades: list[Any],
    rows: list[tuple[Any, ...]],
) -> dict[str, Any]:
    """What was exported, what it scored, and the diff the next sample reads back."""
    record, endpoint = outcome
    current = eval_online.row_for(record, grades=grades)
    previous = _previous_rows(rows)
    accepted = baseline.comparable(current.key, previous)
    return {
        "run_id": sample.run_id,
        "day": day,
        "dataset_id": endpoint.dataset_id,
        "events": len(record["outputs"]["trajectory"]),
        "failed_graders": [item.grader for item in grades if not item.passed],
        "key": current.key.as_dict(),
        "scores": _score_payload(current),
        "compared_with": accepted.key.as_dict() if accepted is not None else None,
        "regressions": baseline.compare(current.scores, accepted) if accepted is not None else [],
        "report": eval_online.report(current, previous),
    }


def _sample_meta(events: list[dict[str, Any]]) -> eval_online.Meta:
    """The run's own metadata, plus the schema version and judge this export claims."""
    start = next((event for event in events if event.get("type") == "run.start"), {})
    # A routed run names its model after submit: the tier decision is the only
    # event that says what actually answered, so the key is comparable.
    routed = next((event for event in events if event.get("type") == "routing.model_decision"), {})
    judge = [item.strip() for item in os.environ.get("CITADEL_EVAL_JUDGE", "").split(",")]
    return eval_online.Meta(
        model_alias=str(start.get("model_alias") or routed.get("model", "")),
        prompt_pack_version=str(start.get("prompt_pack_version", "")),
        dataset_version=int(os.environ.get("CITADEL_EVAL_DATASET_VERSION", "1")),
        judge=tuple(item for item in judge if item),
    )


def _ledger_sample(
    *, sample: EvalSample, dsn: str, policy: eval_online.Policy, taken: int
) -> eval_online.Sample:
    """The run as the exporter sees it: the ledger's trajectory, and its metadata."""
    events = export_run(dsn=dsn, tenant_id=sample.tenant_id, run_id=sample.run_id)
    return eval_online.Sample(
        events=events,
        tenant_id=sample.tenant_id,
        run_id=sample.run_id,
        meta=_sample_meta(events),
        policy=policy,
        taken=taken,
    )


def _sample_endpoint(*, rows: list[tuple[Any, ...]], tracking: str) -> eval_online.Endpoint:
    """Where the row goes: the id the last sample recorded, or a fresh dataset."""
    return eval_online.Endpoint(
        tracking_uri=tracking,
        experiment_id=os.environ.get("MLFLOW_EXPERIMENT_ID", "1"),
        dataset_id=eval_online.dataset_id_from(rows),
    )


def _audit_sample(
    *,
    sample: EvalSample,
    day: str,
    outcome: tuple[dict[str, Any], eval_online.Endpoint],
    rows: list[tuple[Any, ...]],
    audit: AuditLedger,
) -> None:
    """The sampler's own ledger row: what was exported, what it scored, and the diff.

    The scores and the row they were compared with are kept here so the next sample can
    compare against them. That is the online counterpart of `evals/baseline.json`: same
    key, same comparison, and the diff a reviewer reads is in the audit trail.
    """
    record = outcome[0]
    grades = eval_online.replay(record)
    audit.append(
        tenant_id=sample.tenant_id,
        event_type="eval.sample",
        actor_type="agent",
        actor_id="evals",
        payload=_sample_payload(
            sample=sample, day=day, outcome=outcome, grades=grades, rows=rows
        ),
    )


def _last_attempt() -> bool:
    """True when Temporal will not retry; a direct call counts as the last try."""
    try:
        current = activity.info()
    except RuntimeError:
        return True
    return current.attempt >= MAX_ATTEMPTS


def _skip_reason(exc: Exception) -> str:
    """One of four bounded reasons: two deterministic, two worth retrying."""
    if isinstance(exc, eval_online.SampleRefused):
        return "trajectory_invalid"
    if isinstance(exc, dlp.DlpBlocked):
        return "dlp_blocked"
    if isinstance(exc, dlp.DlpUnavailable):
        return "dlp_unavailable"
    return "mlflow_unavailable"


def _retryable(exc: Exception) -> bool:
    return isinstance(exc, (dlp.DlpUnavailable, eval_online.DatasetError, OSError, ValueError))


def _eval_policy() -> tuple[eval_online.Policy, str] | None:
    """The sampler's policy and tracking URI, or None when it is switched off."""
    policy = eval_online.policy_from_env()
    tracking = os.environ.get("MLFLOW_TRACKING_URI", "").rstrip("/")
    if policy.rate <= 0 or not tracking:
        metrics.eval_sample("disabled")
        return None
    return policy, tracking


class EvalActivities:
    """ADR-017 decision 3, on its own queue: the run never waits for grading.

    `finish_run` closes the run; sampling happens here, so a slow detector or MLflow
    spends the sampler's timeout instead of the run's completion budget, and a retry
    can no longer find `run.end` already written and quietly skip the sample.
    """

    def __init__(self, *, dsn: str, audit: AuditLedger) -> None:
        self._dsn = dsn
        self._audit = audit

    @activity.defn
    def sample_run(self, sample: EvalSample) -> str:
        """One finished run, offered to the dataset. Returns a bounded outcome."""
        setup = _eval_policy()
        if setup is None:
            return "disabled"
        policy, tracking = setup
        if self._recorded(sample):
            return "recorded"
        return self._export(sample, policy=policy, tracking=tracking)

    def _export(self, sample: EvalSample, *, policy: eval_online.Policy, tracking: str) -> str:
        taken, rows = _sample_counts(dsn=self._dsn, tenant_id=sample.tenant_id, day=policy.day)
        if not policy.admits(run_id=sample.run_id, tenant_id=sample.tenant_id, taken=taken):
            # The cap or the draw, not a failure: no row was promised.
            metrics.eval_sample("not_drawn")
            return "not_drawn"
        try:
            outcome = self._offer(
                sample, policy=policy, tracking=tracking, taken=taken, rows=rows
            )
        except (eval_online.SampleRefused, dlp.DlpBlocked, dlp.DlpUnavailable,
                eval_online.DatasetError, OSError, ValueError) as exc:
            if _retryable(exc) and not _last_attempt():
                raise
            return self._skip(
                sample, day=policy.day, reason=_skip_reason(exc), detail=str(exc)
            )
        if outcome is None:  # pragma: no cover - `admits` was checked above
            metrics.eval_sample("not_drawn")
            return "not_drawn"
        self._record(sample, day=policy.day, outcome=outcome, rows=rows)
        return "recorded"

    def _offer(
        self,
        sample: EvalSample,
        *,
        policy: eval_online.Policy,
        tracking: str,
        taken: int,
        rows: list[tuple[Any, ...]],
    ) -> tuple[dict[str, Any], eval_online.Endpoint] | None:
        return eval_online.offer(
            _ledger_sample(sample=sample, dsn=self._dsn, policy=policy, taken=taken),
            endpoint=_sample_endpoint(rows=rows, tracking=tracking),
            gate=_record_gate,
        )

    def _record(
        self,
        sample: EvalSample,
        *,
        day: str,
        outcome: tuple[dict[str, Any], eval_online.Endpoint],
        rows: list[tuple[Any, ...]],
    ) -> None:
        _audit_sample(sample=sample, day=day, outcome=outcome, rows=rows, audit=self._audit)
        metrics.eval_sample("recorded")

    def _recorded(self, sample: EvalSample) -> bool:
        """One accepted row per run: a retry must not grade the same run twice."""
        with tenant_connection(self._dsn, sample.tenant_id) as conn:
            row = conn.execute(
                "SELECT 1 FROM audit_events WHERE tenant_id = %s"
                " AND event_type = 'eval.sample' AND payload->>'run_id' = %s"
                " AND payload->>'status' IS DISTINCT FROM 'skipped' LIMIT 1",
                (sample.tenant_id, sample.run_id),
            ).fetchone()
        return row is not None

    def _skip(
        self,
        sample: EvalSample,
        *,
        day: str,
        reason: str,
        detail: str,
    ) -> str:
        self._audit.append(
            tenant_id=sample.tenant_id,
            event_type="eval.sample",
            actor_type="agent",
            actor_id="evals",
            payload={
                "run_id": sample.run_id,
                "day": day,
                "status": "skipped",
                "reason": reason,
                "detail": detail[:DETAIL_LIMIT],
            },
        )
        metrics.eval_sample("skipped")
        return "skipped"
