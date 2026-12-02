"""Role-scoped Temporal worker.

Each specialist polls its own task queue, so the docker worker never sees a
GitHub task. The heartbeat file is kept for the container healthcheck; it means
"worker loop is running", not "a workflow succeeded".
"""

from __future__ import annotations

import asyncio
import os
import signal
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from temporalio.client import Client
from temporalio.worker import Worker

from citadel import dlp, metrics, telemetry
from citadel.audit import AuditLedger
from citadel.env import secret
from citadel.policy import RelationChecker, RunStore
from citadel.policy.openfga import build_checker
from citadel.runs import PostgresRunStore
from citadel.workflows import (
    activities,
    eval_activities,
    evals,
    model_step,
    orchestrator,
    specialist,
)
from citadel.workflows.types import WORKER_QUEUES

HEARTBEAT = Path(tempfile.gettempdir()) / "citadel-heartbeat"
HEARTBEAT_INTERVAL = 5
MAX_WORKERS = 8
DEFAULT_METRICS_PORT: Final = 9100


def workflows_for(role: str) -> list[Any]:
    """The workflow definitions this role registers.

    Registration lives here, not in `citadel.workflows` (#248): importing that
    package used to pull every activity module, and the edge imported it for two
    names. Only the worker needs the definitions.
    """
    if role == "orchestrator":
        return [orchestrator.RunWorkflow]
    if role in ("docker", "github", "researcher"):
        return [specialist.SpecialistWorkflow]
    if role == "evals":
        return [evals.EvalSampleWorkflow]
    raise ValueError(f"unknown worker role {role!r}")


@dataclass(frozen=True)
class ToolSeams:
    """What a specialist's activities need: policy, the run store and two URLs.

    Grouped rather than passed as four more arguments (#248): a specialist either
    has both seams or is not a specialist at all, so they travel together.
    """

    checker: RelationChecker
    run_store: RunStore
    runner_url: str = ""
    operator_url: str = ""


def activities_for(role: str, *, dsn: str, seams: ToolSeams | None = None) -> list[Any]:
    """The activity implementations this role may run."""
    audit = AuditLedger(dsn)
    if role == "orchestrator":
        return _orchestrator_activities(dsn, audit)
    if role == "evals":
        return [eval_activities.EvalActivities(dsn=dsn, audit=audit).sample_run]
    if seams is None:
        raise ValueError(f"{role} activities need a policy checker and run store")
    impl = activities.ToolActivities(
        checker=seams.checker,
        run_store=seams.run_store,
        dsn=dsn,
        runner_url=seams.runner_url,
        operator_url=seams.operator_url,
        audit=audit,
    )
    return [impl.authorize_tool, impl.execute_tool, impl.expire_approval]


def _embedder() -> Any:
    """The one embedding client the orchestrator's activities need."""
    from citadel.env import optional_secret
    from citadel.retrieval.embed import OmniRouteEmbedder

    return OmniRouteEmbedder(
        base_url=os.environ.get("OMNIROUTE_URL", "http://omniroute:20128/v1"),
        api_key=optional_secret("OMNIROUTE_API_KEY"),
        model=os.environ.get("CITADEL_EMBEDDING_MODEL", ""),
    )


def _answer_cache(dsn: str, embedder: Any) -> Any:
    """The cache the model step reads: Postgres plus the same embedding alias."""
    from citadel.cache import AnswerCache, PostgresCacheStore

    return AnswerCache(
        backend=PostgresCacheStore(dsn),
        embedder=embedder,
        embedding_model=os.environ.get("CITADEL_EMBEDDING_MODEL", ""),
        ttl_seconds=int(os.environ.get("CITADEL_CACHE_TTL_SECONDS", "3600")),
        similarity=float(os.environ.get("CITADEL_CACHE_SIMILARITY", "0.95")),
    )


def _retrieval_activities(audit: AuditLedger, embedder: Any) -> Any:
    """Retrieval over the read-only Qdrant key and the in-stack reranker."""
    from qdrant_client import QdrantClient

    from citadel.env import optional_secret
    from citadel.retrieval.activities import RetrievalActivities
    from citadel.retrieval.rerank import TeiReranker

    return RetrievalActivities(
        audit=audit,
        client=QdrantClient(
            url=os.environ.get("CITADEL_QDRANT_URL", "http://qdrant:6333"),
            # The orchestrator only reads, so it carries the read-only key
            # (#238): a foothold here cannot create or delete a collection.
            api_key=optional_secret("CITADEL_QDRANT_API_KEY") or None,
        ),
        embedder=embedder,
        reranker=TeiReranker(os.environ.get("CITADEL_RERANKER_URL", "")),
        analyzer_url=os.environ.get("CITADEL_DLP_URL", "http://presidio:3000"),
    )


def _orchestrator_activities(dsn: str, audit: AuditLedger) -> list[Any]:
    """Sequencing plus the one model step: never a side-effecting tool."""
    embedder = _embedder()
    run_activities = activities.RunActivities(dsn=dsn, audit=audit)
    model_activities = model_step.ModelActivities(
        dsn=dsn, audit=audit, cache=_answer_cache(dsn, embedder)
    )
    route_activities = model_step.RouteActivities(audit=audit, embedder=embedder)
    return [
        run_activities.finish_run,
        run_activities.record_plan_step,
        route_activities.route_model,
        model_activities.next_step,
        model_activities.plan_task,
        model_activities.gate_node,
        model_activities.synthesise,
        _retrieval_activities(audit, embedder).retrieve,
    ]


def temporal_address() -> str:
    return os.environ.get("TEMPORAL_ADDRESS", "temporal:7233")


def namespace() -> str:
    return os.environ.get("TEMPORAL_NAMESPACE", "default")


def _serve_metrics(role: str) -> None:
    """Expose this worker's registry. A bind failure is a log line, never a crash."""
    try:
        port = int(os.environ.get("CITADEL_METRICS_PORT", str(DEFAULT_METRICS_PORT)))
    except ValueError:
        port = DEFAULT_METRICS_PORT
    try:
        metrics.serve(port)
        print(f"worker {role} metrics on :{port}/metrics", flush=True)
    except (OSError, ValueError) as exc:
        print(f"worker {role} metrics unavailable on :{port}: {exc}", file=sys.stderr, flush=True)


def _beat(stop: threading.Event) -> None:
    while not stop.wait(HEARTBEAT_INTERVAL):
        HEARTBEAT.write_text(str(time.time()))


async def serve(role: str) -> None:
    if role not in WORKER_QUEUES:
        raise SystemExit(f"unknown worker role {role!r}")

    client = await Client.connect(temporal_address(), namespace=namespace())

    dsn = secret("CITADEL_DB_DSN")
    # Only a specialist authorises and executes tools; the orchestrator and the
    # sampler need the ledger and nothing from OpenFGA.
    seams: ToolSeams | None = None
    if role in ("docker", "github", "researcher"):
        seams = ToolSeams(
            checker=build_checker(
                os.environ.get("OPENFGA_API_URL", "http://openfga:8080"),
                os.environ.get("OPENFGA_STORE_NAME", "citadel"),
            ),
            run_store=PostgresRunStore(dsn),
            runner_url=os.environ.get("CITADEL_TOOL_RUNNER_URL", "http://tool-runner:8020"),
            operator_url=os.environ.get("CITADEL_OPERATOR_URL", "http://operator:8030"),
        )

    registered = activities_for(role, dsn=dsn, seams=seams)

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)

    # Sync activities (policy and psycopg are sync) run off the event loop, so
    # the executor must outlive the worker.
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        worker = Worker(
            client,
            task_queue=WORKER_QUEUES[role],
            workflows=workflows_for(role),
            activities=registered,
            activity_executor=executor,
        )
        print(f"worker {role} polling {WORKER_QUEUES[role]!r}", flush=True)
        async with worker:
            await stop.wait()

    print(f"worker {role} stopped", flush=True)


def main() -> int:
    role = os.environ.get("CITADEL_WORKER_ROLE", "")
    if not role:
        raise SystemExit("CITADEL_WORKER_ROLE is not set")
    # Same rule as the API: the trace's free-text fields export only through the
    # DLP gate, so the explicit `full` opt-in cannot bypass redaction here either.
    telemetry.configure(f"citadel-worker-{role}", text_gate=dlp.trace_gate())

    stopping = threading.Event()
    threading.Thread(target=_beat, args=(stopping,), daemon=True).start()
    HEARTBEAT.write_text(str(time.time()))

    # A worker has no HTTP server of its own; the registry is exposed on its own port.
    _serve_metrics(role)

    try:
        asyncio.run(serve(role))
    finally:
        stopping.set()
    return 0


if __name__ == "__main__":
    sys.exit(main())
