"""The worker's registration and its two entry points.

Which activities a role registers is a security decision, not a wiring detail: the
orchestrator and the sampler must not hold a policy checker or a run store, because
neither authorises a tool. `serve` is where that split is spelled out, so it is
driven here with the Temporal client and the SDK worker replaced by doubles.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any, cast

import pytest

from citadel import dlp, metrics, telemetry, worker
from citadel.workflows import activities, model_step
from citadel.workflows.types import WORKER_QUEUES


@pytest.mark.parametrize(
    ("role", "definition"),
    [
        ("orchestrator", "RunWorkflow"),
        ("docker", "SpecialistWorkflow"),
        ("github", "SpecialistWorkflow"),
        ("researcher", "SpecialistWorkflow"),
        ("evals", "EvalSampleWorkflow"),
    ],
)
def test_a_role_registers_only_its_own_workflows(role: str, definition: str) -> None:
    (registered,) = worker.workflows_for(role)
    assert registered.__name__ == definition


def test_an_unknown_role_registers_nothing() -> None:
    with pytest.raises(ValueError, match="unknown worker role 'k8s'"):
        worker.workflows_for("k8s")


def test_the_sampler_registers_the_one_sample_activity() -> None:
    (activity,) = worker.activities_for("evals", dsn="postgresql:///x")
    assert activity.__name__ == "sample_run"


def test_the_orchestrator_registers_no_tool_activity(monkeypatch: pytest.MonkeyPatch) -> None:
    """Sequencing plus the model step; a side-effecting tool here would bypass the
    specialist's authorize/execute pair."""
    monkeypatch.setattr(worker, "_orchestrator_activities", lambda dsn, audit: ["model-only"])
    assert worker.activities_for("orchestrator", dsn="postgresql:///x") == ["model-only"]


class Naming:
    """An activity owner whose every method is named after itself, for a registry check."""

    def __init__(self, name: str) -> None:
        self.name = name

    def __getattr__(self, attribute: str) -> str:
        return f"{self.name}.{attribute}"


def test_the_orchestrator_registers_sequencing_the_model_step_and_retrieval(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    built: list[Any] = []

    def owner(name: str) -> Any:
        return Naming(name)

    class Ledger:
        def __init__(self, dsn: str) -> None:
            built.append(("audit", dsn))

    monkeypatch.setattr(worker, "AuditLedger", Ledger)
    monkeypatch.setattr(worker, "_embedder", lambda: "embedder")
    monkeypatch.setattr(worker, "_answer_cache", lambda dsn, embedder: ("cache", embedder))
    monkeypatch.setattr(
        worker, "_retrieval_activities", lambda audit, embedder: owner("retrieval")
    )
    monkeypatch.setattr(activities, "RunActivities", lambda **kwargs: owner("run"))
    monkeypatch.setattr(model_step, "ModelActivities", lambda **kwargs: owner("model"))
    monkeypatch.setattr(model_step, "RouteActivities", lambda **kwargs: owner("route"))

    registered = worker._orchestrator_activities(
        "postgresql:///x", cast("Any", Ledger("postgresql:///x"))
    )

    assert registered[-1] == "retrieval.retrieve", (
        "retrieval is the orchestrator's only model-adjacent read"
    )
    assert built == [("audit", "postgresql:///x")]


def test_the_orchestrator_reads_qdrant_with_the_read_only_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A foothold in the orchestrator must not be able to create or delete a collection."""
    seen: list[dict[str, Any]] = []
    monkeypatch.delenv("CITADEL_QDRANT_URL", raising=False)
    monkeypatch.delenv("CITADEL_QDRANT_API_KEY", raising=False)
    monkeypatch.delenv("CITADEL_QDRANT_API_KEY_FILE", raising=False)
    def client(**kwargs: Any) -> str:
        seen.append(kwargs)
        return "client"

    monkeypatch.setattr("qdrant_client.QdrantClient", client)

    worker._retrieval_activities(cast("Any", "ledger"), "embedder")

    assert seen == [{"url": "http://qdrant:6333", "api_key": None}], (
        "no key is allowed, not a blank one"
    )


def test_the_embedder_defaults_to_the_in_stack_gateway(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[dict[str, Any]] = []
    monkeypatch.delenv("OMNIROUTE_URL", raising=False)
    monkeypatch.delenv("CITADEL_EMBEDDING_MODEL", raising=False)
    monkeypatch.delenv("OMNIROUTE_API_KEY", raising=False)
    monkeypatch.delenv("OMNIROUTE_API_KEY_FILE", raising=False)
    def embedder(**kwargs: Any) -> str:
        seen.append(kwargs)
        return "embedder"

    monkeypatch.setattr("citadel.retrieval.embed.OmniRouteEmbedder", embedder)

    assert worker._embedder() == "embedder"
    assert seen == [{"base_url": "http://omniroute:20128/v1", "api_key": "", "model": ""}], (
        "hosted inference stays behind OmniRoute; no second base URL"
    )


def test_the_answer_cache_reads_its_tuning_from_the_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[dict[str, Any]] = []
    monkeypatch.setenv("CITADEL_CACHE_TTL_SECONDS", "60")
    monkeypatch.setenv("CITADEL_CACHE_SIMILARITY", "0.5")
    monkeypatch.setenv("CITADEL_EMBEDDING_MODEL", "alias")
    def cache(**kwargs: Any) -> str:
        seen.append(kwargs)
        return "cache"

    monkeypatch.setattr("citadel.cache.AnswerCache", cache)

    assert worker._answer_cache("postgresql:///x", "embedder") == "cache"
    assert (seen[0]["ttl_seconds"], seen[0]["similarity"], seen[0]["embedding_model"]) == (
        60,
        0.5,
        "alias",
    )


def test_a_specialist_refuses_to_start_without_its_seams() -> None:
    """No checker means no authorisation, so the worker must not come up at all."""
    with pytest.raises(ValueError, match="need a policy checker and run store"):
        worker.activities_for("docker", dsn="postgresql:///x")


def test_a_specialist_registers_the_authorise_execute_expire_trio() -> None:
    seams = worker.ToolSeams(checker=object(), run_store=object())  # type: ignore[arg-type]

    activities = worker.activities_for("docker", dsn="postgresql:///x", seams=seams)

    assert [activity.__name__ for activity in activities] == [
        "authorize_tool",
        "execute_tool",
        "expire_approval",
    ]


def test_the_temporal_address_and_namespace_are_overridable() -> None:
    assert worker.temporal_address() == "temporal:7233"
    assert worker.namespace() == "default"


def test_a_metrics_port_that_is_not_a_number_falls_back(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ports: list[int] = []
    monkeypatch.setenv("CITADEL_METRICS_PORT", "not-a-port")
    monkeypatch.setattr(metrics, "serve", ports.append)

    worker._serve_metrics("docker")

    assert ports == [worker.DEFAULT_METRICS_PORT]
    assert "metrics on :9100/metrics" in capsys.readouterr().out


def test_a_metrics_port_that_cannot_bind_is_a_log_line(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A taken port must not take the worker down with it."""

    def refuse(port: int) -> int:
        raise OSError("address already in use")

    monkeypatch.delenv("CITADEL_METRICS_PORT", raising=False)
    monkeypatch.setattr(metrics, "serve", refuse)

    worker._serve_metrics("evals")

    assert "metrics unavailable on :9100" in capsys.readouterr().err


class Ticks:
    """Stands in for the stop event: `live` intervals, then set."""

    def __init__(self, live: int) -> None:
        self.live = live
        self.calls = 0

    def wait(self, _interval: float) -> bool:
        self.calls += 1
        return self.calls > self.live


def test_the_heartbeat_is_rewritten_while_the_worker_runs(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    monkeypatch.setattr(worker, "HEARTBEAT", tmp_path / "heartbeat")

    worker._beat(Ticks(live=2))  # type: ignore[arg-type]

    assert (tmp_path / "heartbeat").exists()


class InstantStop:
    """An event that is already set, so `serve` returns without waiting."""

    def set(self) -> None:
        return None

    async def wait(self) -> bool:
        return True


class FakeWorker:
    def __init__(self, client: Any, **kwargs: Any) -> None:
        registered.update(kwargs)

    async def __aenter__(self) -> FakeWorker:
        return self

    async def __aexit__(self, *_: Any) -> None:
        return None


registered: dict[str, Any]


def serve_doubles(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """Replace the client, the SDK worker and the seams; record what was registered."""
    global registered
    registered = {}
    seen: dict[str, Any] = {"checkers": [], "builds": []}

    async def connect(*_args: Any, **_kwargs: Any) -> str:
        return "temporal-client"

    monkeypatch.setattr(
        worker,
        "asyncio",
        SimpleNamespace(Event=InstantStop, get_running_loop=asyncio.get_running_loop),
    )
    monkeypatch.setattr(worker, "Client", SimpleNamespace(connect=connect))
    monkeypatch.setattr(worker, "Worker", FakeWorker)
    monkeypatch.setattr(worker, "secret", lambda _name: "postgresql:///x")
    monkeypatch.setattr(worker, "PostgresRunStore", lambda dsn: ("run-store", dsn))
    def build_checker(url: str, name: str) -> None:
        seen["checkers"].append(url)

    monkeypatch.setattr(worker, "build_checker", build_checker)
    monkeypatch.setattr(
        worker,
        "activities_for",
        lambda role, *, dsn, seams: seen["builds"].append((role, seams)) or ["a"],
    )
    return seen


def test_a_specialist_is_served_with_its_policy_seams(monkeypatch: pytest.MonkeyPatch) -> None:
    seen = serve_doubles(monkeypatch)

    asyncio.run(worker.serve("docker"))

    assert registered["task_queue"] == WORKER_QUEUES["docker"]
    assert registered["activities"] == ["a"]
    (role, seams) = seen["builds"][0]
    assert role == "docker"
    assert seams is not None and seams.run_store == ("run-store", "postgresql:///x")
    assert seen["checkers"] == ["http://openfga:8080"], (
        "a specialist has to reach the policy server"
    )


def test_the_orchestrator_is_served_without_a_policy_checker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """It never authorises a tool, so it must not be able to reach OpenFGA at all."""
    seen = serve_doubles(monkeypatch)

    asyncio.run(worker.serve("orchestrator"))

    assert seen["builds"][0][1] is None
    assert seen["checkers"] == []


def test_serving_an_unknown_role_exits_before_connecting(monkeypatch: pytest.MonkeyPatch) -> None:
    def must_not_connect(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("an unknown role must not reach Temporal")

    monkeypatch.setattr(worker, "Client", SimpleNamespace(connect=must_not_connect))

    with pytest.raises(SystemExit, match="unknown worker role 'k8s'"):
        asyncio.run(worker.serve("k8s"))


def test_main_refuses_to_start_without_a_role(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CITADEL_WORKER_ROLE", raising=False)

    with pytest.raises(SystemExit, match="CITADEL_WORKER_ROLE is not set"):
        worker.main()


def test_main_names_the_worker_and_leaves_a_heartbeat(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    configured: list[Any] = []
    served: list[str] = []
    monkeypatch.setenv("CITADEL_WORKER_ROLE", "evals")
    monkeypatch.setattr(worker, "HEARTBEAT", tmp_path / "heartbeat")
    monkeypatch.setattr(dlp, "trace_gate", lambda: "gate")
    def configure(*args: Any, **kwargs: Any) -> None:
        configured.append((args, kwargs))

    monkeypatch.setattr(telemetry, "configure", configure)
    monkeypatch.setattr(worker, "_serve_metrics", lambda _role: None)
    monkeypatch.setattr(worker, "_beat", lambda _stop: None)
    def run(coro: Any) -> None:
        served.append(coro.cr_code.co_name)
        coro.close()

    monkeypatch.setattr(worker, "asyncio", SimpleNamespace(run=run))

    assert worker.main() == 0

    assert configured == [(("citadel-worker-evals",), {"text_gate": "gate"})]
    assert served == ["serve"]
    assert (tmp_path / "heartbeat").exists()
