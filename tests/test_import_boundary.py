"""The edge must not import the durable layer (#248).

Measured in a fresh interpreter on purpose: `sys.modules` in the test process
already holds whatever another test imported, and the question is what a console
or an API process loads at start-up. Importing `citadel.api.app` used to load 61
`citadel.*` modules, including the activity modules, the model client, the eval
graders and Qdrant's client, to reach three dataclasses and two workflow names.
"""

from __future__ import annotations

import json
import subprocess
import sys

# Anything the worker owns. A name here is a class or module the edge does not
# need to start: importing it puts an activity's dependencies on ingress.
DURABLE = (
    "citadel.workflows",
    "citadel.workflows.activities",
    "citadel.workflows.eval_activities",
    "citadel.workflows.model_step",
    "citadel.workflows.orchestrator",
    "citadel.workflows.specialist",
    "citadel.model.loop",
    "citadel.evals.online",
    "citadel.cache",
    "citadel.retrieval.activities",
)

# A contract module that needs one of these is not a contract.
THIRD_PARTY = (
    "temporalio",
    "psycopg",
    "qdrant_client",
    "openfga_sdk",
    "prometheus_client",
    "mlflow",
    "presidio_analyzer",
)


def _loaded(module: str) -> set[str]:
    probe = (
        "import importlib, json, sys;"
        f" importlib.import_module({module!r});"
        " print(json.dumps(sorted(sys.modules)))"
    )
    done = subprocess.run(  # noqa: S603 - this interpreter, one literal module name
        [sys.executable, "-c", probe], capture_output=True, text=True, check=True
    )
    return set(json.loads(done.stdout))


def test_the_console_loads_neither_a_worker_nor_a_database_module() -> None:
    """The console renders API reads, so it has no DSN to import psycopg for (#248)."""
    loaded = _loaded("citadel.ui.app")
    assert sorted(loaded & set(DURABLE)) == []
    assert "citadel.db" not in loaded
    assert "psycopg" not in loaded


def test_the_api_loads_no_worker_module() -> None:
    loaded = _loaded("citadel.api.app")
    assert sorted(loaded & set(DURABLE)) == []
    assert "citadel.contracts" in loaded
    assert "temporalio.worker" not in loaded


def test_the_console_loads_no_worker_module() -> None:
    assert sorted(_loaded("citadel.ui.app") & set(DURABLE)) == []


def test_the_contract_pulls_in_no_client_library() -> None:
    loaded = _loaded("citadel.contracts")
    assert sorted(name for name in loaded if name.split(".")[0] in THIRD_PARTY) == []
