"""The invalidation command: which tenant it deletes, and the exit codes it returns."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

import pytest

from citadel.cache import InMemoryCacheStore

SCRIPT = Path(__file__).parents[1] / "scripts" / "cache-invalidate.py"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("cache_invalidate_cli", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


cli = _load()


class RecordingStore(InMemoryCacheStore):
    """Counts the delete without needing a database."""

    def __init__(self) -> None:
        super().__init__()
        self.deleted: list[str] = []

    def delete_tenant(self, tenant_id: str) -> int:
        self.deleted.append(tenant_id)
        return 2


@pytest.fixture(autouse=True)
def no_dsn(monkeypatch: pytest.MonkeyPatch) -> None:
    # The command must not reach for a connection when it is handed a backend,
    # and the missing-DSN case has to be reproducible on a machine that has one.
    monkeypatch.delenv("CITADEL_DB_DSN", raising=False)
    monkeypatch.delenv("CITADEL_DB_DSN_FILE", raising=False)


def test_it_deletes_the_named_tenant_and_reports_the_count(
    capsys: pytest.CaptureFixture[str],
) -> None:
    store = RecordingStore()
    assert cli.main(["cache-invalidate.py", "lab-a"], backend=store) == 0
    assert store.deleted == ["lab-a"], "exactly one tenant, named by the operator"
    assert "2 cached answer(s)" in capsys.readouterr().out


def test_an_empty_tenant_is_a_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    store = RecordingStore()
    assert cli.main(["cache-invalidate.py"], backend=store) == 2
    assert store.deleted == [], "an unnamed tenant must delete nothing"
    assert "usage:" in capsys.readouterr().err


def test_a_missing_dsn_is_a_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["cache-invalidate.py", "lab-a"]) == 2
    assert "CITADEL_DB_DSN" in capsys.readouterr().err
