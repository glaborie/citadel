"""`judge-sample.py` has to survive the path `make calibration-judge` uses.

The script printed `args.out.name`, so a run without `--out` raised AttributeError on its
last line - after the scores file had been written. The artefact landed and the command
exited non-zero, which reads as a failed judge run.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

SCRIPT = Path(__file__).parents[1] / "scripts" / "judge-sample.py"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("judge_sample_cli", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


cli = _load()


class Reading:
    """Scores everything the same; the number is not what this test is about."""

    def score(self, rubric: Any, evidence: str) -> Any:
        return SimpleNamespace(score=3, rationale="read")


def test_the_default_out_path_is_reported_and_exits_zero(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    out = tmp_path / "judge-scores-v1.json"
    monkeypatch.setattr(cli, "scores_path", lambda version: out)
    monkeypatch.setattr(cli, "_judge", lambda alias, analyzer: Reading())

    assert cli.main(["--alias", "test/alias"]) == 0
    assert out.exists(), "the scores file is still written"
    assert "judge-scores-v1.json" in capsys.readouterr().out, "the resolved path, not args.out"
